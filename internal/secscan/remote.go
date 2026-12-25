package secscan

// Remote scan client — sends scan requests to a scan microservice sidecar
// instead of running ClamAV/YARA/DPI in-process. Moved from package main
// (scan_remote.go) per ADR-0006; the sidecar SERVER (scan_svc.go) stays in
// main, sharing the ScanResponse wire type via alias.
//
// When -scan-svc-url is set (or scan_svc.url in config), the proxy delegates
// all body scanning to the remote service. The local Scanner and DPI engine
// are not initialised.
//
// This provides process isolation: a regex catastrophic backtracking or ClamAV
// crash in the sidecar does not take down the proxy process.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/hashcache"
	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/KidCarmi/Culvert/internal/redaction"
)

// ScanResponse is the JSON wire type between the scan sidecar and this
// client. The sidecar server (package main, scan_svc.go) produces it; keep
// the field set in sync with the server handler.
type ScanResponse struct {
	Clean      bool   `json:"clean"`
	Blocked    bool   `json:"blocked"`
	Reason     string `json:"reason,omitempty"`
	Source     string `json:"source,omitempty"`      // "clamav", "yara", "dpi"
	Hash       string `json:"hash,omitempty"`        // SHA-256 of scanned content
	DPIPattern string `json:"dpi_pattern,omitempty"` // matched DPI pattern
	ElapsedMS  int64  `json:"elapsed_ms"`
}

// RemoteScanner sends scan requests to a scan microservice.
type RemoteScanner struct {
	mu      sync.RWMutex
	baseURL string // e.g. "http://localhost:8484"
	client  *http.Client
	excl    HashExcluder // nil → no hash allowlist

	// enabled is atomic for the same reason as Scanner.enabled: Enabled() is
	// consulted once per plain-HTTP response (proxy_http.go scanHTTPResponseBody)
	// and the overwhelmingly common answer is "no remote scanner configured",
	// which should not cost a round trip on this struct's RWMutex. The methods
	// that need baseURL/client still take mu; they just read the flag atomically.
	//
	// This struct is small enough (56 B) that enabled lands on the same 64-byte
	// line as mu, so an RLock elsewhere does invalidate it. Measured and accepted
	// rather than padded: mu is taken ONLY when a sidecar is configured, and only
	// by ScanBody/Health/Status, each of which then makes an HTTP round trip that
	// dwarfs a cache miss. In the default posture mu is never taken at all.
	// Scanner and threatfeed.Feed are large enough that their flags already sit
	// on a separate line.
	enabled atomic.Bool
}

// Init configures the remote scanner client.
//
// The client timeout is a BACKSTOP only. Every request this client makes now
// carries its own context deadline — the shared scan budget for /scan, five
// seconds for the admin probes — and those always fire first. It used to be
// the only bound on a scan, at 60 s, i.e. six times the budget the local path
// gives the identical decision.
func (rs *RemoteScanner) Init(baseURL string) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.baseURL = baseURL
	rs.client = &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     90 * time.Second,
		},
	}
	rs.enabled.Store(true)
	// Userinfo-redacted: the process log is a read surface too, and an
	// operator URL may carry an embedded credential.
	obs.Printf("ScanSvc: remote scanner at %s", redaction.URLUserinfo(baseURL))
}

// SetExclusions injects the admin-managed hash allowlist so the remote path
// honours it exactly as Scanner.ScanBody does.
//
// Without this the allowlist was structurally dead in sidecar deployments: an
// admin clearing a false positive by hash saw the entry accepted, persisted and
// audited, and the object kept being blocked, with nothing anywhere saying the
// setting did not apply to this deployment.
func (rs *RemoteScanner) SetExclusions(excl HashExcluder) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.excl = excl
}

// Enabled reports whether remote scanning is configured.
//
// Lock-free by contract — see the enabled field.
// TestRemoteScannerEnabled_IsLockFree pins the property.
func (rs *RemoteScanner) Enabled() bool {
	return rs.enabled.Load()
}

// URL returns the configured base URL.
func (rs *RemoteScanner) URL() string {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.baseURL
}

// remoteScanFail records a sidecar FAULT — a condition under which the content
// is forwarded UNSCANNED (fail-open, register row WK-2b).
//
// class is a bounded reason class, cause is the full text. The split is
// load-bearing in both directions:
//
//   - The alert carries only class, because the alert store dedups on
//     "event:detail" within a 30 s window. Passing err.Error() through put a
//     transport error in the key, and those embed the EPHEMERAL LOCAL PORT
//     ("read tcp 127.0.0.1:54012->…: connection reset by peer"), so a sidecar
//     resetting connections produced a distinct key per request. Dedup could
//     not suppress it by construction, and the fan-out landed in the 500-entry
//     retry queue — where a fault in a scanner can evict real threat alerts.
//   - The log carries cause, because that is where an operator needs the
//     actual error, and it is rate-limited: this fires once per proxied
//     response for as long as the sidecar is unwell, and logging every
//     occurrence degrades the node hardest exactly when it is already
//     degraded. The counter carries the magnitude; the line carries the cause.
//     Same count-everything / gate-the-noise discipline as storage_health.go.
//
// The HasSubscriber gate is the contract package main's fireDNSFailureAlert
// documents, applied to the other producer whose rate is set by a fault rather
// than by the operator. In the default posture (no webhooks configured) it
// removes a goroutine, a payload build and a dedup-mutex round trip from every
// response of a node that is already having a bad day.
func remoteScanFail(class, cause string) {
	AddRemoteScanFail()
	if degradedLogAllowed(&lastRemoteFailLog) {
		obs.Warnf("ScanSvc: remote scan failed (%s): %s — forwarding UNSCANNED (fail-open); total %d",
			class, cause, RemoteScanFailTotal())
	}
	if !alerts.HasSubscriber("scan_svc_down") {
		return
	}
	go alerts.Fire("scan_svc_down", alerts.Payload{
		Source: "remote_scan",
		Detail: class,
	})
}

// remoteScanRefused records a fail-CLOSED remote outcome: the sidecar did not
// produce a verdict within the scan budget, or reported itself at capacity.
//
// It deliberately reuses the LOCAL path's vocabulary — Source "timeout",
// statScanTimeout, hence culvert_scan_timeout_total and the request path's
// existing scan_timeout alert — because it is the same decision. "The scan did
// not finish in time" is one condition with one posture, and which of the two
// scanning back ends happens to be deployed must not change it.
//
// THE LOG LINE IS THE ONE THING THAT MUST SPLIT, and until CHAOS-115 it did
// not. The two callers are kept apart precisely because the operator action
// differs — add capacity vs. fix the scanner (the distinction
// statRemoteScanSaturated and internal/clamav's ErrQueueFull both exist to
// preserve) — and this function then printed "did not complete within 10s" for
// both. For a capacity refusal that sentence is false twice over: the round
// trip completed, and it completed in five seconds, not ten. It was latent
// while nothing in front of the sidecar emitted 429; CHAOS-115 gave the shipped
// sidecar an admission gate, so this is now the line an operator reads in the
// saturation regime, and it pointed at the wrong remedy.
//
// class is remoteOutcomeBudget or remoteOutcomeCapacity. Reason, Source and
// both counters are IDENTICAL on the two paths and deliberately so: the posture
// is one decision, the alert dedups on Reason, and the block page quotes it.
// Only the operator-facing sentence and its rate gate differ.
func remoteScanRefused(hash, class string) *Result {
	atomic.AddInt64(&statScanTimeout, 1)
	// Its own gate per class, not one shared lastRemoteRefusalLog: sharing it
	// would let a single budget line suppress the saturation line for a whole
	// window, and an operator in a sustained capacity regime could then never
	// see the sentence that names the remedy.
	if class == remoteOutcomeCapacity {
		if degradedLogAllowed(&lastRemoteCapacityLog) {
			obs.Warnf("ScanSvc: sidecar reported itself at capacity for hash %s — blocking (fail-closed); the scanner is healthy and saturated, so add sidecar capacity rather than investigating a fault",
				hash)
		}
	} else if degradedLogAllowed(&lastRemoteRefusalLog) {
		obs.Warnf("ScanSvc: remote scan did not complete within %s for hash %s — blocking (fail-closed)",
			scanBodyTimeout(), hash)
	}
	return &Result{Blocked: true, Reason: "scan timeout", Source: "timeout", Hash: hash}
}

// remoteScanOversize records a body the sidecar could not read to the end
// because it exceeded the SIDECAR's scan window.
//
// It deliberately reuses the LOCAL path's vocabulary — statScanSkipped, hence
// culvert_scan_skipped_total, and the request path's existing scan_skipped
// alert with Source "size_limit" — for the same reason remoteScanRefused
// reuses the timeout vocabulary: it is the same decision. "The object was
// larger than the scan window, so bytes were forwarded unscanned" is one
// phenomenon with one counter and one alert class, whether the window that
// clipped it belongs to this process (security_scan.go logScanLimitExceeded)
// or to the sidecar. An operator who has alerted on scan_skipped is already
// watching for exactly this, and does not have to learn that the
// process-isolated deployment reports it somewhere else.
//
// The posture is therefore the local path's, unchanged: fail-OPEN, counted and
// alerted. Refusing the object instead would be the safer answer and is a real
// option, but it is a POSTURE change for large downloads that no operator
// asked for — it belongs to the owner, not to the fix that makes the event
// visible. Recorded as the open half of CHAOS-101.
func remoteScanOversize() {
	AddScanSkipped()
	noteRemoteScanOversize()
	if degradedLogAllowed(&lastRemoteOversizeLog) {
		obs.Warnf("ScanSvc: sidecar refused a body larger than ITS scan window — forwarding UNSCANNED (fail-open). " +
			"The sidecar's security.max_scan_mb is smaller than this process's; align them")
	}
	if !alerts.HasSubscriber("scan_skipped") {
		return
	}
	go alerts.Fire("scan_skipped", alerts.Payload{
		Source: "size_limit",
		Detail: "sidecar scan window exceeded",
	})
}

// Sidecar window refusals, kept apart from the shared ScanSkipped counter so
// the operator contract can tell "the SIDECAR's window is narrower than this
// node's" (a misconfiguration to fix) from "the body was larger than this
// node's own window" (an accepted cost). Observability only: nothing on the
// request path reads them. remoteOversizeLast is the monotonic offset from
// remoteOversizeEpoch of the latest refusal plus one, so 0 means "never".
var (
	statRemoteScanOversize int64
	remoteOversizeEpoch    = time.Now()
	remoteOversizeLast     atomic.Int64
)

func noteRemoteScanOversize() {
	atomic.AddInt64(&statRemoteScanOversize, 1)
	remoteOversizeLast.Store(int64(time.Since(remoteOversizeEpoch)) + 1)
}

// RemoteScanOversize reports how many bodies the sidecar refused as larger
// than ITS scan window since startup (each forwarded unscanned, fail-open),
// and how long ago the latest refusal was. ok is false when none happened.
func RemoteScanOversize() (total int64, ago time.Duration, ok bool) {
	last := remoteOversizeLast.Load()
	if last == 0 {
		return 0, 0, false
	}
	return atomic.LoadInt64(&statRemoteScanOversize), time.Since(remoteOversizeEpoch) - time.Duration(last-1), true
}

var (
	lastRemoteFailLog     atomic.Int64
	lastRemoteRefusalLog  atomic.Int64
	lastRemoteCapacityLog atomic.Int64
	lastRemoteOversizeLog atomic.Int64
)

// maxRemoteScanResponse bounds the sidecar's /scan reply. The verdict is a
// handful of short fields; anything larger is a wrong endpoint or a wedged
// service, and neither should be read into the proxy's heap.
const maxRemoteScanResponse = 4096

// ScanBody sends data to the remote scan service and returns the result.
//
// POSTURE — the whole point of this function, and previously the thing it got
// wrong. Three outcomes, not two:
//
//   - VERDICT: the sidecar answered. Blocked → block, clean → forward. The
//     answer must be AFFIRMATIVE; see the Clean check below.
//   - BUDGET or CAPACITY: the scan did not finish in time, or the sidecar
//     reported itself full. Fail CLOSED, exactly as the local path does for the
//     identical condition. This is the inversion CHAOS-53 exists to fix: the
//     deadline was private (30 s, three times the local budget), so exceeding
//     it surfaced as an ordinary transport error, was classified as a sidecar
//     fault, and took the fail-OPEN branch — a security control switched off by
//     SLOWNESS, on healthy infrastructure, with the process's own fail-closed
//     budget never consulted. It is the same defect CHAOS-52 fixed in the local
//     path (WK-15), left standing in the deployment the CHAOS-52 runbook
//     RECOMMENDS as the remedy for it.
//   - FAULT: the sidecar is unreachable, erroring, or unintelligible. Fail
//     OPEN, counted and alerted. This posture is unchanged and remains the
//     recorded owner decision (WK-2b, the sibling of the local path's WK-1b); what
//     changes is that it is now reached
//     only by an actual fault.
func (rs *RemoteScanner) ScanBody(data []byte, contentType string) *Result {
	result, _ := rs.ScanBodyOutcome(data, contentType)
	return result
}

// ScanBodyOutcome is ScanBody plus what the scan actually did with the body
// (see Outcome). Posture, counters and alerts are exactly ScanBody's; the
// Outcome names the branch of the switch below that was taken.
//
// Unlike the local path it does not special-case an empty body: this function
// has always sent one to the sidecar, and reporting it as not-applicable
// without scanning it would be a behaviour change.
func (rs *RemoteScanner) ScanBodyOutcome(data []byte, contentType string) (*Result, Outcome) {
	rs.mu.RLock()
	if !rs.enabled.Load() {
		rs.mu.RUnlock()
		return nil, OutcomeSkippedDisabled
	}
	baseURL := rs.baseURL
	client := rs.client
	excl := rs.excl
	rs.mu.RUnlock()

	// The hash is computed HERE, from the bytes actually scanned, and is never
	// taken from the reply. The sidecar's Hash field feeds the admin
	// allowlist/cache-evict surfaces, so trusting it would let a compromised or
	// merely buggy sidecar name any object it liked in the operator's UI.
	hash := hashcache.SHA256Hex(data)
	if excl != nil && excl.IsHashExcluded(hash) {
		return nil, OutcomeSkippedExcluded
	}

	// One budget for both scanning back ends. scanBodyTimeout() is the same
	// value ScanBody's local path uses, so the deadline that decides fail-closed
	// is the deadline that fires.
	ctx, cancel := context.WithTimeout(context.Background(), scanBodyTimeout())
	defer cancel()

	remoteScanInflight.Add(1)
	defer remoteScanInflight.Add(-1)

	result, class, cause := rs.scanOnce(ctx, client, baseURL, data, contentType, hash)
	switch class {
	case remoteOutcomeVerdict:
		if result != nil {
			// The sidecar's own Source is passed through, so a block it
			// attributes to its scan budget classifies as it does locally.
			return result, outcomeOfResult(result)
		}
		return nil, OutcomeScannedClean
	case remoteOutcomeBudget:
		return remoteScanRefused(hash, remoteOutcomeBudget), OutcomeFailedClosed
	case remoteOutcomeCapacity:
		atomic.AddInt64(&statRemoteScanSaturated, 1)
		return remoteScanRefused(hash, remoteOutcomeCapacity), OutcomeFailedClosed
	case remoteOutcomeOversize:
		remoteScanOversize()
		return nil, OutcomeSkippedSize // fail-open, counted as scan-skipped (Finding 4.2 posture)
	default:
		remoteScanFail(class, cause)
		return nil, OutcomeFailedOpen // fail-open (WK-2b)
	}
}

// Bounded outcome classes. Everything except the first two is a FAULT, and the
// string doubles as the alert detail — hence the fixed, low-cardinality set.
const (
	remoteOutcomeVerdict  = "verdict"
	remoteOutcomeBudget   = "budget exceeded"
	remoteOutcomeCapacity = "sidecar at capacity"

	// remoteOutcomeOversize is HTTP 413: the sidecar read the body only as far
	// as its OWN window and says so rather than answering for a prefix
	// (CHAOS-101). That is a size limit, not a fault — the same phenomenon the
	// local path reports via logScanLimitExceeded — so it gets the size-limit
	// vocabulary in remoteScanOversize instead of being laundered into a
	// generic sidecar fault. A proxy or load balancer in front of the sidecar
	// enforcing its own smaller body limit returns the same status for the same
	// reason, so the classification is right for that topology too.
	remoteOutcomeOversize = "scan window exceeded"
	remoteFaultRequest    = "request build error"
	remoteFaultTransport  = "transport error"
	remoteFaultRead       = "response read error"
	remoteFaultParse      = "response parse error"
	remoteFaultNoVerdict  = "no verdict in response"
)

// scanOnce performs the round trip and classifies the outcome. Split out so the
// posture decision above reads as one switch.
func (rs *RemoteScanner) scanOnce(ctx context.Context, client *http.Client, baseURL string, data []byte, contentType, hash string) (result *Result, class, cause string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/scan", bytes.NewReader(data))
	if err != nil {
		return nil, remoteFaultRequest, err.Error()
	}
	if contentType != "" {
		req.Header.Set("X-Content-Type", contentType)
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := client.Do(req)
	if err != nil {
		if budgetGone(ctx, err) {
			return nil, remoteOutcomeBudget, err.Error()
		}
		return nil, remoteFaultTransport, err.Error()
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusTooManyRequests {
			// The sidecar is telling us it is full. That is capacity, not a
			// fault, and CHAOS-52 settled the posture for capacity: the outer
			// budget decides, and it decides fail-closed.
			//
			// THIS BRANCH IS LIVE. Until CHAOS-115 this comment read "the
			// shipped sidecar never emits 429 today", which is no longer true:
			// scan_svc_admission.go gives the shipped sidecar a bounded
			// admission gate whose refusal IS a 429 (refuseScanAtCapacity), so
			// this is the branch a saturated fleet takes. The distinction is
			// load-bearing in one direction — any status other than 429 and 413
			// falls through to "sidecar returned HTTP %d", which is a FAULT and
			// fails OPEN (remoteScanFail, WK-2b). Reclassifying or removing
			// this case as dead would therefore convert a fail-CLOSED capacity
			// refusal into a fleet-wide unscanned forward under exactly the
			// load the gate exists to survive. A load balancer or third-party
			// scanner in front of the sidecar can emit 429 as well.
			return nil, remoteOutcomeCapacity, "HTTP 429"
		}
		if resp.StatusCode == http.StatusRequestEntityTooLarge {
			// A size limit, not a fault (CHAOS-101; see remoteOutcomeOversize).
			return nil, remoteOutcomeOversize, "HTTP 413"
		}
		// The status code IS the class here: it is bounded (a few dozen
		// values), stable across requests, and the actionable half of the
		// message — so it can safely be the dedup key, unlike the transport
		// error text it used to be concatenated with.
		return nil, fmt.Sprintf("sidecar returned HTTP %d", resp.StatusCode), resp.Status
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteScanResponse))
	if err != nil {
		if budgetGone(ctx, err) {
			return nil, remoteOutcomeBudget, err.Error()
		}
		return nil, remoteFaultRead, err.Error()
	}

	var sr ScanResponse
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil, remoteFaultParse, err.Error()
	}

	if sr.Blocked {
		return &Result{
			Blocked: true,
			Reason:  sr.Reason,
			Source:  sr.Source,
			Hash:    hash,
		}, remoteOutcomeVerdict, ""
	}

	// A verdict must be AFFIRMATIVE. Absence of Blocked used to be read as
	// "clean", so ANY 200 whose body parsed as JSON admitted the content: `{}`,
	// `null`, a health-check envelope, a load balancer's maintenance page that
	// happens to be JSON. Scanning was then off with no counter, no log and no
	// alert — the pure silent-failure case, and the one shape an operator
	// cannot discover from any surface the product exposes. The shipped sidecar
	// sets Clean explicitly (scan_svc.go), so nothing about a correct
	// deployment changes.
	if !sr.Clean {
		return nil, remoteFaultNoVerdict, "sidecar reported neither clean nor blocked"
	}
	return nil, remoteOutcomeVerdict, ""
}

// budgetGone reports whether err is the scan budget expiring rather than a
// fault. Both the context's own error and the wrapped deadline are checked: a
// *url.Error from client.Do wraps context.DeadlineExceeded, while a body read
// cut short by the same deadline surfaces as an i/o error with only the
// context to distinguish it.
func budgetGone(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded)
}

// Health checks the remote scan service liveness.
func (rs *RemoteScanner) Health() error {
	rs.mu.RLock()
	if !rs.enabled.Load() {
		rs.mu.RUnlock()
		return ErrNotConfigured
	}
	baseURL := rs.baseURL
	client := rs.client
	rs.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/health", http.NoBody)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Drain a bounded amount so the connection can be reused; an unread body
	// leaves the connection unusable and makes every admin poll open a new one.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRemoteStatusResponse))
	if resp.StatusCode != http.StatusOK {
		return &HTTPStatusError{Code: resp.StatusCode}
	}
	return nil
}

// Status fetches the remote scanner status (mirrors /api/security-scan/status).
func (rs *RemoteScanner) Status() (map[string]interface{}, error) {
	rs.mu.RLock()
	if !rs.enabled.Load() {
		rs.mu.RUnlock()
		return nil, ErrNotConfigured
	}
	baseURL := rs.baseURL
	client := rs.client
	rs.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/status", http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Bounded: this decoded whatever the far end sent, without limit, into the
	// proxy's heap — on an ADMIN endpoint reachable by any viewer, against a
	// URL an operator can point anywhere (a typo'd port, a wedged sidecar, a
	// service returning a stream). The status map is a few hundred bytes.
	var status map[string]interface{}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRemoteStatusResponse)).Decode(&status); err != nil {
		return nil, err
	}
	return status, nil
}

// maxRemoteStatusResponse bounds the /status and /health replies. Generous
// next to the real payload, and finite, which is the property that matters.
const maxRemoteStatusResponse = 64 << 10
