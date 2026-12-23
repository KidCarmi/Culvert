// Package secscan is the security-scan orchestrator: it ties ClamAV, YARA,
// the threat feed, the hash cache, and the admin hash allowlist into the
// single pipeline the proxy hot path calls. Extracted from package main per
// ADR-0006 Slice 2; the collaborators arrive as constructor-injected
// interfaces (Deps), so the engines stay decoupled and the decision tree is
// unit-testable with fakes. package main keeps the free-function glue
// (safeScanBody, scanBlock*, bodyNeedsBuffering, the status map) and the
// production adapters (security_scan.go shim).
//
// Pipeline for every proxied request/response:
//
//  1. URL / domain threat-feed check  (CheckURL / CheckDomain)
//     Instant, in-memory lookup against URLhaus + OpenPhish data.
//     Applied in handleRequest before the request is forwarded upstream.
//
//  2. Response body scan  (ScanBody)
//     a. SHA-256 hash looked up in cache → return cached verdict immediately.
//     b. ClamAV INSTREAM scan (binary + text content).
//     c. YARA rule matching (all loaded *.yar / *.yara rules).
//     d. Result stored in hash cache.
//     Applied in handleHTTP and handleTunnelInspect after reading the body.
//
// All components are optional:
//   - ClamAV is skipped when no address is configured or daemon is unreachable.
//   - YARA is skipped when no matcher is injected or it reports not loaded.
//   - Threat feeds are skipped when no checker is injected or it is disabled.
package secscan

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/clamav"
	"github.com/KidCarmi/Culvert/internal/hashcache"
	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// MaxDecompressBytes limits decompressed data to 64 MB to guard against gzip bombs.
const MaxDecompressBytes = 64 << 20

// zstdDecoderPool reuses zstd decoders to avoid allocating ~1-8 MB of internal
// buffers per response. Decoders are reset with Reset() before reuse.
var zstdDecoderPool = sync.Pool{
	New: func() any {
		d, _ := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1)) //nolint:errcheck // nil reader is valid for pool initialization
		return d
	},
}

// ScanBodyTimeout caps the total time for all body scanners (ClamAV + YARA).
// If the combined scan doesn't finish in time, the content is blocked (fail-closed).
const ScanBodyTimeout = 10 * time.Second

// ── Counters ─────────────────────────────────────────────────────────────────
// Package-owned atomics; package main reads them via Counters() (Prometheus,
// OTLP, SSE events, status APIs) and increments the two main-side events via
// AddScanSkipped / AddRemoteScanFail.

var (
	statClamBlocked       int64 // requests blocked by ClamAV
	statYARABlocked       int64 // requests blocked by YARA rules
	statThreatFeedBlocked int64 // requests blocked by threat intel feeds
	statScanTimeout       int64 // body scans that hit ScanBodyTimeout (fail-closed)
	statScanSkipped       int64 // responses forwarded unscanned (size > maxBytes)
	statRemoteScanFail    int64 // remote scan sidecar failures (fail-open)
	statClamScanError     int64 // ClamAV scan errors mid-request (fail-open, alerted)
	statClamSaturated     int64 // scans that could not get a ClamAV slot within the budget
	statScanLateDiscarded int64 // clean verdicts computed after the deadline and discarded

	// statRemoteScanSaturated counts remote scans the SIDECAR refused for
	// capacity (HTTP 429). Kept apart from statRemoteScanFail for the reason
	// CHAOS-52 kept ClamSaturated apart from ClamScanError: "at capacity" and
	// "faulted" have different operator actions — add scanning capacity vs. fix
	// the scanner — and conflating them sends the wrong runbook. These are
	// fail-CLOSED (they also increment statScanTimeout); statRemoteScanFail is
	// fail-OPEN.
	statRemoteScanSaturated int64

	// ClamAV status-probe accounting (CHAOS-116). The status ping used to run
	// INLINE on whatever goroutine asked — including the unauthenticated
	// /health and /ready probes on the proxy listener — with no single-flight
	// and no cap, so a blackholed daemon turned one request into one parked
	// goroutine + socket for up to 2x the 30 s scan timeout, and N requests
	// into N dials to a daemon that clamSem exists to protect from exactly
	// that. These three say which regime a node is in:
	//
	//   Probes     — pings actually dialed. Bounded by one per clamStatusTTL
	//                per process while the daemon answers.
	//   Coalesced  — callers that found a probe already in flight and dialed
	//                nothing. Under a probe storm this is the whole storm, and
	//                the ratio to Probes is the amplification that was removed.
	//   Stale      — callers served a PREVIOUS observation because the probe
	//                had not landed within their own bound. Rising means the
	//                daemon is answering slower than clamStatusWait, which is
	//                the leading indicator of the unreachable regime.
	statClamStatusProbes    int64
	statClamStatusCoalesced int64
	statClamStatusStale     int64
)

// scanInflight counts body scans currently running, INCLUDING scans whose
// caller has already returned the fail-closed timeout verdict and is no longer
// waiting. Abandoned work is the part that used to be invisible, and it is the
// part that matters: each abandoned scan holds its share of the ClamAV
// concurrency limit and a copy of the response body until it unwinds.
var scanInflight atomic.Int64

// ScanInflight reports body scans currently running (abandoned ones included).
// It is a saturation gauge: a value that stays near or above the ClamAV
// concurrency limit means scans are queueing, which is the leading indicator of
// the timeout-and-abandon regime.
func ScanInflight() int64 { return scanInflight.Load() }

// remoteScanInflight is the same saturation gauge for the sidecar deployment,
// where scanInflight is structurally zero because no local scanner runs. A
// value that climbs and stays there means the sidecar is answering slower than
// the node is asking, which is the leading indicator of the budget-refusal
// regime — and, before CHAOS-53, of the fail-open one.
var remoteScanInflight atomic.Int64

// RemoteScanInflight reports remote scan round trips currently in flight.
func RemoteScanInflight() int64 { return remoteScanInflight.Load() }

// RemoteScanFailTotal reports fail-OPEN sidecar faults so far. Used by the
// rate-limited degradation log, where the counter carries the magnitude the
// suppressed lines would have.
func RemoteScanFailTotal() int64 { return atomic.LoadInt64(&statRemoteScanFail) }

// CounterSnapshot is a point-in-time copy of the scan counters.
type CounterSnapshot struct {
	ClamBlocked       int64
	YARABlocked       int64
	ThreatFeedBlocked int64
	ScanTimeout       int64
	ScanSkipped       int64
	RemoteScanFail    int64
	ClamScanError     int64
	ClamSaturated     int64
	ScanLateDiscarded int64
	ScanInflight      int64

	// DecompressBombs counts responses refused by the scan-path expansion
	// ratio bound (CHAOS-106). Fail-CLOSED, like ScanTimeout and
	// ClamSaturated, and separate from ScanSkipped, which is fail-OPEN.
	DecompressBombs int64

	// SigDBInvalidations counts verdict-cache flushes forced by an observed
	// ClamAV engine/signature-database change (CHAOS-107). A RECOVERY signal:
	// it rises when new definitions are adopted, and staying at zero while the
	// reported signature counter advances is itself the alarm.
	SigDBInvalidations int64

	// Remote (sidecar) deployment. Every counter above except RemoteScanFail is
	// structurally zero there, so before CHAOS-53 a sidecar node exported no
	// scanning signal at all.
	RemoteScanSaturated int64
	RemoteScanInflight  int64

	// ClamAV status probe (CHAOS-116). See the counters' own comment: Probes
	// is the dial rate, Coalesced is the amplification that no longer reaches
	// the daemon, and Stale is callers answered from the previous observation
	// because the probe outran their bound.
	ClamStatusProbes    int64
	ClamStatusCoalesced int64
	ClamStatusStale     int64
}

// Counters returns a snapshot of all scan counters.
func Counters() CounterSnapshot {
	return CounterSnapshot{
		ClamBlocked:       atomic.LoadInt64(&statClamBlocked),
		YARABlocked:       atomic.LoadInt64(&statYARABlocked),
		ThreatFeedBlocked: atomic.LoadInt64(&statThreatFeedBlocked),
		ScanTimeout:       atomic.LoadInt64(&statScanTimeout),
		ScanSkipped:       atomic.LoadInt64(&statScanSkipped),
		RemoteScanFail:    atomic.LoadInt64(&statRemoteScanFail),
		ClamScanError:     atomic.LoadInt64(&statClamScanError),
		ClamSaturated:     atomic.LoadInt64(&statClamSaturated),
		ScanLateDiscarded: atomic.LoadInt64(&statScanLateDiscarded),
		ScanInflight:      scanInflight.Load(),
		DecompressBombs:   atomic.LoadInt64(&statScanDecompressBombs),

		SigDBInvalidations: atomic.LoadInt64(&statScanSigDBInvalidations),

		RemoteScanSaturated: atomic.LoadInt64(&statRemoteScanSaturated),
		RemoteScanInflight:  remoteScanInflight.Load(),

		ClamStatusProbes:    atomic.LoadInt64(&statClamStatusProbes),
		ClamStatusCoalesced: atomic.LoadInt64(&statClamStatusCoalesced),
		ClamStatusStale:     atomic.LoadInt64(&statClamStatusStale),
	}
}

// AddScanSkipped records a response forwarded unscanned because it exceeded
// the scan buffer limit. Two writers, deliberately sharing one counter: package
// main's logScanLimitExceeded for the in-process window, and remoteScanOversize
// for the SIDECAR's own window (CHAOS-101). It is one phenomenon — bytes were
// forwarded unscanned because the object was larger than the window — so it
// gets one counter and one alert class regardless of which deployment clipped
// it.
func AddScanSkipped() { atomic.AddInt64(&statScanSkipped, 1) }

// AddRemoteScanFail records a remote scan sidecar failure (incremented by the
// remote scanner client in package main).
func AddRemoteScanFail() { atomic.AddInt64(&statRemoteScanFail, 1) }

// ── Collaborator contracts (ADR-0006) ────────────────────────────────────────
// The orchestrator owns the narrow interfaces it needs; the engines stay
// interface-free. Production wiring (package main) adapts the singletons;
// tests inject in-memory fakes via New. All deps are optional: a nil
// collaborator behaves as "absent/disabled".

// ClamScanner is the ClamAV surface ScanBody/ClamAVStatus need.
type ClamScanner interface {
	Ping() error
	Scan(data []byte) (name string, found bool, err error)
}

// YARAMatcher is the YARA surface the scan pipeline needs. Loaded and Enabled
// are deliberately distinct to preserve pre-ADR-0006 behavior verbatim:
// BodyScanEnabled keys on rules-present only (Loaded), while the body scan
// additionally honors the runtime enable toggle (Enabled).
type YARAMatcher interface {
	Loaded() bool
	Enabled() bool
	Match(data []byte) []string
}

// degradedMatcher is an optional extension of YARAMatcher: the same matches,
// plus whether the engine admitted the body without completing the match
// (yara.RuleSet.MatchDegraded). A matcher without it is taken at its word.
type degradedMatcher interface {
	MatchDegraded(data []byte) (matched []string, degraded bool)
}

// matchYARA runs the rule engine and reports whether it finished.
func matchYARA(y YARAMatcher, data []byte) (matched []string, degraded bool) {
	if d, ok := y.(degradedMatcher); ok {
		return d.MatchDegraded(data)
	}
	return y.Match(data), false
}

// Verdict-cache Source values of an ALLOW entry. They keep, across a cache
// replay, what the allow rested on, so a replayed entry is not reported as a
// completed clean scan when no engine ran or one admitted the body unfinished.
// The forwarding decision is the same for all three.
const (
	cacheSourceClean      = "clean"
	cacheSourceUnscanned  = "unscanned"
	cacheSourceFailedOpen = "failed_open"
)

// allowCacheSource maps a non-blocking scan outcome to its cache Source.
func allowCacheSource(o Outcome) string {
	switch o {
	case OutcomeSkippedDisabled:
		return cacheSourceUnscanned
	case OutcomeFailedOpen:
		return cacheSourceFailedOpen
	default:
		return cacheSourceClean
	}
}

// cachedAllowOutcome is the inverse, for a replayed allow entry.
func cachedAllowOutcome(source string) Outcome {
	switch source {
	case cacheSourceUnscanned:
		return OutcomeSkippedDisabled
	case cacheSourceFailedOpen:
		return OutcomeFailedOpen
	default:
		return OutcomeScannedClean
	}
}

// ThreatChecker is the threat-feed surface CheckURL/CheckDomain need.
type ThreatChecker interface {
	Enabled() bool
	CheckURL(rawURL string) (bool, string)
	// CheckRequestURL is CheckURL for a URL the caller has already parsed —
	// same verdict, without the serialise-and-reparse round trip. See the
	// contract on threatfeed.Feed.CheckRequestURL.
	CheckRequestURL(u *url.URL) (bool, string)
	CheckDomain(domain string) (bool, string)
}

// HashExcluder is the admin hash-allowlist surface ScanBody needs.
type HashExcluder interface{ IsHashExcluded(hash string) bool }

// ── Scanner ──────────────────────────────────────────────────────────────────

// Result describes the outcome of a scan that triggered a block.
type Result struct {
	Blocked bool
	Reason  string // virus name, YARA rule name, or feed source
	Source  string // "clamav", "yara", or "threatfeed"
	Hash    string // SHA-256 hex of scanned content (body scans only)
}

// Scanner ties together ClamAV, YARA, the threat feed, and the hash cache
// into a single, easy-to-use interface for the proxy pipeline.
type Scanner struct {
	mu       sync.RWMutex
	clam     ClamScanner
	yara     YARAMatcher   // nil → no YARA
	feed     ThreatChecker // nil → no threat feed
	excl     HashExcluder  // nil → no hash allowlist
	cache    *hashcache.HashCache
	maxBytes int64 // max bytes to buffer per response for body scanning

	// enabled is the outermost per-request gate (proxy.go preDispatchBlocked
	// consults it before every threat-feed check, on EVERY proxied request), so
	// it is deliberately atomic rather than guarded by mu. Same reasoning as
	// threatfeed.Feed.enabled: reading a config boolean through the RWMutex that
	// also guards the scanner's collaborators made the request path contend on a
	// single reader-count cache line for no benefit. Init writes it once; nothing
	// reads it in a composite invariant with the locked fields except
	// BodyScanEnabled, which still takes the lock for the clam/yara pointers.
	enabled atomic.Bool

	// Tier 2.3: ClamAV ping cache. Protects the admin dashboard from
	// opening a fresh TCP connection to ClamAV on every status poll.
	clamStatusVal    string
	clamStatusExpiry time.Time

	// clamProbeDone is the single-flight handle for the status ping
	// (CHAOS-116): non-nil exactly while one probe is in flight, closed when it
	// lands. It has its OWN mutex rather than riding mu, because the probe
	// takes mu to store its result and callers must be able to join a flight
	// without waiting behind that store.
	clamProbeMu   sync.Mutex
	clamProbeDone chan struct{}
	// clamProbeGen is the configuration generation the in-flight probe was
	// started under. Guarded by clamProbeMu, beside the handle it describes.
	clamProbeGen uint64

	// clamStatusGen is the ClamAV CONFIGURATION generation. Init bumps it, and
	// a probe publishes its observation only if the generation it started under
	// is still current.
	//
	// Without that, the single flight is wrong across a reconfigure, in both
	// halves at once: a probe already dialing the PREVIOUS daemon is the flight
	// a reconfiguring Init joins, so no probe is ever sent to the newly
	// configured address, and when the old one answers it lands in the cache
	// Init just cleared — with a full TTL, and named with the NEW address in
	// the transition log line, which reads it at store time. The "connected"
	// direction is the one that matters: coarseClamAVStatus and
	// computeReadiness both treat it as healthy, so /ready would keep a node in
	// rotation whose ClamAV scans are failing OPEN (statClamScanError forwards
	// content UNSCANNED). Pinned by clam_status_probe_reconfigure_test.go.
	//
	// Atomic rather than mu-guarded because Init starts the probe while holding
	// mu and the probe takes mu to store its result.
	clamStatusGen atomic.Uint64

	// clamStatusAddr is the configured ClamAV address, kept so the probe can
	// name it in the transition log line Init used to own. Written under mu by
	// Init only.
	clamStatusAddr string

	// ClamAV VERSION cache. Signature databases update at most a few times a
	// day, so this is cached far longer than the ping status.
	clamVerVal    clamav.Version
	clamVerOK     bool
	clamVerExpiry time.Time

	// sigGen is the identity of the signature set that produced the verdicts
	// currently in the hash cache (CHAOS-107). The cache is keyed on the
	// CONTENT hash alone, so without this it cannot tell a verdict computed
	// under last week's definitions from one computed a second ago: a "clean"
	// cached at 02:30 kept being served until CacheTTL expired, even after
	// freshclam landed the signature that would have caught it. YARA rule
	// mutations already clear the cache on every CRUD path (ui_security.go
	// "Tier 1.1"); the ClamAV side had no equivalent because its definitions
	// change out-of-process and nothing compared them.
	//
	// sigGenKnown distinguishes "no observation yet" from "observed an empty
	// identity", so the FIRST successful observation re-baselines instead of
	// counting as a change — otherwise every boot and every Init would flush a
	// warm cache for nothing.
	sigGen      string
	sigGenKnown bool
}

// clamStatusTTL is how long a successful ClamAV ping result is considered fresh.
const clamStatusTTL = 30 * time.Second

// clamStatusProbeBudget bounds ONE status probe (CHAOS-116), and it is chosen
// against the question the probe answers rather than against the scan path.
// clamav.Client's own timeout is 30 s, applied to the dial and again to the
// read, because a SCAN is worth waiting that long for. A liveness probe is not:
// /health is the documented liveness endpoint and an orchestrator's probe
// timeout is typically 1 s, so a dial that runs for a minute does not produce a
// late answer, it produces a restarted gateway. 5 s is three orders of
// magnitude above a healthy ping (a Unix socket or loopback answers in well
// under a millisecond) and well inside any monitoring budget.
const clamStatusProbeBudget = 5 * time.Second

// clamStatusWait bounds how long a CALLER waits for an in-flight probe before
// being answered from the previous observation.
//
// It is deliberately shorter than clamStatusProbeBudget: the probe may outlive
// the caller that started it, which is what makes the dial rate independent of
// the request rate. It is also deliberately inside a typical 1 s orchestrator
// probe timeout — the point of this fix is that no request waits on the AV
// daemon's network path — while staying generous enough that the FIRST status
// read after a cold Init on a healthy daemon is answered with a real
// observation rather than clamStatusUnknown.
const clamStatusWait = 750 * time.Millisecond

// clamStatusUnknown is the status before any observation exists: a probe is in
// flight and has not landed within clamStatusWait, and nothing was ever
// observed to fall back on.
//
// It must not read as healthy, and by construction it does not: coarseClamAVStatus
// collapses everything that is neither "disabled" nor "connected" to
// "unreachable" on the unauthenticated surface, and computeReadiness's switch
// takes its default branch — the clamav row FAILS readiness. "Not yet observed"
// is the conservative verdict for a security control, and it self-clears within
// one probe.
const clamStatusUnknown = "unknown: ClamAV status not yet observed"

// pingContexter is the optional bounded-ping capability. *clamav.Client
// implements it; test fakes need not, so it is type-asserted rather than folded
// into the required ClamScanner interface — the same shape as clamVersioner
// below, and for the same reason.
type pingContexter interface {
	PingContext(ctx context.Context) error
}

// clamVersionTTL is how long a ClamAV VERSION reply is cached. Definitions
// change a few times a day at most, so a 10-minute cache is plenty and keeps
// the admin dashboard from opening a fresh connection on every poll.
const clamVersionTTL = 10 * time.Minute

// clamVersioner is the optional VERSION capability. *clamav.Client implements
// it; test fakes need not, so it is type-asserted rather than folded into the
// required ClamScanner interface.
type clamVersioner interface {
	Version() (clamav.Version, error)
}

// Deps carries the injectable collaborators for New. Nil collaborators behave
// as absent (that engine/check is skipped), so partial injection is fine.
type Deps struct {
	Clam     ClamScanner
	Yara     YARAMatcher
	Feed     ThreatChecker
	Excl     HashExcluder
	Cache    *hashcache.HashCache
	MaxBytes int64
}

// New builds a scanner from injected collaborators (ADR-0006). The scanner
// starts DISABLED — call Init to enable it — mirroring the pre-extraction
// package-main singleton (a struct literal with cache+maxBytes defaults that
// only Init flipped on). Collaborators are fixed at construction and never
// mutated afterwards (Init only touches clam/cache/maxBytes/enabled).
func New(deps Deps) *Scanner {
	ss := &Scanner{
		clam:     deps.Clam,
		yara:     deps.Yara,
		feed:     deps.Feed,
		excl:     deps.Excl,
		cache:    deps.Cache,
		maxBytes: deps.MaxBytes,
	}
	if ss.cache == nil {
		ss.cache = hashcache.New(10_000, 0)
	}
	if ss.maxBytes <= 0 {
		ss.maxBytes = 5 << 20
	}
	return ss
}

// Init configures the scanner.
//
//	clamAddr — ClamAV address string (see clamav.New); "" disables ClamAV.
//	maxBytes — maximum bytes to buffer per response (0 = use default 5 MiB).
//	cache    — hash cache to adopt; nil keeps the current one (ADR-0006: the
//	           cache is handed over here instead of being poked from outside).
func (ss *Scanner) Init(clamAddr string, maxBytes int64, cache *hashcache.HashCache) {
	ss.mu.Lock()
	defer ss.mu.Unlock()

	if maxBytes > 0 {
		ss.maxBytes = maxBytes
	}
	if cache != nil {
		ss.cache = cache
	}
	if clamAddr != "" {
		ss.clam = clamav.New(clamAddr)
		ss.clamStatusAddr = clamAddr
	}
	ss.enabled.Store(true)
	// Tier 2.3: Invalidate any cached clam status so the next status read
	// reflects the daemon configured now, never the previous one. The warm-up
	// probe below is what makes that observation arrive without a caller
	// paying for it.
	ss.clamStatusVal = ""
	ss.clamStatusExpiry = time.Time{}
	// Supersede any probe already in flight against the PREVIOUS daemon. The
	// clears above are not enough on their own: that probe would otherwise be
	// the flight the warm-up below JOINS (leaving the new address unprobed) and
	// would then re-populate what was just cleared. See clamStatusGen.
	ss.clamStatusGen.Add(1)
	// Same for the VERSION cache — a reconfigured daemon may report a
	// different engine/signature set.
	ss.clamVerOK = false
	ss.clamVerExpiry = time.Time{}
	// And drop the recorded signature identity (CHAOS-107): a reconfigured
	// daemon may be a different engine with a different signature set, so the
	// next observation must RE-BASELINE rather than be compared against the
	// old daemon's counter. Init either adopts a fresh cache or keeps one whose
	// verdicts are already bounded by CacheTTL, so re-baselining here cannot
	// strand a verdict that outlives its own definitions.
	ss.sigGen = ""
	ss.sigGenKnown = false

	// Warm the status cache OFF this goroutine (CHAOS-116). Init used to ping
	// inline, holding mu across a dial whose budget is the 30 s scan timeout —
	// so a blackholed daemon delayed startup by up to a minute before the proxy
	// listener ever came up, and Init's own doc comment anticipates a runtime
	// reconfigure caller, which would have frozen every in-flight scan for the
	// same minute behind the same write lock. The probe is the same
	// single-flight one every status read uses; it reports the outcome in the
	// transition line this used to log, and it blocks nothing. Started while mu
	// is held, which is safe: it only takes clamProbeMu here, and its result
	// store waits for this function to return, so it cannot be erased by the
	// cache clears above.
	if ss.clam != nil {
		ss.startClamStatusProbe(ss.clam)
	}
}

// Enabled reports whether the scanner has been initialised.
//
// Lock-free by contract — see the enabled field. This is the gate the proxy
// consults before any threat check, so it must stay free of mu.
// TestScannerEnabled_IsLockFree pins the property.
func (ss *Scanner) Enabled() bool {
	return ss.enabled.Load()
}

// BodyScanEnabled reports whether body scanning (ClamAV and/or YARA) is active.
// Unlike Enabled it still takes mu: the clam/yara collaborators are ordinary
// mu-guarded fields and this is a response-stage check, not the request gate.
func (ss *Scanner) BodyScanEnabled() bool {
	if !ss.enabled.Load() {
		return false
	}
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	return ss.clam != nil || (ss.yara != nil && ss.yara.Loaded())
}

// MaxBytes returns the buffer limit for body scanning.
func (ss *Scanner) MaxBytes() int64 {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	return ss.maxBytes
}

// ClamAVStatus returns a human-readable daemon connectivity string.
// Tier 2.3: Result is cached for clamStatusTTL to avoid hammering the ClamAV
// daemon on every admin dashboard poll. Cache is invalidated on Init().
//
// WHAT CHANGED AND WHY (CHAOS-116). The cache miss used to be served by an
// INLINE `clam.Ping()` on the caller's own goroutine, with no single-flight and
// no concurrency cap. Three facts made that a fleet-wide fail-open rather than a
// slow endpoint:
//
//   - This function is on the UNAUTHENTICATED surface. /health and /ready are
//     dispatched by routeProxyListenerBuiltin on the PROXY listener, ahead of
//     handleRequest and therefore ahead of the IP filter, the rate limiter and
//     the connection limiter (pac.go, main.go). handleHealth's own comment says
//     it: "every client that can use the gateway can read whatever is written
//     here."
//   - Ping's budget was ~2x the 30 s scan timeout (dial, then read) and it
//     dialed with context.Background(), so a client's disconnect could not end
//     it. A blackholed or saturated daemon therefore parked one goroutine and
//     one socket per request for up to a minute.
//   - clamav.clamSem bounds concurrent SCANS "to prevent overwhelming the
//     daemon". Ping takes no slot. So the probe path was the one way to open
//     unbounded connections to the daemon that semaphore protects — and a
//     daemon whose connection queue is full fails real scans, which
//     internal/secscan classifies as an engine fault and forwards UNSCANNED
//     (statClamScanError, "fail-open"). An unauthenticated request flood could
//     suppress malware scanning node-wide.
//
// The dial now happens on ONE probe goroutine at a time (startClamStatusProbe),
// under its own budget, and the caller waits at most clamStatusWait for it.
// Callers are never the probe, so no caller's disconnect can cancel a probe
// another caller is waiting on, and N concurrent callers produce one dial.
//
// The documented behaviour an operator depends on is preserved: a cache miss
// still triggers a real ping (healthcheck.go's readiness comment points
// operators at the admin surface "which re-pings on cache miss"), and a fresh
// hit is still a pure memory read. What a caller no longer does is wait on the
// network for longer than its own bound: past that it is answered from the
// previous observation — stale-while-revalidate, so a healthy node's row cannot
// flap at every TTL expiry — or, only before any observation exists at all,
// with clamStatusUnknown.
func (ss *Scanner) ClamAVStatus() string {
	clam, val, fresh := ss.clamStatusSnapshot()
	if clam == nil {
		return "disabled"
	}
	if fresh {
		return val
	}

	done := ss.startClamStatusProbe(clam)
	select {
	case <-done:
		if _, v, _ := ss.clamStatusSnapshot(); v != "" {
			return v
		}
	case <-time.After(clamStatusWait):
	}

	// The probe outran this caller's bound (or panicked and stored nothing).
	// A previous observation is the honest answer; it is at most one probe
	// behind, and every surface that consumes this re-reads it.
	if val != "" {
		atomic.AddInt64(&statClamStatusStale, 1)
		return val
	}
	return clamStatusUnknown
}

// clamStatusSnapshot reads the collaborator and the cached observation under
// one RLock: the value is returned whether or not it is still fresh, because a
// caller the probe outruns prefers a stale observation to none.
func (ss *Scanner) clamStatusSnapshot() (clam ClamScanner, val string, fresh bool) {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	return ss.clam, ss.clamStatusVal,
		ss.clamStatusVal != "" && time.Now().Before(ss.clamStatusExpiry)
}

// startClamStatusProbe returns the handle of the in-flight status probe,
// starting one iff none is running.
//
// The probe runs on its own goroutine under its own context, NOT a caller's.
// That is deliberate in both directions: a caller cannot be made to wait for a
// dial longer than clamStatusWait, and a caller that goes away cannot cancel
// the probe the remaining callers are waiting on — which would hand any
// unauthenticated client a way to keep the status permanently unobserved.
//
// The guard is obs.SafeCall, per the CHAOS-24 contract for a detached
// goroutine: this one is started from an HTTP handler's goroutine, so an
// unrecovered panic here would terminate an in-line security gateway. The
// flight is cleared before the handle is closed, so a caller woken by the close
// never observes a flight that has already finished.
func (ss *Scanner) startClamStatusProbe(clam ClamScanner) <-chan struct{} {
	gen := ss.clamStatusGen.Load()
	ss.clamProbeMu.Lock()
	// Join an existing flight only if it is asking THIS caller's question. A
	// flight started before the last Init is dialing a daemon that is no longer
	// configured, so joining it would leave the configured address unprobed. It
	// is left to finish — and to be discarded on store — while a fresh flight
	// starts here. Only a reconfigure can produce that, so the dial rate stays
	// bounded by the request-independent TTL, not by the request rate.
	if ch := ss.clamProbeDone; ch != nil && ss.clamProbeGen == gen {
		ss.clamProbeMu.Unlock()
		atomic.AddInt64(&statClamStatusCoalesced, 1)
		return ch
	}
	ch := make(chan struct{})
	ss.clamProbeDone = ch
	ss.clamProbeGen = gen
	ss.clamProbeMu.Unlock()
	atomic.AddInt64(&statClamStatusProbes, 1)

	go func() {
		defer func() {
			ss.clamProbeMu.Lock()
			// Only the flight that still OWNS the handle clears it: a
			// superseded probe finishing later must not erase the current one.
			if ss.clamProbeDone == ch {
				ss.clamProbeDone = nil
			}
			ss.clamProbeMu.Unlock()
			close(ch)
		}()
		obs.SafeCall("clamav-status-probe", func() { ss.runClamStatusProbe(clam, gen) })
	}()
	return ch
}

// WaitStatusProbe blocks until the ClamAV status probe in flight, if any, has
// finished. Init and status reads start the probe on a goroutine that logs
// through the shared obs sink; a caller that is about to replace that sink or
// this scanner (test cleanup, an orderly reconfigure) waits here so the probe
// cannot outlive it. It starts nothing and returns at once when no probe runs.
//
// It waits for the CURRENT flight. A probe a reconfigure superseded may still
// be dialing, which is safe for that purpose: it returns before it reaches the
// shared sink, because a superseded observation is discarded without being
// stored or logged (see clamStatusGen).
func (ss *Scanner) WaitStatusProbe() {
	ss.clamProbeMu.Lock()
	ch := ss.clamProbeDone
	ss.clamProbeMu.Unlock()
	if ch != nil {
		<-ch
	}
}

// runClamStatusProbe performs one status ping and stores the observation.
//
// clamStatusProbeBudget, not the client's scan timeout: this is a liveness
// question, and the answer an operator needs within seconds is "the daemon did
// not answer", not a dial that runs for a minute in the hope that it will. A
// ClamScanner that does not implement PingContext (test fakes do not; the
// shipped *clamav.Client does) keeps the unbounded call, the same optional-
// capability shape as clamVersioner.
//
// gen is the configuration generation this probe was started under; an
// observation taken for a daemon a later Init replaced is discarded rather than
// published (see clamStatusGen).
func (ss *Scanner) runClamStatusProbe(clam ClamScanner, gen uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), clamStatusProbeBudget)
	defer cancel()

	var err error
	if pc, ok := clam.(pingContexter); ok {
		err = pc.PingContext(ctx)
	} else {
		err = clam.Ping()
	}
	val := "connected"
	if err != nil {
		val = fmt.Sprintf("unreachable: %v", err)
	}

	ss.mu.Lock()
	if ss.clamStatusGen.Load() != gen {
		// A reconfigure superseded this probe while it was dialing. The answer
		// describes the PREVIOUS daemon, so it is neither stored nor logged:
		// storing it would publish it under the address configured NOW, and
		// callers are better served by clamStatusUnknown — which fails
		// readiness — until a probe for the configured daemon lands.
		ss.mu.Unlock()
		return
	}
	prev, addr := ss.clamStatusVal, ss.clamStatusAddr
	ss.clamStatusVal = val
	ss.clamStatusExpiry = time.Now().Add(clamStatusTTL)
	ss.mu.Unlock()

	// Log the TRANSITION, including the first observation. This is the line
	// healthcheck.go's readiness comment records as missing — "ClamAVStatus
	// caches it and logs nothing", so "a daemon that dies at RUNTIME ... produces
	// a failing row with no corresponding log line at all" and the row has to
	// send operators to the admin UI instead. Only on a change, because the
	// producer's rate is the TTL and a steady state needs no line.
	if prev == val {
		return
	}
	// The address is empty for an injected scanner (Deps.Clam without Init), so
	// it is rendered only when there is one to render: "at %!q(nil)" would be
	// noise on the one line an operator reads during an AV outage.
	at := ""
	if addr != "" {
		at = fmt.Sprintf(" at %q", obs.Sanitize(addr))
	}
	if err != nil {
		obs.Printf("SecurityScan: ClamAV unreachable%s (%q) — content this node cannot reach the daemon for is forwarded UNSCANNED (fail-open)",
			at, obs.Sanitize(err.Error()))
		return
	}
	obs.Printf("SecurityScan: ClamAV connected%s", at)
}

// ClamAVVersion returns the ClamAV engine + signature database version, so
// operators can see whether virus definitions are current. Returns ok=false
// when ClamAV is disabled, the client does not support VERSION, or the daemon
// is unreachable. Cached for clamVersionTTL (definitions change rarely) and
// invalidated on Init, mirroring ClamAVStatus.
func (ss *Scanner) ClamAVVersion() (clamav.Version, bool) {
	ss.mu.RLock()
	clam := ss.clam
	if clam == nil {
		ss.mu.RUnlock()
		return clamav.Version{}, false
	}
	if ss.clamVerOK && time.Now().Before(ss.clamVerExpiry) {
		v := ss.clamVerVal
		ss.mu.RUnlock()
		return v, true
	}
	ss.mu.RUnlock()

	versioner, ok := clam.(clamVersioner)
	if !ok {
		return clamav.Version{}, false
	}
	// Query outside any lock, then cache. On error, cache a short-lived "not
	// available" so a down daemon isn't hammered on every poll.
	v, err := versioner.Version()
	ss.mu.Lock()
	if err != nil {
		obs.Printf("SecurityScan: ClamAV VERSION query failed: %v", err)
		ss.clamVerOK = false
		ss.clamVerExpiry = time.Now().Add(clamStatusTTL) // retry sooner than a good result
		ss.mu.Unlock()
		// Deliberately NOT a cache flush. A failed VERSION query is a fault in
		// the OBSERVER, not evidence that the definitions changed, and
		// flushing on it would hand any daemon blip a free node-wide cache
		// wipe — every subsequent body re-scanned against the very daemon that
		// just failed to answer, which is the self-sustaining saturation
		// scanBodyInner's cancellation exists to prevent (CHAOS-52/53). The
		// dark period cannot accumulate new false cleans either: the clamDark
		// branch already refuses to cache a "clean" computed while ClamAV was
		// unreachable. So uncertainty keeps the cache and stays bounded by
		// CacheTTL; only a POSITIVE observation of a different signature set
		// invalidates.
		return clamav.Version{}, false
	}
	ss.clamVerVal = v
	ss.clamVerOK = true
	ss.clamVerExpiry = time.Now().Add(clamVersionTTL)
	rec := ss.noteSignatureGenLocked(v)
	ss.mu.Unlock()

	rec.apply(signatureGeneration(v))
	return v, true
}

// sigReconcile is what one signature observation requires of the verdict
// cache, computed under ss.mu and applied outside it.
type sigReconcile struct {
	// invalidate: advance the cache epoch (and drop its entries), so no
	// verdict begun before this observation can be published after it.
	invalidate bool
	// changed: the observation named a DIFFERENT identity from the recorded
	// one, which counts as a signature-set flush whatever the cache held. A
	// first observation is not a change; it counts only if it dropped entries.
	changed bool
	prev    string
	cache   *hashcache.HashCache
}

// apply performs the reconciliation. It runs OUTSIDE ss.mu: the hash cache has
// its own mutex and this keeps the scanner lock off the cache's lock-ordering
// graph. Invalidating advances the cache generation even when the cache is
// empty, which is what stops a scan already in flight under the old (or never
// identified) definitions from publishing its verdict afterwards (see
// verdictSink). The counter and the log line, by contrast, report only a flush
// that meant something: a change of identity, or unprovenanced entries dropped.
func (r sigReconcile) apply(gen string) {
	if !r.invalidate {
		return
	}
	dropped := 0
	if r.cache != nil {
		dropped = r.cache.Invalidate()
	}
	if !r.changed && dropped == 0 {
		return
	}
	atomic.AddInt64(&statScanSigDBInvalidations, 1)
	obs.Printf("SecurityScan: ClamAV signature set changed (%q -> %q) — scan verdict cache flushed so content cleared under the old definitions is re-scanned (CHAOS-107)",
		r.prev, gen)
}

// signatureGeneration derives a stable identity for the detection capability a
// VERSION reply describes. The signature counter is the primary key; the engine
// and build date are folded in because an engine upgrade also changes what the
// daemon can detect, and a reply that carries no parsed fields at all falls
// back to the raw string. An empty result means "cannot tell", which callers
// treat as no observation rather than as a change.
func signatureGeneration(v clamav.Version) string {
	key := v.Engine + "/" + v.DBVersion + "/" + v.DBDate
	if strings.Trim(key, "/") == "" {
		return strings.TrimSpace(v.Raw)
	}
	return key
}

// noteSignatureGenLocked records the observed signature identity and reports
// how the verdict cache must be reconciled against it. Caller holds ss.mu for
// writing; the reconciliation itself is the caller's job, outside the lock.
//
// The invariant it maintains is "every verdict in the cache was produced under
// ss.sigGen", and it is maintained WITHOUT depending on who observes first.
// That matters: the first version observation does not necessarily precede the
// first scan. On a node whose dashboard nobody opens, the poller's opening tick
// is the first observation — but a tick that lost a race with early traffic
// would otherwise BASELINE onto a cache already holding verdicts from the
// previous signature set, silently adopting them as current. So:
//
//   - an unidentifiable reply is not recorded at all (it neither flushes now
//     nor manufactures a change later);
//   - the first identifiable observation baselines and ALWAYS invalidates:
//     cached entries have no provenance, and an empty cache does not mean no
//     verdict is still being computed under definitions nobody identified (an
//     opening VERSION failure leaves exactly that window open). It counts as a
//     flush only if it actually dropped entries;
//   - a later observation of a DIFFERENT identity invalidates and counts.
//
// The common case is therefore still free: the poller's opening tick runs
// against an empty cache with nothing in flight, so the epoch advance refuses
// nothing and the baseline is all that is recorded.
func (ss *Scanner) noteSignatureGenLocked(v clamav.Version) sigReconcile {
	gen := signatureGeneration(v)
	if gen == "" {
		return sigReconcile{}
	}
	known, prevGen := ss.sigGenKnown, ss.sigGen
	ss.sigGen = gen
	ss.sigGenKnown = true

	switch {
	case !known:
		return sigReconcile{invalidate: true, prev: "unknown", cache: ss.cache}
	case prevGen != gen:
		return sigReconcile{invalidate: true, changed: true, prev: prevGen, cache: ss.cache}
	default:
		return sigReconcile{}
	}
}

// RefreshSignatures re-reads the ClamAV signature identity and reconciles the
// verdict cache against it, reporting whether an observation succeeded.
//
// It exists because the reconciliation must not depend on somebody WATCHING.
// ClamAVVersion is otherwise called only by the dashboard metrics payload, so
// on a node whose dashboard nobody has open the signature change would never be
// noticed and the stale-clean window would run the full CacheTTL. The
// background poller in package main drives this on a fixed cadence; the
// 10-minute VERSION cache means a tick that lands inside the previous window is
// free.
func (ss *Scanner) RefreshSignatures() bool {
	_, ok := ss.ObserveSignatures()
	return ok
}

// ObserveSignatures is RefreshSignatures plus the identity it observed, for the
// caller that needs the signature-database BUILD DATE as well as the
// reconciliation (CHAOS-124's freshness plane).
//
// It exists so that caller does not have to follow RefreshSignatures with its
// own ClamAVVersion call. On a healthy daemon the second call would be a cache
// hit and free, but on a DOWN one it would not: the error branch caches
// "not available" and the next call re-queries, so the pair would cost two
// dials to a daemon that is already failing, on every poll. One entry point
// returning both keeps a down daemon at one attempt per poll.
func (ss *Scanner) ObserveSignatures() (clamav.Version, bool) {
	return ss.ClamAVVersion()
}

// SignatureGeneration reports the signature identity the cached verdicts were
// computed under, and whether one has been observed at all. Test/diagnostic
// accessor; the reconciliation is automatic.
func (ss *Scanner) SignatureGeneration() (string, bool) {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	return ss.sigGen, ss.sigGenKnown
}

// ── URL / domain checks ───────────────────────────────────────────────────────

// CheckURL checks a full URL against the threat feed.
// Returns nil when no threat is found.
func (ss *Scanner) CheckURL(rawURL string) *Result {
	feed := ss.feed
	if feed == nil || !feed.Enabled() {
		return nil
	}
	if ok, source := feed.CheckURL(rawURL); ok {
		atomic.AddInt64(&statThreatFeedBlocked, 1)
		return &Result{
			Blocked: true,
			Reason:  "threat intelligence (" + source + ")",
			Source:  "threatfeed",
		}
	}
	return nil
}

// CheckRequestURL is CheckURL for a URL the request path has already parsed.
// The verdict is identical; it just does not serialise the URL so the feed can
// parse it back. This is the form the proxy's per-request call site uses.
func (ss *Scanner) CheckRequestURL(u *url.URL) *Result {
	feed := ss.feed
	if feed == nil || !feed.Enabled() {
		return nil
	}
	if ok, source := feed.CheckRequestURL(u); ok {
		atomic.AddInt64(&statThreatFeedBlocked, 1)
		return &Result{
			Blocked: true,
			Reason:  "threat intelligence (" + source + ")",
			Source:  "threatfeed",
		}
	}
	return nil
}

// CheckDomain checks a bare hostname against the threat feed.
// Returns nil when no threat is found.
func (ss *Scanner) CheckDomain(domain string) *Result {
	feed := ss.feed
	if feed == nil || !feed.Enabled() {
		return nil
	}
	if ok, source := feed.CheckDomain(domain); ok {
		atomic.AddInt64(&statThreatFeedBlocked, 1)
		return &Result{
			Blocked: true,
			Reason:  "threat intelligence (" + source + ")",
			Source:  "threatfeed",
		}
	}
	return nil
}

// ── Body decompression (1.1 fix) ──────────────────────────────────────────────

// DecompressForScan transparently decompresses a response body based on its
// Content-Encoding header so that ClamAV/YARA signatures can match the actual
// content. Supports gzip, deflate, brotli, zstd and identity (no-op).
//
// The expansion is bounded TWICE (CHAOS-106): by MaxDecompressBytes, and by
// expandBound's ratio allowance relative to the compressed bytes actually
// transferred. bomb reports that the ratio allowance was exceeded, i.e. the
// origin declared an encoding whose expansion is wildly disproportionate to
// what it sent; the caller must refuse the response (fail closed) and out is
// nil. See expandBound for why that is a refusal rather than a truncation.
//
// Every other failure keeps the pre-CHAOS-106 posture verbatim: if the
// encoding is unknown, the reader cannot be constructed, the stream is
// truncated or corrupt, or the expansion is empty, the ORIGINAL data is
// returned with bomb false — the scan still runs on compressed bytes
// (fail-open for availability, but the signature gap is closed for the common
// case). Reaching MaxDecompressBytes is likewise unchanged: the prefix that
// fits is returned and scanned.
func DecompressForScan(data []byte, contentEncoding string) (out []byte, bomb bool) {
	ce := strings.ToLower(strings.TrimSpace(contentEncoding))
	if ce == "" || ce == "identity" {
		return data, false
	}

	switch ce {
	case "gzip", "x-gzip":
		return expandGzipForScan(data, ce)
	case "deflate":
		return expandDeflateForScan(data, ce)
	case "br":
		return expandBrotliForScan(data, ce)
	case "zstd":
		return expandZstdForScan(data, ce)
	default:
		// Unknown encoding — scan raw bytes.
		return data, false
	}
}

// expansionVerdict is the shared tail every arm of DecompressForScan's switch
// shares: the refusal, the three fall-back-to-compressed-bytes cases, and the
// success. Keeping it in one function is what makes "only the decoder differs"
// a structural claim rather than four copies that have to stay in agreement.
func expansionVerdict(data, decompressed []byte, readErr error, isBomb bool) (out []byte, bomb bool) {
	if isBomb {
		return nil, true
	}
	if readErr != nil {
		// Decompression error (truncated, corrupt) — scan raw bytes.
		return data, false
	}
	if len(decompressed) == 0 {
		return data, false // empty after decompression — scan original
	}
	return decompressed, false
}

// expandZstdForScan is DecompressForScan's zstd arm, extracted so the switch
// stays inside the repository's cyclop threshold. Same contract as its
// caller's other arms: (original bytes, false) on any fallback, (nil, true)
// when the ratio allowance refuses the expansion.
func expandZstdForScan(data []byte, ce string) (out []byte, bomb bool) {
	zr := zstdDecoderPool.Get().(*zstd.Decoder)
	if err := zr.Reset(bytes.NewReader(data)); err != nil {
		zstdDecoderPool.Put(zr)
		return data, false
	}
	decompressed, readErr, isBomb := expandForScan(zr, data, ce)
	// Reset to nil before returning the decoder to the pool: the pooled decoder
	// otherwise keeps a reference to the bytes.Reader over `data`, and on the
	// refusal path that reader is the only thing still pinning the buffer just
	// refused.
	_ = zr.Reset(nil) //nolint:errcheck // nil reader is valid for a pooled decoder; this only drops the reference
	zstdDecoderPool.Put(zr)
	return expansionVerdict(data, decompressed, readErr, isBomb)
}

// ── Pooled scan-path decompressors ───────────────────────────────────────────
//
// WHY THESE EXIST. compress/gzip and compress/flate allocate their decoder
// state on construction and never shrink it: a flate decompressor carries a
// fixed 32 KiB history window plus its Huffman tables, and gzip wraps one with
// a 512-byte header scratch. Measured on this repository's toolchain
// (go1.27.3, linux/amd64, 4 vCPU Xeon @ 2.10GHz, medians of n=6,
// BenchmarkExpand* in decompress_pool_bench_test.go) over a 16 KiB markup
// body — B/op includes readCapped's 32 KiB output buffer, which both arms pay:
//
//	                      legacy (per-response decoder)   pooled
//	gzip, serial          35.2 us  74 000 B   7 allocs    24.3 us  32 775 B  1 alloc
//	gzip, 4x parallel     25.9 us  74 000 B   7 allocs    14.3 us  32 780 B  1 alloc
//	deflate, serial       33.3 us  73 296 B   6 allocs    22.8 us  32 775 B  1 alloc
//	deflate, 4x parallel  27.9 us  73 296 B   6 allocs    13.5 us  32 780 B  1 alloc
//
// So on the body size that dominates real web traffic: 55% fewer bytes
// allocated, 6 of the 7 allocations removed, ~31% less CPU serially and ~46%
// less under 4-way parallelism — the gap WIDENS with concurrency, because what
// is removed is allocator and GC work that every core was doing at once.
//
// That cost is paid PER RESPONSE on the primary SWG paths — scanInspectBody
// (every decrypted HTTPS response) and handleHTTP (every scanned plain-HTTP
// response) — and `gzip` is the Content-Encoding the open web actually serves,
// so it is the arm that carries the traffic. It was also the only unpooled
// fixed-state arm left: the zstd arm above has been pooled since CHAOS-106 for
// exactly this reason, and its own comment names the per-response buffer cost
// as the motivation. At 1 000 scanned gzip responses/second the reconstruction
// alone is ~41 MB/s of garbage whose only content is a window about to be
// overwritten; the pool turns that into bytes the allocator never sees, which
// is GC pressure removed from the request goroutine rather than latency moved
// around.
//
// The saving is a FIXED cost per response, so it is largest exactly where it
// matters most and smallest where it does not: on a 256 KiB body the same
// change is 27 -> 21 allocations and ns/op is inside the noise, because the
// decode itself has become the work. Small responses are the common case.
//
// WHY THE SOURCE READER IS OWNED, NOT PASSED. A pooled decoder outlives the
// response, so anything it still points at is retained until its next use.
// Handing it a fresh bytes.Reader over `data` would pin the scan buffer — up
// to the scan window, 5 MiB by default — in a pool slot, which is the leak the
// zstd arm's Reset(nil) exists to prevent, and worst on the refusal path where
// that reference is the last thing holding a buffer just declared hostile. So
// each pooled reader owns its bytes.Reader and releases by resetting it to nil:
// the decoder keeps pointing at a struct field that now describes an empty
// slice. Owning it also keeps the hot path allocation-free in a second way —
// *bytes.Reader satisfies flate.Reader (Read + ReadByte), so neither gzip.Reset
// nor flate's Reset wraps it in a 4 KiB bufio.Reader.
//
// WHY BROTLI IS NOT POOLED. Pooling is only free when the retained state has a
// fixed size. A brotli decoder's ring buffer is sized from the window the
// ORIGIN declares in the stream header (up to 16 MiB), so a pooled brotli
// reader would let a hostile response choose how much memory stays resident in
// a pool slot, once per core, until a GC cycle reclaims it — trading a bounded
// allocation for an origin-controlled retention on a security gateway. gzip and
// flate have no such knob: their state is the same size for every stream. If
// brotli is worth pooling it needs its own measurement and its own bound on
// what may be kept, so it stays out of this change deliberately rather than by
// oversight.
//
// Neither arm calls Close. For both decoders Close only reports the terminal
// read error (compress/flate's is `if f.err == io.EOF { return nil }; return
// f.err`) and releases nothing, so the deferred Close the pre-pool shape ran
// was already a no-op; expandForScan's error return is the value that was ever
// consulted.

// gzipScanReader couples a reusable gzip.Reader with the bytes.Reader it reads
// through. The source is a field, not an argument, so release can drop the
// reference to the scan buffer without discarding the decoder state that is
// the whole point of pooling.
type gzipScanReader struct {
	src bytes.Reader
	z   gzip.Reader
}

var gzipScanReaderPool = sync.Pool{New: func() any { return new(gzipScanReader) }}

// release returns g to the pool holding no reference to the bytes it just
// expanded. The second Reset is what clears the rest of the decoder's view of
// the stream — gzip.Reset assigns a fresh Reader value, so the origin-supplied
// Header (Name/Comment/Extra are read from the stream) goes with it. It reports
// io.EOF against the now-empty source, which is the expected outcome and not a
// failure of anything.
func (g *gzipScanReader) release() {
	g.src.Reset(nil)
	_ = g.z.Reset(&g.src) //nolint:errcheck // expected io.EOF on an empty source; called to clear retained header state
	gzipScanReaderPool.Put(g)
}

// expandGzipForScan is DecompressForScan's gzip arm. Byte-for-byte the same
// expansion as gzip.NewReader + expandForScan: Reset's documented contract is
// that the reader becomes equivalent to a new one reading from src, and the
// malformed-header fallback is the same (original bytes, false) the
// NewReader-error branch returned.
func expandGzipForScan(data []byte, ce string) (out []byte, bomb bool) {
	g := gzipScanReaderPool.Get().(*gzipScanReader)
	defer g.release()
	g.src.Reset(data)
	if err := g.z.Reset(&g.src); err != nil {
		// Malformed gzip header — scan raw bytes.
		return data, false
	}
	decompressed, readErr, isBomb := expandForScan(&g.z, data, ce)
	return expansionVerdict(data, decompressed, readErr, isBomb)
}

// flateScanReader is gzipScanReader for a raw deflate stream. The decoder is
// held as an io.ReadCloser because compress/flate does not export its
// concrete type; it always satisfies flate.Resetter.
type flateScanReader struct {
	src bytes.Reader
	r   io.ReadCloser
}

var flateScanReaderPool = sync.Pool{New: func() any {
	f := new(flateScanReader)
	// &f.src is stable for the lifetime of f, so the decoder can be bound to
	// it once here and re-pointed at the same field on every Reset.
	f.r = flate.NewReader(&f.src)
	return f
}}

func (f *flateScanReader) release() {
	f.src.Reset(nil)
	_ = f.r.(flate.Resetter).Reset(&f.src, nil) //nolint:errcheck // compress/flate's Resetter returns nil unconditionally; called to drop the stream state
	flateScanReaderPool.Put(f)
}

// expandDeflateForScan is DecompressForScan's deflate arm. flate.NewReader
// cannot fail and neither can Resetter.Reset, so unlike the gzip arm there is
// no construction-failure fallback to preserve — exactly as before.
func expandDeflateForScan(data []byte, ce string) (out []byte, bomb bool) {
	f := flateScanReaderPool.Get().(*flateScanReader)
	defer f.release()
	f.src.Reset(data)
	if err := f.r.(flate.Resetter).Reset(&f.src, nil); err != nil {
		return data, false
	}
	decompressed, readErr, isBomb := expandForScan(f.r, data, ce)
	return expansionVerdict(data, decompressed, readErr, isBomb)
}

// expandBrotliForScan is DecompressForScan's brotli arm, unchanged and
// deliberately unpooled — see "WHY BROTLI IS NOT POOLED" above.
func expandBrotliForScan(data []byte, ce string) (out []byte, bomb bool) {
	decompressed, readErr, isBomb := expandForScan(brotli.NewReader(bytes.NewReader(data)), data, ce)
	return expansionVerdict(data, decompressed, readErr, isBomb)
}

// ── Scan-path expansion bounds (CHAOS-106) ───────────────────────────────────

// decompressRatioLimit and decompressFloorBytes bound a scan-path expansion
// against the compressed bytes the origin actually transferred.
//
// WHY A RATIO AND NOT ONLY MaxDecompressBytes. MaxDecompressBytes is a flat
// 64 MiB, so before CHAOS-106 the buffering stage's cost to an attacker and
// the expansion stage's cost to this process were decoupled: 160 KiB of wire
// bytes bought a 64 MiB expansion (measured 408:1), and io.ReadAll's doubling
// growth made the transient peak ~1.8x that again. The operator's only
// per-response memory knob is the scan window (Scanner.maxBytes, default
// 5 MiB) and it governed the COMPRESSED prefix only, so the one declared
// ceiling in the pipeline — proxy_tunnel_h2.go's "maxScanBufferBytes x
// h2MaxConcurrentStreams" — was wrong by the whole expansion factor. Tying the
// allowance to the transferred bytes restores the proportionality that comment
// assumes: an expansion can only be large if the origin actually sent a lot.
//
// WHY 64 AND A FLOOR. Real web content gzips at roughly 3-10:1 (HTML/JS/CSS),
// 10-20:1 for JSON and up to ~50:1 for highly repetitive XML or log text.
// Decompression bombs sit at 400-1000:1 (a gzip of zeros is ~1030:1). 64 is
// therefore several times above anything legitimate and several times below
// anything hostile. The floor exists because the ratio alone is unfair to
// SMALL responses, where a few hundred bytes of framing legitimately expand
// far past 64x: anything up to 16 KiB compressed gets the flat 1 MiB floor
// instead.
//
// WHY REFUSAL AND NOT TRUNCATION. Truncating at the allowance and scanning the
// prefix would forward the rest uninspected — the one place an attacker would
// hide the payload, since a 400:1 ratio is exactly what a padded archive
// produces. A response whose declared encoding expands past 64x the bytes it
// transferred is itself hostile content on a security gateway, so it is
// refused (AGENTS.md "prefer fail closed"; the same direction CHAOS-53 took
// the sidecar's saturation path). Hitting MaxDecompressBytes is deliberately
// NOT treated this way: that content transferred its bytes honestly, so its
// prefix keeps being scanned exactly as before.
//
// WHY THE RATIO IS OPERATOR-TUNABLE (and only within bounds). 64 is the
// fail-closed DEFAULT, not a universal truth: a CSV or log export of
// near-identical rows can legitimately compress past 64:1 and is then refused
// whole. SetDecompressRatioLimit lets an administrator move the factor inside
// [MinDecompressRatioLimit, MaxDecompressRatioLimit]; the floor, the flat
// MaxDecompressBytes ceiling and the refusal semantics are NOT tunable. See
// those constants for why the range stops where it does.
const (
	decompressRatioLimit = DefaultDecompressRatioLimit
	decompressFloorBytes = DecompressFloorBytes
)

// DefaultDecompressRatioLimit is the shipped expansion ratio (see the block
// above). It is what applies whenever no operator override is set.
// DecompressFloorBytes is the small-response floor; exported for the admin
// surface that reports it, and deliberately not tunable.
const (
	DefaultDecompressRatioLimit = 64
	DecompressFloorBytes        = 1 << 20
)

// MinDecompressRatioLimit and MaxDecompressRatioLimit bound the operator
// override. Validated here, in the owner, so no caller can install a value the
// bound was not designed for.
//
// WHY 16 AT THE BOTTOM. Lowering the factor is a legitimate memory-tightening
// choice on a small node (the per-response expansion is ratio x compressed
// bytes), but HTML/JS/CSS already sits at 3-10:1 and JSON at 10-20:1. 16 is
// the lowest value that still admits all ordinary markup; below it the bound
// would refuse ordinary pages and stop being a bomb detector at all. Values
// between 16 and ~32 can already refuse very repetitive JSON — that is the
// operator's explicit, audited trade.
//
// WHY 256 AT THE TOP, NOT 1024. The measured CHAOS-106 bomb expanded at 408:1
// and a gzip of zeros reaches ~1030:1. A ceiling at or above ~400 would let an
// operator set a value at which the measured attack shape is admitted again,
// i.e. switch the protection off while the UI still shows it as on. 256 is 4x
// the default — room for CSV/log exports up to 256:1 — and still sits below
// every bomb ratio CHAOS-106 measured, so the bound keeps refusing that shape
// at the maximum. Content more repetitive than 256:1 is indistinguishable from
// a bomb by ratio, which is exactly the signal the bound uses; it stays
// refused. Raising the factor still lowers an attacker's cost per refused-byte
// (64 MiB of expansion for 256 KiB of wire at the maximum instead of 1 MiB), so
// the admin plane reports any value above the default as a relaxed posture.
const (
	MinDecompressRatioLimit = 16
	MaxDecompressRatioLimit = 256
)

// decompressRatioOverride is the operator-set ratio, 0 meaning "unset — use
// DefaultDecompressRatioLimit". Read on every scan-path expansion, so it is a
// lone atomic (the Scanner.enabled reasoning): no lock on the response path,
// and the zero value is the shipped default without any init ordering.
var decompressRatioOverride atomic.Int64

// ValidateDecompressRatioLimit reports whether n may be installed as the
// expansion ratio.
func ValidateDecompressRatioLimit(n int64) error {
	if n < MinDecompressRatioLimit || n > MaxDecompressRatioLimit {
		return fmt.Errorf("decompression ratio limit must be between %d and %d (default %d)",
			MinDecompressRatioLimit, MaxDecompressRatioLimit, DefaultDecompressRatioLimit)
	}
	return nil
}

// SetDecompressRatioLimit installs n as the scan-path expansion ratio. An
// out-of-range value is refused and the current ratio is kept (fail closed: a
// bad value never widens the bound). Setting the default clears the override,
// so an untouched node and a node reset to the default behave identically.
func SetDecompressRatioLimit(n int64) error {
	if err := ValidateDecompressRatioLimit(n); err != nil {
		return err
	}
	if n == DefaultDecompressRatioLimit {
		n = 0
	}
	decompressRatioOverride.Store(n)
	return nil
}

// DecompressRatioLimit returns the ratio scan-path expansions are bounded by.
func DecompressRatioLimit() int64 {
	if n := decompressRatioOverride.Load(); n > 0 {
		return n
	}
	return DefaultDecompressRatioLimit
}

// statScanDecompressBombs counts responses refused because their expansion
// exceeded the ratio allowance. Deliberately NOT folded into statScanSkipped:
// CHAOS-52's rule is that "object larger than the window" and "refused" carry
// different operator actions, and this one is a block, not a forward.
var statScanDecompressBombs int64

// lastDecompressBombLog gates the bomb log line. Its own gate, not a shared
// one: a flood of bombs and a slow ClamAV daemon point at different operator
// actions, and a shared gate lets whichever fires first suppress the other
// (storage_health.go's rule, applied in yara.go for the same reason).
var lastDecompressBombLog atomic.Int64

// statScanSigDBInvalidations counts verdict-cache flushes forced by an observed
// change of the ClamAV engine/signature-database identity (CHAOS-107). It is a
// RECOVERY counter, not a failure counter: a non-zero value means the node
// noticed new definitions and stopped trusting verdicts the old ones produced.
// A value that stays at zero on a node whose dashboard shows the signature
// counter advancing is the regression this counter exists to make visible.
var statScanSigDBInvalidations int64

// SigDBInvalidations reports verdict-cache flushes forced by a signature-set
// change (CHAOS-107).
func SigDBInvalidations() int64 { return atomic.LoadInt64(&statScanSigDBInvalidations) }

// DecompressBombs reports responses refused by the scan-path expansion ratio
// bound. A non-zero value means content was blocked for declaring an
// expansion disproportionate to what it transferred.
func DecompressBombs() int64 { return atomic.LoadInt64(&statScanDecompressBombs) }

// expandBound returns the byte ceiling a scan-path expansion of n compressed
// bytes may reach, and whether that ceiling is the RATIO allowance rather than
// the flat MaxDecompressBytes. Only the ratio ceiling refuses; see the
// constant block above.
func expandBound(n int) (limit int64, ratioBound bool) {
	return expandBoundAt(n, DecompressRatioLimit())
}

// expandBoundAt is expandBound for an already-loaded ratio, so one expansion
// computes its ceiling and reports its refusal against the SAME value even if
// an administrator changes the setting mid-read.
func expandBoundAt(n int, ratio int64) (limit int64, ratioBound bool) {
	allowance := int64(n) * ratio
	if allowance < decompressFloorBytes {
		allowance = decompressFloorBytes
	}
	if allowance < MaxDecompressBytes {
		return allowance, true
	}
	return MaxDecompressBytes, false
}

// expandForScan reads r's expansion of data under expandBound's ceiling.
//
// It returns bomb true when the RATIO ceiling was reached and the stream still
// had more to give; out is then nil and the caller must fail closed. Reaching
// the flat MaxDecompressBytes ceiling instead returns the prefix with bomb
// false, preserving the pre-CHAOS-106 truncate-and-scan behavior exactly.
func expandForScan(r io.Reader, data []byte, ce string) (out []byte, readErr error, bomb bool) {
	ratio := DecompressRatioLimit()
	limit, ratioBound := expandBoundAt(len(data), ratio)
	if !ratioBound {
		// The flat ceiling truncates, so it has no use for the probe below and
		// must not take one: the pre-CHAOS-106 io.LimitReader never asked the
		// decompressor for a byte past the ceiling, so a stream that is corrupt
		// only AFTER that point still yielded the decoded prefix, and the prefix
		// is what was scanned. Probing one byte further would reach that
		// corruption, surface it as a read error, and drop the expansion back to
		// the compressed bytes — scanning less than the pre-CHAOS-106 path did.
		buf, err := readCapped(r, limit)
		return buf, err, false
	}
	// One byte past the ceiling, so "the stream had more" is an observation
	// rather than an inference from len == limit (which a body of exactly
	// limit bytes would false-positive).
	buf, err := readCapped(r, limit+1)
	if int64(len(buf)) > limit {
		noteDecompressBomb(ce, len(data), limit, ratio)
		return nil, nil, true
	}
	return buf, err, false
}

// noteDecompressBomb performs the refusal accounting: an exact counter plus a
// rate-limited line. The rate limit matters because this fires once per
// refused RESPONSE and an attacker sets that rate, which is the amplifier
// internal/logsink's blocking producer turns into request latency.
func noteDecompressBomb(ce string, compressed int, limit, ratio int64) {
	total := atomic.AddInt64(&statScanDecompressBombs, 1)
	if !degradedLogAllowed(&lastDecompressBombLog) {
		return
	}
	// ce is an origin-supplied header value, so it is sanitised (CWE-117) even
	// though it has already been matched against the known encoding set.
	obs.Warnf("SecurityScan: refusing %q response: %d compressed bytes expand past the %d-byte ratio allowance (limit %dx) — blocking (fail-closed); total %d",
		obs.Sanitize(ce), compressed, limit, ratio, total)
}

// readCapped reads up to limit bytes from r, growing its buffer geometrically
// but NEVER past limit.
//
// This replaces io.ReadAll(io.LimitReader(r, limit)), which does not know the
// limit and therefore keeps doubling through it: at a 64 MiB ceiling the final
// grow allocated well past 64 MiB while the previous array was still live, and
// across concurrent expansions the measured peak was ~1.8x the live bytes
// (3.64 GiB peak for 2.0 GiB held, CHAOS-106 §2.1). Clamping the last grow to
// the ceiling makes the allocation the caller asked for the allocation it
// gets.
//
// A reader that returns (0, nil) forever would spin here, which io.Reader
// discourages but does not forbid; the no-progress counter bounds it the way
// io.ReadAll's ErrNoProgress does for bufio.
func readCapped(r io.Reader, limit int64) ([]byte, error) {
	const (
		initialCap    = 32 << 10
		maxEmptyReads = 100
	)
	bufCap := int64(initialCap)
	if bufCap > limit {
		bufCap = limit
	}
	buf := make([]byte, 0, bufCap)
	empty := 0
	for int64(len(buf)) < limit {
		if len(buf) == cap(buf) {
			next := int64(cap(buf)) * 2
			if next > limit {
				next = limit
			}
			grown := make([]byte, len(buf), next)
			copy(grown, buf)
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
		if n == 0 {
			empty++
			if empty >= maxEmptyReads {
				return buf, io.ErrNoProgress
			}
			continue
		}
		empty = 0
	}
	return buf, nil
}

// ── Body scanning ─────────────────────────────────────────────────────────────

// ScanBody scans a response body with ClamAV and YARA.
// Results are cached by SHA-256 to avoid redundant work.
// The entire scan is bounded by ScanBodyTimeout (fail-closed: blocks on timeout).
// Returns nil when the content is clean (or no scanner is enabled).
//
// nil therefore does NOT mean "scanned": use ScanBodyOutcome where the
// difference has to be recorded.
func (ss *Scanner) ScanBody(data []byte) *Result {
	result, _ := ss.ScanBodyOutcome(data)
	return result
}

// ScanBodyOutcome is ScanBody plus what the scan actually did with the body
// (see Outcome). The Result and every side effect — counters, cache writes,
// alerts, the budget — are exactly ScanBody's: the Outcome is a constant named
// on the branch the scan takes anyway.
func (ss *Scanner) ScanBodyOutcome(data []byte) (*Result, Outcome) {
	if !ss.BodyScanEnabled() {
		return nil, OutcomeSkippedDisabled
	}
	if len(data) == 0 {
		return nil, OutcomeNotApplicable
	}
	hash := hashcache.SHA256Hex(data)

	// Tier 3.3: admin-managed hash allowlist. If the content hash is
	// explicitly trusted, skip all scanning.
	if excl := ss.excl; excl != nil && excl.IsHashExcluded(hash) {
		return nil, OutcomeSkippedExcluded
	}

	// Cache hit?
	if cached, ok := ss.cache.Get(hash); ok {
		if !cached.Clean {
			r := &Result{
				Blocked: true,
				Reason:  cached.Reason,
				Source:  cached.Source,
				Hash:    hash,
			}
			return r, outcomeOfResult(r)
		}
		return nil, cachedAllowOutcome(cached.Source) // cached allow
	}

	// Run all scanners under a single timeout.
	// Fail-closed: if the deadline fires, we block the content (Zero Trust).
	//
	// The deadline is a context, not a bare timer, so that the work actually
	// STOPS when we stop waiting for it. Previously the inner goroutine ran on
	// uninterrupted — holding one of the four ClamAV slots for up to the
	// client's own 30 s timeout, three times this budget — so under a slow
	// daemon the slots filled with scans nobody was waiting for and live
	// requests fell onto ClamAV's fail-OPEN queue-full path. Cancelling here is
	// what stops that from becoming self-sustaining.
	ctx, cancel := context.WithTimeout(context.Background(), scanBodyTimeout())
	defer cancel()

	// run is the state this scan shares with its worker. It is one small
	// heap object where the abandonment flag alone used to be, so recording
	// what the engine legs did (for ScanBodyOutcome) adds no allocation and
	// leaves the result channel carrying a bare pointer, as before.
	var run scanRun
	ch := make(chan *Result, 1)
	scanInflight.Add(1)
	go func() {
		defer scanInflight.Add(-1)
		result, legs := ss.scanBodyInner(ctx, data, hash, &run.abandoned)
		// Written before the send, read only after the receive: the channel
		// orders them, so the fields need no synchronisation of their own.
		run.failedOpen = legs == OutcomeFailedOpen
		run.noEngine = legs == OutcomeSkippedDisabled
		ch <- result
	}()

	select {
	case result := <-ch:
		result = ss.completeScan(result, hash)
		if result != nil {
			return result, outcomeOfResult(result)
		}
		return nil, run.legs()
	case <-ctx.Done():
		run.abandoned.Store(true)
		return ss.noteScanTimeout(hash), OutcomeFailedClosed
	}
}

// scanRun is the per-scan state ScanBody shares with its worker goroutine.
type scanRun struct {
	// abandoned is set by ScanBody when it stops waiting (see verdictSink).
	abandoned atomic.Bool
	// failedOpen and noEngine qualify a nil Result from the worker: the ClamAV
	// leg errored, or no engine read the body at all. Neither set means every
	// configured engine answered clean.
	failedOpen, noEngine bool
}

// legs is the Outcome for a scan whose worker delivered a nil Result.
func (r *scanRun) legs() Outcome {
	switch {
	case r.failedOpen:
		return OutcomeFailedOpen
	case r.noEngine:
		return OutcomeSkippedDisabled
	default:
		return OutcomeScannedClean
	}
}

// completeScan finalises a result the worker delivered before the select gave
// up on it.
//
// A timeout-SOURCED result means the worker found the budget gone and enforced
// it from its own side. With a budget-aware ClamAV client that is not a rare
// race: the connection deadline and ctx.Done() become ready at the same
// instant, so either arm of the select can win, and the choice between two
// ready cases is random. Both arms must therefore land on the same accounting
// — otherwise statScanTimeout undercounts nondeterministically, and, worse, no
// cooldown is written, so the next request for the same hot object immediately
// launches another doomed scan. That is precisely the stampede the cooldown
// exists to prevent, unreliable in exactly the regime it was built for.
func (ss *Scanner) completeScan(result *Result, hash string) *Result {
	if result != nil && result.Source == "timeout" {
		return ss.noteScanTimeout(hash)
	}
	return result
}

// noteScanTimeout performs the fail-closed timeout accounting — counter, log,
// cooldown memo — and returns the refusal. Exactly one of ScanBody's two arms
// calls it per scan, so the counter counts scans, not events.
func (ss *Scanner) noteScanTimeout(hash string) *Result {
	atomic.AddInt64(&statScanTimeout, 1)
	obs.Warnf("SecurityScan: ScanBody timeout after %s for hash %s — blocking (fail-closed)", scanBodyTimeout(), hash)
	ss.cacheTimeoutCooldown(hash)
	return &Result{Blocked: true, Reason: "scan timeout", Source: "timeout", Hash: hash}
}

// cacheTimeoutCooldown memoises the fail-closed refusal briefly.
//
// Two rules, and both were learned the hard way. First, the lifetime: this is
// an INFRASTRUCTURE verdict, not a verdict about the content, and it used to be
// stored with the full content-cache TTL (1 h by default) — so a few seconds of
// scanner slowness blocked that exact object, node-wide, for every user, for an
// hour after the fault cleared, recoverable only by an admin cache flush.
// scanBodyInner's clamDark branch already refuses to cache a verdict computed
// while ClamAV was dark, for exactly this reason; the reasoning simply had not
// been applied to its neighbour. A short cooldown keeps the useful half — a
// stampede of doomed scans for one hot object is what fills the queue in the
// first place — without outliving the fault.
//
// Second, the direction: it must never DOWNGRADE a confirmed threat verdict.
// A late block from this scan's own abandoned goroutine, or from a concurrent
// scan of the same hash, can land between the deadline firing and this write.
// Overwriting it would replace a named, full-TTL threat entry with a generic
// one that lapses in 30 s, after which the object depends on the next scan
// succeeding — and the engine-error path is fail-OPEN. That is the same
// tighten-only rule publishVerdict enforces; it had simply not been carried
// across to the neighbouring branch, which is the very mistake this whole
// change exists to correct.
func (ss *Scanner) cacheTimeoutCooldown(hash string) {
	timeoutVerdict := hashcache.ScanCacheResult{Clean: false, Reason: "scan timeout", Source: "timeout"}
	ss.cache.SetTTLUnless(hash, timeoutVerdict, scanTimeoutCooldown, func(existing hashcache.ScanCacheResult) bool {
		// Keep any CONFIRMED block: it names the threat and carries the full
		// content TTL, both of which this generic entry would destroy.
		return !existing.Clean && existing.Source != "timeout"
	})
}

// scanTimeoutCooldown is how long a fail-closed scan-timeout refusal is
// remembered. Deliberately far shorter than the content-cache TTL: it bounds
// how long an infrastructure fault can keep blocking content after it clears,
// while still absorbing a burst of requests for the same object during it.
// Production never assigns it; it is a var only so the chaos gates can prove
// the refusal actually expires rather than waiting 30 s to watch it happen.
var scanTimeoutCooldown = 30 * time.Second

// scanBodyTimeoutOverride is a test seam for the scan budget. Production never
// sets it; ScanBodyTimeout stays the exported contract.
var scanBodyTimeoutOverride atomic.Int64

func scanBodyTimeout() time.Duration {
	if v := scanBodyTimeoutOverride.Load(); v > 0 {
		return time.Duration(v)
	}
	return ScanBodyTimeout
}

// clamScanError records a ClamAV mid-request scan failure: counter + webhook
// alert (deduped by the alerts store), mirroring the remote sidecar's
// remoteScanFail model (CHAOS-10). Fired on its own goroutine like
// remoteScanFail: Dispatch's semaphore-full path enqueues the retry with a
// synchronous disk write, and this runs inside ScanBody's fail-closed
// timeout — a saturated webhook queue must not turn the fail-open error
// path into a scan-timeout block.
func clamScanError(err error) {
	total := atomic.AddInt64(&statClamScanError, 1)
	if degradedLogAllowed(&lastClamErrorLog) {
		// The cause embeds daemon-supplied response text, so it is sanitised
		// (CWE-117) rather than only newline-stripped.
		obs.Warnf("SecurityScan: ClamAV error (%s): %s — forwarding UNSCANNED (fail-open); total %d",
			clamFailureClass(err), obs.Sanitize(err.Error()), total)
	}
	// Same HasSubscriber gate, and the same class/cause split, remoteScanFail
	// applies to the sidecar leg: this fires once per proxied response for as
	// long as the daemon is unwell, and in the default posture (no webhooks)
	// every one of those paid a goroutine, a payload build and a round trip
	// through the process-wide dedup mutex to deliver an alert to nobody.
	if !alerts.HasSubscriber("scan_clam_error") {
		return
	}
	go alerts.Fire("scan_clam_error", alerts.Payload{
		Source: "clamav",
		Detail: clamFailureClass(err),
	})
}

// clamFailureClasses maps the prefixes internal/clamav produces onto BOUNDED
// reason classes. Matching this package's OWN constant prefixes is
// deterministic (unlike matching a platform's syscall text), and an unknown
// shape folds to one class rather than minting a new one.
//
// The bound is load-bearing, not cosmetic: the alert store dedups on
// "event:detail" within a 30 s window, and every one of these errors wraps a
// net.OpError whose text embeds the EPHEMERAL LOCAL PORT
// ("read tcp 127.0.0.1:54012->127.0.0.1:3310: connection reset by peer") or a
// daemon-supplied response string. Passing err.Error() through made a distinct
// key per request, so dedup could not suppress a failing daemon by
// construction and the fan-out landed in the 500-entry retry queue — where a
// scanner fault evicts real threat_detected alerts (WK-12/RS-5). The full
// cause is in the rate-limited log line above; the magnitude is the counter.
var clamFailureClasses = []struct{ prefix, class string }{
	{"clamav: connect failed: ", "connect_failed"},
	{"clamav: connect: ", "connect_failed"},
	{"clamav: scan aborted: ", "scan_aborted"},
	{"clamav: command write: ", "write_failed"},
	{"clamav: write chunk: ", "write_failed"},
	{"clamav: terminate stream: ", "write_failed"},
	{"clamav: read response: ", "read_failed"},
	{"clamav: empty response", "empty_response"},
	{"clamav: unexpected response: ", "protocol_error"},
	{"clamav: scan error: ", "daemon_scan_error"},
}

// clamFailureClass returns the bounded class for a ClamAV leg failure.
func clamFailureClass(err error) string {
	if err == nil {
		return "engine_error"
	}
	msg := err.Error()
	for _, c := range clamFailureClasses {
		if strings.HasPrefix(msg, c.prefix) {
			return c.class
		}
	}
	return "engine_error"
}

// clamContextScanner is the optional budget-aware scan capability.
// *clamav.Client implements it; test fakes need not, so it is type-asserted
// rather than folded into the required ClamScanner interface (same pattern as
// clamVersioner). A scanner without it keeps the legacy private-deadline
// behavior.
type clamContextScanner interface {
	ScanContext(ctx context.Context, data []byte) (name string, found bool, err error)
}

// runClam performs the ClamAV leg under the scan budget when the injected
// scanner supports it.
func runClam(ctx context.Context, clam ClamScanner, data []byte) (name string, found bool, err error) {
	if cs, ok := clam.(clamContextScanner); ok {
		return cs.ScanContext(ctx, data)
	}
	return clam.Scan(data)
}

// verdictSink is where one scan publishes its verdict, fixed when the scan
// STARTS: the cache it read from, that cache's invalidation generation at that
// moment, and the caller's abandonment flag.
//
// The generation is what keeps a verdict on the side of the definitions that
// produced it (CHAOS-107). A scan whose ClamAV leg ran under the old signature
// set can still be in its YARA leg when the observed signature change flushes
// the cache; publishing its "clean" afterwards would land a stale verdict in
// the freshly emptied cache, and since later observations of the same new set
// do not flush again, it would stand for the full CacheTTL.
type verdictSink struct {
	cache     *hashcache.HashCache
	gen       uint64
	abandoned *atomic.Bool
}

// publishVerdict records a verdict in the hash cache, refusing two kinds of
// verdict that must not outlive the request that computed them.
//
// A scan whose caller already returned the fail-closed timeout verdict is
// ABANDONED, and an abandoned scan must never publish a CLEAN result: doing so
// silently converts a fail-closed refusal into a cached admission for the rest
// of the TTL, so whether a given object is blocked or served comes down to a
// race between the deadline and the scanner. A late BLOCK is still published —
// it can only tighten the cached verdict, and it upgrades the placeholder
// "scan timeout" entry to the real threat name.
//
// A scan that began before the cache was last cleared is STALE, and its verdict
// is refused whichever way it went. Every Clear means "what was computed
// before this point is no longer trusted" — new ClamAV definitions, changed
// YARA rules, an operator flush — and that applies to a block as much as to a
// clean: a block from a since-retracted signature or a deleted rule would
// otherwise keep refusing the object for the full TTL. Refusing the
// publication never changes the CURRENT request's result, only whether the
// next request re-scans. The generation compare and the write are one step
// under the cache's own lock, the lock Clear takes (SetIfGeneration), so no
// flush can fall between them and no new lock is taken on the scan path.
func (ss *Scanner) publishVerdict(sink verdictSink, hash string, r hashcache.ScanCacheResult) {
	if r.Clean && sink.abandoned != nil && sink.abandoned.Load() {
		noteLateCleanDiscarded(hash)
		return
	}
	if sink.cache == nil {
		return
	}
	if !sink.cache.SetIfGeneration(hash, r, sink.gen) {
		noteStaleVerdictDiscarded(hash, r)
	}
}

// noteStaleVerdictDiscarded logs, rate-limited, a verdict refused because the
// cache was invalidated while it was being computed. It is expected around a
// signature update or a rule change and needs no operator action; the line
// exists so a cache that stays cold across such an event can be explained.
func noteStaleVerdictDiscarded(hash string, r hashcache.ScanCacheResult) {
	if degradedLogAllowed(&lastStaleVerdictLog) {
		obs.Printf("SecurityScan: not caching %s verdict (source %q) for hash %s — the scan cache was invalidated while it was being computed; the next request re-scans (CHAOS-107)",
			cleanOrBlock(r), r.Source, hash)
	}
}

func cleanOrBlock(r hashcache.ScanCacheResult) string {
	if r.Clean {
		return "clean"
	}
	return "block"
}

// noteLateCleanDiscarded records a clean verdict computed outside the scan
// budget and thrown away. It is a CORRECTNESS signal, not a liveness one: a
// non-zero value means content was refused by the deadline rather than judged
// by the engines, so a persistently non-zero counter says the scan budget (or
// the scanner behind it) no longer fits the traffic.
func noteLateCleanDiscarded(hash string) {
	atomic.AddInt64(&statScanLateDiscarded, 1)
	if degradedLogAllowed(&lastLateDiscardLog) {
		obs.Warnf("SecurityScan: discarding clean verdict for hash %s computed after the %s deadline (fail-closed decision stands); total %d",
			hash, scanBodyTimeout(), atomic.LoadInt64(&statScanLateDiscarded))
	}
}

// Every condition this file reports is one that recurs PER REQUEST for as long
// as the fault lasts, so the log line is rate-limited while the counter stays
// exact — the same count-everything / gate-the-noise discipline as
// storage_health.go and ca_health.go. Logging every occurrence would degrade
// the node hardest exactly when it is already saturated, which is the shape
// this whole change exists to remove.
const degradedLogInterval = time.Minute

var (
	lastLateDiscardLog  atomic.Int64
	lastSaturatedLog    atomic.Int64
	lastAbandonedLog    atomic.Int64
	lastClamErrorLog    atomic.Int64
	lastStaleVerdictLog atomic.Int64
)

// degradedLogAllowed reports whether enough time has passed since the last log
// line gated by last, and claims the slot if so.
func degradedLogAllowed(last *atomic.Int64) bool {
	now := time.Now().UnixNano()
	prev := last.Load()
	// CHAOS-84: MAGNITUDE, not sign. A backward wall-clock step makes the
	// difference negative, and a sign-based test then suppresses the scanner's
	// degraded line for the whole step — the operator's only notice that scans
	// are saturating or being abandoned. The absolute interval bounds it to one
	// window in either direction; a claimant that loses the CAS below still
	// suppresses, because the CAS is what decides.
	if prev != 0 && time.Duration(now-prev).Abs() < degradedLogInterval {
		return false
	}
	return last.CompareAndSwap(prev, now)
}

// scanBodyInner runs ClamAV + YARA sequentially. Called from ScanBody under
// ctx, which carries the scan budget; abandoned reports whether the caller has
// already given up and returned the fail-closed verdict.
//
// The Outcome qualifies a nil Result, which on its own says only "nothing
// blocked": OutcomeScannedClean when every configured engine answered,
// OutcomeFailedOpen when the ClamAV leg errored and the body goes on without
// its verdict, OutcomeSkippedDisabled when no engine ran at all (no ClamAV
// client and YARA switched off at runtime — BodyScanEnabled keys on rules
// being LOADED, the YARA leg on the toggle).
func (ss *Scanner) scanBodyInner(ctx context.Context, data []byte, hash string, abandoned *atomic.Bool) (*Result, Outcome) {
	ss.mu.RLock()
	clam := ss.clam
	cache := ss.cache
	ss.mu.RUnlock()

	// Fix the publication target BEFORE either engine runs (CHAOS-107): the
	// generation must predate the definitions the verdict is computed under,
	// or a flush that lands between the ClamAV and YARA legs would go unseen.
	sink := verdictSink{cache: cache, abandoned: abandoned}
	if cache != nil {
		sink.gen = cache.Generation()
	}

	// ClamAV scan. An engine error (daemon crash mid-stream) falls through to
	// YARA — fail-open for THIS request, but counted + alerted, and the verdict
	// is never cached: a "clean" computed while ClamAV was dark would otherwise
	// keep admitting the same content by hash long after the daemon recovers.
	clamDark := false
	legs := OutcomeSkippedDisabled // until an engine actually answers
	if clam != nil {
		name, found, err := runClam(ctx, clam, data)
		switch {
		case err != nil:
			clamDark = true
			ss.recordClamFailure(ctx, err)
		case found:
			atomic.AddInt64(&statClamBlocked, 1)
			ss.publishVerdict(sink, hash, hashcache.ScanCacheResult{Clean: false, Reason: name, Source: "clamav"})
			return &Result{Blocked: true, Reason: name, Source: "clamav", Hash: hash}, OutcomeBlocked
		default:
			legs = OutcomeScannedClean
		}
	}

	// YARA scan.
	if y := ss.yara; y != nil && y.Enabled() {
		matches, degraded := matchYARA(y, data)
		if len(matches) > 0 {
			reason := strings.Join(matches, ", ")
			atomic.AddInt64(&statYARABlocked, 1)
			ss.publishVerdict(sink, hash, hashcache.ScanCacheResult{Clean: false, Reason: reason, Source: "yara"})
			return &Result{Blocked: true, Reason: reason, Source: "yara", Hash: hash}, OutcomeBlocked
		}
		legs = OutcomeScannedClean
		if degraded {
			legs = OutcomeFailedOpen
		}
	}

	// The budget is enforced from BOTH sides. ScanBody's select can observe a
	// completed scan and an expired deadline as simultaneously ready and pick
	// either — so without this check an overrun could be laundered into a
	// clean verdict by winning a coin flip. A scan that finishes outside its
	// budget returns the same fail-closed refusal its caller would have.
	if ctx.Err() != nil {
		noteLateCleanDiscarded(hash)
		return &Result{Blocked: true, Reason: "scan timeout", Source: "timeout", Hash: hash}, OutcomeFailedClosed
	}

	// Content is clean — cache the negative result, unless ClamAV errored:
	// a partial scan is not a clean verdict (the next occurrence rescans).
	if !clamDark {
		ss.publishVerdict(sink, hash, hashcache.ScanCacheResult{Clean: true, Source: allowCacheSource(legs)})
		return nil, legs
	}
	// The ClamAV leg errored and the body is forwarded without its verdict,
	// whatever YARA said about it.
	return nil, OutcomeFailedOpen
}

// recordClamFailure classifies a failed ClamAV leg. The three causes need
// different operator responses and must not share one counter or one alert:
//
//	budget exhausted — WE gave up (deadline/cancel). Not a daemon fault at all;
//	                   alerting on it turns one slow-scanner incident into an
//	                   alert storm blaming a healthy daemon.
//	queue full       — the daemon is healthy, this node is at capacity. The fix
//	                   is capacity, and it is now charged to the caller's
//	                   budget, so it lands on the fail-closed timeout path
//	                   rather than the fail-open engine-error path.
//	engine error     — a genuine daemon fault: counted + alerted as before.
func (ss *Scanner) recordClamFailure(ctx context.Context, err error) {
	switch {
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		if errors.Is(err, clamav.ErrQueueFull) {
			ss.noteClamSaturated(err, "scan budget exhausted while queued")
			return
		}
		if degradedLogAllowed(&lastAbandonedLog) {
			obs.Printf("SecurityScan: ClamAV scan abandoned at the scan deadline: %s", strings.ReplaceAll(err.Error(), "\n", " "))
		}
	case errors.Is(err, clamav.ErrQueueFull):
		ss.noteClamSaturated(err, "no slot available")
	default:
		// The (rate-limited) line carrying the cause is emitted by
		// clamScanError, beside the counter that carries the magnitude.
		clamScanError(err)
	}
}

// noteClamSaturated counts a capacity refusal and logs it at most once per
// degradedLogInterval. The counter carries the magnitude; the line carries the
// explanation.
func (ss *Scanner) noteClamSaturated(err error, why string) {
	atomic.AddInt64(&statClamSaturated, 1)
	if degradedLogAllowed(&lastSaturatedLog) {
		obs.Warnf("SecurityScan: ClamAV at capacity (%s) — %s; total %d",
			strings.ReplaceAll(err.Error(), "\n", " "), why, atomic.LoadInt64(&statClamSaturated))
	}
}

// ── Cache accessors (ADR-0006) ──────────────────────────────────────────────
// Consumers (admin API, metrics, OTLP) go through these instead of reaching
// into the cache field, so the orchestrator owns its cache. All are
// nil-tolerant (scanner or cache not yet initialised).

// CacheStats returns hash-cache hit/miss counters and current size.
func (ss *Scanner) CacheStats() (hits, misses int64, size int) {
	if ss == nil || ss.cache == nil {
		return 0, 0, 0
	}
	return ss.cache.Stats()
}

// CacheReady reports whether the scan hash cache is initialised.
func (ss *Scanner) CacheReady() bool { return ss != nil && ss.cache != nil }

// CacheClear empties the scan hash cache.
func (ss *Scanner) CacheClear() {
	if ss != nil && ss.cache != nil {
		ss.cache.Clear()
	}
}

// CacheEvict removes a single hash from the scan cache, reporting whether it
// was present.
func (ss *Scanner) CacheEvict(hash string) bool {
	if ss == nil || ss.cache == nil {
		return false
	}
	return ss.cache.Evict(hash)
}

// CacheSet stores a scan verdict directly (test support and remote-scan
// result adoption).
func (ss *Scanner) CacheSet(hash string, r hashcache.ScanCacheResult) {
	if ss != nil && ss.cache != nil {
		ss.cache.Set(hash, r)
	}
}

// CacheGet looks up a scan verdict (test support).
func (ss *Scanner) CacheGet(hash string) (hashcache.ScanCacheResult, bool) {
	if ss == nil || ss.cache == nil {
		return hashcache.ScanCacheResult{}, false
	}
	return ss.cache.Get(hash)
}
