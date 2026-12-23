package main

// Phase 2b proxy integration for the Sluice CDR engine.
//
// safeCDRSanitize is the single entry point called from handleTunnelInspect
// AFTER the body has been buffered and magic-byte/polyglot checks have run,
// but BEFORE ClamAV/YARA scanning.  It orchestrates one Sanitize RPC per
// response and returns a cdrRunResult the caller uses to branch:
//
//   - cdrPass   : keep the original bytes, continue down the pipeline
//   - cdrSwap   : replace body with sanitized bytes, continue down the pipeline
//   - cdrBlock  : refuse delivery, caller must return a block page
//
// All Sluice-facing code runs behind a defer-recover so a bug in the client
// or the proto path can never corrupt the response or panic the process —
// on recover we fall back to cdrBlock (fail-closed for panics, always, no
// matter what fail_mode says; never ship "maybe-unsafe" bytes).
//
// What's NOT here (by design — CLAUDE.md "no speculative abstractions"):
//   - Connection pooling / load balancing  (Phase 2c)
//   - Per-instance health gauge             (Phase 2c)
//   - Circuit breaker                       (Phase 2c)
//   - Forensics retention of original bytes (Phase 2c+)

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/KidCarmi/Sluice/proto/sluicev1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ─── Outcome + result shape ─────────────────────────────────────────────────

type cdrOutcome int

const (
	cdrPass  cdrOutcome = iota // caller uses the original body
	cdrSwap                    // caller uses cdrRunResult.Body (sanitized)
	cdrBlock                   // caller returns a block page
)

// cdrRunResult is the stable, transport-agnostic shape handleTunnelInspect
// receives.  Intentionally decoupled from the proto types so the caller
// never imports sluicev1 directly.
type cdrRunResult struct {
	Outcome     cdrOutcome
	Status      string // human-readable: CLEAN | SANITIZED | BLOCKED | ERROR | UNSUPPORTED | SKIPPED | CACHED
	Body        []byte // populated when Outcome == cdrSwap
	BlockReason string // populated when Outcome == cdrBlock
	Threats     []CDRThreat
	ProfileName string
	Mode        string // stringified sluicev1.Mode
	DurationMs  int64
	Cached      bool
}

// Convenience constructors keep the orchestrator branches short.
func cdrPassSkipped(status string) *cdrRunResult {
	return &cdrRunResult{Outcome: cdrPass, Status: status}
}
func cdrPassClean(profile, mode string, threats []CDRThreat, ms int64, cached bool) *cdrRunResult {
	return &cdrRunResult{Outcome: cdrPass, Status: "CLEAN", ProfileName: profile, Mode: mode, Threats: threats, DurationMs: ms, Cached: cached}
}
func cdrPassUnsupported(profile, mode string, ms int64, cached bool) *cdrRunResult {
	return &cdrRunResult{Outcome: cdrPass, Status: "UNSUPPORTED", ProfileName: profile, Mode: mode, DurationMs: ms, Cached: cached}
}
func cdrSwapResult(body []byte, threats []CDRThreat, profile, mode string, ms int64) *cdrRunResult {
	return &cdrRunResult{Outcome: cdrSwap, Status: "SANITIZED", Body: body, Threats: threats, ProfileName: profile, Mode: mode, DurationMs: ms}
}
func cdrBlockResult(reason string, threats []CDRThreat, profile, mode string, ms int64, cached bool) *cdrRunResult {
	return &cdrRunResult{Outcome: cdrBlock, Status: "BLOCKED", BlockReason: reason, Threats: threats, ProfileName: profile, Mode: mode, DurationMs: ms, Cached: cached}
}

// ─── Hash cache ────────────────────────────────────────────────────────────

// cdrCacheEntry stores a decision that can be reused for identical content.
// SANITIZED results are deliberately NOT cached — the sanitized bytes are
// too large to keep in RAM and caching only the verdict would force us to
// re-call Sluice anyway (no win).  See design doc for the full rationale.
type cdrCacheEntry struct {
	status      string // CLEAN | UNSUPPORTED | BLOCKED
	blockReason string
	threats     []CDRThreat
	profile     string
	mode        string
	expiresAt   time.Time

	// epoch taken from cdrPolicyStore.Epoch() at write time.  Reads compare
	// to the current epoch; stale entries are treated as miss — this auto-
	// invalidates the cache when any policy mutation occurs, without a
	// thundering-herd Clear() after an admin edit.
	epoch int64
}

type cdrHashCache struct {
	mu      sync.Mutex
	entries map[string]*cdrCacheEntry
	maxSize int
	ttl     time.Duration
	hits    atomic.Int64
	misses  atomic.Int64
}

// cdrCache is the package-wide hash cache.  Bounded to 10_000 entries with a
// 1 hour TTL — tuning knobs land in Phase 2c alongside the admin GUI.
var cdrCache = newCDRHashCache(10_000, time.Hour)

func newCDRHashCache(maxSize int, ttl time.Duration) *cdrHashCache {
	return &cdrHashCache{
		entries: make(map[string]*cdrCacheEntry),
		maxSize: maxSize,
		ttl:     ttl,
	}
}

// Get returns the cached entry for `hash` if present, not expired, and not
// epoch-stale.  All three checks must pass for a cache hit.
func (c *cdrHashCache) Get(hash string, currentEpoch int64) (*cdrCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[hash]
	if !ok {
		c.misses.Add(1)
		return nil, false
	}
	if time.Now().After(e.expiresAt) || e.epoch != currentEpoch {
		delete(c.entries, hash)
		c.misses.Add(1)
		return nil, false
	}
	c.hits.Add(1)
	return e, true
}

// Put inserts / replaces an entry.  On capacity overflow, evicts ~25% of
// the oldest entries (by expiry) to avoid per-entry LRU bookkeeping.
func (c *cdrHashCache) Put(hash string, entry *cdrCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.maxSize {
		c.evictSomeLocked()
	}
	c.entries[hash] = entry
}

// evictSomeLocked drops the earliest-expiring 25% of entries.  Must be
// called under c.mu.
func (c *cdrHashCache) evictSomeLocked() {
	target := len(c.entries) / 4
	if target < 1 {
		target = 1
	}
	// Cheapest correctness: iterate and drop first `target` found.
	// Entries have TTL so ordering imperfection only wastes a handful of slots.
	i := 0
	for k := range c.entries {
		if i >= target {
			break
		}
		delete(c.entries, k)
		i++
	}
}

// Stats returns (hits, misses, size).  Used by metrics exposition.
func (c *cdrHashCache) Stats() (hits, misses int64, size int) {
	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()
	return c.hits.Load(), c.misses.Load(), n
}

// ─── Orchestrator ──────────────────────────────────────────────────────────

// safeCDRSanitize runs one Sanitize RPC and classifies the result.  It
// NEVER panics: a deferred recover converts any panic into a fail-closed
// cdrBlock outcome regardless of the configured fail_mode.  The caller is
// expected to treat cdrBlock as authoritative and refuse the response.
func safeCDRSanitize(ctx context.Context, req cdrRequestContext, body []byte, ct string, id ProxyIdentity, cfg CDRConfig) (out *cdrRunResult) {
	defer func() {
		if r := recover(); r != nil {
			atomic.AddInt64(&statCDRPanics, 1)
			logger.Printf("CDR: PANIC recovered: %v (request_id=%s)", r, sanitizeLog(req.RequestID))
			out = cdrBlockResult("cdr_panic", nil, "", "", 0, false)
		}
	}()

	// Gate + pool pick.  Pool picker returns nil when every instance's
	// circuit breaker is open OR no clients are enrolled.  Either way this
	// request cannot be scanned, so fail_mode decides whether it is still
	// delivered — applied HERE, by cdrUnavailableOutcome, not by the caller.
	// It used to be applied by neither: this branch returned an unconditional
	// pass, so a fail-CLOSED deployment forwarded every document unsanitized
	// for as long as no instance was available.
	if !cfg.Enabled {
		return cdrPassSkipped("SKIPPED")
	}
	pooled, resv := cdrPickPooledReserved()
	if pooled == nil {
		return cdrUnavailableOutcome(cfg)
	}
	// Hand back the half-open probe slot on EVERY return below that does not
	// record an outcome: the oversize gate (it needs this instance's profile
	// cap, so it cannot run before the pick), a cache hit, a client-side
	// file_too_large refusal, a panic, and an outcome lost because the
	// instance left the pool. Each of those used to abandon the reservation,
	// so a non-RPC request arriving first after every re-arm kept the breaker
	// in half-open indefinitely while normal documents skipped CDR (fail-open
	// by default: forwarded unsanitized). One unconditional defer rather than
	// a flag: after OnSuccess/OnFailure the breaker has left half-open, which
	// makes Release a no-op, so it cannot undo a recorded outcome.
	defer pooled.Breaker.Release(resv)
	client := pooled.Client
	instanceName := pooled.Name

	// Oversize skip before any Sluice contact.  Uses min(cfg cap,
	// profile cap) so Culvert enforces the tighter of the two —
	// defence-in-depth against a file Sluice would reject anyway.
	if skipped := cdrGateOversize(body, cfg, pooled.ProfileCap(), req.Host); skipped != nil {
		return skipped
	}

	// Policy decision + cache lookup.  Cache hit short-circuits the RPC.
	decision := cdrPolicyStore.Evaluate(id.ClientIP, id.Identity, id.AuthSource, req.Host, id.Groups, cfg)
	profile := decision.ProfileName
	modeStr := decision.Mode.String()
	sum := sha256.Sum256(body)
	hashHex := hex.EncodeToString(sum[:])
	epoch := cdrPolicyStore.Epoch()
	if hit := cdrCacheLookup(hashHex, epoch); hit != nil {
		return hit
	}

	// One RPC call + outcome classification.
	header := cdrBuildHeader(req, ct, body, profile, decision.Mode)
	callCtx, cancel := cdrCallContext(ctx, cfg)
	if cancel != nil {
		defer cancel()
	}
	t0 := time.Now()
	res, err := client.Sanitize(callCtx, header, cdrBodyReader(body))
	ms := time.Since(t0).Milliseconds()
	if err != nil {
		if !IsFileTooLarge(err) {
			cdrMarkOutcome(instanceName, resv, true)
		}
		return cdrHandleCallError(err, profile, modeStr, ms, cfg)
	}
	return cdrClassifyResult(res, instanceName, resv, profile, modeStr, ms, hashHex, epoch, cfg)
}

// cdrGateOversize returns SKIPPED_OVERSIZE when body is over the
// effective per-file cap.  The effective cap is
// `min(cfg.maxFileSizeBytes(), profileCap)` when profileCap > 0, else
// just the config cap.  This protects against sending a file that
// Sluice would reject anyway — saves the round-trip.  Nil when the
// request can proceed.
func cdrGateOversize(body []byte, cfg CDRConfig, profileCap int64, host string) *cdrRunResult {
	effective := cfg.maxFileSizeBytes()
	if profileCap > 0 && profileCap < effective {
		effective = profileCap
	}
	if int64(len(body)) <= effective {
		return nil
	}
	atomic.AddInt64(&statCDROversizeSkipped, 1)
	noteCDROversizeSkip()
	logger.Printf("CDR: skip oversize %d > %d (host=%q)", len(body), effective, sanitizeLog(host))
	return cdrPassSkipped("SKIPPED_OVERSIZE")
}

// cdrCacheLookup translates a hash-cache hit into a cdrRunResult, or
// returns nil on miss (and increments the miss counter).
func cdrCacheLookup(hashHex string, epoch int64) *cdrRunResult {
	e, ok := cdrCache.Get(hashHex, epoch)
	if !ok {
		atomic.AddInt64(&statCDRCacheMisses, 1)
		return nil
	}
	atomic.AddInt64(&statCDRCacheHits, 1)
	switch e.status {
	case "CLEAN":
		return cdrPassClean(e.profile, e.mode, e.threats, 0, true)
	case "UNSUPPORTED":
		return cdrPassUnsupported(e.profile, e.mode, 0, true)
	case "BLOCKED":
		return cdrBlockResult(e.blockReason, e.threats, e.profile, e.mode, 0, true)
	}
	// Unknown cached status (shouldn't happen — only the three above are
	// ever inserted).  Treat as miss.
	return nil
}

// cdrBuildHeader constructs the SanitizeHeader with Culvert's tags +
// policy-version propagation rules.
func cdrBuildHeader(req cdrRequestContext, ct string, body []byte, profile string, mode pb.Mode) *pb.SanitizeHeader {
	return &pb.SanitizeHeader{
		Filename:      cdrFilenameFromURL(req.URL),
		ContentType:   ct,
		ContentLength: int64(len(body)),
		RequestId:     req.RequestID,
		TraceParent:   req.TraceParent,
		ProfileName:   profile,
		Mode:          mode,
		Tags:          map[string]string{"direction": "download"},
		PolicyVersion: cdrPolicyVersionString(),
	}
}

// cdrCallContext derives the per-call deadline.  Returns the derived
// context and an optional cancel fn the caller must defer.
func cdrCallContext(ctx context.Context, cfg CDRConfig) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, nil
	}
	timeout := 35 * time.Second
	if cfg.TimeoutSec > 0 {
		timeout = cdrTimeoutSecDuration(cfg.TimeoutSec)
	}
	return context.WithTimeout(ctx, timeout)
}

// cdrClassifyResult turns a successful Sluice response into the
// appropriate cdrRunResult, marks the CB, and caches the decision
// where safe.  Split out of safeCDRSanitize to keep that function's
// cyclomatic under the linter threshold.
func cdrClassifyResult(res *cdrRunSanitizeResult, instance string, resv cdrProbeReservation, profile, mode string, ms int64, hashHex string, epoch int64, cfg CDRConfig) *cdrRunResult {
	switch res.Status {
	case pb.Status_CLEAN:
		cdrMarkOutcome(instance, resv, false)
		cdrCache.Put(hashHex, &cdrCacheEntry{
			status: "CLEAN", profile: profile, mode: mode,
			expiresAt: time.Now().Add(cdrCache.ttl), epoch: epoch,
		})
		return cdrPassClean(profile, mode, nil, ms, false)
	case pb.Status_SANITIZED:
		cdrMarkOutcome(instance, resv, false)
		return cdrSwapResult(res.SanitizedData, res.Threats, profile, mode, ms)
	case pb.Status_BLOCKED:
		cdrMarkOutcome(instance, resv, false)
		reason := res.ErrorMessage
		if reason == "" {
			reason = "cdr_blocked"
		}
		cdrCache.Put(hashHex, &cdrCacheEntry{
			status: "BLOCKED", blockReason: reason, threats: res.Threats,
			profile: profile, mode: mode,
			expiresAt: time.Now().Add(cdrCache.ttl), epoch: epoch,
		})
		return cdrBlockResult(reason, res.Threats, profile, mode, ms, false)
	case pb.Status_UNSUPPORTED:
		cdrMarkOutcome(instance, resv, false)
		cdrCache.Put(hashHex, &cdrCacheEntry{
			status: "UNSUPPORTED", profile: profile, mode: mode,
			expiresAt: time.Now().Add(cdrCache.ttl), epoch: epoch,
		})
		return cdrPassUnsupported(profile, mode, ms, false)
	case pb.Status_ERROR:
		cdrMarkOutcome(instance, resv, true)
		return cdrErrorOutcome(res.ErrorMessage, profile, mode, ms, cfg)
	}
	// Unknown status — defensive.  Treat like ERROR.
	cdrMarkOutcome(instance, resv, true)
	return cdrErrorOutcome(fmt.Sprintf("unknown_status_%d", res.Status), profile, mode, ms, cfg)
}

// cdrStatusIsInstanceFailure reports whether a Sluice status counts against
// the instance's breaker — the classification cdrClassifyResult applies: an
// engine ERROR or a status this build does not know is a failure; every
// verdict (CLEAN, SANITIZED, BLOCKED, UNSUPPORTED) is a success.
func cdrStatusIsInstanceFailure(st pb.Status) bool {
	switch st {
	case pb.Status_CLEAN, pb.Status_SANITIZED, pb.Status_BLOCKED, pb.Status_UNSUPPORTED:
		return false
	default:
		return true
	}
}

// cdrRunSanitizeResult is a type alias so cdrClassifyResult can take the
// Sluice result without importing the generated proto directly at every
// call site.  The underlying type is CDRResult from cdr.go.
type cdrRunSanitizeResult = CDRResult

// cdrStageDecision is the narrow interface handleTunnelInspect sees.
// Pulled out of cdr_proxy.go into a compact struct so the proxy hot
// path reads as "call runCDRStage → either break or update body".
type cdrStageDecision struct {
	blocked  bool
	body     []byte // original or sanitized bytes for downstream scanners
	scanBody []byte // decompressed-for-scan view
}

// runCDRStage is the proxy-side orchestration of one CDR decision.
// Keeps handleTunnelInspect slim (stays under the existing gocognit
// budget) while still driving:
//   - the safeCDRSanitize call
//   - metric counters
//   - audit record
//   - block-page write on BLOCKED
//   - body/scanBody swap on SANITIZED
//
// Callers treat `blocked=true` as "break out of the keep-alive loop".
// The underlying connection is closed by the caller, not by us, so
// we DON'T write the block page here except through scanBlockConn —
// same contract as ClamAV/YARA's scanBlockConn integration.
//
//nolint:gocognit // orchestration splits poorly; already extracted from handleTunnelInspect
func runCDRStage(r *http.Request, req *http.Request, body, scanBody []byte, ct, ce string,
	br blockResponder, hostOnly, clientIP string, id ProxyIdentity) cdrStageDecision {
	// Non-consuming liveness gate. It MUST NOT reserve: the original gate
	// (cdrActiveClient() -> a reserving Pick()) spent the single half-open
	// probe on a check that issues no RPC and therefore can never record an
	// outcome. safeCDRSanitize's own pick was then denied and skipped CDR,
	// leaving the breaker wedged in half-open for the rest of the process
	// lifetime — under the default fail-OPEN FailMode, every later document
	// forwarded unsanitized. The probe belongs to the call below.
	if !cdrAnyInstanceAvailable() {
		// Unscannable, so fail_mode decides. The config read stays INSIDE this
		// branch: the scanning path below keeps its single pre-existing read at
		// the call site, so the hot path pays no extra lock for this fix.
		// Fail-open keeps the original early return verbatim (no outcome, no
		// counter, no log); fail-closed refuses the document through the SAME
		// emission the cdrBlock branch below uses, so a refusal and a verdict
		// block are indistinguishable downstream.
		res := cdrUnavailableOutcome(cdrActiveConfig())
		if res.Outcome != cdrBlock {
			return cdrStageDecision{body: body, scanBody: scanBody}
		}
		recordCDRTerminal(res.Status)
		return cdrEmitStageBlock(res, br, hostOnly, clientIP, id)
	}
	res := safeCDRSanitize(r.Context(), cdrRequestContext{
		Host:        hostOnly,
		URL:         req.URL.Path,
		RequestID:   req.Header.Get(headerRequestID),
		TraceParent: req.Header.Get(headerTraceparent),
	}, body, ct, id, cdrActiveConfig())
	recordCDRTerminal(res.Status)
	recordThreatDetections(res.Threats)

	switch res.Outcome {
	case cdrBlock:
		return cdrEmitStageBlock(res, br, hostOnly, clientIP, id)
	case cdrSwap:
		newBody := res.Body
		newScan, bomb := decompressForScan(newBody, ce)
		if bomb {
			// CHAOS-106. Reaching here means the SANITIZED document re-encodes
			// to an expansion past the ratio allowance, i.e. this process's own
			// CDR engine produced what the bound exists to refuse. It is
			// refused rather than passed on with a compressed-byte scan,
			// because the downstream scanners would then see none of the
			// content that is about to be delivered.
			return cdrEmitStageBlock(cdrBlockResult(scanDecompressReason, res.Threats, res.ProfileName, res.Mode, res.DurationMs, false), br, hostOnly, clientIP, id)
		}
		// Counted only once the replacement body survived the bomb check: a
		// refused replacement is never delivered, so it is not "bytes out".
		atomic.AddInt64(&statCDRBytesOut, int64(len(res.Body)))
		recordRequest(clientIP, "CONNECT", hostOnly, "CDR_SANITIZED", res.ProfileName, cdrSummariseThreats(res.Threats), id.Identity, "inspect")
		logger.Printf("CDR_SANITIZED %s -> %q profile=%q mode=%q threats=%q duration_ms=%d",
			clientIP, sanitizeLog(hostOnly), sanitizeLog(res.ProfileName),
			sanitizeLog(res.Mode), sanitizeLog(cdrSummariseThreats(res.Threats)),
			res.DurationMs)
		return cdrStageDecision{body: newBody, scanBody: newScan}
	case cdrPass:
		if res.Status == "ERROR" {
			recordRequest(clientIP, "CONNECT", hostOnly, "CDR_ERROR", res.ProfileName, res.BlockReason, id.Identity, "inspect")
			logger.Printf("CDR_ERROR %s -> %q (fail-open) reason=%q",
				clientIP, sanitizeLog(hostOnly), sanitizeLog(res.BlockReason))
		}
		return cdrStageDecision{body: body, scanBody: scanBody}
	}
	return cdrStageDecision{body: body, scanBody: scanBody}
}

// cdrEmitStageBlock writes one CDR block onto the inspected tunnel: counter,
// request log, log line and 403, then the decision the caller breaks on.
//
// Extracted from runCDRStage's cdrBlock branch so the unavailable fail-closed
// refusal cannot drift from the verdict-driven one — a block an operator sees
// in the request log or the block page must look the same whichever produced
// it. Byte-identical to the pre-extraction branch, including the CWE-117
// sanitizeLog/%q treatment of the host and of every Sluice-supplied value.
func cdrEmitStageBlock(res *cdrRunResult, br blockResponder, hostOnly, clientIP string, id ProxyIdentity) cdrStageDecision {
	atomic.AddInt64(&statBlocked, 1)
	recordRequest(clientIP, "CONNECT", hostOnly, "CDR_BLOCKED", res.ProfileName, res.BlockReason, id.Identity, "inspect")
	logger.Printf("CDR_BLOCKED %s -> %q reason=%q profile=%q mode=%q threats=%q",
		clientIP, sanitizeLog(hostOnly),
		sanitizeLog(res.BlockReason), sanitizeLog(res.ProfileName),
		sanitizeLog(res.Mode), sanitizeLog(cdrSummariseThreats(res.Threats)))
	scanBlockConn(br, hostOnly, res.BlockReason, "cdr")
	return cdrStageDecision{blocked: true}
}

// cdrHandleCallError maps a Sanitize() transport error to an outcome.
//   - file_too_large application errors: NOT a fail-mode event; pass through
//     with a log, since the file is too big for Sluice but the client
//     deserves to see it (same behaviour as any other scan being skipped).
//   - everything else (Unavailable / DeadlineExceeded / Internal / etc.):
//     routed through cdrErrorOutcome which applies fail_mode.
func cdrHandleCallError(err error, profile, mode string, ms int64, cfg CDRConfig) *cdrRunResult {
	if IsFileTooLarge(err) {
		atomic.AddInt64(&statCDROversizeSkipped, 1)
		noteCDROversizeSkip()
		// CWE-117: a gRPC status description is written by Sluice, not by this
		// process, so it is sanitised like any other non-local value.
		logger.Printf("CDR: sluice rejected oversize — %s", sanitizeLog(err.Error()))
		return cdrPassSkipped("SKIPPED_OVERSIZE")
	}
	noteCDRCallError(err)
	return cdrErrorOutcome(err.Error(), profile, mode, ms, cfg)
}

// cdrCallErrorLogInterval bounds the CDR call-error log line. safeCDRSanitize
// runs once per inspected response body, so an unbounded line here is a
// request-path amplifier: internal/logsink BLOCKS a producer on a full queue,
// so logging every failed Sanitize adds latency to every proxied response for
// as long as Sluice is unwell.
const cdrCallErrorLogInterval = time.Minute

// cdrCallErrorLogAt is the UnixNano of the last emitted line. The magnitude
// the gated line no longer repeats is already carried by statCDRErrors
// (culvert_cdr_errors_total), which cdrErrorOutcome increments for this same
// event — no second counter, no second dialect.
var cdrCallErrorLogAt atomic.Int64

// cdrMaxCanonicalStatusCode is the highest code gRPC defines. codes.Code is a
// uint32 and the library's own `_maxCode` is unexported, so the bound is named
// here and PINNED AGAINST THE LIBRARY by
// TestCDRCallErrorClass_CanonicalRangeMatchesTheLibrary: if grpc-go ever adds a
// code above this one, that test fails rather than this file silently folding a
// real status into "unknown".
const cdrMaxCanonicalStatusCode = codes.Unauthenticated // 16

// cdrCallErrorClass is the BOUNDED reason class the cdr_unavailable alert
// carries in its Detail: the gRPC status code, CLAMPED to the canonical range.
//
// The bound is load-bearing. The alert store dedups on "event:detail" within a
// 30 s window (internal/alerts, Q17/CHAOS-27), and a gRPC transport error's
// text embeds the ephemeral local port and, for a server-produced status, a
// remote-supplied description. Passing it through made a distinct key per
// request, so dedup could not suppress a Sluice outage by construction and
// every failed sanitize landed a delivery in the 500-entry retry queue — where
// a CDR fault evicts real threat_detected alerts (register rows WK-12/RS-5,
// the same defect internal/secscan's remoteScanFail documents). The full cause
// goes to the rate-limited log line and nowhere else.
//
// THE CLAMP IS THE WHOLE BOUND, and taking "the protocol fixes the cardinality"
// on trust is what made the first version of this fix wrong (Codex review, PR
// #1483). grpc-go parses the `grpc-status` header with
// strconv.ParseInt(hf.Value, 10, 32) and stores codes.Code(uint32(code)) with
// NO range check (internal/transport/http2_client.go) — only a NON-NUMERIC
// value is refused — and Code.String() renders anything outside 0..16 as
// "Code(" + the integer + ")" (codes/code_string.go). So a faulty or hostile
// Sluice varying that number per response minted a distinct dedup key per
// response, which is precisely the flooding this change exists to close,
// reintroduced inside its own fix. The library validates the range on its JSON
// path (codes.go's UnmarshalJSON refuses `ci >= _maxCode`) and not on the wire
// path, so the peer's number reaches String() unchecked.
//
// The lesson generalises and is the same one CHAOS-65 records four times: a
// value is bounded only where something ACTUALLY bounds it — never because the
// format it arrived in is said to have a fixed alphabet.
func cdrCallErrorClass(err error) string {
	if err == nil {
		return "unknown"
	}
	st, ok := status.FromError(err)
	if !ok || st.Code() > cdrMaxCanonicalStatusCode {
		return "unknown"
	}
	return st.Code().String()
}

// noteCDRCallError logs (rate-limited, with the cause) and alerts (gated, with
// a bounded class) one failed Sluice Sanitize call. The count is
// cdrErrorOutcome's, which the caller reaches for this same event.
// The logged total comes from cdrCallErrorReportedTotal, which counts the
// triggering failure; see that function for why.
func noteCDRCallError(err error) {
	now := time.Now().UnixNano()
	// CHAOS-84: MAGNITUDE, not sign — a backward clock step would otherwise
	// silence the Sluice call-error line for the whole step. Comparing the
	// absolute interval bounds that to one window; a claimant that loses the CAS
	// below still suppresses, because the CAS is what decides.
	if prev := cdrCallErrorLogAt.Load(); (prev == 0 || time.Duration(now-prev).Abs() >= cdrCallErrorLogInterval) &&
		cdrCallErrorLogAt.CompareAndSwap(prev, now) {
		logger.Print(cdrCallErrorLogLine(err, cdrCallErrorReportedTotal()))
	}
	// The HasSubscriber gate is the contract fireDNSFailureAlert documents,
	// applied to the other producer whose rate is set by a fault rather than by
	// the operator: in the default posture (no webhooks configured) it removes
	// a goroutine, a payload build and a round trip through the process-wide
	// dedup mutex from every inspected response of a node that is already
	// degraded.
	if !alertStore().HasSubscriber("cdr_unavailable") {
		return
	}
	go fireAlert("cdr_unavailable", AlertPayload{
		Source: "cdr",
		Detail: cdrCallErrorClass(err),
	})
}

// cdrCallErrorReportedTotal is the error total the rate-limited diagnostic
// prints. It counts the TRIGGERING failure: the caller runs noteCDRCallError
// and only then cdrErrorOutcome, which owns the atomic increment, so a bare
// Load() reports the count EXCLUDING the very failure the line describes —
// "errors total 0" beside a reported error on the first failure of an outage.
// The rate gate makes that the reachable case rather than a corner one: it
// emits at the onset and then at most one line per interval, so the line an
// operator actually reads is precisely the one a bare Load() understates. A
// magnitude that contradicts the event beside it is worse than no magnitude,
// and this producer's contract is that the cause goes to the log and the
// magnitude to the counter (Codex review, PR #1483).
//
// The increment is deliberately NOT moved into the producer: cdrErrorOutcome is
// also reached from the non-call-error paths (an ErrorMessage result, an
// unknown status), which never pass through noteCDRCallError, so incrementing
// in both places would double-count exactly the number being corrected. Under
// concurrent failures the value stays approximate — other goroutines may
// already have incremented — but it can never fall below the event reported.
func cdrCallErrorReportedTotal() int64 {
	return atomic.LoadInt64(&statCDRErrors) + 1
}

// cdrCallErrorLogLine formats the rate-limited diagnostic. It is split out so
// its CONTENT can be gated without swapping the process-global logger: async
// alert-dispatch goroutines read that logger through internal/obs, so a test
// that swaps it races any dispatch still in flight — the straggler-goroutine
// class this PR already closed twice (commits 17b9edf and ba596ac).
//
// The cause is sanitised because a gRPC status description is written by
// Sluice, not by this process (CWE-117).
func cdrCallErrorLogLine(err error, total int64) string {
	return fmt.Sprintf("CDR: call error (%s): %s; errors total %d",
		cdrCallErrorClass(err), sanitizeLog(err.Error()), total)
}

// cdrUnavailableBlockReason is the block reason for a document refused because
// CDR could not scan it at all. It is deliberately distinct from the reasons
// cdrErrorOutcome carries (a gRPC status) so an operator can tell "Sluice
// answered with an error" from "there was no Sluice to ask".
const cdrUnavailableBlockReason = "cdr_unavailable"

// cdrUnavailableFailsClosed reports whether a request that could NOT be scanned
// must be refused rather than forwarded unsanitized: CDR is enabled AND the
// operator configured cdr.fail_mode: closed.
//
// The cfg.Enabled half is load-bearing. "No instance available" is also what a
// DISABLED CDR looks like from the pool (no clients enrolled), and fail_mode
// says nothing about a feature that is off — blocking there would refuse every
// inspected document on a deployment that never asked for CDR.
func cdrUnavailableFailsClosed(cfg CDRConfig) bool {
	return cfg.Enabled && !cfg.CDRFailOpen()
}

// cdrUnavailableOutcome is the outcome for a request CDR could not scan because
// no instance was available — every instance's breaker open, or none enrolled.
//
// WHY IT IS NOT AN UNCONDITIONAL PASS. fail_mode: closed is the operator's
// instruction that an unscanned document must not reach the endpoint, and
// cdrErrorOutcome has always honoured it for a Sluice that answers with an
// error. The unavailable path did not: it returned cdrPassSkipped("SKIPPED"),
// which runCDRStage forwards, so the one case the setting exists for — Sluice
// unreachable, i.e. a sustained outage rather than a single bad RPC — was
// exactly the case that fell open, with the breaker's own trip threshold
// (5 consecutive failures by default) putting the switch within reach of
// anything that could make Sluice fail that often. See
// cdr_fail_closed_unavailable_test.go — TestCDRUnavailableOutcome_AppliesFailMode
// for the decision table and TestRunCDRStage_UnavailableFailClosedRefusesTheTunnel
// for the proxy path.
//
// Fail-OPEN deployments (the default, and any explicit fail_mode: open) are
// unchanged: the SKIPPED pass, and the counters it does not touch, are
// byte-identical to the pre-fix behaviour.
func cdrUnavailableOutcome(cfg CDRConfig) *cdrRunResult {
	if !cdrUnavailableFailsClosed(cfg) {
		return cdrPassSkipped("SKIPPED")
	}
	atomic.AddInt64(&statCDRFailClosed, 1)
	return cdrBlockResult(cdrUnavailableBlockReason, nil, "", "", 0, false)
}

// cdrErrorOutcome applies the configured fail_mode to an error event.
func cdrErrorOutcome(reason, profile, mode string, ms int64, cfg CDRConfig) *cdrRunResult {
	atomic.AddInt64(&statCDRErrors, 1)
	if cfg.CDRFailOpen() {
		atomic.AddInt64(&statCDRFailOpen, 1)
		noteCDRFailOpenPassthrough()
		return &cdrRunResult{
			Outcome:     cdrPass,
			Status:      "ERROR",
			ProfileName: profile,
			Mode:        mode,
			BlockReason: reason, // surfaced for the audit event only
			DurationMs:  ms,
		}
	}
	atomic.AddInt64(&statCDRFailClosed, 1)
	return cdrBlockResult(reason, nil, profile, mode, ms, false)
}

// cdrBodyReader wraps body bytes in an io.Reader — kept as a helper so
// tests can inject a fault-injecting reader without touching safeCDRSanitize.
func cdrBodyReader(body []byte) *cdrByteReader { return &cdrByteReader{buf: body} }

type cdrByteReader struct {
	buf []byte
	pos int
}

func (r *cdrByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.buf) {
		return 0, io.EOF
	}
	n := copy(p, r.buf[r.pos:])
	r.pos += n
	return n, nil
}

// ─── Support types + helpers ──────────────────────────────────────────────

// ProxyIdentity is the authenticated context passed from the top-level
// proxy handler down into CDR.  Kept minimal to avoid speculative coupling;
// additional fields can be added as Phase 2c wires more context.
type ProxyIdentity struct {
	ClientIP   string
	Identity   string
	AuthSource string
	Groups     []string
}

// cdrRequestContext carries the per-request metadata CDR needs without
// pulling an *http.Request into this file (keeps test surface small).
type cdrRequestContext struct {
	Host        string // hostname (no port) for policy matching
	URL         string // full path + query for filename extraction
	RequestID   string // from X-Request-ID header
	TraceParent string // from Traceparent header (W3C)
}

// cdrFilenameFromURL extracts a best-effort filename from the URL path,
// used as the hint Sluice feeds its magic-byte detector.  Returns "" when
// no meaningful filename is present.
func cdrFilenameFromURL(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	// Quick strip of query + fragment without a full url.Parse — this runs
	// on every CDR call and must be cheap.  Fall back to url.Parse only
	// when the quick path produces something odd.
	p := rawURL
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if strings.Contains(p, "%") {
		if u, err := url.Parse(rawURL); err == nil {
			p = u.Path
		}
	}
	return path.Base(p)
}

// cdrPolicyVersionString returns the log-only policy version identifier
// ("<version>@<updated>") the wire contract treats as an opaque token.
func cdrPolicyVersionString() string {
	v, updated := cdrPolicyStore.Version()
	return fmt.Sprintf("cdr-v%d@%s", v, updated)
}

// cdrSummariseThreats produces a compact human-readable list of threat
// types for audit logs, capped to avoid explosion.
func cdrSummariseThreats(threats []CDRThreat) string {
	if len(threats) == 0 {
		return ""
	}
	const maxListed = 8
	parts := make([]string, 0, len(threats))
	for i, t := range threats {
		if i >= maxListed {
			parts = append(parts, fmt.Sprintf("+%d_more", len(threats)-maxListed))
			break
		}
		parts = append(parts, t.Type)
	}
	return strings.Join(parts, ",")
}

// maxFileSizeBytes returns the effective per-file cap (bytes), honouring
// the YAML override with a sensible default of 50 MiB.
func (c CDRConfig) maxFileSizeBytes() int64 {
	if c.MaxFileSizeMB > 0 {
		return int64(c.MaxFileSizeMB) << 20
	}
	return 50 << 20
}
