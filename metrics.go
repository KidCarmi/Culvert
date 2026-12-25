package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/secscan"
	"github.com/KidCarmi/Culvert/internal/upstream"
)

// ─── Per-rule hit counter ────────────────────────────────────────────────────
// Cardinality is capped at maxRuleMetrics to prevent unbounded label growth.

const maxRuleMetrics = 200

type ruleMetrics struct {
	mu            sync.RWMutex
	hits          map[string]*int64               // rule name → hit count
	last          map[string]*int64               // rule name → unix-seconds of last hit (policy-metadata P1)
	byID          map[string]persistedRuleCounter // stable rule ID → persisted accounting
	loadedByName  map[string]persistedRuleCounter // immutable legacy persistence baseline
	appliedByName map[string]int64                // greatest persisted hit baseline merged into telemetry
	order         []string                        // insertion order for cap enforcement

	// view is the lock-free READ path for RecordHit — see the block comment on
	// ruleCounter. It is DERIVED state: the mu-guarded maps above stay
	// authoritative, and every mutator republishes before releasing mu.
	view atomic.Pointer[map[string]ruleCounter]
}

// ruleCounter pairs one rule's two counter cells so the hot path resolves both
// with a SINGLE map lookup.
//
// ── Why RecordHit does not take rm.mu ────────────────────────────────────────
//
// RecordHit runs on EVERY proxied request that matched a policy rule
// (applyPolicyDecision, proxy.go) — i.e. on all ordinary allowed traffic. It
// used to take rm.mu.RLock to reach two maps that, in steady state, never
// change: rules are registered at most maxRuleMetrics (200) times per process,
// and every request after that is a pure read.
//
// sync.RWMutex.RLock is an atomic read-modify-write on ONE shared word, so this
// was not a constant cost but a THROUGHPUT CEILING — the same shape already
// recorded for internal/threatfeed, internal/connlimit and the IP filter. It
// also hashed the rule name TWICE, once for each of the two parallel maps.
//
// Measured on this machine (Go 1.26, 4-core, 50 registered rules, medians of
// n=11). The pre-view shape is kept in-tree as BenchmarkRecordHit_*_Legacy and
// both variants run in the SAME process, because the absolute numbers on a
// shared box are load-sensitive — quote the SHAPE, not the constant:
//
//	                 │ 1 core │ 2 cores │ 4 cores │ 1→4 throughput
//	─────────────────┼────────┼─────────┼─────────┼───────────────
//	50 rules, before │ 107 ns │  140 ns │  209 ns │  0.51x
//	50 rules, after  │  91 ns │   65 ns │   57 ns │  1.60x
//	hot rule, before │  98 ns │  163 ns │  229 ns │  0.43x
//	hot rule, after  │  77 ns │   79 ns │  119 ns │  0.65x
//
// The 50-rule row is the diagnostic one: those requests hit 50 DISTINCT
// counters, so no two share a counter cache line — yet throughput still FELL as
// cores were added (0.51x: four cores delivered half of one core). That isolates
// the lock, not the counters, as the ceiling. At 4 cores it is now 3.7x faster
// and scales up instead of down.
//
// The hot-rule row keeps a genuine residual: when all traffic matches ONE rule,
// every core still contends on that rule's single counter cache line, so it
// gains 1.9x but does not scale. That is inherent to a per-rule counter and is
// NOT worth sharding — 200 rules x N shards costs memory and a summing read for
// a value scraped once per interval. Recorded, not fixed.
//
// The read path is now one atomic pointer load plus one map lookup. Two
// invariants make that safe, and they are the whole contract:
//
//  1. A map reachable from a PUBLISHED view is never mutated in place. Writers
//     build a replacement and swap it (publishViewLocked). Registration is
//     bounded at 200 per process, so copy-on-write is free in practice.
//
//  2. Every mutator of hits/last republishes before releasing mu. Adding one
//     that does not is a silent CORRECTNESS failure — a restored counter that
//     never increments, or a rule whose hits vanish from /metrics — not merely a
//     performance one. Pinned per mutator by
//     TestRuleMetricsView_EveryMutatorRepublishes.
//
//     That applies to REPLACING the maps as much as to inserting into them, and
//     replacement is the easier one to get wrong: the view then names cells the
//     maps no longer hold, so the fast path increments a counter nothing reads
//     and returns satisfied. Replace whole state via setCountersLocked, which
//     cannot forget; after an in-place delete, call publishViewLocked. Pinned by
//     TestRuleMetricsView_ResetLeavesNoStaleView and
//     TestRuleMetricsView_InPlaceDeleteRepublishes.
//
// The counters themselves are still shared int64s mutated atomically THROUGH
// the view; only the map structure is immutable. That is deliberate and matches
// the pre-existing contract: restoreRecordLocked increments a pointer it obtained
// under the write lock while RecordHit may hold the same pointer, and both are
// atomic operations on the same cell.
//
// last may be nil: the ruleMetrics literals used by tests construct `hits`
// without `last`, and the pre-view code guarded that case explicitly. The guard
// is preserved rather than tidied away.
type ruleCounter struct {
	hits *int64
	last *int64
}

// publishViewLocked rebuilds the lock-free read view from the authoritative
// maps. Callers MUST hold rm.mu for writing.
func (rm *ruleMetrics) publishViewLocked() {
	next := make(map[string]ruleCounter, len(rm.hits))
	for name, ptr := range rm.hits {
		next[name] = ruleCounter{hits: ptr, last: rm.last[name]}
	}
	rm.view.Store(&next)
}

// ruleCounterState is the whole authoritative counter state of a ruleMetrics.
//
// It exists so that REPLACING that state — as distinct from inserting into it —
// is a single operation that cannot forget to republish the derived view. A
// stale view entry is not a missing increment but a SILENT one: RecordHit's fast
// path would find the old name, increment the cell it points at, and return
// satisfied, while the freshly installed maps never see the hit and every
// reader (/metrics, OTLP, persistence) reports zero.
//
// Reported by Codex on PR #1321 against a reset helper that assigned the six
// fields directly; reproduced by `go test -count=2 -run
// '^TestHitCounters_LastHitPersistRoundTrip$' .`, where the second run in the
// same process persisted no counters at all. Pinned by
// TestRuleMetricsView_ResetLeavesNoStaleView.
type ruleCounterState struct {
	hits          map[string]*int64
	last          map[string]*int64
	byID          map[string]persistedRuleCounter
	loadedByName  map[string]persistedRuleCounter
	appliedByName map[string]int64
	order         []string
}

// emptyRuleCounterState is a fully initialised, zero-counter state.
func emptyRuleCounterState() ruleCounterState {
	return ruleCounterState{
		hits:          make(map[string]*int64),
		last:          make(map[string]*int64),
		byID:          make(map[string]persistedRuleCounter),
		loadedByName:  make(map[string]persistedRuleCounter),
		appliedByName: make(map[string]int64),
	}
}

// countersLocked captures the current authoritative state so a caller can put it
// back later. Callers MUST hold rm.mu.
func (rm *ruleMetrics) countersLocked() ruleCounterState {
	return ruleCounterState{
		hits: rm.hits, last: rm.last, byID: rm.byID,
		loadedByName: rm.loadedByName, appliedByName: rm.appliedByName, order: rm.order,
	}
}

// setCountersLocked installs a whole counter state and republishes the view in
// the same critical section, so the two can never disagree. Callers MUST hold
// rm.mu for writing. This is the ONLY sanctioned way to replace the counter
// maps; assigning the fields directly leaves a stale view (see
// ruleCounterState).
func (rm *ruleMetrics) setCountersLocked(s ruleCounterState) {
	rm.hits, rm.last, rm.byID = s.hits, s.last, s.byID
	rm.loadedByName, rm.appliedByName, rm.order = s.loadedByName, s.appliedByName, s.order
	rm.publishViewLocked()
}

var ruleMet = &ruleMetrics{hits: make(map[string]*int64), last: make(map[string]*int64), byID: make(map[string]persistedRuleCounter), loadedByName: make(map[string]persistedRuleCounter), appliedByName: make(map[string]int64)}

// RecordHit increments the telemetry counter for the given policy rule name and
// stamps its last-hit time. Live policy accounting is maintained by Evaluate;
// saveHitCounters overlays that rename-safe accounting before persistence.
func (rm *ruleMetrics) RecordHit(ruleName string) {
	if ruleName == "" {
		return
	}
	// ── Lock-free steady-state path ──────────────────────────────────────────
	// One atomic load + one map lookup. A nil view means nothing has been
	// registered yet (or this is a bare test literal), which falls through to the
	// locked registration path below exactly as an unknown rule name does.
	if v := rm.view.Load(); v != nil {
		if c, ok := (*v)[ruleName]; ok {
			atomic.AddInt64(c.hits, 1)
			if c.last != nil {
				atomicStoreMax(c.last, time.Now().Unix())
			}
			return
		}
	}
	now := time.Now().Unix()
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if rm.last == nil { // defensive: literals built with only `hits` set
		rm.last = make(map[string]*int64)
	}
	// Double-check after acquiring write lock.
	if ctr, ok := rm.hits[ruleName]; ok {
		atomic.AddInt64(ctr, 1)
		if lp := rm.last[ruleName]; lp != nil {
			atomicStoreMax(lp, now)
		}
		return
	}
	if len(rm.hits) >= maxRuleMetrics {
		return // cardinality cap reached; ignore new rules
	}
	v := int64(1)
	rm.hits[ruleName] = &v
	lv := now
	rm.last[ruleName] = &lv
	rm.order = append(rm.order, ruleName)
	rm.publishViewLocked()
}

// persistedRuleCounter is the on-disk shape of one rule's persisted counters
// (policy-metadata P1: lastHit joined the long-standing hit count). LastHit is
// omitempty so a never-matched rule and the legacy loader stay compatible.
type persistedRuleCounter struct {
	ID      string `json:"id,omitempty"`
	Hits    int64  `json:"hits"`
	LastHit int64  `json:"lastHit,omitempty"` // unix seconds; 0 = never
}

// saveHitCounters marshals the current hit counters + lastHit to JSON and
// writes them to path using a temp-file-then-rename pattern for crash safety.
func saveHitCounters(path string) {
	// Current policy definitions are authoritative for persisted accounting:
	// their stable counters cells survive rename and reorder. Populate them first
	// so a stale telemetry entry under a pre-rename name cannot win at restart.
	data := make(map[string]persistedRuleCounter, maxRuleMetrics)
	rules := policyStore.List()
	for i := range rules {
		rule := &rules[i]
		if rule.Name == "" || (rule.HitCount == 0 && rule.lastHitUnix == 0) || len(data) >= maxRuleMetrics {
			continue
		}
		data[rule.Name] = persistedRuleCounter{ID: rule.ID, Hits: rule.HitCount, LastHit: int64(rule.lastHitUnix)}
	}

	// An empty store is retained as a compatibility path for callers/tests that
	// use ruleMet before policy initialization. Once rules exist, persisting only
	// current names also drops stale pre-rename/deleted telemetry aliases.
	if len(rules) == 0 {
		ruleMet.mu.RLock()
		for name, ptr := range ruleMet.hits {
			if len(data) >= maxRuleMetrics {
				break
			}
			rec := persistedRuleCounter{Hits: atomic.LoadInt64(ptr)}
			if lp := ruleMet.last[name]; lp != nil {
				rec.LastHit = atomic.LoadInt64(lp)
			}
			data[name] = rec
		}
		ruleMet.mu.RUnlock()
	}

	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		logger.Printf("HitCounters: marshal error: %v", err)
		return
	}
	if err := fileutil.AtomicWrite(path, b, 0o600); err != nil {
		logger.Printf("HitCounters: write error: %v", err)
	}
}

// loadHitCounters reads a JSON file of persisted hit counters and restores them
// into ruleMet. Accepts BOTH the current object format ({"r":{"hits","lastHit"}})
// and the legacy bare-count format ({"r":5}), so upgrading in place never drops
// counts.
func loadHitCounters(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return // file may not exist on first run; silently skip
	}
	// Current format first.
	var recs map[string]persistedRuleCounter
	if json.Unmarshal(data, &recs) == nil {
		ruleMet.restoreRecords(recs)
		logger.Printf("HitCounters: restored %d counter(s) from %s", len(recs), path)
		return
	}
	// Legacy fallback: bare name→count (no lastHit).
	var counts map[string]int64
	if json.Unmarshal(data, &counts) != nil {
		logger.Printf("HitCounters: unmarshal error from %s — starting fresh", path)
		return
	}
	legacy := make(map[string]persistedRuleCounter, len(counts))
	for name, c := range counts {
		legacy[name] = persistedRuleCounter{Hits: c}
	}
	ruleMet.restoreRecords(legacy)
	logger.Printf("HitCounters: restored %d counter(s) from %s (legacy format)", len(counts), path)
}

// restoreRecords inserts persisted counters into ruleMet, honoring the
// cardinality cap for new names and overwriting existing ones in place.
func (rm *ruleMetrics) restoreRecords(recs map[string]persistedRuleCounter) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	// Republish once, after the whole batch: restoreRecordLocked both inserts new
	// names and back-fills a missing `last` cell for an existing one, and the view
	// must reflect either. Deferred so it runs before mu is released.
	defer rm.publishViewLocked()
	if rm.last == nil {
		rm.last = make(map[string]*int64)
	}
	// This index represents exactly this persisted snapshot; rebuilding it also
	// prevents stale IDs and repeated loads from bypassing the cardinality cap.
	if rm.appliedByName == nil {
		rm.appliedByName = make(map[string]int64, min(len(recs), maxRuleMetrics))
	}
	rm.byID = make(map[string]persistedRuleCounter, min(len(recs), maxRuleMetrics))
	rm.loadedByName = make(map[string]persistedRuleCounter, min(len(recs), maxRuleMetrics))
	for name, rec := range recs {
		if !rm.restoreRecordLocked(name, rec) {
			continue
		}
		mergePersistedCounterByID(rm.byID, rec)
		rm.loadedByName[name] = rec
	}
}

func (rm *ruleMetrics) restoreRecordLocked(name string, rec persistedRuleCounter) bool {
	ptr := rm.hits[name]
	if ptr == nil {
		if len(rm.hits) >= maxRuleMetrics {
			return false
		}
		h := rec.Hits
		rm.hits[name] = &h
		rm.appliedByName[name] = rec.Hits
		l := rec.LastHit
		rm.last[name] = &l
		rm.order = append(rm.order, name)
		return true
	}

	// Add only growth in the immutable persisted baseline. Live RecordHit
	// increments may proceed through an already-obtained pointer while this lock
	// is held and must never be overwritten by a repeated runtime load.
	if delta := rec.Hits - rm.appliedByName[name]; delta > 0 {
		atomic.AddInt64(ptr, delta)
		rm.appliedByName[name] = rec.Hits
	}
	if lp := rm.last[name]; lp != nil {
		atomicStoreMax(lp, rec.LastHit)
		return true
	}
	l := rec.LastHit
	rm.last[name] = &l
	return true
}

func mergePersistedCounterByID(byID map[string]persistedRuleCounter, rec persistedRuleCounter) {
	if !validRuleID(rec.ID) {
		return
	}
	if prior, exists := byID[rec.ID]; exists {
		if prior.Hits > rec.Hits {
			rec.Hits = prior.Hits
		}
		if prior.LastHit > rec.LastHit {
			rec.LastHit = prior.LastHit
		}
	}
	byID[rec.ID] = rec
}

// startHitCounterPersistence starts a background goroutine that saves the hit
// counters every 5 minutes and once more when the context is cancelled
// (graceful shutdown). It must be called AFTER loadHitCounters and
// RestoreHitCounts have run: the goroutine's saves persist from the per-rule
// counter cells, which are still zero until RestoreHitCounts merges the loaded
// baseline into them. Starting the goroutine earlier lets a save that races the
// load→restore startup window (e.g. ctx cancelled mid-startup) clobber a
// non-empty hit_counters.json with zeros — the caller loads and restores first.
//
// It returns a channel that is closed once the goroutine has performed its
// final on-cancel save and exited. Production callers may ignore it; tests that
// point path at a t.TempDir() MUST cancel the context and then wait on this
// channel before the temp dir is cleaned up — otherwise the goroutine's final
// save races (and loses to) TempDir's RemoveAll, recreating a file in the dir
// ("directory not empty" cleanup failure).
func startHitCounterPersistence(ctx context.Context, path string) <-chan struct{} {
	// Ensure the directory exists for the saves below (and the caller's
	// immediate post-restore save).
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		os.MkdirAll(dir, 0o750) //nolint:errcheck // best-effort
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				saveHitCounters(path)
				return
			case <-t.C:
				// CHAOS-24: contain the ROUND so a marshal fault costs one
				// checkpoint rather than the process, and the loop survives to
				// take the next one (and the ctx.Done final save).
				runGuarded("metrics_persist", func() { saveHitCounters(path) })
			}
		}
	}()
	return done
}

// flushHitCountersOnShutdown is the shutdown half of startHitCounterPersistence.
// It waits until the saver goroutine (saverDone) has made its on-cancel save
// and exited, then saves once more. Two reasons:
//
//   - Durability: the saver's final save runs in its own goroutine, and the
//     process may exit as soon as the shutdown sequence returns. Waiting here
//     keeps the process alive until that save has landed.
//   - Completeness: the saver saves when the lifecycle ctx is cancelled, which
//     is early in the shutdown, before the listeners stop and tunnels drain.
//     This save runs after the drain, so hits recorded meanwhile persist too.
//
// It saves only after the saver has exited, so the two never write the file
// concurrently. If ctx expires first, it returns ctx's error without saving:
// the saver may still be writing, and the registry logs the abandonment.
// A nil saverDone or empty path (saver never started) is a no-op.
func flushHitCountersOnShutdown(ctx context.Context, saverDone <-chan struct{}, path string) error {
	if saverDone == nil || path == "" {
		return nil
	}
	select {
	case <-saverDone:
	case <-ctx.Done():
		return fmt.Errorf("hit counters: the saver's final save did not finish: %w", ctx.Err())
	}
	saveHitCounters(path)
	return nil
}

// RestoreHitCounts copies persisted hit counter values + lastHit from ruleMet
// back into the matching PolicyRule fields. Called once at startup after both
// policyStore.Load() and loadHitCounters() have run. Lock order (ruleMet then
// policyStore) is the ONLY nesting of these two mutexes — List() reads the
// rule's own atomics and never touches ruleMet, so no reverse-order path exists.
func RestoreHitCounts() {
	ruleMet.mu.RLock()
	defer ruleMet.mu.RUnlock()
	policyStore.mu.Lock()
	defer policyStore.mu.Unlock()
	next := make([]*PolicyRule, len(policyStore.rules))
	for i, rule := range policyStore.rules {
		// Restore can run safely even if an evaluator still holds the current
		// revision. Never fill a nil cell on a published definition in place.
		next[i] = clonePolicyRuleForPublication(rule)
		counters := next[i].counters
		if rec, ok := ruleMet.byID[rule.ID]; ok {
			restorePolicyHitCount(counters, rec.Hits)
			atomicStoreMax(&counters.lastHitUnix, rec.LastHit)
			continue
		}
		// Backward-compatible fallback uses the immutable loaded snapshot, not
		// live telemetry that RecordHit continues to increment after startup.
		if rec, ok := ruleMet.loadedByName[rule.Name]; ok {
			restorePolicyHitCount(counters, rec.Hits)
			atomicStoreMax(&counters.lastHitUnix, rec.LastHit)
		}
	}
	policyStore.rules = next
	policyStore.sortLocked()
}

// restorePolicyHitCount adds only the not-yet-restored persisted baseline. The
// caller serializes restorations under policyStore.mu; Evaluate can increment the
// total concurrently without being overwritten.
func restorePolicyHitCount(counters *policyRuleCounters, persisted int64) {
	restored := atomic.LoadInt64(&counters.restoredHitCount)
	if persisted <= restored {
		return
	}
	atomic.AddInt64(&counters.hitCount, persisted-restored)
	atomic.StoreInt64(&counters.restoredHitCount, persisted)
}

func atomicStoreMax(dst *int64, value int64) {
	for current := atomic.LoadInt64(dst); value > current; current = atomic.LoadInt64(dst) {
		if atomic.CompareAndSwapInt64(dst, current, value) {
			return
		}
	}
}

// WritePrometheus writes per-rule metrics lines to the given builder.
func (rm *ruleMetrics) WritePrometheus(w *strings.Builder) {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	if len(rm.hits) == 0 {
		return
	}
	w.WriteString("\n# HELP culvert_policy_rule_hits_total Per-rule hit count (capped at 200 rules)\n")
	w.WriteString("# TYPE culvert_policy_rule_hits_total counter\n")
	for _, name := range rm.order {
		ctr := rm.hits[name]
		// The exposition format allows exactly three escapes in a label value
		// (backslash, double-quote, newline) and requires valid UTF-8. The
		// value is written between plain quotes, NOT with %q: Go quoting adds
		// escapes of its own (\t, \u00a0, \x01) for a rule name holding a tab
		// or a non-breaking space, and a scraper rejects the whole response on
		// the first escape it does not know.
		safe := promLabelEscaper.Replace(strings.ToValidUTF8(name, "\uFFFD"))
		fmt.Fprintf(w, "culvert_policy_rule_hits_total{rule=\"%s\"} %d\n", safe, atomic.LoadInt64(ctr))
	}
}

// ─── Latency histogram ──────────────────────────────────────────────────────
// Fixed-bucket histogram in Prometheus text format. Generalized so multiple
// metrics can reuse the same implementation (CA-2 PR2): the name, help text,
// and bucket layout are per-instance. newLatencyHistogram preserves the
// original request-latency metric byte-for-byte.
//
// ── Sharding ─────────────────────────────────────────────────────────────────
//
// latencyHist.Observe runs on EVERY proxied request (recordRequestTelemetry,
// proxy.go) — HTTP, CONNECT, WebSocket alike. The original implementation was
// lock-free, which is not the same thing as contention-free: it wrote three
// atomics per observation onto two shared cache lines, and the first of them
// was a compare-and-swap LOOP over one process-wide float64 accumulator. A CAS
// loop under contention does not merely serialise — it degrades, because every
// losing core retries and the retries themselves generate the coherence traffic
// that makes the next round lose. So the metric got more expensive per request
// the more cores were carrying traffic, on 100% of traffic.
//
// The measurement that matters is not ns/op at one core, it is how ns/op MOVES
// with core count. BenchmarkLatencyHistogramObserveParallel, realistic
// nanosecond-resolution latency samples, median of n=15 (4-core, Go 1.26):
//
//	GOMAXPROCS │  before  │  after  │
//	     1     │   20.6ns │  18.3ns │
//	     2     │  179.6ns │  40.7ns │
//	     4     │  292.3ns │  30.3ns │
//
// Before, four cores delivered 3.4M observations/s — an order of magnitude LESS
// than the 49M/s a single core managed, i.e. adding cores subtracted throughput.
// After, the cost is flat in core count and four cores deliver 33M/s: 9.6x the
// old four-core ceiling, and the gap widens on the 16- and 32-core hardware this
// ships to. The single-core path is slightly better too, so unlike most sharding
// trades there is no low-concurrency price to pay.
//
// The absolute "before" figure is load-sensitive BY CONSTRUCTION — a contended
// CAS loop degrades further the busier the machine is — so it is not a stable
// constant: the same benchmark on a quieter run of the same box measured
// 15.0 / 125.5 / 158.9 against 13.6 / 16.6 / 12.0. Both runs agree on the shape
// and on an order-of-magnitude win at four cores; neither should be quoted as a
// precise number. That volatility is itself the argument: the cost of this path
// used to depend on what else the gateway was doing.
//
// Two changes get that, and both are cost-only — every number this renders is
// the same number, computed the same way:
//
//  1. Counters are split across histShardCount cache-line-isolated shards, so
//     concurrent observers usually write disjoint lines. Scrapes sum the shards;
//     a scrape is once per scrape interval against a per-request write path, so
//     moving work from Observe to WritePrometheus is the correct direction.
//
//  2. The separate `total` counter is gone: the observation count is the sum of
//     the bucket counters, which removes an atomic write from every observation
//     AND makes `_count` exactly equal the `+Inf` bucket, as the Prometheus
//     exposition format requires. The old shape incremented `total` before the
//     bucket, so a scrape landing between the two rendered a `_count` one
//     greater than `+Inf`.
//
// The sum stays a float64 CAS, now per shard. That is deliberate and the
// reasoning is on Observe: an integer-nanosecond accumulator is measurably
// cheaper but overflows after ~107 days on a busy gateway and exports a
// negative `_sum` when it does. Sharding is what removed the contention; the
// accumulator's type never had to change to get it. Per-shard partial sums are
// also ~128x smaller than the old global one, so float64 precision is better
// than before, not worse.
//
// ── What this does NOT fix ───────────────────────────────────────────────────
//
// Observe has no key to shard on, so the shard is chosen from the observation
// itself: latencies come from time.Since, so the low mantissa bits of the
// float64 are nanosecond noise and spread well (4096 realistic samples fill
// all 128 shards: min 19, max 49, mean 32, none empty). A caller that observes
// a CONSTANT value therefore lands every observation on one shard and scales
// exactly as the old code did — never worse, since that path is still two
// atomic adds rather than a CAS loop plus two. TestHistogramShardSpread pins
// the spread rather than assuming it, and the structural regression gate is
// TestBenchGate_ObservationsDoNotShareOneCounter.

const (
	// maxHistogramBuckets bounds the per-shard bucket array so a shard is a
	// flat, cache-line-sized value type instead of a slice header pointing
	// somewhere else. Every histogram in the tree today declares 10 or 11
	// bounds; newHistogram rejects anything larger rather than silently
	// truncating (TestHistogramBucketLimit pins that all of them fit).
	maxHistogramBuckets = 12

	// histShardCount is the number of cache-line-isolated counter sets. It is a
	// constant rather than a runtime probe for the same reason connlimit's is:
	// the useful property is that concurrent writers rarely collide, and the
	// collision rate is (writers/shards), so 128 keeps a 32-core box under 25%
	// while costing 16 KB per histogram (48 KB for the three in the tree).
	// 256 and 512 were measured and bought 1.5ns and 2.4ns at four cores — not
	// worth 2x and 4x the footprint.
	histShardCount = 128

	// histShardBytes is the per-shard stride: 8 + 13*8 = 112 bytes of counters
	// rounded up to two 64-byte cache lines, so one observer's write never
	// invalidates a neighbouring shard's line. Raising maxHistogramBuckets past
	// what this covers makes histShard's padding array negative, which is a
	// COMPILE error rather than a silently unpadded shard.
	// TestHistogramShardIsCacheLineSized pins the resulting size.
	histShardBytes = 128
)

// histShard is one observer-local set of counters. Padded to histShardBytes:
// unpacked, two shards would share a cache line and writing one would
// invalidate the other, handing back most of what splitting them just bought
// (the same false-sharing trap measured in internal/connlimit).
// sumBits is UNSIGNED because that is the type math.Float64bits speaks. The
// pre-sharding code kept the same value in an int64 and paid for it with a
// uint64<->int64 conversion on every read and every write, each carrying a
// `#nosec G115` that the linter does not in fact honour (those lines only
// survived because the gate runs --new-from-rev and they predated it). Using
// atomic.CompareAndSwapUint64 removes both conversions and both suppressions
// rather than carrying the debt forward.
type histShard struct {
	sumBits uint64                         // atomic float64 seconds, stored as bits
	counts  [maxHistogramBuckets + 1]int64 // atomic per-bucket counters (+1 for +Inf)
	_       [histShardBytes - 8 - (maxHistogramBuckets+1)*8]byte
}

type latencyHistogram struct {
	name    string    // metric name, e.g. culvert_request_duration_seconds
	help    string    // HELP text
	buckets []float64 // upper bounds (immutable after init)
	shards  [histShardCount]histShard
}

// newHistogram builds a histogram with a custom name, help text, and bucket
// upper bounds (seconds). Buckets should be ≥ 0.0001 so %g renders them as
// plain decimals rather than scientific notation.
//
// It panics when the caller declares more than maxHistogramBuckets bounds.
// Every call site is a package-level var, so this is a build-time programming
// error that fails on the first test run, not a runtime failure mode.
func newHistogram(name, help string, buckets []float64) *latencyHistogram {
	if len(buckets) > maxHistogramBuckets {
		panic(fmt.Sprintf("newHistogram(%s): %d bucket bounds exceeds maxHistogramBuckets=%d",
			name, len(buckets), maxHistogramBuckets))
	}
	return &latencyHistogram{
		name:    name,
		help:    help,
		buckets: buckets,
	}
}

var latencyHist = newLatencyHistogram()

// newLatencyHistogram returns the request-latency histogram.
// Buckets: 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 1s, 2.5s, 5s, 10s, +Inf.
func newLatencyHistogram() *latencyHistogram {
	return newHistogram(
		"culvert_request_duration_seconds",
		"Request latency histogram",
		[]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	)
}

// certSignHist records leaf-certificate signing latency (CA-2 PR2). Signing is
// an ECDSA P-256 keygen + x509.CreateCertificate — sub-millisecond to a few ms
// — so the buckets are finer at the low end than the request histogram.
var certSignHist = newHistogram(
	"culvert_cert_sign_duration_seconds",
	"Leaf certificate signing latency",
	[]float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1},
)

// histShardFor picks the shard for one observation.
//
// Observe carries no natural sharding key, so the entropy comes from the
// observation itself. Latencies originate from time.Since, so the low mantissa
// bits are nanosecond noise; the splitmix64 finalizer spreads them over the
// whole index space in three ALU ops rather than trusting any particular bit
// range to vary (a coarse clock would leave the low bits constant, and the mix
// keeps the higher-order variation usable when it does).
func (h *latencyHistogram) histShardFor(seconds float64) *histShard {
	x := math.Float64bits(seconds)
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	return &h.shards[x&(histShardCount-1)]
}

// Observe records a latency observation in seconds. Lock-free, allocation-free,
// and — unlike the single-accumulator version it replaces — contention-free
// between observers that land on different shards. See the sharding note above.
//
// The sum is still accumulated as float64 seconds via a CAS, which is NOT the
// pathology this file's sharding note describes. That was ONE process-wide CAS
// loop: every core in the process contended for the same word, so the retries
// themselves generated the traffic that caused the next round of retries. Here
// the loop is per shard, so concurrent observers are almost always CAS-ing
// different words and the loop does not iterate. An integer-nanosecond
// accumulator would be a single atomic add and measured 0.4ns/op cheaper
// serially and 2.9ns/op cheaper at four cores — but int64 nanoseconds overflow
// after 9.2e9 seconds of ACCUMULATED latency, which a 10k req/s gateway
// averaging 100ms reaches in about 107 days of uptime, and a wrapped sum
// exports a NEGATIVE, non-monotonic `_sum` to Prometheus and OTLP. float64
// cannot overflow at any reachable magnitude, so the 3ns buys the whole class
// away on a path this change already made ~140ns cheaper. Do not "optimize"
// this back into an integer accumulator without solving that.
//
// The non-finite guard has no equivalent in the pre-sharding code, which had
// the same shape: one NaN observation poisoned `_sum` to NaN for the lifetime
// of the process, with no way for a scrape to recover. A rejected observation
// is still counted in its bucket; only the sum skips it.
func (h *latencyHistogram) Observe(seconds float64) {
	s := h.histShardFor(seconds)
	if seconds > 0 && seconds < math.MaxFloat64 { // false for NaN and +Inf
		for {
			old := atomic.LoadUint64(&s.sumBits)
			sum := math.Float64frombits(old) + seconds
			if atomic.CompareAndSwapUint64(&s.sumBits, old, math.Float64bits(sum)) {
				break
			}
		}
	}
	for i, bound := range h.buckets {
		if seconds <= bound {
			atomic.AddInt64(&s.counts[i], 1)
			return
		}
	}
	atomic.AddInt64(&s.counts[len(h.buckets)], 1) // +Inf bucket
}

// snapshot folds every shard into one reading: per-bucket (NON-cumulative)
// counts, the observation count, and the summed duration in seconds.
//
// Shards are read one at a time, so a snapshot taken under live traffic is a
// near-consistent rather than atomic view — the same property the unsharded
// counters had, and the one Prometheus already assumes of a scrape. What it
// does guarantee is INTERNAL consistency: total is derived from the very
// counts returned, so `_count` can never disagree with the `+Inf` bucket.
func (h *latencyHistogram) snapshot() (counts []int64, total int64, sum float64) {
	counts = make([]int64, len(h.buckets)+1)
	for i := range h.shards {
		s := &h.shards[i]
		sum += math.Float64frombits(atomic.LoadUint64(&s.sumBits))
		for j := range counts {
			counts[j] += atomic.LoadInt64(&s.counts[j])
		}
	}
	for _, c := range counts {
		total += c
	}
	return counts, total, sum
}

// Count returns the number of observations recorded. Allocation-free; used by
// tests and by callers that need only the count, not the distribution.
func (h *latencyHistogram) Count() int64 {
	var total int64
	for i := range h.shards {
		for j := 0; j <= len(h.buckets); j++ {
			total += atomic.LoadInt64(&h.shards[i].counts[j])
		}
	}
	return total
}

// WritePrometheus writes the histogram in Prometheus text exposition format.
func (h *latencyHistogram) WritePrometheus(w *strings.Builder) { //nolint:errcheck // strings.Builder.Write never returns an error
	counts, total, sum := h.snapshot()
	fmt.Fprintf(w, "\n# HELP %s %s\n", h.name, h.help)
	fmt.Fprintf(w, "# TYPE %s histogram\n", h.name)
	var cumulative int64
	for i, bound := range h.buckets {
		cumulative += counts[i]
		fmt.Fprintf(w, "%s_bucket{le=\"%g\"} %d\n", h.name, bound, cumulative)
	}
	cumulative += counts[len(h.buckets)]
	fmt.Fprintf(w, "%s_bucket{le=\"+Inf\"} %d\n", h.name, cumulative)
	fmt.Fprintf(w, "%s_sum %f\n", h.name, sum)
	fmt.Fprintf(w, "%s_count %d\n", h.name, total)
}

// metricsToken is the Bearer token required to access /metrics.
// Empty string = open access (backward-compatible default; not recommended).
var metricsToken string

// writeLogStoreMetrics emits the request-history store's health series.
//
// Extracted from handleMetrics rather than inlined with the rest: CHAOS-149
// added the runtime-degradation term to the `available` gauge, and the metrics
// handler is already well past the cognitive-complexity threshold, so the block
// that grew is the block that moves out. Behaviour is unchanged — same series,
// same order, same HELP text.
func writeLogStoreMetrics(w io.Writer) {
	// CHAOS-62: request-history store health, the same triple for the same
	// reasons. `available` is 0 both when history saving is off and when the
	// store failed to open — the `request_history` diagnostics row distinguishes
	// them, while an alerting rule that only cares "is history being saved?"
	// needs a single series. `quarantined_copies` keeps an incident visible
	// across restarts even after the store self-healed.
	lsh := logStoreHealthState()
	lsAvailable, lsRecovered := 0, 0
	// CHAOS-149: this gauge's contract is "open and SAVING HISTORY", and it was
	// sourced purely from the lifecycle record — so a store whose mapped files
	// the volume damaged at 03:00 kept reporting 1 while every write was
	// dropped and every query refused. A latched runtime degradation is
	// reported as 0, which is what the HELP text already promised.
	if lsh.Available && !lsh.RuntimeDegraded {
		lsAvailable = 1
	}
	if lsh.Recovered {
		lsRecovered = 1
	}
	_, _ = fmt.Fprintf(w, `# HELP culvert_logstore_available 1 when the request-history store is open and saving history
# TYPE culvert_logstore_available gauge
culvert_logstore_available %d

# HELP culvert_logstore_recovered 1 when a damaged request-history store was quarantined and re-created during this process's lifetime
# TYPE culvert_logstore_recovered gauge
culvert_logstore_recovered %d

# HELP culvert_logstore_quarantined_copies Quarantined (.corrupt.*) copies of the request-history store still on the data volume
# TYPE culvert_logstore_quarantined_copies gauge
culvert_logstore_quarantined_copies %d

# HELP culvert_logstore_memory_faults_total Contained memory faults reading the request-history store's mapped files; non-zero means the data volume damaged the store while it was open and history is neither saved nor queryable until this node restarts
# TYPE culvert_logstore_memory_faults_total counter
culvert_logstore_memory_faults_total %d
`,
		lsAvailable,
		lsRecovered,
		lsh.ResidualCopies,
		lsh.RuntimeMemoryFaults,
	)
}

// handleMetrics serves Prometheus-compatible text metrics on GET /metrics.
// If metricsToken is set, the request must carry: Authorization: Bearer <token>
func handleMetrics(w http.ResponseWriter, r *http.Request) { //nolint:errcheck // writes to http.ResponseWriter; errors mean client disconnected
	if metricsToken != "" {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		token := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(token), []byte(metricsToken)) != 1 {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
	}
	total := atomic.LoadInt64(&statTotal)
	blocked := atomic.LoadInt64(&statBlocked)
	authFail := atomic.LoadInt64(&statAuthFail)
	fileBlocked := atomic.LoadInt64(&statFileBlocked)
	allowed := total - blocked - authFail
	if allowed < 0 {
		allowed = 0
	}

	rlLimit := int64(rl.Limit())
	rlEnabled := int64(0)
	if rl.Enabled() {
		rlEnabled = 1
	}

	scanCounters := secscan.Counters()
	clamBlocked := scanCounters.ClamBlocked
	yaraBlocked := scanCounters.YARABlocked
	feedBlocked := scanCounters.ThreatFeedBlocked
	dpiBlocked := atomic.LoadInt64(&statDPIBlocked)
	bytesSent := atomic.LoadInt64(&statBytesSent)
	bytesRecv := atomic.LoadInt64(&statBytesRecv)
	feedEntries, _, _ := globalThreatFeed.Stats()
	cacheHits, cacheMisses, cacheSize := globalSecScanner.CacheStats()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	// Per-rule metrics (appended after the main block).
	var ruleMetBuf strings.Builder

	fmt.Fprintf(w, `# HELP culvert_requests_total Total proxy requests
# TYPE culvert_requests_total counter
culvert_requests_total %d

# HELP culvert_requests_allowed Total allowed requests
# TYPE culvert_requests_allowed counter
culvert_requests_allowed %d

# HELP culvert_requests_blocked Total blocked requests (domain + IP)
# TYPE culvert_requests_blocked counter
culvert_requests_blocked %d

# HELP culvert_requests_auth_fail Total auth failures
# TYPE culvert_requests_auth_fail counter
culvert_requests_auth_fail %d

# HELP culvert_blocklist_size Current number of blocked domains
# TYPE culvert_blocklist_size gauge
culvert_blocklist_size %d

# HELP culvert_uptime_seconds Proxy uptime in seconds
# TYPE culvert_uptime_seconds gauge
culvert_uptime_seconds %.0f

# HELP culvert_rate_limit_rpm Configured rate limit (requests per minute, 0=disabled)
# TYPE culvert_rate_limit_rpm gauge
culvert_rate_limit_rpm %d

# HELP culvert_rate_limit_enabled Whether rate limiting is active
# TYPE culvert_rate_limit_enabled gauge
culvert_rate_limit_enabled %d

# HELP culvert_file_blocked_total Total requests blocked by file-extension profile
# TYPE culvert_file_blocked_total counter
culvert_file_blocked_total %d

# HELP culvert_file_block_profile_size Number of blocked file extensions
# TYPE culvert_file_block_profile_size gauge
culvert_file_block_profile_size %d

# HELP culvert_fileprofile_unresolved_block_total File transactions blocked fail-closed because a rule's authoritative file-profile ID no longer resolves
# TYPE culvert_fileprofile_unresolved_block_total counter
culvert_fileprofile_unresolved_block_total %d

# HELP culvert_dpi_blocked_total Total requests blocked by DPI content signatures
# TYPE culvert_dpi_blocked_total counter
culvert_dpi_blocked_total %d

# HELP culvert_clamav_blocked_total Total requests blocked by ClamAV antivirus
# TYPE culvert_clamav_blocked_total counter
culvert_clamav_blocked_total %d

# HELP culvert_yara_blocked_total Total requests blocked by YARA rules
# TYPE culvert_yara_blocked_total counter
culvert_yara_blocked_total %d

# HELP culvert_clam_scan_errors_total Total ClamAV scan errors mid-request (content forwarded unscanned, fail-open)
# TYPE culvert_clam_scan_errors_total counter
culvert_clam_scan_errors_total %d

# HELP culvert_clamav_scan_errors_total Total ClamAV scan errors mid-request (content forwarded unscanned, fail-open). Canonical name for the culvert_clamav_* family; identical value to culvert_clam_scan_errors_total, kept for wire compatibility.
# TYPE culvert_clamav_scan_errors_total counter
culvert_clamav_scan_errors_total %d

# HELP culvert_scan_timeout_total Total body scans that exceeded the scan budget and were refused (fail-closed)
# TYPE culvert_scan_timeout_total counter
culvert_scan_timeout_total %d

# HELP culvert_clam_saturated_total Total body scans that could not obtain a ClamAV slot within the scan budget (daemon healthy, node at capacity)
# TYPE culvert_clam_saturated_total counter
culvert_clam_saturated_total %d

# HELP culvert_scan_late_discarded_total Total clean verdicts computed after the scan budget expired and discarded (the fail-closed refusal stands)
# TYPE culvert_scan_late_discarded_total counter
culvert_scan_late_discarded_total %d

# HELP culvert_scan_inflight Body scans currently running, including scans whose caller already gave up
# TYPE culvert_scan_inflight gauge
culvert_scan_inflight %d

# HELP culvert_scan_decompress_bombs_total Total responses refused because their declared encoding expanded past the scan-path ratio allowance (fail-closed)
# TYPE culvert_scan_decompress_bombs_total counter
culvert_scan_decompress_bombs_total %d

# HELP culvert_scan_sigdb_invalidations_total Total scan-verdict-cache flushes forced by an observed ClamAV engine/signature-database change
# TYPE culvert_scan_sigdb_invalidations_total counter
culvert_scan_sigdb_invalidations_total %d

# HELP culvert_clamav_status_probes_total Total ClamAV status pings actually dialed (one in flight at a time; bounded by the status TTL while the daemon answers)
# TYPE culvert_clamav_status_probes_total counter
culvert_clamav_status_probes_total %d

# HELP culvert_clamav_status_probe_coalesced_total Total ClamAV status reads served without dialing because a probe was already in flight (the amplification the unauthenticated /health and /ready probes no longer send to the daemon)
# TYPE culvert_clamav_status_probe_coalesced_total counter
culvert_clamav_status_probe_coalesced_total %d

# HELP culvert_clamav_status_stale_total Total ClamAV status reads answered from the previous observation because the probe outran the caller's bound (rising means the daemon answers slower than the status wait)
# TYPE culvert_clamav_status_stale_total counter
culvert_clamav_status_stale_total %d

# HELP culvert_remote_scan_fail_total Total remote scan-sidecar faults that forwarded content UNSCANNED (fail-open)
# TYPE culvert_remote_scan_fail_total counter
culvert_remote_scan_fail_total %d

# HELP culvert_remote_scan_saturated_total Total remote scans the sidecar refused for capacity (fail-closed, also counted as scan timeouts)
# TYPE culvert_remote_scan_saturated_total counter
culvert_remote_scan_saturated_total %d

# HELP culvert_remote_scan_inflight Remote scan round trips currently in flight
# TYPE culvert_remote_scan_inflight gauge
culvert_remote_scan_inflight %d

# HELP culvert_threat_feed_blocked_total Total requests blocked by threat intelligence feeds
# TYPE culvert_threat_feed_blocked_total counter
culvert_threat_feed_blocked_total %d

# HELP culvert_threat_feed_entries Total URLs in threat feed database
# TYPE culvert_threat_feed_entries gauge
culvert_threat_feed_entries %d

# HELP culvert_threat_feed_allowlist_masked_total Domain-level threat hits suppressed by the domain allowlist
# TYPE culvert_threat_feed_allowlist_masked_total counter
culvert_threat_feed_allowlist_masked_total %d

# HELP culvert_scan_cache_hits_total Total SHA256 scan-cache hits (decision reused without rescanning)
# TYPE culvert_scan_cache_hits_total counter
culvert_scan_cache_hits_total %d

# HELP culvert_scan_cache_misses_total Total SHA256 scan-cache misses (required a fresh scan)
# TYPE culvert_scan_cache_misses_total counter
culvert_scan_cache_misses_total %d

# HELP culvert_scan_cache_size Current number of entries in the SHA256 scan result cache
# TYPE culvert_scan_cache_size gauge
culvert_scan_cache_size %d

# HELP culvert_bytes_sent_total Total bytes sent upstream (request bodies)
# TYPE culvert_bytes_sent_total counter
culvert_bytes_sent_total %d

# HELP culvert_bytes_recv_total Total bytes received from upstream (response bodies)
# TYPE culvert_bytes_recv_total counter
culvert_bytes_recv_total %d

# HELP culvert_auth_exempt_decisions_total Total Stage-1 authentication-policy Exempt decisions
# TYPE culvert_auth_exempt_decisions_total counter
culvert_auth_exempt_decisions_total %d

# HELP culvert_auth_credential_required_total Total Stage-1 authentication-policy CredentialRequired decisions
# TYPE culvert_auth_credential_required_total counter
culvert_auth_credential_required_total %d

# HELP culvert_auth_sso_required_total Total Stage-1 authentication-policy SSORequired decisions
# TYPE culvert_auth_sso_required_total counter
culvert_auth_sso_required_total %d
`,
		total, allowed, blocked, authFail,
		int64(bl.Count()),
		time.Since(startTime).Seconds(),
		rlLimit, rlEnabled,
		fileBlocked, int64(fileBlocker.Count()),
		atomic.LoadInt64(&statFileProfileUnresolvedBlocked),
		dpiBlocked,
		clamBlocked,
		yaraBlocked,
		scanCounters.ClamScanError,
		scanCounters.ClamScanError, // culvert_clamav_scan_errors_total dual-emit (T-31)
		scanCounters.ScanTimeout,
		scanCounters.ClamSaturated,
		scanCounters.ScanLateDiscarded,
		scanCounters.ScanInflight,
		scanCounters.DecompressBombs,
		// CHAOS-107: a RECOVERY series, not a failure series. It rises when the
		// node adopts new definitions and stops trusting verdicts the old ones
		// produced. Flat at zero while culvert's reported signature counter
		// advances is the alert condition — that is the shape the stale-clean
		// window had before it was closed.
		scanCounters.SigDBInvalidations,
		// Remote (sidecar) scanning. Emitted unconditionally, like every other
		// scan counter: a sidecar deployment used to export NO scanning signal
		// at all — every culvert_scan_* series is structurally zero there and
		// the sidecar's own fail-open counter reached only the admin JSON API,
		// so the paging rules in the scan-capacity runbook were silently dead
		// on exactly the deployment that runbook recommends.
		scanCounters.ClamStatusProbes,
		scanCounters.ClamStatusCoalesced,
		scanCounters.ClamStatusStale,
		scanCounters.RemoteScanFail,
		scanCounters.RemoteScanSaturated,
		scanCounters.RemoteScanInflight,
		feedBlocked,
		feedEntries,
		globalThreatFeed.AllowlistMaskedTotal(),
		cacheHits,
		cacheMisses,
		int64(cacheSize),
		bytesSent,
		bytesRecv,
		atomic.LoadInt64(&statAuthExempt),
		atomic.LoadInt64(&statAuthCredentialRequired),
		atomic.LoadInt64(&statAuthSSORequired),
	)

	// Config-snapshot cluster-sync cap utilization is emitted for ALL capped
	// slices by writeConfigSnapshotSizeMetrics (cluster_metrics.go), sourced from
	// the sizes cached at publish — no per-scrape snapshot rebuild.

	// PR3d — inspected native-HTTP/2 tunnel drain observability. activeConns above
	// conflates H1-inspect, H2-inspect, and raw-bypass tunnels; these disambiguate
	// the H2-inspect subset so an operator can confirm a node GOAWAY'd cleanly on
	// shutdown. goaway = tunnels active when the drain STARTED (one-shot snapshot;
	// late registrants caught by the re-fire are not counted), forced = backstop
	// closes at the deadline. `goaway - forced` APPROXIMATES graceful drains but is
	// not an exact identity (a late-registered, force-closed tunnel is in forced but
	// not goaway), so treat it as an operator heuristic.
	_, _ = fmt.Fprintf(w, `# HELP culvert_h2_inspect_active Currently active inspected native-HTTP/2 tunnels
# TYPE culvert_h2_inspect_active gauge
culvert_h2_inspect_active %d

# HELP culvert_h2_inspect_drain_goaway_total Inspected H2 tunnels signaled with GOAWAY at shutdown-drain start
# TYPE culvert_h2_inspect_drain_goaway_total counter
culvert_h2_inspect_drain_goaway_total %d

# HELP culvert_h2_inspect_drain_forced_total Inspected H2 tunnels force-closed by the drain-deadline backstop
# TYPE culvert_h2_inspect_drain_forced_total counter
culvert_h2_inspect_drain_forced_total %d
`,
		atomic.LoadInt64(&statH2InspectActive),
		atomic.LoadInt64(&statH2InspectGoaway),
		atomic.LoadInt64(&statH2InspectForced),
	)

	// CHAOS-57 — per-class hijacked-tunnel visibility. Until this landed, four of the
	// seven tunnel classes (both non-TLS inspect fallbacks, WebSocket, SOCKS5) touched
	// NO counter at all: they were absent from activeConns, from the dashboard's
	// activeConns field and from /metrics entirely, so an operator sizing FD or
	// connection budgets was reading a number that excluded SOCKS5 and WebSocket. The
	// class label matters on shutdown: when the drain times out, WHICH kind of session
	// is holding the node decides the remedy. forced_total counts tunnels ended by the
	// drain-deadline backstop — a persistently non-zero rate across a fleet upgrade
	// says the 15 s window is too short for this deployment's session mix, not that
	// anything failed.
	for i := tunnelClass(0); i < tunnelClassCount; i++ {
		if i == 0 {
			_, _ = fmt.Fprint(w, `# HELP culvert_tunnels_active Currently active hijacked tunnels by class
# TYPE culvert_tunnels_active gauge
`)
		}
		_, _ = fmt.Fprintf(w, "culvert_tunnels_active{class=%q} %d\n", tunnelClassNames[i], atomic.LoadInt64(&tunnelClassActive[i]))
	}
	_, _ = fmt.Fprintf(w, `
# HELP culvert_tunnel_drain_forced_total Hijacked tunnels force-closed by the shutdown drain-deadline backstop
# TYPE culvert_tunnel_drain_forced_total counter
culvert_tunnel_drain_forced_total %d

# HELP culvert_tunnel_fence_refused_total Sessions refused because the node was already draining
# TYPE culvert_tunnel_fence_refused_total counter
culvert_tunnel_fence_refused_total %d

`, atomic.LoadInt64(&statTunnelForced), atomic.LoadInt64(&statTunnelFenceRefused))

	// CHAOS-11: parent-proxy chain fail-open visibility. fallback_active=1
	// means the pool is CURRENTLY bypassed (all parents unhealthy or
	// circuit-open) and egress is direct; the counter tracks how many
	// requests egressed direct while the chain was configured.
	upFallbackActive, upFallbackTotal := upstreamPool.DirectFallback()
	upActiveVal := 0
	if upFallbackActive {
		upActiveVal = 1
	}
	_, _ = fmt.Fprintf(w, `# HELP culvert_upstream_direct_fallback_active 1 when the parent-proxy pool is currently failing open to direct egress (all parents down)
# TYPE culvert_upstream_direct_fallback_active gauge
culvert_upstream_direct_fallback_active %d

# HELP culvert_upstream_direct_fallback_total Requests that egressed DIRECT because no parent proxy was available (fail-open bypass of the chain)
# TYPE culvert_upstream_direct_fallback_total counter
culvert_upstream_direct_fallback_total %d

# HELP culvert_upstream_circuit_half_open_total Retry windows opened on tripped parent proxies: open->half-open transitions since startup (CHAOS-133). Each one admitted requests to a parent whose circuit had tripped, so their outcome could close or re-open it. A parent reporting circuit="half-open" on /api/upstream while this counter stays FLAT is not probing but PARKED: nothing charged an outcome to its breaker (the periodic health probe never touches it, and a client abort is deliberately not charged), so it is admitting every request with no window boundary left to cross
# TYPE culvert_upstream_circuit_half_open_total counter
culvert_upstream_circuit_half_open_total %d
`,
		upActiveVal,
		upFallbackTotal,
		upstream.HalfOpenEntriesTotal(),
	)

	connLimitWritePrometheus(w)

	// CHAOS-50: Layer-2 community category store boot health. `available` is 0
	// both when the store is unconfigured and when it failed to open — the
	// operator distinguishes them from the `category_feed_db` diagnostics row
	// (and from the absence of `-cat-feed-db`), while an alerting rule that only
	// cares "is Layer 2 serving?" needs a single series. `quarantined_copies`
	// counts `.corrupt.*` directories still on the volume, so an incident stays
	// visible across restarts even after the store self-healed.
	cfdb := catFeedDBState()
	cfdbAvailable, cfdbRecovered := 0, 0
	// CHAOS-74: this gauge's contract is "open and SERVING LOOKUPS", and it was
	// sourced purely from the boot record — so a store that lost its mapped
	// tables at 03:00 kept reporting 1 while every lookup returned
	// "uncategorised". A latched runtime degradation is reported as 0, which is
	// what the HELP text already promised.
	if cfdb.Available && !cfdb.RuntimeDegraded {
		cfdbAvailable = 1
	}
	if cfdb.Recovered {
		cfdbRecovered = 1
	}
	_, _ = fmt.Fprintf(w, `# HELP culvert_catfeeddb_available 1 when the Layer-2 community category store is open and serving lookups
# TYPE culvert_catfeeddb_available gauge
culvert_catfeeddb_available %d

# HELP culvert_catfeeddb_recovered 1 when a damaged community category store was quarantined and re-created at this startup
# TYPE culvert_catfeeddb_recovered gauge
culvert_catfeeddb_recovered %d

# HELP culvert_catfeeddb_quarantined_copies Quarantined (.corrupt.*) copies of the community category store still on the data volume
# TYPE culvert_catfeeddb_quarantined_copies gauge
culvert_catfeeddb_quarantined_copies %d

# HELP culvert_catfeeddb_lookup_errors_total Community category lookups that failed with a store error instead of a clean miss since startup
# TYPE culvert_catfeeddb_lookup_errors_total counter
culvert_catfeeddb_lookup_errors_total %d

# HELP culvert_catfeeddb_memory_faults_total Contained memory faults reading the community category store's mapped tables; non-zero means the data volume damaged the store while it was open and Layer-2 categorisation is off until this node restarts
# TYPE culvert_catfeeddb_memory_faults_total counter
culvert_catfeeddb_memory_faults_total %d
`,
		cfdbAvailable,
		cfdbRecovered,
		cfdb.ResidualCopies,
		cfdb.RuntimeFaults,
		cfdb.RuntimeMemoryFaults,
	)

	// CHAOS-68: the session revocation plane. Emitted UNCONDITIONALLY, which is
	// the deliberate exception to the "omit when the feature is off" rule the
	// socks5/cluster_ca/geo series follow.
	//
	// Those series are omitted because a flat 0 from a node that never enabled
	// the feature is indistinguishable from a broken one. Here the reasoning
	// inverts: `durable 0` on a node that never configured a revocations file
	// and `durable 0` on a node whose volume is full mean the SAME thing to the
	// operator — a revocation applied on this node does not survive a restart —
	// and it is exactly the condition worth alerting on. Omitting the series on
	// the unconfigured node would hide the DEFAULT posture, which is the one
	// most deployments are in. The `session_revocation` contract row carries
	// which of the two causes applies.
	//
	// Paging rule, and BOTH halves are load-bearing because this gauge is
	// two-valued over three causes (unconfigured, load-degraded, write-failing):
	//
	//   warn: culvert_session_revocation_durable == 0
	//   page: culvert_session_revocation_persist_degraded == 1
	//
	// The bare durable gauge must NOT page: persistence is opt-in, so every
	// default appliance reports 0 and would page forever. The counter must not
	// page on its own either — it is cumulative and never reset, so one
	// transient failure would latch until the process restarted, which is
	// exactly the bug AU-25 fixed in the contract row. An increase() window
	// over the counter is ALSO wrong: after one failed save with no later write
	// the window empties and the page clears while durability has not
	// recovered (Codex P2, PR #1437). `_persist_degraded` is the CURRENT write
	// state — set by a failed save, cleared only by one that landed — so it
	// pages exactly as long as the fault is unresolved.
	//
	// docs/operator/session-revocation.md carries the same three rules; its
	// first draft disagreed with this comment and called the bare gauge a page
	// (Codex P2 on PR #1437). Keep the two in step.
	srDurable := 0
	if revocationsAreDurable() {
		srDurable = 1
	}
	srPersistDegraded := 0
	if sessionRevocationPersistDegraded.Load() {
		srPersistDegraded = 1
	}
	_, _ = fmt.Fprintf(w, `# HELP culvert_session_revocation_durable 1 when a session revocation applied on this node survives a restart
# TYPE culvert_session_revocation_durable gauge
culvert_session_revocation_durable %d

# HELP culvert_session_revocation_tokens Session-token revocations (explicit logouts) currently in force on this node
# TYPE culvert_session_revocation_tokens gauge
culvert_session_revocation_tokens %d

# HELP culvert_session_revocation_users Account-level revocations (deleted users) currently in force on this node
# TYPE culvert_session_revocation_users gauge
culvert_session_revocation_users %d

# HELP culvert_session_revocation_persist_failures_total Failed attempts to write the revocations file (attempts, NOT affected revocations — one fault retried by the cluster sync loop increments this repeatedly for the same list; the scope is culvert_session_revocation_tokens + _users)
# TYPE culvert_session_revocation_persist_failures_total counter
culvert_session_revocation_persist_failures_total %d

# HELP culvert_session_revocation_persist_degraded 1 while the most recent revocation save failed and no save has landed since
# TYPE culvert_session_revocation_persist_degraded gauge
culvert_session_revocation_persist_degraded %d

# HELP culvert_session_revocation_persist_refused_total Cumulative revocation ENTRIES whose write was refused to protect the only copy of the revocations file: either this boot could not read it, or it was corrupt and could not be quarantined (moved aside). One refused save can add more than one (the cluster merge counts every entry it added) and the counter never decreases, so it is the magnitude of the incident and NOT the re-apply scope, which is culvert_session_revocation_tokens + _users. The session_revocation diagnostics row names which fence is up
# TYPE culvert_session_revocation_persist_refused_total counter
culvert_session_revocation_persist_refused_total %d

# HELP culvert_ha_bundle_revocations_dropped_total Revocation entries left out of an HA state bundle to keep it inside the CP-DP frame, cumulative over this process (magnitude only — for whether the standby is holding a subset RIGHT NOW, use culvert_ha_bundle_revocations_subset)
# TYPE culvert_ha_bundle_revocations_dropped_total counter
culvert_ha_bundle_revocations_dropped_total %d

# HELP culvert_ha_bundle_revocations_subset Revocation entries left out of the MOST RECENT HA state bundle this leader PREPARED for the standby; > 0 means the standby can hold at most a subset of this leader's revocations, so a promotion would admit sessions this leader rejects. 0 means the last bundle this leader PREPARED was complete; it is recorded while that bundle is marshalled, before delivery and before the standby applies it, so 0 is not evidence the standby holds a complete set
# TYPE culvert_ha_bundle_revocations_subset gauge
culvert_ha_bundle_revocations_subset %d
`,
		srDurable,
		sessionRevoked.Count(),
		sessionRevoked.UserCount(),
		sessionRevocationPersistFailures.Load(),
		srPersistDegraded,
		sessionRevocationPersistRefused.Load(),
		haBundleRevocationsDropped.Load(),
		haBundleRevocationsSubset.Load(),
	)

	// CHAOS-60: GeoIP resolution health. Emitted ONLY when a GeoIP database is
	// loaded — on the default appliance (no .mmdb configured) these series are
	// absent entirely, because a flat 0 on a node that has no GeoIP is
	// indistinguishable from a node whose geo rules have stopped enforcing, and
	// the paging rules below are all `> 0` (the socks5/cluster_ca precedent).
	//
	// policy_unresolved_total is the security-relevant one: it counts
	// country-scoped rule evaluations that fell through because the
	// destination's country was not cached. It is expected to be non-zero at a
	// low rate (one per host per cache lifetime, the warm being off-path); a
	// rate that tracks request rate means enforcement is not converging, and is
	// almost always accompanied by warm_dropped_total climbing.
	//
	// CHAOS-150: the gate is "loaded OR degraded", not "loaded". A contained
	// memory fault on the `.mmdb` mapping makes geoip.Enabled() report false —
	// correctly, the reader is dead — and gating on Enabled() alone would have
	// made every series in this block VANISH at the exact moment the plane went
	// dark. A disappearing series does not fire a `> 0` rule; it goes stale, so
	// the operator's dashboard would show the geo plane's last healthy values
	// and then nothing. The one condition that most needs reporting must not be
	// gated on the condition it reports.
	geoMemFaults, geoMapDegraded := geoMemFaultsFn()
	if geoEnabledFn() || geoMapDegraded {
		gr := geoResolveState()
		saturated := 0
		if gr.Saturated {
			saturated = 1
		}
		// The paging signal for CHAOS-150 is the GAUGE, not the counter:
		// culvert_geoip_degraded == 1 says the country plane is off right now
		// and stays off until a restart, while the counter is monotonic and
		// latched at one, so a rate() over it is silent minutes after the event.
		geoMapDegradedVal := 0
		if geoMapDegraded {
			geoMapDegradedVal = 1
		}
		_, _ = fmt.Fprintf(w, `# HELP culvert_geo_warm_total GeoIP resolutions started off the request path to warm the country caches
# TYPE culvert_geo_warm_total counter
culvert_geo_warm_total %d

# HELP culvert_geo_warm_dropped_total GeoIP warm requests refused because the bounded resolution pool was saturated
# TYPE culvert_geo_warm_dropped_total counter
culvert_geo_warm_dropped_total %d

# HELP culvert_geo_warm_failed_total GeoIP warm resolutions that yielded no usable public address
# TYPE culvert_geo_warm_failed_total counter
culvert_geo_warm_failed_total %d

# HELP culvert_geo_warm_saturated 1 while the GeoIP resolution pool is full and warm requests are being dropped
# TYPE culvert_geo_warm_saturated gauge
culvert_geo_warm_saturated %d

# HELP culvert_geo_warm_inflight GeoIP resolutions currently in flight off the request path
# TYPE culvert_geo_warm_inflight gauge
culvert_geo_warm_inflight %d

# HELP culvert_geo_policy_unresolved_total Country-scoped policy rule evaluations that did not match because the destination country was unknown
# TYPE culvert_geo_policy_unresolved_total counter
culvert_geo_policy_unresolved_total %d

# HELP culvert_geoip_memory_faults_total Contained memory faults reading the GeoIP database's mapped file; non-zero means the data volume damaged the .mmdb while it was open and country lookups are off until this node restarts
# TYPE culvert_geoip_memory_faults_total counter
culvert_geoip_memory_faults_total %d

# HELP culvert_geoip_degraded 1 when the GeoIP database's mapping faulted after a healthy open, so destination-country rules match nothing and node geo-tagging is off until this node restarts
# TYPE culvert_geoip_degraded gauge
culvert_geoip_degraded %d
`,
			gr.Started,
			gr.Dropped,
			gr.Failed,
			saturated,
			gr.InFlight,
			gr.Unresolved,
			geoMemFaults,
			geoMapDegradedVal,
		)
	}
	writeLogStoreMetrics(w)

	// CHAOS-54: SOCKS5 accept-loop health. Emitted ONLY when a SOCKS5 listener
	// is configured — on the ordinary appliance (-socks5-port 0) these series
	// are absent entirely, because `listener_up 0` on a node that never had
	// SOCKS5 is indistinguishable from a dead listener and the documented
	// paging rule is `== 0` (the cluster_ca gauge precedent).
	//
	// `up` is 0 only when the accept loop STOPPED (an unrecoverable socket
	// error or a contained panic) — terminal, restart required. A listener
	// that is retrying stays up=1 with `accept_degraded 1`, because it recovers
	// on its own the moment descriptors free up.
	//
	// CHAOS-66 extends `up` symmetrically to the BIND: it is 0 when the accept
	// loop stopped OR when the listener has been unable to bind for longer than
	// socks5BindUnavailableAfter. A listener that is merely RETRYING its bind
	// stays up=1 with `unavailable 0`, exactly as a listener retrying its
	// accepts stays up=1 with `accept_degraded 1` — an ordinary redeploy in
	// which a predecessor still holds the port must not page.
	if sk := socks5ListenerState(); sk.Configured {
		up, degraded, unavailable := 1, 0, 0
		if sk.Down || sk.BindUnavailable {
			up = 0
		}
		if sk.Degraded {
			degraded = 1
		}
		if sk.BindUnavailable {
			unavailable = 1
		}
		_, _ = fmt.Fprintf(w, `# HELP culvert_socks5_listener_up 1 while the SOCKS5 listener is bound and its accept loop is running; 0 once it has stopped or has been unbindable past the threshold
# TYPE culvert_socks5_listener_up gauge
culvert_socks5_listener_up %d

# HELP culvert_socks5_accept_errors_total Accept errors on the SOCKS5 listener since startup
# TYPE culvert_socks5_accept_errors_total counter
culvert_socks5_accept_errors_total %d

# HELP culvert_socks5_accept_degraded 1 while the SOCKS5 listener has been failing to accept for longer than the degradation threshold
# TYPE culvert_socks5_accept_degraded gauge
culvert_socks5_accept_degraded %d

# HELP culvert_socks5_accept_backoff_seconds Current SOCKS5 accept retry backoff; 0 when accepts are succeeding
# TYPE culvert_socks5_accept_backoff_seconds gauge
culvert_socks5_accept_backoff_seconds %g

# HELP culvert_socks5_unavailable 1 while the SOCKS5 listener has been unable to bind its port for longer than the threshold
# TYPE culvert_socks5_unavailable gauge
culvert_socks5_unavailable %d

# HELP culvert_socks5_bind_failures_total Failed SOCKS5 listener bind attempts since startup
# TYPE culvert_socks5_bind_failures_total counter
culvert_socks5_bind_failures_total %d

# HELP culvert_socks5_binds_total Successful SOCKS5 listener binds since startup
# TYPE culvert_socks5_binds_total counter
culvert_socks5_binds_total %d

# HELP culvert_socks5_bind_backoff_seconds Current SOCKS5 rebind backoff; 0 when the listener is bound
# TYPE culvert_socks5_bind_backoff_seconds gauge
culvert_socks5_bind_backoff_seconds %g

# HELP culvert_socks5_posture_pending 1 while the SOCKS5 listener is bound but the operator's persisted admission posture has not been installed yet
# TYPE culvert_socks5_posture_pending gauge
culvert_socks5_posture_pending %d

# HELP culvert_socks5_posture_refused_total SOCKS5 connections refused since startup because the persisted admission posture was not installed yet
# TYPE culvert_socks5_posture_refused_total counter
culvert_socks5_posture_refused_total %d
`,
			up,
			sk.Total,
			degraded,
			sk.Backoff.Seconds(),
			unavailable,
			sk.BindTotal,
			sk.Binds,
			sk.BindBackoff.Seconds(),
			// CHAOS-102: the pre-posture accept window. `posture_pending 1`
			// means the socket is bound but the persisted admission posture
			// (IP filter, rate limit, per-IP connection cap) is not installed,
			// so the handler is refusing rather than relaying. A boot-window
			// gauge, expected to read 0 on every scrape of a running node; the
			// counter beside it is the durable evidence, because the window is
			// milliseconds on a healthy volume and the line that reports it
			// will have rotated long before anyone asks.
			socks5PosturePendingGauge(),
			socks5PostureRefusedTotal(),
		)
		// SWG-901 stage 3: SOCKS5 USER/PASS refusals by reason (socks5_auth.go).
		writeSOCKS5AuthMetrics(w)
	}
	// SWG-901: SOCKS5 Stage-2 policy evidence. Emitted only in shadow or enforce
	// mode (absent on a legacy node); see socks5_policy.go.
	writeSOCKS5PolicyMetrics(w)

	// CHAOS-113: the scan sidecar listener. Emitted ONLY where the sidecar is
	// configured, for the reason the SOCKS5 and cluster_ca gauges document:
	// `up 0` on a node that never ran a sidecar is indistinguishable from a
	// dead one, and the paging rule is `== 0`.
	//
	// `up` is 0 while the sidecar has been unable to serve for longer than
	// scanSvcUnavailableAfter, or has never bound at all. A sidecar that is
	// merely REBINDING inside the threshold stays up=1 — an ordinary redeploy
	// in which a predecessor still holds the port must not page — which is the
	// same asymmetry culvert_socks5_listener_up carries.
	//
	// This gauge is the one in this file whose zero means a SECURITY control is
	// off rather than a surface being unavailable: every caller pointed at a
	// sidecar that is not serving forwards bodies UNSCANNED (internal/secscan
	// remoteScanFail, fail-open, WK-2b). Alert on it accordingly.
	if sv := scanSvcListenerState(); sv.Configured {
		up, down := 1, 0
		// ONE threshold, Unavailable(), for both the never-bound and the
		// lost-socket case. An extra `!EverBound && BindFailures > 0` arm here
		// made a sidecar whose port is briefly held at boot export up=0 on its
		// FIRST failed bind, i.e. page on every ordinary redeploy — the exact
		// asymmetry culvert_socks5_listener_up exists to avoid.
		// CHAOS-114: a FLAP counts as down on these two gauges. A sidecar that
		// binds and dies every few seconds is bound at the instant of about
		// half the scrapes, so `Unavailable()` alone left the documented
		// `up == 0` paging rule unable to see the fault at all — measured at
		// up=1 in 20/20 mid-serve samples across ~10 minutes of flapping. The
		// flap predicate needs three sub-stable serve generations over 30 s, so
		// neither an ordinary redeploy (no serve exits) nor the one-off lost
		// socket CHAOS-113 heals (one exit, then a lasting serve) can trip it.
		flapping := 0
		if sv.Flapping() {
			flapping = 1
		}
		if sv.Unavailable() || sv.Flapping() {
			up, down = 0, 1
		}
		_, _ = fmt.Fprintf(w, `# HELP culvert_scan_svc_listener_up 1 while the scan sidecar listener is bound and serving stably; 0 once it has never bound, has been unable to serve past the threshold, or is flapping
# TYPE culvert_scan_svc_listener_up gauge
culvert_scan_svc_listener_up %d

# HELP culvert_scan_svc_listener_down 1 while the scan sidecar has been unable to serve for longer than the threshold or is flapping — callers fail OPEN and forward bodies unscanned
# TYPE culvert_scan_svc_listener_down gauge
culvert_scan_svc_listener_down %d

# HELP culvert_scan_svc_listener_flapping 1 while the scan sidecar keeps binding and then dying before any serve generation proves stable — down and flapping distinguish a socket that will not come back from one that will not stay
# TYPE culvert_scan_svc_listener_flapping gauge
culvert_scan_svc_listener_flapping %d

# HELP culvert_scan_svc_unstable_serves Serve generations in the CURRENT run of ones that died before proving stable; 0 once a generation lasts
# TYPE culvert_scan_svc_unstable_serves gauge
culvert_scan_svc_unstable_serves %d

# HELP culvert_scan_svc_bind_failures_total Failed scan sidecar listener bind attempts since startup
# TYPE culvert_scan_svc_bind_failures_total counter
culvert_scan_svc_bind_failures_total %d

# HELP culvert_scan_svc_serve_exits_total Scan sidecar serve generations that ended on their own (not via shutdown) since startup
# TYPE culvert_scan_svc_serve_exits_total counter
culvert_scan_svc_serve_exits_total %d

# HELP culvert_scan_svc_bind_backoff_seconds Current scan sidecar rebind backoff; 0 when the listener is serving
# TYPE culvert_scan_svc_bind_backoff_seconds gauge
culvert_scan_svc_bind_backoff_seconds %g

# HELP culvert_scan_svc_inflight Scan requests currently holding an admission slot, i.e. currently permitted to buffer a body
# TYPE culvert_scan_svc_inflight gauge
culvert_scan_svc_inflight %d

# HELP culvert_scan_svc_slots Admission slots on this sidecar; slots x the scan window is the buffered-body ceiling this process will hold
# TYPE culvert_scan_svc_slots gauge
culvert_scan_svc_slots %d

# HELP culvert_scan_svc_saturated_total Scan requests refused because every admission slot was busy — saturation, not a fault; callers fail CLOSED on these
# TYPE culvert_scan_svc_saturated_total counter
culvert_scan_svc_saturated_total %d
`,
			up,
			down,
			flapping,
			sv.CurrentUnstableServes(),
			sv.BindFailures,
			sv.ServeExits,
			sv.Backoff.Seconds(),
			// CHAOS-115. `inflight` pinned at `slots` is the leading indicator
			// of the refusal regime, and the pair is what makes the refusal
			// counter readable: `saturated_total` rising while `inflight <
			// slots` would mean the gate is misbuilt, not that the sidecar is
			// busy. They ride the same `Configured` guard as the listener
			// gauges above, because a node that never ran a sidecar must not
			// export a sidecar's saturation plane at all.
			scanSvcInflight.Load(),
			scanSvcSlots.Load(),
			atomic.LoadInt64(&statScanSvcAtCapacity),
		)
	}

	// CHAOS-61: cluster rate-limit broadcast freshness. Emitted ONLY on a node
	// where cluster-wide rate limiting is armed — `remote_stale 0` on a
	// standalone proxy that never had a Control Plane is indistinguishable from
	// a healthy clustered node, and the paging rule is `== 1` (the
	// socks5_listener / cluster_ca gauge precedent).
	//
	// `remote_stale 1` means this node has stopped adding other nodes' request
	// counts to its own: local rate limits are still enforced, the cluster-wide
	// aggregate is not. It is a correctness gate, not an error — it is what
	// stops a frozen broadcast from denying a client forever — but it is a
	// degradation of the distributed limit and should be visible for as long as
	// it lasts.
	if crl := rl.ClusterFreshness(); crl.Armed {
		stale := 0
		if crl.Stale {
			stale = 1
		}
		_, _ = fmt.Fprintf(w, `# HELP culvert_cluster_ratelimit_remote_stale 1 while the Control Plane rate-limit broadcast is older than the rate-limit window, so other nodes' counts are no longer applied on this node
# TYPE culvert_cluster_ratelimit_remote_stale gauge
culvert_cluster_ratelimit_remote_stale %d

# HELP culvert_cluster_ratelimit_broadcast_age_seconds Age of the last applied Control Plane rate-limit broadcast; -1 when none has ever been applied
# TYPE culvert_cluster_ratelimit_broadcast_age_seconds gauge
culvert_cluster_ratelimit_broadcast_age_seconds %g

# HELP culvert_cluster_ratelimit_stale_episodes_total Times the cluster rate-limit broadcast went stale since startup (one long outage counts once)
# TYPE culvert_cluster_ratelimit_stale_episodes_total counter
culvert_cluster_ratelimit_stale_episodes_total %d
`,
			stale,
			clusterRateLimitBroadcastAgeMetric(crl),
			crl.Episodes,
		)
	}

	// SEC-BOOTSTRAP-HOST-1: DP-bootstrap artifact renders refused because the
	// request's derived authority was not a plain host[:port].
	//
	// A COUNTER, so it is emitted unconditionally at 0 (counters only move up,
	// so zero is unambiguous — unlike the conditional gauges above). Non-zero
	// means either a reverse proxy in front of this Control Plane is forwarding
	// a Host / X-Forwarded-Host this appliance cannot name itself by, or the
	// bootstrap surface is being probed with a crafted authority. Both need the
	// same first look, which is why they share one series.
	//
	// The token series beside it is SEPARATE on purpose: it means the token
	// store is carrying something it did not write, which sends the operator
	// somewhere else entirely. One series that could mean either is a series
	// nobody can act on.
	_, _ = fmt.Fprintf(w, `# HELP culvert_bootstrap_host_refused_total DP-bootstrap artifacts refused because the request's derived authority was not a plain host[:port]
# TYPE culvert_bootstrap_host_refused_total counter
culvert_bootstrap_host_refused_total %d

# HELP culvert_bootstrap_token_unusable_total DP-bootstrap artifacts refused because the stored enrollment token is not in the format this appliance mints
# TYPE culvert_bootstrap_token_unusable_total counter
culvert_bootstrap_token_unusable_total %d

`, bootstrapHostRefusedCount(), bootstrapTokenUnusableCount())

	// CHAOS-57: admin UI listener health. Emitted only when an admin UI was
	// configured, for the reason the socks5 block states: `up 0` on a node that
	// never had the listener is indistinguishable from a dead one and the
	// documented paging rule is `== 0`.
	//
	// `up` is 0 whenever the listener is not currently accepting — including
	// while it is retrying — because unlike SOCKS5 there is no terminal "down"
	// state here: the loop rebinds for as long as the process lives. The
	// alertable pair is `culvert_admin_ui_unavailable 1`, which is latched only
	// after the fault has persisted past the threshold and so does not fire on
	// the few seconds of rebinding that follow an ordinary redeploy.
	//
	// This series is emitted by the PROXY port's /metrics, which is what makes
	// it reachable at all while the admin plane is down.
	if au := adminUIListenerState(); au.Configured {
		up, unavailable := 0, 0
		if au.Serving {
			up = 1
		}
		if au.Unavailable {
			unavailable = 1
		}
		_, _ = fmt.Fprintf(w, `# HELP culvert_admin_ui_up 1 while the admin UI listener is accepting connections; 0 while it is not
# TYPE culvert_admin_ui_up gauge
culvert_admin_ui_up %d

# HELP culvert_admin_ui_unavailable 1 while the admin UI has been unable to bind for longer than the unavailability threshold
# TYPE culvert_admin_ui_unavailable gauge
culvert_admin_ui_unavailable %d

# HELP culvert_admin_ui_listen_failures_total Admin UI bind/serve failures since startup
# TYPE culvert_admin_ui_listen_failures_total counter
culvert_admin_ui_listen_failures_total %d

# HELP culvert_admin_ui_binds_total Successful admin UI listener binds since startup
# TYPE culvert_admin_ui_binds_total counter
culvert_admin_ui_binds_total %d

# HELP culvert_admin_ui_listen_backoff_seconds Current admin UI rebind backoff; 0 while the listener is serving
# TYPE culvert_admin_ui_listen_backoff_seconds gauge
culvert_admin_ui_listen_backoff_seconds %g
`,
			up,
			unavailable,
			au.Total,
			au.Binds,
			au.Backoff.Seconds(),
		)
	}

	// CHAOS-71: Control Plane gRPC listener health (cp_grpc_health.go).
	writeCPGRPCMetrics(w)

	// CHAOS-64: destination-host DNS resolution health. Emitted ONLY once this
	// node has actually resolved something — resolution runs on the policy path
	// only for a DestCountry rule on a node with a GeoIP database, and a block
	// of zeros on an appliance that has no geo rules is indistinguishable from a
	// resolver that has answered nothing (the socks5/cluster_ca rule, applied
	// here). Every value is a plain total or a 0/1 gauge: /metrics is
	// unauthenticated on the proxy port, so no hostname, resolver address or
	// error text may appear, and nothing here is a label.
	//
	// The paging signal is `culvert_dns_resolve_degraded == 1`, not a failure
	// RATE: a gateway sees a steady background of NXDOMAIN from typos and
	// beaconing malware, and those are excluded from the degradation run
	// precisely so they cannot fabricate a page.
	if dns := dnsResolveState(); dns.Total > 0 {
		dnsDegraded := 0
		if dns.Degraded {
			dnsDegraded = 1
		}
		_, _ = fmt.Fprintf(w, `# HELP culvert_dns_resolve_total Destination-host DNS resolutions attempted on the policy path since startup
# TYPE culvert_dns_resolve_total counter
culvert_dns_resolve_total %d

# HELP culvert_dns_resolve_failures_total Destination-host DNS resolutions that returned no answer from the resolver
# TYPE culvert_dns_resolve_failures_total counter
culvert_dns_resolve_failures_total %d

# HELP culvert_dns_resolve_timeouts_total Destination-host DNS resolutions abandoned at the resolution deadline
# TYPE culvert_dns_resolve_timeouts_total counter
culvert_dns_resolve_timeouts_total %d

# HELP culvert_dns_resolve_shed_total Destination-host DNS resolutions refused because the bounded resolver pool was saturated
# TYPE culvert_dns_resolve_shed_total counter
culvert_dns_resolve_shed_total %d

# HELP culvert_dns_resolve_stale_served_total Expired-but-servable cached addresses returned while a refresh ran behind them
# TYPE culvert_dns_resolve_stale_served_total counter
culvert_dns_resolve_stale_served_total %d

# HELP culvert_dns_resolve_degraded 1 while destination-host DNS resolution has been failing for longer than the degradation threshold; geo-scoped policy rules are not matching
# TYPE culvert_dns_resolve_degraded gauge
culvert_dns_resolve_degraded %d
`,
			dns.Total,
			dns.Failures,
			dns.Timeouts,
			dns.Shed,
			dns.StaleServed,
			dnsDegraded,
		)
	}

	// CHAOS-87: interactive IdP metadata/discovery document health. Extracted
	// because handleMetrics is already over the cognitive-complexity threshold
	// on main (43, max 30) and the diff-scoped gate cannot see a function grow:
	// gocognit and cyclop attribute to the DECLARATION line, which is not new,
	// so adding a block here is invisible to CI and permanent. Measured, not
	// assumed — this block cost 6 and the extraction gives it back.
	writeIdPMetadataMetrics(w)

	// POL-008: stored rules whose category / category-group reference no
	// current authority resolves (policy_category_health.go).
	writePolicyUnresolvedRefMetrics(w)

	// RISK-027: MCP Agent Security Gateway capability health. Emitted ONLY on a
	// node that requested MCP — `culvert_mcp_gateway_up 0` on a node that never had
	// MCP is indistinguishable from a dead listener, and the paging rule is `== 0`
	// (the socks5 rule, applied here). Every value is a plain total or a 0/1 gauge:
	// /metrics is unauthenticated on the proxy port, so no tenant, server id, path,
	// principal, policy content or bind address may appear, and nothing here is a
	// label.
	if m := mcpHealthState(); m.Configured {
		_, _ = fmt.Fprintf(w, `# HELP culvert_mcp_gateway_up 1 while the MCP gateway listener is accepting requests; 0 while it is not
# TYPE culvert_mcp_gateway_up gauge
culvert_mcp_gateway_up %d

# HELP culvert_mcp_gateway_faulted 1 while MCP enablement was requested but the capability is not serving (invalid, degraded or stopped)
# TYPE culvert_mcp_gateway_faulted gauge
culvert_mcp_gateway_faulted %d

# HELP culvert_mcp_requests_total MCP gateway requests received since startup
# TYPE culvert_mcp_requests_total counter
culvert_mcp_requests_total %d

# HELP culvert_mcp_requests_rejected_total MCP gateway requests rejected since startup
# TYPE culvert_mcp_requests_rejected_total counter
culvert_mcp_requests_rejected_total %d

# HELP culvert_mcp_auth_failures_total MCP gateway authentication failures since startup
# TYPE culvert_mcp_auth_failures_total counter
culvert_mcp_auth_failures_total %d

# HELP culvert_mcp_ambiguous_header_total MCP gateway requests refused for a duplicated singleton security header since startup (header-confusion / request-smuggling defense). Counts every guarded header; the credential-bearing subset is also counted by culvert_mcp_auth_failures_total
# TYPE culvert_mcp_ambiguous_header_total counter
culvert_mcp_ambiguous_header_total %d

# HELP culvert_mcp_host_origin_failures_total MCP gateway Host/Origin rejections since startup (DNS-rebinding / cross-origin defense)
# TYPE culvert_mcp_host_origin_failures_total counter
culvert_mcp_host_origin_failures_total %d

# HELP culvert_mcp_admission_rejected_total MCP gateway requests shed by admission since startup
# TYPE culvert_mcp_admission_rejected_total counter
culvert_mcp_admission_rejected_total %d

# HELP culvert_mcp_request_timeouts_total MCP gateway requests that exhausted their deadline since startup
# TYPE culvert_mcp_request_timeouts_total counter
culvert_mcp_request_timeouts_total %d

# HELP culvert_mcp_observe_drops_total MCP gateway observation records dropped by the bounded sink since startup
# TYPE culvert_mcp_observe_drops_total counter
culvert_mcp_observe_drops_total %d

# HELP culvert_mcp_active_sessions MCP gateway live protocol sessions
# TYPE culvert_mcp_active_sessions gauge
culvert_mcp_active_sessions %d

# HELP culvert_mcp_requests_in_flight MCP gateway requests currently being served
# TYPE culvert_mcp_requests_in_flight gauge
culvert_mcp_requests_in_flight %d

# HELP culvert_mcp_requests_queued MCP gateway requests admitted and waiting for a worker
# TYPE culvert_mcp_requests_queued gauge
culvert_mcp_requests_queued %d

# HELP culvert_mcp_policy_ready 1 while a node-local MCP policy snapshot is loaded and evaluable
# TYPE culvert_mcp_policy_ready gauge
culvert_mcp_policy_ready %d

# HELP culvert_mcp_inventory_ready 1 while an MCP server/tool inventory is published
# TYPE culvert_mcp_inventory_ready gauge
culvert_mcp_inventory_ready %d

# HELP culvert_mcp_telemetry_composed 1 while the MCP durable-event telemetry runtime is composed. Distinct from the labelled culvert_mcp_telemetry_ready{capability=...} series, which reports per-capability export readiness
# TYPE culvert_mcp_telemetry_composed gauge
culvert_mcp_telemetry_composed %d

# HELP culvert_mcp_distribution_composed 1 while a signed CP/DP MCP distribution applier is composed
# TYPE culvert_mcp_distribution_composed gauge
culvert_mcp_distribution_composed %d
`,
			boolGauge(m.ListenerReady),
			boolGauge(m.Faulted()),
			m.RequestsTotal,
			m.RequestsRejected,
			m.AuthFailures,
			m.AmbiguousHeaders,
			m.HostOriginFailures,
			m.AdmissionRejected,
			m.Timeouts,
			m.ObserveDrops,
			m.ActiveSessions,
			m.InFlight,
			m.Queued,
			boolGauge(m.PolicyState == "loaded"),
			boolGauge(m.InventoryReady),
			boolGauge(m.TelemetryReady),
			boolGauge(m.DistributionComposed),
		)
	}

	// CHAOS-45: durable-write (persistence) health. The boot-time writability
	// probe cannot see a volume that goes read-only or full LATER, and most
	// store Save() paths discard the write error — these series are the only
	// runtime signal that persisted state is being lost.
	// culvert_storage_write_degraded is 1 while a failure occurred inside
	// storageDegradedWindow; the age gauge is omitted entirely when no failure
	// has ever been observed (a "0" would read as "just failed").
	swSnap := storageWriteFailures()
	swDegraded := 0
	if storageDegraded() {
		swDegraded = 1
	}
	_, _ = fmt.Fprintf(w, `# HELP culvert_storage_write_failures_total Durable writes (fileutil.AtomicWrite) that failed since boot — persisted config/state was lost
# TYPE culvert_storage_write_failures_total counter
culvert_storage_write_failures_total %d

# HELP culvert_storage_write_degraded 1 when a durable write failed recently enough that persistence should be treated as broken
# TYPE culvert_storage_write_degraded gauge
culvert_storage_write_degraded %d
`,
		swSnap.Total,
		swDegraded,
	)
	if swSnap.Total > 0 {
		_, _ = fmt.Fprintf(w, `# HELP culvert_storage_write_last_failure_age_seconds Seconds since the most recent durable-write failure (absent when none has occurred)
# TYPE culvert_storage_write_last_failure_age_seconds gauge
culvert_storage_write_last_failure_age_seconds %d
`,
			int64(time.Since(swSnap.Last).Seconds()),
		)
	}

	// CHAOS-47: identity-backend reachability. culvert_requests_auth_fail
	// conflates "wrong password" with "the directory is down", which is exactly
	// the ambiguity that made an IdP outage look like a brute-force spike.
	// These series separate the infrastructure half: _unavailable_total counts
	// detected unreachable outcomes (one per probe, not per denied request),
	// _unavailable is 1 while a backend is in its cooldown, and
	// _gated_denials_total is the blast radius — requests denied without
	// contacting the backend while it was gated.
	//
	// Terminology note: this is the SAME condition the "identity_backend_unreachable"
	// alert (internal/alerts/store.go) and the "identity_backend" operator-contract
	// row (diagnostics.go checkIdentityBackend) name. The metric prefix is still
	// "auth_backend": dashboards and alert rules key off these exact series names,
	// so it is not renamed in place. A rename is tracked as terminology finding
	// T-61 and would need a dual-emission window, as the T-31 ClamAV rename did
	// (culvert_clam_scan_errors_total, pinned by clamav_metrics_dualemit_test.go).
	// Until then, read this comment as the cross-reference from the alert or the
	// contract row to the PromQL series.
	abSnap := authBackendHealthStatus()
	abDegraded := 0
	if abSnap.Degraded {
		abDegraded = 1
	}
	_, _ = fmt.Fprintf(w, `# HELP culvert_auth_backend_unavailable_total Times an external identity backend (LDAP/OIDC) could not be reached — authentication failed closed
# TYPE culvert_auth_backend_unavailable_total counter
culvert_auth_backend_unavailable_total %d

# HELP culvert_auth_backend_unavailable 1 while an external identity backend is unreachable (cleared only by an observed successful reach)
# TYPE culvert_auth_backend_unavailable gauge
culvert_auth_backend_unavailable %d

# HELP culvert_auth_backend_gated_denials_total Authentication attempts denied during an identity-backend outage without contacting the backend
# TYPE culvert_auth_backend_gated_denials_total counter
culvert_auth_backend_gated_denials_total %d
`,
		abSnap.Unavailable,
		abDegraded,
		abSnap.GatedDenials,
	)

	// CHAOS-57: the credential-verification cost governor. bcrypt is ~80 ms of
	// exclusive CPU per comparison and it runs on the per-request proxy-auth
	// path, so these series are how an operator sees a credential flood — and,
	// more importantly, how they tell "users are being denied because the
	// governor is saturated" from "users are typing the wrong password", which
	// look identical on culvert_auth_* alone.
	//
	// _refused_total is labelled by a CLOSED three-value reason set, never by
	// anything caller-derived. _saturated is a gauge and _inflight tracks the
	// ceiling it saturates against, so a dashboard can show utilisation rather
	// than just the overflow. _waited_total is the LEADING indicator: it climbs
	// while the queue is still absorbing, i.e. before anybody is refused.
	acSnap := authCostHealthStatus()
	acSaturated := 0
	if acSnap.Saturated {
		acSaturated = 1
	}
	_, _ = fmt.Fprintf(w, `# HELP culvert_auth_verify_total Local-account credential verifications that ran a bcrypt comparison
# TYPE culvert_auth_verify_total counter
culvert_auth_verify_total %d

# HELP culvert_auth_verify_refused_total Credential verifications refused by the cost governor — denied fail-closed WITHOUT checking the credential
# TYPE culvert_auth_verify_refused_total counter
culvert_auth_verify_refused_total{reason="per_client"} %d
culvert_auth_verify_refused_total{reason="queue_full"} %d
culvert_auth_verify_refused_total{reason="timeout"} %d

# HELP culvert_auth_verify_waited_total Credential verifications that had to queue for a slot (leading indicator: the ceiling is being approached but still absorbing)
# TYPE culvert_auth_verify_waited_total counter
culvert_auth_verify_waited_total %d

# HELP culvert_auth_verify_inflight Credential verifications running right now
# TYPE culvert_auth_verify_inflight gauge
culvert_auth_verify_inflight %d

# HELP culvert_auth_verify_max_concurrent Ceiling on concurrent credential verifications (half of GOMAXPROCS)
# TYPE culvert_auth_verify_max_concurrent gauge
culvert_auth_verify_max_concurrent %d

# HELP culvert_auth_verify_queued Callers currently waiting for a verification slot
# TYPE culvert_auth_verify_queued gauge
culvert_auth_verify_queued %d

# HELP culvert_auth_verify_saturated 1 while every credential-verification slot is occupied
# TYPE culvert_auth_verify_saturated gauge
culvert_auth_verify_saturated %d

# HELP culvert_auth_cache_evictions_total Cached verification results displaced to stay under the cache cap — each one costs somebody a full bcrypt on their next request
# TYPE culvert_auth_cache_evictions_total counter
culvert_auth_cache_evictions_total %d

# HELP culvert_identity_cache_evictions_total Cached identity-backend verdicts (LDAP bind / OIDC introspection) displaced to stay under the cache cap — each one costs somebody a full backend round trip on their next request, or a denial while the backend is in its unreachable cooldown
# TYPE culvert_identity_cache_evictions_total counter
culvert_identity_cache_evictions_total %d
`,
		acSnap.Admitted,
		acSnap.RefusedPerClient,
		acSnap.RefusedQueueFull,
		acSnap.RefusedTimeout,
		acSnap.Waited,
		acSnap.InFlight,
		acSnap.MaxConcurrent,
		acSnap.Queued,
		acSaturated,
		cfg.AuthCacheEvictions(),
		identityCacheEvictionsTotal(),
	)

	// Decryption-profile success delta: which protocol inspected tunnels negotiated
	// on the upstream leg (h2 = Inspect-as-HTTP/2 working; http/1.1 = strip/downgrade).
	_, _ = fmt.Fprintf(w, `# HELP culvert_inspect_upstream_alpn_total Inspected-tunnel upstream (origin) leg negotiated protocol
# TYPE culvert_inspect_upstream_alpn_total counter
culvert_inspect_upstream_alpn_total{protocol="h2"} %d
culvert_inspect_upstream_alpn_total{protocol="http/1.1"} %d
`,
		atomic.LoadInt64(&statInspectUpstreamH2),
		atomic.LoadInt64(&statInspectUpstreamH1),
	)

	// Adaptive decryption-exclusion (fail-open) observability: sessions bypassed
	// because of a learned exclusion, and current cache occupancy (inspection-
	// coverage erosion the operator can alert on). Learn events (by reason) append
	// via autoExcludeLearns.writePrometheus below.
	aeStats := autoExclude().Stats()
	// hit_total{scope} and active{scope} are emitted as labelled series below (F6, via
	// autoExcludeHitsByScope + writeAutoExcludeActiveByScope); the process total is
	// sum()-able and also surfaced on /api/decryption/health.
	_, _ = fmt.Fprintf(w, `# HELP culvert_decrypt_autoexclude_pending Current count of in-progress (unconfirmed) exclusion observations
# TYPE culvert_decrypt_autoexclude_pending gauge
culvert_decrypt_autoexclude_pending %d
# HELP culvert_decrypt_autoexclude_rescue_total Sessions live-bypassed on the first client_cert_required signal (confirm-count-exempt, before any persistent promotion)
# TYPE culvert_decrypt_autoexclude_rescue_total counter
culvert_decrypt_autoexclude_rescue_total %d
# HELP culvert_decrypt_autoexclude_surge_total Abnormal-learning-rate alerts fired (promotion rate crossed the surge threshold within a window) — a poisoning-campaign indicator
# TYPE culvert_decrypt_autoexclude_surge_total counter
culvert_decrypt_autoexclude_surge_total %d
`,
		aeStats.Pending,
		atomic.LoadInt64(&autoExcludeRescueCounter),
		atomic.LoadInt64(&autoExcludeSurgeCounter),
	)

	// Append per-rule hit counters, latency histogram, and CDR metrics.
	ruleMet.WritePrometheus(&ruleMetBuf)
	policyPriorityTiesWritePrometheus(&ruleMetBuf) // culvert_policy_priority_ties (POL-001 tie visibility)
	decProfMintlsRejects.writePrometheus(&ruleMetBuf)
	autoExcludeLearns.writePrometheus(&ruleMetBuf)
	autoExcludeHitsByScope.writePrometheus(&ruleMetBuf) // F6: per-scope autoexclude hit counter
	writeAutoExcludeActiveByScope(&ruleMetBuf)          // F6: per-scope autoexclude active gauge
	decSessions.writePrometheus(&ruleMetBuf)            // culvert_decrypt_sessions_total (ADR-0011 coverage)
	decFailures.writePrometheus(&ruleMetBuf)            // culvert_decrypt_failures_total (ADR-0011 failure taxonomy)
	crashByComponent.writePrometheus(&ruleMetBuf)       // culvert_crash_records_* (panic recovery)
	latencyHist.WritePrometheus(&ruleMetBuf)
	urlcatWritePrometheus(&ruleMetBuf)
	threatFeedWritePrometheus(&ruleMetBuf)    // culvert_threat_feed_* freshness (WK-5 staleness plane)
	blocklistFeedWritePrometheus(&ruleMetBuf) // culvert_blocklist_feed_* freshness (CHAOS-123; emitted only when a feed is configured)
	clamavSigWritePrometheus(&ruleMetBuf)     // culvert_clamav_signature_* freshness (CHAOS-124; emitted only once a VERSION observation has landed)
	geoipDBWritePrometheus(&ruleMetBuf)       // culvert_geoip_database_* freshness (CHAOS-127; emitted only when a database is loaded)
	syslogWritePrometheus(&ruleMetBuf)        // culvert_syslog_* SIEM delivery (CHAOS-81; emitted only when configured)
	caWritePrometheus(&ruleMetBuf)
	ocspWritePrometheus(&ruleMetBuf) // culvert_ocsp_* (CHAOS-65 revocation plane; emitted only when enabled)
	certSignHist.WritePrometheus(&ruleMetBuf)
	clusterWritePrometheus(&ruleMetBuf)
	cdrWritePrometheus(&ruleMetBuf)
	liveFeedWritePrometheus(&ruleMetBuf)
	releaseCatalogWritePrometheus(&ruleMetBuf)
	pacWritePrometheus(&ruleMetBuf)
	supportWritePrometheus(&ruleMetBuf)       // culvert_support_bundle_retention_* (M5 retention observability)
	saasFeedWritePrometheus(&ruleMetBuf)      // culvert_saasfeed_* (F3b-4 signed-feed observability)
	defaultActionWritePrometheus(&ruleMetBuf) // culvert_default_action_noncanonical* (owner decision D)
	writeMCPTelemetryMetrics(&ruleMetBuf)     // culvert_mcp_* (QUAL-3 durable telemetry, low-cardinality)
	writeMCPShadowMetrics(&ruleMetBuf)        // culvert_mcp_shadow_* (controlled Shadow activation, low-cardinality)
	fmt.Fprint(w, ruleMetBuf.String())        //nolint:errcheck // writes to http.ResponseWriter; an error only means the client disconnected
}

// writeIdPMetadataMetrics emits the interactive-IdP document health block.
//
// It is handleMetrics' block, lifted out verbatim rather than rewritten: the
// emission rule, the field order and the HELP/TYPE text are the contract the
// operator runbook and the metrics gates are written against.
func writeIdPMetadataMetrics(w io.Writer) {
	// CHAOS-87: interactive IdP metadata/discovery document health. Emitted
	// ONLY on a node that has an enabled interactive IdP profile OR has
	// actually acquired a remote document — a block of zeros on an appliance
	// that never configured SSO is indistinguishable from one whose IdP is
	// dead, and the documented paging rules below are all `> 0` / `== 1` (the
	// socks5/cluster_ca/dns emission rule, applied here). Every value is a
	// plain total or a gauge: /metrics is unauthenticated on the proxy port,
	// so no IdP URL, issuer, profile id or error text may appear, and nothing
	// here is a label.
	//
	// The signal an operator pages on is `culvert_idp_enabled_not_live > 0`:
	// an IdP profile that is enabled and stored but cannot authenticate
	// anybody. Before CHAOS-87 that state had no surface at all.
	// `culvert_idp_metadata_degraded == 1` is the earlier, softer warning —
	// authentication still works from cached documents, but an IdP-side
	// signing-key rotation is no longer being picked up.
	idpEnabled, idpLive := idpEnabledInteractiveCounts()
	if im := idpMetadataState(); im.Used || idpEnabled > 0 {
		idpDegraded := 0
		if im.Degraded {
			idpDegraded = 1
		}
		lastSuccess := int64(0)
		if !im.LastSuccess.IsZero() {
			lastSuccess = im.LastSuccess.Unix()
		}
		_, _ = fmt.Fprintf(w, `# HELP culvert_idp_enabled_not_live Enabled interactive IdP profiles with no live compiled provider; browser SSO is unavailable for them
# TYPE culvert_idp_enabled_not_live gauge
culvert_idp_enabled_not_live %d

# HELP culvert_idp_metadata_acquisitions_total Remote IdP metadata/discovery document acquisitions attempted since startup
# TYPE culvert_idp_metadata_acquisitions_total counter
culvert_idp_metadata_acquisitions_total %d

# HELP culvert_idp_metadata_fetch_failures_total Remote IdP metadata/discovery fetches that did not reach the IdP
# TYPE culvert_idp_metadata_fetch_failures_total counter
culvert_idp_metadata_fetch_failures_total %d

# HELP culvert_idp_metadata_stale_served_total Compilations that proceeded from a cached last-known-good document because the IdP was unreachable
# TYPE culvert_idp_metadata_stale_served_total counter
culvert_idp_metadata_stale_served_total %d

# HELP culvert_idp_metadata_unavailable_total Compilations that failed because the IdP was unreachable and no usable cached document existed
# TYPE culvert_idp_metadata_unavailable_total counter
culvert_idp_metadata_unavailable_total %d

# HELP culvert_idp_metadata_cached_documents Remote IdP documents held as last-known-good on this node
# TYPE culvert_idp_metadata_cached_documents gauge
culvert_idp_metadata_cached_documents %d

# HELP culvert_idp_metadata_last_success_timestamp_seconds Unix time of the last successful remote IdP document fetch; 0 if none since startup
# TYPE culvert_idp_metadata_last_success_timestamp_seconds gauge
culvert_idp_metadata_last_success_timestamp_seconds %d

# HELP culvert_idp_metadata_degraded 1 while IdP metadata/discovery fetches have been failing longer than the degradation threshold; providers are running from cached documents
# TYPE culvert_idp_metadata_degraded gauge
culvert_idp_metadata_degraded %d

# HELP culvert_idp_authz_endpoint_unverified_total OIDC authorization endpoints admitted without a public-address verdict because the address could not be determined; they are handed to browsers unverified (register row IDP-9)
# TYPE culvert_idp_authz_endpoint_unverified_total counter
culvert_idp_authz_endpoint_unverified_total %d

# HELP culvert_idp_recovery_superseded_total Successful recovery fetches whose compiled provider was discarded because the profile changed generation mid-fetch (the cached document is newer than what the live provider serves)
# TYPE culvert_idp_recovery_superseded_total counter
culvert_idp_recovery_superseded_total %d
`,
			idpEnabled-idpLive,
			im.RemoteAttempts,
			im.FetchFailures,
			im.StaleServed,
			im.Unavailable,
			idpMetadataStore().Len(),
			lastSuccess,
			idpDegraded,
			idpAuthzEndpointUnverified.Load(),
			idpRecoverySuperseded.Load(),
		)
	}
}
