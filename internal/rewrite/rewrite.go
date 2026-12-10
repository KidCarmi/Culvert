// Package rewrite owns per-host HTTP header rewrite rules: the rule DTO, the
// ordered active rule set, and the request/response header mutators. It is a
// self-contained leaf (stdlib + the uuid generator, no Culvert coupling)
// extracted from the flat package main per ADR-0002.
package rewrite

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"
)

// Rule defines header mutations applied to requests and/or responses
// whose destination host matches the given pattern.
//
// Example (config.yaml):
//
//	rewrite:
//	  - host: "*.internal.corp"
//	    req_set:
//	      X-Forwarded-By: "Culvert"
//	    resp_remove:
//	      - Server
//	  - host: ""           # empty = match all hosts
//	    resp_set:
//	      Strict-Transport-Security: "max-age=31536000"
type Rule struct {
	// ID is assigned automatically when the rule is added at runtime.
	//
	// COMPATIBILITY/PROCESS-LOCAL ONLY (2D-C §19): SetRules reassigns
	// sequential IDs on every load, so this integer is NOT durable object
	// identity — it exists for legacy clients that address rules by it within
	// one process lifetime. Management identity is StableID.
	ID int `json:"id"`

	// StableID is the server-owned DURABLE rule identity (2D-C §20): a UUID
	// assigned once — at interactive Add, or backfilled exactly once when a
	// legacy persisted/imported rule without one first passes through
	// SetRules — and preserved verbatim across restart, export/import,
	// config-version rollback, and CP→DP snapshot sync (the persistence owner
	// is AdminSettings, which snapshots rules WITH their StableIDs). The v2
	// management surface addresses rules ONLY by this. Never derived from
	// array position or rule contents: two identical rules are two different
	// objects. yaml:"-" — YAML-authored config rules receive their identity at
	// first load and it becomes durable through the settings owner.
	StableID string `yaml:"-" json:"stableId,omitempty"`

	// Host is an exact hostname or wildcard pattern (*.example.com).
	// Empty string matches every request.
	Host string `yaml:"host" json:"host"`

	// Request header operations — applied before forwarding to upstream.
	ReqSet    map[string]string `yaml:"req_set"    json:"req_set,omitempty"`    // set / overwrite
	ReqAdd    map[string]string `yaml:"req_add"    json:"req_add,omitempty"`    // append
	ReqRemove []string          `yaml:"req_remove" json:"req_remove,omitempty"` // delete

	// Response header operations — applied before returning to client.
	RespSet    map[string]string `yaml:"resp_set"    json:"resp_set,omitempty"`
	RespAdd    map[string]string `yaml:"resp_add"    json:"resp_add,omitempty"`
	RespRemove []string          `yaml:"resp_remove" json:"resp_remove,omitempty"`
}

// matchesHost reports whether the rule applies to host.
//
// It is the semantic ORACLE for the compiled matcher the request path actually
// runs: it compiles this one rule's pattern and asks it, so the two cannot
// diverge and the existing pattern/host table tests keep validating the live
// matcher rather than a retired copy.
func (r *Rule) matchesHost(host string) bool {
	return compileHostPattern(r.Host).match(strings.ToLower(host))
}

// ─── Compiled matcher ─────────────────────────────────────────────────────────

// hostMatcher is a rule's host pattern with everything that depends only on the
// PATTERN already decided: which branch applies, and the lowercased forms the
// branch compares against.
//
// The pattern is immutable between writes, so lowercasing it — and re-deciding
// which of the three branches it takes — on every request, for every rule, was
// pure repeated work. Deciding it once at publish time leaves the request path
// with string comparisons and nothing else.
type hostMatcher struct {
	matchAll bool   // pattern "" — matches every host
	suffix   string // "*.example.com" → ".example.com"
	apex     string // "*.example.com" → "example.com"
	exact    string // bare pattern, lowercased
}

// compileHostPattern precomputes the matcher for one rule's Host pattern.
func compileHostPattern(pattern string) hostMatcher {
	if pattern == "" {
		return hostMatcher{matchAll: true}
	}
	pattern = strings.ToLower(pattern)
	if strings.HasPrefix(pattern, "*.") {
		return hostMatcher{suffix: pattern[1:], apex: pattern[2:]}
	}
	return hostMatcher{exact: pattern}
}

// match reports whether an ALREADY-LOWERCASED host matches. Callers lowercase
// the host once per request rather than once per rule.
func (m hostMatcher) match(lowerHost string) bool {
	switch {
	case m.matchAll:
		return true
	case m.suffix != "":
		return strings.HasSuffix(lowerHost, m.suffix) || lowerHost == m.apex
	default:
		return lowerHost == m.exact
	}
}

// compiledRule pairs a precompiled host matcher with the header operations to
// apply on a hit. The ops are held by POINTER into the view's own private rule
// slice: the request path only ranges over them, and the slice is never mutated
// after publication, so no copy is needed per request. Ranging the rules by
// value instead copied the whole 104-byte Rule per rule, per request.
type compiledRule struct {
	host hostMatcher
	ops  *Rule
}

// ruleView is the immutable snapshot the request path reads. A published view
// is never mutated; every mutator builds a REPLACEMENT and swaps the pointer.
type ruleView struct {
	rules []compiledRule
}

// Rewriter holds the ordered list of active rewrite rules and applies them.
//
// ── Why the request path reads a view instead of taking the lock ──────────────
//
// ApplyRequest and ApplyResponse both run on the plain-HTTP forward path
// (proxy_http.go: prepareHTTPForward before the round trip, handleHTTP after
// it), so a proxied HTTP request paid TWO acquisitions of this one RWMutex.
// sync.RWMutex.RLock is an atomic read-modify-write on a single shared word, so
// that is not a constant cost but a throughput CEILING: every request in the
// process wrote the same cache line, and the contention grew with core count.
//
// It landed hardest in the DEFAULT posture, where NO rewrite rules are
// configured and the lock guarded an empty slice. Measured on a 4-core Xeon
// (rewrite_bench_test.go, BenchmarkApplyRequest_NoRulesParallel, n=6 medians):
//
//	cores │ before      │ after
//	──────┼─────────────┼──────────
//	  1   │  15.9 ns/op │  1.7 ns/op
//	  2   │  94.6 ns/op │  0.9 ns/op
//	  4   │ 113.7 ns/op │  0.5 ns/op
//
// i.e. before, four cores delivered 0.56x the throughput of ONE core — adding
// cores SUBTRACTED throughput, for a feature that is switched off. This is the
// same finding, and the same remedy, as internal/threatfeed's lookup path and
// package main's IP filter: read an immutable view through an atomic.Pointer.
//
// ── The contract, and why it is a SECURITY contract ───────────────────────────
//
// A published view's rules are NEVER mutated in place. Every mutator of rules
// or nextID must call publishLocked() before releasing mu.
//
// Adding a mutator without that call is a silent SECURITY failure, not a
// performance one: rewrite rules set and strip headers (the package doc's own
// example installs Strict-Transport-Security and removes Server), so a rule
// added through an unpublishing mutator would be accepted, listed, persisted
// and audited while never actually being applied to a single request. It is
// pinned per mutator by TestRuleView_EveryMutatorRepublishes; the
// no-in-place-mutation half is enforced by the race detector via
// TestRuleView_ConcurrentReadersAndWriters.
//
// mu and the fields it guards stay the AUTHORITATIVE write-side state, so
// SetRules/List/Add/RemoveByID/Snapshot keep their exact prior semantics —
// including List's pre-existing shallow copy, whose maps alias the stored
// rules. Only the read path changed.
type Rewriter struct {
	mu     sync.RWMutex
	rules  []Rule
	nextID int

	// view is the lock-free read path's snapshot of rules. Nil until the first
	// publish; ApplyRequest/ApplyResponse treat nil and empty identically.
	view atomic.Pointer[ruleView]

	// emptyAuth: the current contents, EMPTY included, were installed in this
	// process (EmptyAuthoritative). Set by publishLocked (which every mutator
	// calls) whenever the set holds a rule, by RestoreRules, which the
	// owner restoring a saved admin_settings rule set calls, and by
	// SetRulesFromPeer, which the cluster snapshot apply calls. Only a change
	// proves an empty set (CLU-010 R1): emptying a non-empty set keeps the
	// true it already had, and an empty set installed over an empty one (a
	// rollback, an import, an empty YAML seed) keeps whatever it had.
	emptyAuth atomic.Bool
}

// NewRewriter returns a Rewriter with ID assignment starting at 1.
func NewRewriter() *Rewriter {
	return &Rewriter{nextID: 1}
}

// publishLocked rebuilds the immutable view from rules. Callers must hold mu
// for writing; the view is swapped before the lock is released so a reader can
// never observe a mutation that has not been published.
func (rw *Rewriter) publishLocked() {
	if len(rw.rules) > 0 {
		rw.emptyAuth.Store(true) // see the field: an empty result keeps its authority
	}
	if len(rw.rules) == 0 {
		// Publish an explicit empty view rather than leaving a stale one: a
		// mutator that empties the rule set must stop applying immediately.
		rw.view.Store(&ruleView{})
		return
	}
	// The view owns its own copy of the rules, so a later mutation of rw.rules
	// cannot reach a view already handed to an in-flight request.
	owned := make([]Rule, len(rw.rules))
	copy(owned, rw.rules)
	compiled := make([]compiledRule, len(owned))
	for i := range owned {
		compiled[i] = compiledRule{host: compileHostPattern(owned[i].Host), ops: &owned[i]}
	}
	rw.view.Store(&ruleView{rules: compiled})
}

// SetRules replaces the full rule set, PRESERVING LIST ORDER (order is
// evaluation semantics, §23) and every non-empty StableID verbatim (§21 —
// restart/rollback/snapshot must never re-identify a known rule). Legacy
// rules without a StableID are backfilled exactly once here; the returned
// count tells the caller whether a one-time migration happened so it can make
// the backfilled identities durable through the real persistence owner.
// Process-local integer IDs are reassigned as before (compatibility only).
//
// DEFENSIVE dedupe: the validated doors (import / rollback / snapshot
// candidate checks) reject duplicate StableIDs before any apply reaches here;
// if a duplicate still arrives (hand-edited file that bypassed a door), the
// FIRST occurrence keeps the identity and later duplicates are regenerated —
// counted in the return so the caller persists and logs, never silently.
//
// An empty set installed over an empty one keeps the current empty authority
// (CLU-010 R1); a restore from a saved source uses RestoreRules instead.
func (rw *Rewriter) SetRules(rules []Rule) (backfilled int) {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	return rw.setRulesLocked(rules)
}

// RestoreRules is SetRules for a rule set read back from a saved source that
// records it (admin_settings with its saved sentinel): that proves the set,
// an EMPTY one included, so the empty authority is asserted whatever the
// rewriter held before. Every other bulk install goes through SetRules.
func (rw *Rewriter) RestoreRules(rules []Rule) (backfilled int) { return rw.setProvenRules(rules) }

// SetRulesFromPeer is SetRules for a rule list received in a peer's
// configuration snapshot. A non-nil list in a peer snapshot IS the leader's
// authority: the leader publishes only a proven list and sends an unproven
// one as absent. So this install asserts the empty authority whatever the
// rewriter held, an empty list over an empty, unproven one included; a
// promoted standby then publishes the leader's clear (and its promotion
// handover records the proven set in admin_settings). Only the snapshot-apply
// path calls it; a local rollback, import or YAML seed keeps the "only a
// change proves" rule (CLU-010 R1).
func (rw *Rewriter) SetRulesFromPeer(rules []Rule) (backfilled int) { return rw.setProvenRules(rules) }

// setProvenRules is the install of a rule set that proves itself whatever the
// rewriter held (RestoreRules, SetRulesFromPeer).
func (rw *Rewriter) setProvenRules(rules []Rule) (backfilled int) {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	backfilled = rw.setRulesLocked(rules)
	rw.emptyAuth.Store(true)
	return backfilled
}

// setRulesLocked is the shared install. Caller holds mu for writing.
func (rw *Rewriter) setRulesLocked(rules []Rule) (backfilled int) {
	seen := make(map[string]bool, len(rules))
	rw.rules = make([]Rule, len(rules))
	for i, r := range rules {
		r.ID = rw.nextID
		rw.nextID++
		if r.StableID == "" || seen[r.StableID] {
			r.StableID = uuid.NewString()
			backfilled++
		}
		seen[r.StableID] = true
		rw.rules[i] = r
	}
	rw.publishLocked()
	return backfilled
}

// EmptyAuthoritative reports whether an EMPTY rule set is a real state
// rather than a failed or missing restore: true once the rules were restored from a saved
// source (RestoreRules) or a non-empty set was installed, or once any mutation
// has changed the contents in this process (an empty set installed over an
// empty one is not a change, CLU-010 R1). A cluster control plane
// publishes an empty list as an explicit clear only when this is true
// (CLU-010); otherwise it is sent as absent and data planes keep their copy.
func (rw *Rewriter) EmptyAuthoritative() bool { return rw.emptyAuth.Load() }

// List returns a snapshot of the current rules.
func (rw *Rewriter) List() []Rule {
	rw.mu.RLock()
	defer rw.mu.RUnlock()
	out := make([]Rule, len(rw.rules))
	copy(out, rw.rules)
	return out
}

// ListForPublish returns List and the empty authority read under ONE
// lock (CLU-010): the control plane's capture decides whether an empty list
// is a clear from the authority of exactly the contents it publishes. Every
// write of the authority happens under the same lock, in the critical
// section that writes the contents it describes; reading the two with
// separate calls would let a failed first write interleave and publish [] for
// a change that was rolled back.
func (rw *Rewriter) ListForPublish() ([]Rule, bool) {
	rw.mu.RLock()
	defer rw.mu.RUnlock()
	out := make([]Rule, len(rw.rules))
	copy(out, rw.rules)
	return out, rw.emptyAuth.Load()
}

// Add appends a rule and returns it with the assigned identities. The
// interactive trust boundary (§22): any CALLER-supplied StableID is ignored —
// the server owns identity generation on create.
func (rw *Rewriter) Add(rule Rule) Rule {
	rw.mu.Lock()
	rule.ID = rw.nextID
	rw.nextID++
	rule.StableID = uuid.NewString()
	rw.rules = append(rw.rules, rule)
	rw.publishLocked()
	rw.mu.Unlock()
	return rule
}

// RemoveByID deletes the rule with the given process-local integer ID
// (legacy-compat addressing). Returns false if not found.
func (rw *Rewriter) RemoveByID(id int) bool {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	for i, r := range rw.rules {
		if r.ID == id {
			rw.rules = append(rw.rules[:i], rw.rules[i+1:]...)
			rw.publishLocked()
			return true
		}
	}
	return false
}

// RemoveByStableID deletes the rule with the given durable identity (the v2
// management addressing). Returns false if not found.
func (rw *Rewriter) RemoveByStableID(stableID string) bool {
	if stableID == "" {
		return false
	}
	rw.mu.Lock()
	defer rw.mu.Unlock()
	for i, r := range rw.rules {
		if r.StableID == stableID {
			rw.rules = append(rw.rules[:i], rw.rules[i+1:]...)
			rw.publishLocked()
			return true
		}
	}
	return false
}

// StateSnapshot returns the ordered rules AND the content-derived revision
// that describes exactly them, from ONE lock hold (v2 coherent-read
// contract): rows from one state must never pair with another state's fence.
func (rw *Rewriter) StateSnapshot() (rules []Rule, revision string) {
	rw.mu.RLock()
	defer rw.mu.RUnlock()
	out := make([]Rule, len(rw.rules))
	copy(out, rw.rules)
	return out, FingerprintRules(rw.rules)
}

// FingerprintRules is the canonical content fingerprint of an ORDERED rewrite
// rule set (§26): it covers stable identity, position, host, and every
// request/response header operation, with map keys sorted deterministically so
// map iteration order can never make the revision nondeterministic. The
// process-local integer ID is deliberately excluded — it changes across
// restarts without any semantic change.
func FingerprintRules(rules []Rule) string {
	h := sha256.New()
	h.Write([]byte("rwv1\x00"))
	writeMap := func(tag string, m map[string]string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		_, _ = fmt.Fprintf(h, "%s:%d\x00", tag, len(keys)) // hash.Hash never errors
		for _, k := range keys {
			_, _ = fmt.Fprintf(h, "%d\x00%s\x00%d\x00%s\x00", len(k), k, len(m[k]), m[k])
		}
	}
	writeList := func(tag string, l []string) {
		_, _ = fmt.Fprintf(h, "%s:%d\x00", tag, len(l))
		for _, v := range l {
			_, _ = fmt.Fprintf(h, "%d\x00%s\x00", len(v), v)
		}
	}
	for i, r := range rules {
		_, _ = fmt.Fprintf(h, "rule:%d\x00%d\x00%s\x00%d\x00%s\x00", i, len(r.StableID), r.StableID, len(r.Host), r.Host)
		writeMap("qs", r.ReqSet)
		writeMap("qa", r.ReqAdd)
		writeList("qr", r.ReqRemove)
		writeMap("ps", r.RespSet)
		writeMap("pa", r.RespAdd)
		writeList("pr", r.RespRemove)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// activeRules returns this call's view of the rule set and the host lowercased
// ONCE, or ok=false when no rule is configured — the default posture, which is
// then one atomic pointer load and nothing else.
//
// Lowercasing here rather than inside the matcher is the second half of the
// per-rule repeated work: strings.ToLower scans every byte, and ALLOCATES a
// copy when the client spelled the Host header with capitals (which is legal
// and does happen). Per rule that was one allocation each — 20 allocs / 320 B
// per request on a 20-rule policy. Per call it is at most one.
func (rw *Rewriter) activeRules(host string) (rules []compiledRule, lowerHost string, ok bool) {
	v := rw.view.Load()
	if v == nil || len(v.rules) == 0 {
		return nil, "", false
	}
	return v.rules, strings.ToLower(host), true
}

// ApplyRequest mutates h in-place for every matching rule.
func (rw *Rewriter) ApplyRequest(host string, h http.Header) {
	rules, lowerHost, ok := rw.activeRules(host)
	if !ok {
		return
	}
	for i := range rules {
		if !rules[i].host.match(lowerHost) {
			continue
		}
		rule := rules[i].ops
		for k, v := range rule.ReqSet {
			h.Set(k, v)
		}
		for k, v := range rule.ReqAdd {
			h.Add(k, v)
		}
		for _, k := range rule.ReqRemove {
			h.Del(k)
		}
	}
}

// ApplyResponse mutates resp.Header in-place for every matching rule.
func (rw *Rewriter) ApplyResponse(host string, resp *http.Response) {
	if resp == nil {
		return
	}
	rules, lowerHost, ok := rw.activeRules(host)
	if !ok {
		return
	}
	for i := range rules {
		if !rules[i].host.match(lowerHost) {
			continue
		}
		rule := rules[i].ops
		for k, v := range rule.RespSet {
			resp.Header.Set(k, v)
		}
		for k, v := range rule.RespAdd {
			resp.Header.Add(k, v)
		}
		for _, k := range rule.RespRemove {
			resp.Header.Del(k)
		}
	}
}

// Snapshot captures the current rules and ID counter and returns a closure that
// restores them, under the mutex on both ends. Production code never calls this;
// it exists so package main's startup-slice test isolation helper can save and
// restore the package-global rewriter without reaching across the package
// boundary into the unexported fields (ADR-0002 extraction).
func (rw *Rewriter) Snapshot() func() {
	rw.mu.RLock()
	savedRules := append([]Rule(nil), rw.rules...)
	savedNext := rw.nextID
	savedAuth := rw.emptyAuth.Load()
	rw.mu.RUnlock()
	return func() {
		rw.mu.Lock()
		rw.rules = savedRules
		rw.nextID = savedNext
		rw.publishLocked()
		rw.emptyAuth.Store(savedAuth)
		rw.mu.Unlock()
	}
}

// NewStableID mints a durable rewrite-rule identity (server-owned; the
// interactive create path calls this so a client-supplied value is never
// trusted).
func NewStableID() string { return uuid.NewString() }
