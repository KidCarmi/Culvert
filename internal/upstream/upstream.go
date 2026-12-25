// Package upstream implements parent-proxy chaining with failover and
// circuit-breaker protection (ADR-0002 extraction; engine was upstream.go in
// package main).
//
// Culvert can route traffic through one or more parent HTTP proxies with
// automatic failover. When all upstreams are down the proxy falls back to
// direct connections. The package owns the pool state machine (round-robin
// selection, health flags, per-proxy circuit breakers) and the health-check
// loop; package main keeps the singleton, the transport wiring
// (applyUpstreamProxy), and persistence via admin_settings.
//
// Configuration (config.yaml):
//
//	upstream:
//	  proxies:
//	    - url: "http://parent1.corp.com:3128"
//	    - url: "http://parent2.corp.com:3128"
//	  health_interval: "30s"
//	  circuit_breaker:
//	    threshold: 5      # failures before opening circuit
//	    timeout: "60s"    # how long circuit stays open before half-open probe
package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/obs"
)

// ─── Circuit breaker states ──────────────────────────────────────────────────

type circuitState int32

const (
	circuitClosed circuitState = 0 // normal — requests flow through
	circuitOpen   circuitState = 1 // tripped — reject immediately
	// circuitHalfOpen is the retrying state: the reset timeout elapsed and
	// the breaker admits requests again so their outcomes can decide whether
	// the parent is back. It admits EVERY caller, not one — see Allow's
	// half-open arm for why that pass-through is deliberate HERE (CHAOS-133,
	// PX-9). The state is left by the first charged outcome: a success closes
	// it, a failure re-opens it.
	circuitHalfOpen circuitState = 2 // retrying — requests flow again
)

// CircuitBreaker tracks consecutive failures for an upstream proxy.
type CircuitBreaker struct {
	state     atomic.Int32
	failures  atomic.Int64
	threshold int64
	timeout   time.Duration
	openedAt  atomic.Int64 // UnixMilli when circuit was opened
}

func newCircuitBreaker(threshold int, timeout time.Duration) *CircuitBreaker {
	if threshold <= 0 {
		threshold = 5
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return &CircuitBreaker{
		threshold: int64(threshold),
		timeout:   timeout,
	}
}

// Allow returns true if the circuit permits a request. It is the REQUEST
// path's call: in the open arm it performs the open→half-open transition, so
// a caller that is not about to issue a request must use Permits instead
// (CHAOS-133).
func (cb *CircuitBreaker) Allow() bool {
	allow, _ := cb.AllowRequest()
	return allow
}

// Permits answers Allow's VERDICT without changing anything: it is the
// predicate for every read-only surface (Pool.List, Pool.Effective and the
// diagnostics, support-bundle and admin-panel readers built on them).
//
// Allow is not a predicate. Its open arm performs the CompareAndSwap into
// half-open that is this breaker's only route back to service, and it
// re-anchors openedAt across a backward clock step (CHAOS-84). Before
// CHAOS-133 the status surfaces reached it through Proxy.eligible, so one
// /api/diagnose poll, one support-bundle collection or one refresh of the
// admin Upstream panel SPENT the recovery transition of every tripped
// breaker in the pool with no request behind it: the one request the
// half-open state exists to authorize was never sent, and the circuit field
// that exists to show the trip could never read "open" again once anything
// had looked at it after the reset timeout.
//
// Permits returns exactly what Allow would have returned in every state, so
// the Eligible field it feeds — and the usable_count and OK that
// /api/diagnose derives from it — are unchanged. The one field that changes
// is Circuit, and only to stop reporting a transition no request caused. It
// deliberately does NOT perform CHAOS-84's re-anchor on a negative interval:
// a status poll that re-stamped openedAt would push the trip instant forward
// on every scrape and the breaker would never half-open at all. That write
// belongs to the request path, which is what the bound exists to release.
//
// The open arm carries NO rollback arm of its own, and that is deliberate
// rather than an omission: `since > cb.timeout` already answers false for a
// negative interval, because the timeout is never negative (newCircuitBreaker
// floors it at 60 s). A mutation that removed an explicit `since >= 0` guard
// here survived every gate for exactly that reason, so the guard was removed
// instead of being pinned — an arm that cannot fire is a reviewer's trap, and
// the only thing Allow's rollback arm does that matters is the WRITE, which a
// status read must not perform.
func (cb *CircuitBreaker) Permits() bool {
	switch circuitState(cb.state.Load()) {
	case circuitClosed, circuitHalfOpen:
		return true
	case circuitOpen:
		return time.Since(time.UnixMilli(cb.openedAt.Load())) > cb.timeout
	}
	return false
}

// AllowRequest is Allow plus the fact Allow cannot report: halfOpened is true
// exactly when THIS call performed the open→half-open transition, so the
// caller can count and log the retry attempt once per window (the trip is
// logged once per trip by Attribution.Record; before CHAOS-133 the recovery
// attempt was logged and counted by nothing at all).
func (cb *CircuitBreaker) AllowRequest() (allow, halfOpened bool) {
	st := circuitState(cb.state.Load())
	switch st {
	case circuitClosed:
		return true, false
	case circuitOpen:
		// Check if timeout has elapsed → transition to half-open.
		//
		// CHAOS-84: openedAt is a UnixMilli int64, so time.UnixMilli rebuilds a
		// Time with no monotonic reading and time.Since on it is a WALL-CLOCK
		// subtraction. A backward step (NTP correcting a wrong RTC, a resumed
		// snapshot, an operator fixing the date) makes that difference negative
		// for the duration of the step, and `> cb.timeout` is then false however
		// long the parent has actually been down — so the open→half-open
		// transition, this breaker's only route back to service, never fires.
		// That is worse here than in an ordinary breaker because Pool.Next falls
		// back to DIRECT when nothing is eligible: a step that pins every tripped
		// breaker open leaves the appliance egressing around the parent-proxy
		// chain long after the parents recovered.
		//
		// Re-anchor instead of half-opening immediately: an unmeasurable interval
		// must not become a probe flood at a parent that may still be down, nor
		// an unbounded wait. The breaker then serves one full timeout measured
		// from the step. openedAt stays a wall stamp because OpenedAt() publishes
		// it on /api/diagnostics; the CAS keeps a concurrent RecordFailure's
		// fresher stamp.
		opened := cb.openedAt.Load()
		since := time.Since(time.UnixMilli(opened))
		if since < 0 {
			cb.openedAt.CompareAndSwap(opened, time.Now().UnixMilli())
			return false, false
		}
		if since > cb.timeout {
			// Only the CAS winner reports the transition, so the retry is
			// counted and logged once per window however many callers race.
			won := cb.state.CompareAndSwap(int32(circuitOpen), int32(circuitHalfOpen))
			return true, won
		}
		return false, false
	case circuitHalfOpen:
		// EVERY caller is admitted, not one. The constant's old comment said
		// "allow one request" and this arm said "allow the probe request";
		// neither was ever true (CHAOS-133 measured 200 of 200 concurrent
		// callers admitted), and narrowing it to a single probe is REFUSED
		// here rather than merely undocumented: Pool.Next falls back to
		// DIRECT when no parent is eligible (the PX-2 fail-open posture), so
		// refusing the rest of the window's traffic would send MORE of this
		// gateway's egress around the enterprise parent-proxy chain than
		// admitting it does. Keeping the parent selected keeps that traffic
		// contained; the requests pay the parent's failure, which is also the
		// evidence that re-opens the breaker. See the review doc's §7 for the
		// full argument and what would have to change first.
		return true, false
	}
	return false, false
}

// RecordSuccess resets the failure count and closes the circuit.
func (cb *CircuitBreaker) RecordSuccess() {
	cb.failures.Store(0)
	cb.state.Store(int32(circuitClosed))
}

// RecordFailure increments the failure count and opens the circuit if the
// threshold is reached. It returns true exactly when this call transitioned
// the circuit into the open state (closed/half-open → open), so callers can
// log/alert once per trip instead of once per failure. Failures recorded
// while already open refresh openedAt (extending the open window) and
// return false.
func (cb *CircuitBreaker) RecordFailure() bool {
	n := cb.failures.Add(1)
	if n >= cb.threshold {
		// openedAt is stored before the state flips so a concurrent Allow()
		// observing the open state never reads a stale trip timestamp.
		cb.openedAt.Store(time.Now().UnixMilli())
		return cb.state.Swap(int32(circuitOpen)) != int32(circuitOpen)
	}
	return false
}

// Params returns the breaker's configured threshold and timeout. Exported for
// the main-side persistence-contract tests (SetProxies must inherit
// Configure's params) and for diagnostics; not used on the request path.
func (cb *CircuitBreaker) Params() (threshold int, timeout time.Duration) {
	return int(cb.threshold), cb.timeout
}

// Failures returns the current consecutive-failure count. Exported for admin
// API / diagnostics surfacing; not used on the request path.
func (cb *CircuitBreaker) Failures() int64 {
	return cb.failures.Load()
}

// OpenedAt returns when the circuit last tripped open (zero Time if it has
// never opened, or has since been reset by RecordSuccess). Exported for admin
// API / diagnostics surfacing; not used on the request path.
func (cb *CircuitBreaker) OpenedAt() time.Time {
	if circuitState(cb.state.Load()) == circuitClosed {
		return time.Time{}
	}
	ms := cb.openedAt.Load()
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms)
}

// State returns the current circuit state name.
func (cb *CircuitBreaker) State() string {
	switch circuitState(cb.state.Load()) {
	case circuitClosed:
		return "closed"
	case circuitOpen:
		return "open"
	case circuitHalfOpen:
		return "half-open"
	}
	return "unknown"
}

// ─── Upstream proxy entry ────────────────────────────────────────────────────

// Proxy represents one parent proxy in the chain: its entry (never a
// credential-bearing URL), probe state and circuit breaker.
type Proxy struct {
	// Entry, URL and credState are IMMUTABLE after publication: rebuildLocked
	// constructs a fresh Proxy per entry on every publication and never
	// writes a published one, so a selected proxy is a complete, coherent
	// generation for the whole in-flight operation (request, probe,
	// attribution) that holds it.
	Entry ManagedEntry
	// URL is the credential-FREE authority URL (display, legacy status). The
	// authenticated URL is built only by authenticatedURL, per selection.
	URL *url.URL
	// CB is shared by pointer across generations of the same (id, authority)
	// — the breaker carries its own mutex, so continuity is race-safe.
	CB *CircuitBreaker

	mu        sync.RWMutex // guards probe only (the sole post-publication write)
	probe     ProbeState
	credState string // fixed at construction
}

// Probe returns the entry's last probe outcome.
func (up *Proxy) Probe() ProbeState {
	up.mu.RLock()
	defer up.mu.RUnlock()
	return up.probe
}

func (up *Proxy) setProbe(st ProbeState) {
	up.mu.Lock()
	up.probe = st
	up.mu.Unlock()
}

// CredentialState returns the derived credential state.
func (up *Proxy) CredentialState() string {
	// Fixed at construction (immutable generation) — no lock needed.
	return up.credState
}

// credentialEligible reports whether the entry may be selected or probed on
// the credential axis: no credential, or a configured one bound to this
// authority. unusable and mismatch are never eligible.
func (up *Proxy) credentialEligible() bool {
	switch up.CredentialState() {
	case CredentialNone, CredentialConfigured:
		return true
	}
	return false
}

// halfOpenEntries counts open→half-open transitions across the pool: every
// window in which a tripped parent was admitted a retry. Exported through
// HalfOpenEntriesTotal for the /metrics exposition. Before CHAOS-133 this
// transition was counted by nothing, and it could be performed by a status
// read, so the number would not have meant "a retry was attempted" either.
var halfOpenEntries atomic.Int64

// HalfOpenEntriesTotal returns the cumulative open→half-open transitions:
// retry windows opened on tripped parent proxies since startup. A flat
// counter beside a parent whose circuit reads "half-open" is the operator's
// signal that the breaker is not probing but PARKED — nothing charged an
// outcome to it (Pool.HealthCheck never touches the breaker, and
// Attribution.Record deliberately charges nothing for a client abort), so it
// is admitting every request with no window boundary left to cross.
func HalfOpenEntriesTotal() int64 { return halfOpenEntries.Load() }

// eligible is the C11 predicate for the REQUEST path: credential-eligible AND
// (unprobed OR healthy) AND the breaker allows. It can change breaker state
// (the open→half-open transition), which is correct here and ONLY here: the
// caller is Pool.Next, which is about to route a request through the parent
// and so can produce the outcome that transition exists to collect. Every
// read-only surface must use eligibleView (CHAOS-133).
func (up *Proxy) eligible() bool {
	if !up.credentialEligible() {
		return false
	}
	if st := up.Probe().Status; st != ProbeUnprobed && st != ProbeHealthy {
		return false
	}
	allow, halfOpened := up.CB.AllowRequest()
	if halfOpened {
		halfOpenEntries.Add(1)
		_, timeout := up.CB.Params()
		obs.Printf("Upstream: circuit HALF-OPEN for %s after %s open — admitting requests again so their outcome decides (a success closes it, a failure re-opens it for another %s)",
			up.Entry.Authority(), timeout, timeout)
	}
	return allow
}

// eligibleView is eligible with NO side effect: the same verdict for the
// read-only surfaces. It exists because eligible's breaker call performs the
// recovery transition — see CircuitBreaker.Permits for what reading it used
// to cost.
func (up *Proxy) eligibleView() bool {
	if !up.credentialEligible() {
		return false
	}
	if st := up.Probe().Status; st != ProbeUnprobed && st != ProbeHealthy {
		return false
	}
	return up.CB.Permits()
}

// Effective modes (C11).
const (
	ModeNoPool           = "no_pool"
	ModeChained          = "chained"
	ModeNoEligibleParent = "no_eligible_parent"
	ModeDirectFallback   = "direct_fallback"
)

// Effective is the backend-derived data-plane truth.
type Effective struct {
	Mode          string `json:"mode"`
	Entries       int    `json:"entries"`
	Eligible      int    `json:"eligible"`
	FallbackTotal int64  `json:"fallbackTotal"`
	// Since is the RFC3339 instant the current mode was first observed.
	Since string `json:"since"`
}

// Pool manages the effective set of parent proxies (YAML-owned + managed)
// with failover. The zero value is a usable empty pool.
type Pool struct {
	mu      sync.RWMutex
	yaml    []ManagedEntry // read-only, from config.yaml
	doc     Document       // managed entries (the durable v2 document)
	proxies []*Proxy       // effective pool, YAML first then managed
	key     *Keyring       // node-local credential key (nil ⇒ every credential unusable)
	keyErr  string         // bounded reason the key is unavailable
	// cbThreshold/cbTimeout are remembered from the last Configure so API
	// mutations inherit the operator-configured circuit-breaker parameters.
	cbThreshold int
	cbTimeout   time.Duration
	idx         atomic.Int64 // round-robin counter

	// Direct-fallback visibility (CHAOS-11): the all-eligible-parents-gone →
	// direct-egress fail-open (PX-2 posture) is observable, never silent.
	fallbackActive atomic.Bool  // pool is currently failing open to direct
	fallbackTotal  atomic.Int64 // requests that fell back to direct since start

	// probeInterval is the periodic health-check cadence the startup loader
	// armed (0 ⇒ no periodic probe); surfaced read-only on the read model.
	probeInterval time.Duration

	// probeTarget is the operator's probe URL, already validated; empty ⇒
	// DefaultProbeTarget. Set once by the startup loader.
	probeTarget string

	// Effective-mode transition tracking: modeLast/modeSince record the last
	// derived mode and the (injected-clock) instant it was first observed,
	// so effective.since is deterministic and monotonic per transition.
	modeMu    sync.Mutex
	modeLast  string
	modeSince string

	// Manual-probe lifecycle (2F-D, R24): one manual run at a time and at
	// most one accepted run per ManualProbeWindow, judged under manualMu so
	// two concurrent POSTs cannot both be admitted. Reset by Configure /
	// Restore (test isolation); the periodic loop is not subject to it.
	manualMu       sync.Mutex
	manualInflight bool
	manualLast     time.Time
}

// ManualProbeWindow is the minimum spacing between two ACCEPTED manual
// probe runs (a repeat inside it is refused with 429).
const ManualProbeWindow = 10 * time.Second

// Manual-probe refusal codes (bounded; surfaced as the 429 body's code).
const (
	ManualProbeInFlight    = "probe_in_flight"
	ManualProbeRateLimited = "probe_rate_limited"
)

// BeginManualProbe admits or refuses a manual probe run at instant now.
// When refused, code names the reason and retryAfter bounds the wait. An
// admitted run MUST be closed with EndManualProbe.
func (p *Pool) BeginManualProbe(now time.Time) (ok bool, code string, retryAfter time.Duration) {
	p.manualMu.Lock()
	defer p.manualMu.Unlock()
	if p.manualInflight {
		return false, ManualProbeInFlight, ManualProbeWindow
	}
	if !p.manualLast.IsZero() && now.Sub(p.manualLast) < ManualProbeWindow {
		return false, ManualProbeRateLimited, ManualProbeWindow - now.Sub(p.manualLast)
	}
	p.manualInflight = true
	p.manualLast = now
	return true, "", 0
}

// ManualProbeInFlight reports whether an admitted manual probe run is
// executing. The read model exposes it so a client whose POST answer
// outran its deadline can resolve the run against the appliance (no run
// in flight + the entries' health advanced) instead of sizing a deadline
// from a possibly stale entry count (PR-C15 R7-B).
func (p *Pool) ManualProbeInFlight() bool {
	p.manualMu.Lock()
	defer p.manualMu.Unlock()
	return p.manualInflight
}

// EndManualProbe releases the single-flight slot of an admitted run.
func (p *Pool) EndManualProbe() {
	p.manualMu.Lock()
	p.manualInflight = false
	p.manualMu.Unlock()
}

func (p *Pool) resetManualProbe() {
	p.manualMu.Lock()
	p.manualInflight, p.manualLast = false, time.Time{}
	p.manualMu.Unlock()
}

// ProbeSummary is the bounded, count-only outcome of one HealthCheck run
// (what the manual-probe audit line carries — never an authority, URL or
// transport error).
type ProbeSummary struct {
	Probed    int `json:"probed"`
	Healthy   int `json:"healthy"`
	Unhealthy int `json:"unhealthy"`
	Skipped   int `json:"skipped"` // credential-ineligible, not probed
}

// SetProbeInterval records the periodic probe cadence (0 = none) for the
// read model's top-level probe block.
func (p *Pool) SetProbeInterval(d time.Duration) {
	p.mu.Lock()
	p.probeInterval = d
	p.mu.Unlock()
}

// ProbeConfig reports whether a periodic probe loop is configured and its
// interval.
func (p *Pool) ProbeConfig() (configured bool, interval time.Duration) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.probeInterval > 0, p.probeInterval
}

// Configure sets the YAML-owned entries and the circuit-breaker parameters
// (startup / YAML-reload path). Managed entries are untouched. An invalid
// or duplicate YAML set fails closed: the previous effective pool stays.
func (p *Pool) Configure(entries []Entry, cbThreshold int, cbTimeout time.Duration) error {
	yaml, err := YAMLEntries(entries)
	if err != nil {
		p.mu.Lock()
		p.cbThreshold, p.cbTimeout = cbThreshold, cbTimeout
		p.mu.Unlock()
		obs.Printf("Upstream: YAML upstream entries refused (%s); effective pool unchanged", boundedReason(err))
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cbThreshold, p.cbTimeout = cbThreshold, cbTimeout
	if err := ValidateEffective(yaml, p.doc.Entries); err != nil {
		obs.Printf("Upstream: YAML upstream entries refused (%s); effective pool unchanged", boundedReason(err))
		return err
	}
	p.yaml = yaml
	p.rebuildLocked()
	p.resetManualProbe()
	return nil
}

// SetKey installs the node-local credential key (nil with a bounded reason
// when it is unavailable) and re-derives every credential state.
func (p *Pool) SetKey(k *Keyring, reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.key, p.keyErr = k, reason
	p.rebuildLocked()
}

// Key returns the loaded key (nil when unavailable) and the bounded reason.
func (p *Pool) Key() (key *Keyring, reason string) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.key, p.keyErr
}

// SetDocument publishes a new MANAGED document after validating the whole
// effective pool (YAML + managed): duplicate authorities or invalid entries
// are refused with a typed error and the running pool stays unchanged.
func (p *Pool) SetDocument(doc Document) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ValidateEffective(p.yaml, doc.Entries); err != nil {
		return err
	}
	p.doc = doc.Clone()
	if p.doc.Schema == 0 {
		p.doc.Schema = DocumentSchema
	}
	// Store entries in their canonical spelling (ValidateEffective proved
	// every one normalizes).
	for i := range p.doc.Entries {
		spec, _ := Normalize(p.doc.Entries[i].Spec())
		e := &p.doc.Entries[i]
		e.Scheme, e.Host, e.Port, e.Username = spec.Scheme, spec.Host, spec.Port, spec.Username
		if e.Source == "" {
			e.Source = SourceManaged
		}
	}
	p.rebuildLocked()
	return nil
}

// Document returns a deep copy of the managed document.
func (p *Pool) Document() Document {
	p.mu.RLock()
	defer p.mu.RUnlock()
	d := p.doc.Clone()
	if d.Revision == 0 {
		// A never-persisted (or pre-v2) document is revision 1, so a
		// client can always echo a non-zero fence token (the 2F-A
		// revision-0 migration convention).
		d.Revision = 1
	}
	return d
}

// YAMLEntries returns copies of the YAML-owned entries.
func (p *Pool) YAMLEntries() []ManagedEntry {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return cloneEntries(p.yaml)
}

// EffectiveEntries returns copies of every effective entry (YAML first).
func (p *Pool) EffectiveEntries() []ManagedEntry {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := cloneEntries(p.yaml)
	return append(out, cloneEntries(p.doc.Entries)...)
}

// SetProxies is the LEGACY credential-free replacement of the managed set
// from URLs (import / compatibility paths). A URL carrying a password is
// refused; YAML-owned authorities are skipped (YAML owns them).
func (p *Pool) SetProxies(entries []Entry) error {
	doc, err := p.legacyDocument(entries)
	if err != nil {
		return err
	}
	return p.SetDocument(doc)
}

// legacyDocument builds a managed document from credential-free URLs,
// preserving the identity and credential of an existing managed entry with
// the same canonical authority.
func (p *Pool) legacyDocument(entries []Entry) (Document, error) {
	cur := p.Document()
	yaml := p.YAMLEntries()
	byAuth := map[string]ManagedEntry{}
	for i := range cur.Entries {
		byAuth[cur.Entries[i].AuthorityHash()] = cur.Entries[i]
	}
	yamlAuth := map[string]struct{}{}
	for i := range yaml {
		yamlAuth[yaml[i].AuthorityHash()] = struct{}{}
	}
	next := Document{Schema: DocumentSchema, Revision: cur.Revision + 1}
	now := nowRFC3339()
	for i, e := range entries {
		spec, _, hasPW, err := SpecFromURL(e.URL)
		if err != nil {
			return Document{}, &InvalidEntryError{Index: i, Reason: err.Error()}
		}
		if hasPW {
			return Document{}, &InvalidEntryError{Index: i, Reason: "URL carries a password; credentials are set through the credential endpoint"}
		}
		h := spec.AuthorityHash()
		if _, owned := yamlAuth[h]; owned {
			continue
		}
		if prev, ok := byAuth[h]; ok {
			next.Entries = append(next.Entries, prev)
			continue
		}
		next.Entries = append(next.Entries, ManagedEntry{
			ID: NewManagedID(), Scheme: spec.Scheme, Host: spec.Host, Port: spec.Port, Username: spec.Username,
			Revision: 1, Source: SourceManaged, CreatedAt: now, UpdatedAt: now,
		})
	}
	return next, nil
}

// rebuildLocked derives the effective proxy list from yaml + doc, keeping
// probe/breaker state for entries whose id AND authority are unchanged.
func (p *Pool) rebuildLocked() {
	prev := map[string]*Proxy{}
	for _, up := range p.proxies {
		prev[up.Entry.ID+"|"+up.Entry.AuthorityHash()] = up
	}
	// Replacing the pool resets the direct-fallback transition state (Codex
	// P2): a wiped pool makes direct egress the intentional operating mode
	// again, and a repopulated pool re-derives — and re-alerts — on the next
	// request if the new parents are also down.
	p.fallbackActive.Store(false)
	var out []*Proxy
	add := func(e ManagedEntry) {
		u, err := url.Parse(e.Authority())
		if err != nil {
			return
		}
		// PUBLICATION LINEARIZATION RULE (2F-C correction round 2): every
		// publication constructs a NEW *Proxy for every entry. A Proxy that
		// has been published is never written again — its Entry, URL and
		// credential verdict are fixed at construction — so an in-flight
		// request, probe or attribution slot that selected it keeps the
		// COMPLETE old generation, and a fresh selection observes the
		// complete new one. Continuity is carried only through
		// independently synchronized state: the circuit breaker (its own
		// mutex; shared by pointer so real request outcomes keep trimming
		// the same breaker across publications) and a snapshot of the probe
		// verdict taken under the old proxy's own mutex.
		next := &Proxy{URL: u, Entry: e}
		if e.Credential != nil {
			c := *e.Credential
			next.Entry.Credential = &c
		}
		if old, ok := prev[e.ID+"|"+e.AuthorityHash()]; ok {
			next.CB = old.CB
			next.probe = old.Probe()
		} else {
			next.CB = newCircuitBreaker(p.cbThreshold, p.cbTimeout)
			next.probe = ProbeState{Status: ProbeUnprobed, Reason: ReasonNone}
		}
		next.credState = p.credentialStateLocked(&next.Entry)
		out = append(out, next)
	}
	for i := range p.yaml {
		add(p.yaml[i])
	}
	for i := range p.doc.Entries {
		add(p.doc.Entries[i])
	}
	p.proxies = out
}

// credentialStateLocked derives an entry's credential state: none,
// mismatch (bound to another authority), unusable (no key / wrong key /
// cannot unwrap), configured. The unsealed plaintext is discarded at once.
func (p *Pool) credentialStateLocked(e *ManagedEntry) string {
	if e.yamlSecret != "" {
		// A config.yaml inline credential needs no key: it is held in memory
		// only and is always bound to its own (read-only) entry.
		return CredentialConfigured
	}
	if e.Credential == nil {
		if e.RequiresReplacement {
			// A sanitized restore/import knows a credential belonged here and
			// none has been set since: ineligible, never sent unauthenticated.
			return CredentialRequiresReplacement
		}
		return CredentialNone
	}
	// Structural binding first: the ciphertext must have been sealed FOR
	// this exact entry ID and this exact authority. Ciphertext moved from a
	// removed entry onto a new one with the same authority is mismatch.
	if e.Credential.EntryID != e.ID || e.Credential.AuthorityHash != e.AuthorityHash() {
		return CredentialMismatch
	}
	if p.key == nil || p.key.KeyID() != e.Credential.KeyID {
		return CredentialUnusable
	}
	if _, err := p.key.Unseal(e.Credential, e.ID, e.AuthorityHash()); err != nil {
		if errors.Is(err, ErrCredentialMismatch) {
			return CredentialMismatch
		}
		return CredentialUnusable
	}
	return CredentialConfigured
}

// CBParams returns the circuit-breaker parameters remembered from the last
// Configure.
func (p *Pool) CBParams() (threshold int, timeout time.Duration) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cbThreshold, p.cbTimeout
}

// Entries returns the effective pool as credential-FREE legacy entries
// (YAML first). It never carries a password.
func (p *Pool) Entries() []Entry {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]Entry, 0, len(p.proxies))
	for _, up := range p.proxies {
		out = append(out, Entry{URL: up.Entry.LegacyURL()})
	}
	return out
}

// LegacyManagedEntries returns the MANAGED entries as credential-free legacy
// URLs (the downgrade-compatible representation persisted beside the v2
// document).
func (p *Pool) LegacyManagedEntries() []Entry {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]Entry, 0, len(p.doc.Entries))
	for i := range p.doc.Entries {
		out = append(out, Entry{URL: p.doc.Entries[i].LegacyURL()})
	}
	return out
}

// Enabled returns true if any parent proxy is in the effective pool.
func (p *Pool) Enabled() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.proxies) > 0
}

// Next returns the next ELIGIBLE upstream proxy using round-robin selection
// (C11). Returns nil if none is eligible (caller falls back to direct).
func (p *Pool) Next() *Proxy {
	p.mu.RLock()
	proxies := p.proxies
	p.mu.RUnlock()

	n := len(proxies)
	if n == 0 {
		if p.fallbackActive.Load() {
			p.fallbackActive.Store(false)
		}
		return nil
	}
	start := int(p.idx.Add(1)) % n
	for i := 0; i < n; i++ {
		up := proxies[(start+i)%n]
		if up.eligible() {
			p.noteUpstreamAvailable()
			return up
		}
	}
	// No eligible parent — fall back to direct (PX-2 fail-open posture,
	// unchanged). CHAOS-11: count every fallback and alert once per
	// transition so the bypassed parent-proxy chain is never silent.
	p.noteDirectFallback()
	return nil
}

// Effective computes the backend-derived mode: no_pool (empty), chained
// (≥1 eligible), no_eligible_parent (0 eligible, no request fell back yet),
// direct_fallback (0 eligible and a request fell back).
func (p *Pool) Effective() Effective {
	p.mu.RLock()
	proxies := p.proxies
	p.mu.RUnlock()
	eff := Effective{Entries: len(proxies), FallbackTotal: p.fallbackTotal.Load()}
	for _, up := range proxies {
		// eligibleView, not eligible: deriving the mode must not half-open a
		// tripped breaker (CHAOS-133). The verdict is identical, so Eligible
		// and Mode are unchanged.
		if up.eligibleView() {
			eff.Eligible++
		}
	}
	switch {
	case len(proxies) == 0:
		eff.Mode = ModeNoPool
	case eff.Eligible > 0:
		eff.Mode = ModeChained
	case p.fallbackActive.Load():
		eff.Mode = ModeDirectFallback
	default:
		eff.Mode = ModeNoEligibleParent
	}
	eff.Since = p.noteMode(eff.Mode)
	return eff
}

// noteMode records the derived mode and returns the instant the CURRENT
// mode was first observed (unchanged while the mode holds; re-stamped on a
// transition), from the injectable clock.
func (p *Pool) noteMode(mode string) string {
	p.modeMu.Lock()
	defer p.modeMu.Unlock()
	if p.modeLast != mode || p.modeSince == "" {
		p.modeLast, p.modeSince = mode, nowRFC3339()
	}
	return p.modeSince
}

// fireFallbackAlert delivers the upstream_pool_down alert on a fallback
// transition. Package-level seam so tests can capture transitions
// SYNCHRONOUSLY instead of listening on the process-global alerts sink.
var fireFallbackAlert = func(detail string) {
	go alerts.Fire("upstream_pool_down", alerts.Payload{
		Detail: detail,
		Source: "upstream",
	})
}

// noteDirectFallback records that a request needed a parent proxy but none
// was eligible. The counter increments per request; the log line + webhook
// alert fire once per transition INTO the fallback state.
func (p *Pool) noteDirectFallback() {
	p.fallbackTotal.Add(1)
	if !p.fallbackActive.Swap(true) {
		obs.Printf("Upstream: NO eligible parent proxy — failing open to DIRECT egress (parent-proxy chain bypassed)")
		const detail = "no eligible parent proxy (unhealthy, credential-ineligible or circuit-open); egress is DIRECT (parent-proxy chain bypassed)"
		if h := FallbackAlertHook; h != nil {
			h(detail)
		} else {
			fireFallbackAlert(detail)
		}
	}
}

// noteUpstreamAvailable clears the direct-fallback state when an eligible
// proxy reappears.
func (p *Pool) noteUpstreamAvailable() {
	if p.fallbackActive.Load() && p.fallbackActive.Swap(false) {
		obs.Printf("Upstream: eligible parent proxy available again — direct-egress fallback ended")
	}
}

// DirectFallback reports whether the pool is currently failing open to
// direct egress and how many requests have done so since startup.
func (p *Pool) DirectFallback() (active bool, total int64) {
	return p.fallbackActive.Load(), p.fallbackTotal.Load()
}

// List returns the effective pool statuses for the UI/API. URLs are
// credential-free authorities.
func (p *Pool) List() []Status {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]Status, len(p.proxies))
	for i, up := range p.proxies {
		pr := up.Probe()
		st := Status{
			ID: up.Entry.ID, URL: up.Entry.DisplayURL(), Authority: up.Entry.Authority(),
			Scheme: up.Entry.Scheme, Host: up.Entry.Host, Port: up.Entry.Port, Username: up.Entry.Username,
			Source: string(up.Entry.Source), Revision: up.Entry.Revision,
			CredentialState: up.CredentialState(), Probe: pr, Health: HealthOf(pr),
			Healthy: pr.Status == ProbeHealthy,
			// eligibleView, not eligible: this is the status read for the
			// UI/API, /api/diagnose, the egress row and the support bundle,
			// and it must not spend a tripped breaker's retry window
			// (CHAOS-133). Same verdict as the request path's predicate, so
			// this field's value and RetryAfterMs below are unchanged in
			// every state. Circuit is the field that changes: "half-open"
			// now means a REQUEST was admitted to retry this parent, instead
			// of being the value every tripped parent in the pool drifted to
			// within one reset timeout of anyone opening the panel.
			Eligible: up.eligibleView(),
			Circuit:  up.CB.State(),
			Failures: up.CB.Failures(),
		}
		if opened := up.CB.OpenedAt(); !opened.IsZero() {
			st.OpenedAtMs = opened.UnixMilli()
			_, timeout := up.CB.Params()
			if remaining := timeout - time.Since(opened); remaining > 0 {
				st.RetryAfterMs = remaining.Milliseconds()
			}
		}
		out[i] = st
	}
	return out
}

// authenticatedURL is the ONLY constructor of a credential-bearing proxy
// URL. It runs after eligibility: a configured credential whose authority
// hash matches is unsealed and placed in the URL userinfo; a credential-free
// entry yields its plain authority. The returned URL is handed to the
// transport and never stored.
func (p *Pool) authenticatedURL(up *Proxy) (*url.URL, error) {
	u := *up.URL
	if up.Entry.yamlSecret != "" {
		u.User = url.UserPassword(up.Entry.Username, up.Entry.yamlSecret)
		return &u, nil
	}
	if up.Entry.Credential == nil {
		return &u, nil
	}
	p.mu.RLock()
	key := p.key
	p.mu.RUnlock()
	pw, err := key.Unseal(up.Entry.Credential, up.Entry.ID, up.Entry.AuthorityHash())
	if err != nil {
		return nil, err
	}
	u.User = url.UserPassword(up.Entry.Username, pw)
	return &u, nil
}

// ProxyFunc returns an http.Transport-compatible proxy selector. When an
// eligible parent exists, it returns that parent's authenticated URL (built
// here and nowhere else); it returns nil (direct connection) otherwise.
//
// If the request context carries an Attribution slot (WithAttribution), the
// selected proxy is recorded there so the caller can feed the request's
// outcome back into that proxy's circuit breaker (CHAOS-11).
func (p *Pool) ProxyFunc() func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		up := p.Next()
		if req != nil {
			if a, ok := req.Context().Value(attributionKey{}).(*Attribution); ok {
				a.proxy.Store(up) // nil when falling back to direct — Record then no-ops
			}
		}
		if up == nil {
			return nil, nil // direct connection
		}
		u, err := p.authenticatedURL(up)
		if err != nil {
			// Eligibility said configured but the unwrap failed now (key
			// swapped underneath): never send unauthenticated, fall back.
			obs.Printf("Upstream: %s credential could not be unwrapped at selection; request falls back to DIRECT", up.Entry.Authority())
			p.noteDirectFallback()
			return nil, nil
		}
		return u, nil
	}
}

// ─── Request-outcome attribution (CHAOS-11) ──────────────────────────────────

// attributionKey is the context key carrying the per-request attribution slot.
type attributionKey struct{}

// Attribution records which pool proxy the transport selected for one
// request. Create with WithAttribution; ProxyFunc fills it during RoundTrip.
type Attribution struct {
	proxy atomic.Pointer[Proxy]
}

// WithAttribution returns a child context carrying a fresh attribution slot,
// plus the slot itself.
func WithAttribution(ctx context.Context) (context.Context, *Attribution) {
	a := &Attribution{}
	return context.WithValue(ctx, attributionKey{}, a), a
}

// Record feeds a completed request's outcome into the selected proxy's
// circuit breaker. Nil-safe on both the receiver and the slot's proxy.
//
// A context.Canceled error is deliberately NOT charged to the proxy (our
// client went away). Timeouts DO count. The error is never rendered — only
// its bounded reason class (a transport error can embed the proxy URL).
func (a *Attribution) Record(err error) {
	if a == nil {
		return
	}
	up := a.proxy.Load()
	if up == nil {
		return
	}
	switch {
	case err == nil:
		up.CB.RecordSuccess()
	case errors.Is(err, context.Canceled):
		// client abort — not evidence about the parent proxy
	default:
		if up.CB.RecordFailure() {
			threshold, timeout := up.CB.Params()
			obs.Printf("Upstream: circuit OPEN for %s after %d consecutive request failures (retry in %s; reason=%s)",
				up.Entry.Authority(), threshold, timeout, classifyTransportError(err))
		}
	}
}

// DefaultProbeTarget is the probe target used unless the operator sets
// another (config.yaml upstream.health_probe_url): a stable, minimal,
// plain-HTTP endpoint reachable THROUGH the parent proxy under test. It is a
// third party's endpoint, which is why it can be replaced.
const DefaultProbeTarget = "http://detectportal.firefox.com/success.txt"

// ValidateProbeTarget checks an operator-supplied probe target and returns it
// normalised. The target must be an absolute plain-HTTP URL with a host and
// no credentials.
//
// Plain HTTP only, deliberately: the pool chains only plain-HTTP requests to
// a parent (CONNECT egresses direct), so an https target would exercise a
// path real traffic never takes and report on the wrong thing.
//
// There is no private-address check. The parent proxy dials the target, not
// this process, and a site that cannot reach the public default needs to
// name an internal one. The value comes from the operator's own startup
// file, the same trust as the parent list itself.
func ValidateProbeTarget(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", errors.New("not a URL")
	}
	switch {
	case u.Scheme != "http":
		return "", errors.New("the scheme must be http (the probe tests the plain-HTTP path a parent proxy carries)")
	case u.Hostname() == "":
		return "", errors.New("the URL has no host")
	case u.User != nil:
		return "", errors.New("the URL must not carry credentials")
	case u.Fragment != "":
		return "", errors.New("the URL must not carry a fragment")
	}
	return u.String(), nil
}

// SetProbeTarget sets the URL health probes request through each parent.
// Empty restores DefaultProbeTarget. An invalid value is refused and the
// target in use is unchanged.
func (p *Pool) SetProbeTarget(raw string) error {
	target := ""
	if strings.TrimSpace(raw) != "" {
		v, err := ValidateProbeTarget(raw)
		if err != nil {
			return err
		}
		target = v
	}
	p.mu.Lock()
	p.probeTarget = target
	p.mu.Unlock()
	return nil
}

// ProbeTarget is the URL health probes request, and whether the operator set
// it (false: the built-in default is in use).
func (p *Pool) ProbeTarget() (target string, custom bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.probeTarget == "" {
		return DefaultProbeTarget, false
	}
	return p.probeTarget, true
}

// probeTimeout bounds one probe.
const probeTimeout = 5 * time.Second

// ProbeTimeout is the per-entry probe bound, exported so the admin frontend's
// manual-probe deadline (frontend/src/api/upstream.ts PROBE_PER_ENTRY_MS) can
// be pinned to it in lockstep; the engine itself reads probeTimeout.
const ProbeTimeout = probeTimeout

// HealthCheck probes every credential-eligible parent with the shared
// classifier and stores the bounded outcome. Credential-ineligible entries
// (unusable, mismatch, requiresReplacement) are not probed and keep their
// state. Every probe is bounded by probeTimeout (5 s per entry). The
// count-only summary is what a manual run audits.
func (p *Pool) HealthCheck(source string) ProbeSummary {
	p.mu.RLock()
	proxies := p.proxies
	p.mu.RUnlock()

	if source != ProbePeriodic {
		source = ProbeManual
	}
	var sum ProbeSummary
	for _, up := range proxies {
		if !up.credentialEligible() {
			sum.Skipped++
			continue
		}
		status, reason := p.probeOnce(up)
		prev := up.Probe()
		up.setProbe(ProbeState{Status: status, Reason: reason, CheckedAt: nowRFC3339(), Source: source})
		sum.Probed++
		if status == ProbeHealthy {
			sum.Healthy++
		} else {
			sum.Unhealthy++
		}
		if prev.Status != status || prev.Reason != reason {
			obs.Printf("Upstream: %s probe %s (reason=%s, source=%s)", up.Entry.Authority(), status, reason, source)
		}
	}
	return sum
}

// probeOnce runs one bounded probe through the given parent and returns the
// classified outcome. The authenticated proxy URL is constructed ONLY inside
// the transport's proxy selector (probeProxySelector), after the entry's
// credential eligibility is re-checked, and never leaves the transport: the
// response body is drained (≤1 KiB) and discarded and the transport error
// is classified, never rendered.
func (p *Pool) probeOnce(up *Proxy) (status, reason string) {
	client := &http.Client{
		Timeout:   probeTimeout,
		Transport: p.probeTransportFor(up),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	target, _ := p.ProbeTarget()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, http.NoBody)
	if err != nil {
		return ProbeUnhealthy, ReasonConnectFailed
	}
	resp, err := client.Do(req)
	if resp != nil {
		defer drainAndClose(resp)
	}
	return ClassifyProbe(resp, err)
}

// probeProxySelector is the narrowly scoped transport selector for ONE
// probe: it re-checks credential eligibility and only then builds the
// authenticated URL, exactly like ProxyFunc does for a real request.
func (p *Pool) probeProxySelector(up *Proxy) func(*http.Request) (*url.URL, error) {
	return func(*http.Request) (*url.URL, error) {
		if !up.credentialEligible() {
			return nil, errProbeIneligible
		}
		return p.authenticatedURL(up)
	}
}

// ProbeTransport is a TEST-ONLY seam: when non-nil it supplies the
// round-tripper the health probe uses for a given parent (identified by its
// CREDENTIAL-FREE authority URL — the seam never sees a password), so a test
// can inject a deterministic probe outcome without a network. Production
// leaves it nil.
var ProbeTransport func(authority *url.URL) http.RoundTripper

// FallbackAlertHook is a TEST-ONLY seam: when non-nil it receives the
// direct-fallback transition instead of the asynchronous production alert.
var FallbackAlertHook func(detail string)

// probeTransportFor builds the probe transport for one parent. The TEST
// seam receives the CREDENTIAL-FREE authority URL only; the production
// transport resolves the authenticated URL inside its proxy selector.
func (p *Pool) probeTransportFor(up *Proxy) http.RoundTripper {
	if h := ProbeTransport; h != nil {
		// The seam identifies the parent by scheme://host:port — no
		// userinfo of any kind ever reaches it.
		display, _ := url.Parse(up.Entry.DisplayURL())
		return h(display)
	}
	return &http.Transport{
		Proxy:             p.probeProxySelector(up),
		DisableKeepAlives: true,
	}
}

// RunHealthCheckLoop runs pool.HealthCheck at the given interval until ctx is
// cancelled, stopping the underlying ticker on exit. Returns immediately for
// a nil pool or a non-positive interval. P1.3 / S4.UpstreamHealth.
func RunHealthCheckLoop(ctx context.Context, pool *Pool, interval time.Duration) {
	if pool == nil || interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// CHAOS-24: contain the ROUND. This loop is what closes a tripped
			// breaker, so if it dies the pool can never recover a parent proxy
			// and egress stays on the direct fail-open path indefinitely.
			obs.SafeCall("upstream_health", func() { pool.HealthCheck(ProbePeriodic) })
		}
	}
}

// boundedReason renders a typed pool error as a bounded reason string
// (never an authority, URL or credential).
func boundedReason(err error) string {
	var dup *DuplicateAuthorityError
	if errors.As(err, &dup) {
		return fmt.Sprintf("duplicate_authority count=%d", dup.Count)
	}
	var inv *InvalidEntryError
	if errors.As(err, &inv) {
		if inv.ID != "" {
			return "invalid_entry id=" + inv.ID
		}
		return fmt.Sprintf("invalid_entry index=%d", inv.Index)
	}
	return "invalid_entry"
}

// ─── Config types ────────────────────────────────────────────────────────────

// Entry is one parent proxy from config.yaml (credential-free URL).
type Entry struct {
	URL string `yaml:"url" json:"url"`
}

// Config is the "upstream" section of config.yaml.
type Config struct {
	Proxies        []Entry `yaml:"proxies" json:"proxies"`
	HealthInterval string  `yaml:"health_interval" json:"healthInterval"` // Go duration
	// HealthProbeURL replaces the URL health probes request through each
	// parent. Empty = DefaultProbeTarget. See ValidateProbeTarget.
	HealthProbeURL string `yaml:"health_probe_url" json:"healthProbeUrl,omitempty"`
	CircuitBreaker struct {
		Threshold int    `yaml:"threshold" json:"threshold"` // failures before open
		Timeout   string `yaml:"timeout" json:"timeout"`     // Go duration
	} `yaml:"circuit_breaker" json:"circuitBreaker"`
}

// Status is returned by the admin API (credential-free).
type Status struct {
	ID        string `json:"id"`
	URL       string `json:"url"` // legacy field: scheme://host:port, NO userinfo (username is its own field)
	Authority string `json:"authority"`
	Scheme    string `json:"scheme"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Username  string `json:"username,omitempty"`
	Source    string `json:"source"`
	Revision  int64  `json:"revision"`
	// CredentialState is derived (C4): none | configured | unusable | mismatch.
	CredentialState string     `json:"credentialState"`
	Probe           ProbeState `json:"probe"`   // compatibility alias of health
	Health          Health     `json:"health"`  // contracted health truth (status/reason/lastProbeAt/source)
	Healthy         bool       `json:"healthy"` // legacy: probe == healthy
	Eligible        bool       `json:"eligible"`
	Circuit         string     `json:"circuit"`
	// Failures is the current consecutive-failure count tracked by the
	// circuit breaker (resets to 0 on RecordSuccess).
	Failures int64 `json:"failures"`
	// OpenedAtMs is when the circuit last tripped open, as Unix
	// milliseconds; 0 when the circuit is closed.
	OpenedAtMs int64 `json:"openedAtMs,omitempty"`
	// RetryAfterMs is the remaining time (ms) until the breaker allows a
	// half-open probe; 0 when the circuit is not open.
	RetryAfterMs int64 `json:"retryAfterMs,omitempty"`
}

// FormatSummary returns a log-friendly summary like "2 proxies (parent1:3128, parent2:3128)".
func FormatSummary(entries []Entry) string {
	if len(entries) == 0 {
		return "direct"
	}
	hosts := make([]string, len(entries))
	for i, e := range entries {
		if u, err := url.Parse(e.URL); err == nil {
			hosts[i] = u.Host
		} else {
			hosts[i] = "invalid"
		}
	}
	return fmt.Sprintf("%d proxies (%s)", len(entries), strings.Join(hosts, ", "))
}

// ─── Test isolation ──────────────────────────────────────────────────────────

// PoolState is a full Pool snapshot for test hermeticity (pair Snapshot with
// Restore around a test that mutates the process-global pool).
type PoolState struct {
	YAML        []ManagedEntry
	Doc         Document
	Key         *Keyring
	KeyErr      string
	CBThreshold int
	CBTimeout   time.Duration
}

// Snapshot captures the pool's configuration (not its probe/breaker state).
func (p *Pool) Snapshot() PoolState {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return PoolState{YAML: cloneEntries(p.yaml), Doc: p.doc.Clone(), Key: p.key, KeyErr: p.keyErr, CBThreshold: p.cbThreshold, CBTimeout: p.cbTimeout}
}

// Restore resets the pool to a captured state and rebuilds the effective
// pool from it (probe/breaker state starts fresh).
func (p *Pool) Restore(st PoolState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.yaml = cloneEntries(st.YAML)
	p.doc = st.Doc.Clone()
	p.key, p.keyErr = st.Key, st.KeyErr
	p.cbThreshold, p.cbTimeout = st.CBThreshold, st.CBTimeout
	p.proxies = nil
	p.fallbackTotal.Store(0)
	p.rebuildLocked()
	p.resetManualProbe()
}
