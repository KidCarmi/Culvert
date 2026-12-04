package upstream

// chaos133_breaker_observer_test.go — CHAOS-133: the parent-proxy circuit
// breaker's open→half-open transition must be performed by the REQUEST path
// and by nothing else.
//
// CircuitBreaker.Allow is not a predicate. Its open arm performs the
// CompareAndSwap into half-open that is this breaker's only route back to
// service. Proxy.eligible called it, and eligible was the predicate used by
// BOTH Pool.Next and the read-only status surfaces Pool.List and
// Pool.Effective — so the six production readers built on those two
// (/api/diagnose, the support bundle's posture collector, the egress
// diagnostics row, the operator-contract row and the admin Upstream panel,
// which polls while a manual probe run is in flight) each spent the recovery
// transition of every tripped breaker in the pool with no request behind it.
//
// Two consequences, both measured before the fix:
//
//  1. ONE List() call, one reset timeout after a trip, left the breaker at
//     half-open and reported circuit="half-open" for a parent nothing had
//     retried. Because half-open has no exit of its own — Pool.HealthCheck
//     never touches the breaker and Attribution.Record deliberately charges
//     nothing for a client abort — every tripped parent in the pool drifted
//     to the "half-open" label within one timeout of anyone opening the
//     panel and stayed there, so the field that exists to show the trip
//     converged to one uninformative value.
//  2. The retry window itself was counted by nothing and logged by nothing
//     (the trip logs once per trip at Attribution.Record; the attempt to
//     recover logged nothing), so an operator could not tell a breaker that
//     was probing from one that was parked.
//
// The gates below pin the verdict as IDENTICAL (Eligible, and therefore
// /api/diagnose's usable_count and OK, must not move) while the transition
// becomes the request path's alone.

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// chaos133Timeout is long enough that no test in this file can drift out of
// the open window by being descheduled: every "the reset timeout elapsed"
// step BACK-DATES openedAt instead of sleeping, so the gates are
// deterministic and the arms that assert the breaker is still holding have
// seconds of slack rather than milliseconds (the same technique CHAOS-84's
// clock_rollback_test.go uses, and faithful because back-dating drives the
// exact int64 stamp the production arm reads).
const chaos133Timeout = 30 * time.Second

// elapseResetWindow back-dates the trip stamp so the breaker's reset timeout
// has provably elapsed, without waiting for it.
func elapseResetWindow(t *testing.T, cb *CircuitBreaker) {
	t.Helper()
	_, timeout := cb.Params()
	cb.openedAt.Store(time.Now().Add(-2 * timeout).UnixMilli())
}

// trippedPool returns a one-parent pool whose probe says healthy and whose
// breaker is tripped open, plus the parent.
func trippedPool(t *testing.T, timeout time.Duration) (*Pool, *Proxy) {
	t.Helper()
	p := newAttribPool(t, 1, timeout, "http://parent.test:3128")
	up := p.proxies[0]
	up.setProbe(ProbeState{Status: ProbeHealthy, CheckedAt: nowRFC3339()})
	if !up.CB.RecordFailure() {
		t.Fatal("RecordFailure did not trip the breaker open")
	}
	if got := up.CB.State(); got != "open" {
		t.Fatalf("breaker state after the trip = %q, want %q", got, "open")
	}
	return p, up
}

// TestChaos133_StatusReadDoesNotHalfOpenTheBreaker is the DEFECT gate for
// Pool.List: the UI/API status read must not spend the retry window.
func TestChaos133_StatusReadDoesNotHalfOpenTheBreaker(t *testing.T) {
	const timeout = chaos133Timeout
	p, up := trippedPool(t, timeout)

	elapseResetWindow(t, up.CB) // the reset timeout elapses; NO request is made

	list := p.List()
	if len(list) != 1 {
		t.Fatalf("List() returned %d entries, want 1", len(list))
	}
	if got := up.CB.State(); got != "open" {
		t.Fatalf("one List() read left the breaker at %q: the status surface spent the "+
			"open→half-open transition that exists to authorize ONE retry REQUEST, and "+
			"no request was made", got)
	}
	if got := list[0].Circuit; got != "open" {
		t.Fatalf("List()[0].Circuit = %q, want %q: reporting half-open for a parent "+
			"nothing has retried makes the field the reader's own side effect", got, "open")
	}
	// The verdict itself must not have moved: Eligible is what
	// /api/diagnose's usable_count and OK are derived from.
	if !list[0].Eligible {
		t.Fatal("List()[0].Eligible = false after the reset timeout elapsed: the view " +
			"predicate changed the verdict instead of only dropping the side effect " +
			"(usable_count and OK on /api/diagnose would move with it)")
	}
	// Repeated polling must not drift it either.
	for i := 0; i < 20; i++ {
		_ = p.List()
	}
	if got := up.CB.State(); got != "open" {
		t.Fatalf("after 20 status polls the breaker is %q, want %q", got, "open")
	}
}

// TestChaos133_EffectiveDoesNotHalfOpenTheBreaker is the same gate for the
// mode derivation, which is the other read-only caller of the predicate.
func TestChaos133_EffectiveDoesNotHalfOpenTheBreaker(t *testing.T) {
	const timeout = chaos133Timeout
	p, up := trippedPool(t, timeout)
	elapseResetWindow(t, up.CB)

	eff := p.Effective()
	if got := up.CB.State(); got != "open" {
		t.Fatalf("Effective() left the breaker at %q, want %q", got, "open")
	}
	// Unchanged verdict ⇒ unchanged mode: the parent still counts as
	// eligible once its reset timeout has elapsed.
	if eff.Eligible != 1 || eff.Mode != ModeChained {
		t.Fatalf("Effective() = {mode:%s eligible:%d}, want {mode:%s eligible:1}: the "+
			"view predicate must report the same verdict the request path would",
			eff.Mode, eff.Eligible, ModeChained)
	}
}

// TestChaos133_SupportAndDiagnosticsReadsAreIdempotent pins the property the
// three purity claims in main depend on ("no outbound I/O", "no dial",
// "Report-only"): reading the status any number of times, in any order, must
// leave the breaker exactly where a reader found it.
func TestChaos133_SupportAndDiagnosticsReadsAreIdempotent(t *testing.T) {
	const timeout = chaos133Timeout
	p, up := trippedPool(t, timeout)
	elapseResetWindow(t, up.CB)

	before := up.CB.State()
	beforeHalfOpens := HalfOpenEntriesTotal()
	for i := 0; i < 10; i++ {
		_ = p.List()
		_ = p.Effective()
		_, _ = p.DirectFallback()
	}
	if after := up.CB.State(); after != before {
		t.Fatalf("breaker moved %q → %q across pure status reads", before, after)
	}
	if got := HalfOpenEntriesTotal() - beforeHalfOpens; got != 0 {
		t.Fatalf("status reads counted %d half-open entries, want 0: the counter must "+
			"mean a retry was ATTEMPTED, not that somebody looked", got)
	}
}

// TestChaos133_RequestPathStillHalfOpensAndRecovers is the NEGATIVE CONTROL:
// the fix must not turn the breaker into one that never recovers. The request
// path's predicate still performs the transition, and a success still closes
// the circuit.
func TestChaos133_RequestPathStillHalfOpensAndRecovers(t *testing.T) {
	const timeout = chaos133Timeout
	p, up := trippedPool(t, timeout)

	if p.Next() != nil {
		t.Fatal("Next() selected a parent whose breaker is open inside its reset timeout")
	}
	elapseResetWindow(t, up.CB)

	got := p.Next()
	if got != up {
		t.Fatalf("Next() = %v after the reset timeout, want the tripped parent: the "+
			"request path no longer performs the open→half-open transition, so the "+
			"breaker never recovers and egress stays on the direct-fallback path", got)
	}
	if st := up.CB.State(); st != "half-open" {
		t.Fatalf("breaker state after the admitted retry = %q, want %q", st, "half-open")
	}

	// The retry's outcome still decides.
	a := &Attribution{}
	a.proxy.Store(up)
	a.Record(nil)
	if st := up.CB.State(); st != "closed" {
		t.Fatalf("a successful retry left the breaker at %q, want %q", st, "closed")
	}
}

// TestChaos133_HalfOpenEntryIsCountedOncePerWindow pins the observability the
// retry window never had, and pins it to the TRANSITION rather than to the
// state: however many callers race, exactly one is charged, and a breaker
// that is already half-open charges nothing further.
func TestChaos133_HalfOpenEntryIsCountedOncePerWindow(t *testing.T) {
	const timeout = chaos133Timeout
	cb := newCircuitBreaker(1, timeout)
	cb.RecordFailure()
	elapseResetWindow(t, cb)

	base := HalfOpenEntriesTotal()

	// A barrier so the racers load the state together rather than one at a
	// time; several trials because this arm is a PROBABILISTIC pin, not a
	// deterministic one. Only a caller that observes circuitOpen and then
	// LOSES the CompareAndSwap can expose a `halfOpened` that is not the CAS
	// result, and nothing in this package can schedule that interleaving on
	// demand. Recorded as such in the review doc rather than dressed up: the
	// residual it leaves is bounded to a few extra increments and log lines
	// inside one retry window, never a behaviour change.
	const (
		trials  = 64
		racers  = 64
		wantOne = 1
	)
	for trial := 0; trial < trials; trial++ {
		if trial > 0 {
			cb = newCircuitBreaker(1, timeout)
			cb.RecordFailure()
			elapseResetWindow(t, cb)
		}
		var transitions atomic.Int64
		release := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(racers)
		for i := 0; i < racers; i++ {
			go func() {
				defer wg.Done()
				<-release
				if _, halfOpened := cb.AllowRequest(); halfOpened {
					transitions.Add(1)
				}
			}()
		}
		close(release)
		wg.Wait()
		if got := transitions.Load(); got != wantOne {
			t.Fatalf("trial %d: %d of %d concurrent callers reported performing the "+
				"open→half-open transition, want exactly 1: the counter and the log "+
				"line would multiply one retry window into %d", trial, got, racers, got)
		}
	}
	// AllowRequest is the breaker's own call and does not touch the pool
	// counter; eligible() is what charges it.
	if got := HalfOpenEntriesTotal() - base; got != 0 {
		t.Fatalf("CircuitBreaker.AllowRequest charged the pool counter directly (%d): "+
			"the count belongs to Proxy.eligible, which knows the parent to name in "+
			"the log line", got)
	}
}

// TestChaos133_EligibleChargesTheRetryWindow pins the other half: the request
// path's predicate is what counts it, once.
func TestChaos133_EligibleChargesTheRetryWindow(t *testing.T) {
	const timeout = chaos133Timeout
	_, up := trippedPool(t, timeout)
	elapseResetWindow(t, up.CB)

	base := HalfOpenEntriesTotal()
	if !up.eligible() {
		t.Fatal("eligible() refused the parent after its reset timeout elapsed")
	}
	if got := HalfOpenEntriesTotal() - base; got != 1 {
		t.Fatalf("eligible() charged %d half-open entries, want 1", got)
	}
	// Still half-open: further calls are inside the same window.
	for i := 0; i < 5; i++ {
		_ = up.eligible()
	}
	if got := HalfOpenEntriesTotal() - base; got != 1 {
		t.Fatalf("calls inside the SAME retry window charged %d entries, want 1: the "+
			"counter would then measure traffic, not windows", got)
	}
}

// TestChaos133_PermitsMirrorsAllowInEveryState is the differential oracle.
// Permits is only safe to put on the status surfaces if it answers exactly
// what Allow answers; each case uses a SEPARATE breaker so consulting the
// oracle cannot perturb the subject.
func TestChaos133_PermitsMirrorsAllowInEveryState(t *testing.T) {
	const timeout = chaos133Timeout

	cases := []struct {
		name string
		arm  func(cb *CircuitBreaker)
	}{
		{"closed", func(*CircuitBreaker) {}},
		{"open inside the reset timeout", func(cb *CircuitBreaker) { cb.RecordFailure() }},
		{"open past the reset timeout", func(cb *CircuitBreaker) {
			cb.RecordFailure()
			elapseResetWindow(t, cb)
		}},
		{"open across a backward clock step", func(cb *CircuitBreaker) {
			cb.RecordFailure()
			cb.openedAt.Store(time.Now().Add(time.Hour).UnixMilli())
		}},
		{"half-open", func(cb *CircuitBreaker) {
			cb.RecordFailure()
			elapseResetWindow(t, cb)
			cb.Allow()
		}},
	}
	for _, tc := range cases {
		subject, oracle := newCircuitBreaker(1, timeout), newCircuitBreaker(1, timeout)
		tc.arm(subject)
		tc.arm(oracle)
		want := oracle.Allow() // spends the oracle's transition, never the subject's
		got := subject.Permits()
		if got != want {
			t.Fatalf("%s: Permits() = %v, Allow() = %v — the status surfaces would "+
				"report a different verdict from the request path", tc.name, got, want)
		}
		// And the subject is untouched by having been asked.
		stateBefore := subject.State()
		_ = subject.Permits()
		if subject.State() != stateBefore {
			t.Fatalf("%s: Permits() changed the state %q → %q", tc.name, stateBefore, subject.State())
		}
	}
}

// TestChaos133_PermitsDoesNotReanchorTheTripStamp is the clock-rollback arm
// of the purity property, and a CHAOS-84 negative control. The request path
// re-anchors openedAt across a backward step so the open window is bounded;
// a status poll that did the same would push the trip instant forward on
// every scrape and the breaker would never half-open at all.
func TestChaos133_PermitsDoesNotReanchorTheTripStamp(t *testing.T) {
	cb := newCircuitBreaker(1, time.Hour)
	cb.RecordFailure()
	future := time.Now().Add(time.Hour).UnixMilli()
	cb.openedAt.Store(future)

	for i := 0; i < 10; i++ {
		if cb.Permits() {
			t.Fatal("Permits() admitted a request on a negative open interval")
		}
	}
	if got := cb.openedAt.Load(); got != future {
		t.Fatalf("Permits() re-anchored openedAt (%d → %d): a monitoring poll would "+
			"own CHAOS-84's recovery bound and could restart it on every scrape", future, got)
	}
	// The request path still owns the re-anchor.
	if cb.Allow() {
		t.Fatal("Allow() half-opened instantly on the step itself")
	}
	if cb.openedAt.Load() == future {
		t.Fatal("Allow() no longer re-anchors openedAt across a backward step (CHAOS-84)")
	}
}

// TestChaos133_ParkedHalfOpenStaysDiagnosable records the state this round
// deliberately does NOT change, and pins the signal that makes it legible.
//
// A half-open breaker has no exit of its own: HealthCheck never touches it
// and a client abort is deliberately not charged, so one whose outcome never
// arrives admits every request indefinitely. Re-opening it is REFUSED
// because open is this pool's fail-OPEN direction (Pool.Next falls back to
// direct when nothing is eligible), so the parked state keeps traffic
// contained on the parent chain. What was missing was the ability to tell it
// apart from a window that is probing right now — a flat
// HalfOpenEntriesTotal beside circuit="half-open".
func TestChaos133_ParkedHalfOpenStaysDiagnosable(t *testing.T) {
	const timeout = chaos133Timeout
	p, up := trippedPool(t, timeout)
	elapseResetWindow(t, up.CB)
	if !up.eligible() {
		t.Fatal("eligible() refused the parent after its reset timeout")
	}
	parkedAt := HalfOpenEntriesTotal()

	// The periodic probe finding the parent unreachable does not move it...
	_ = p.HealthCheck(ProbePeriodic)
	// ...nor do clients abandoning the stalled requests.
	for i := 0; i < 20; i++ {
		a := &Attribution{}
		a.proxy.Store(up)
		a.Record(context.Canceled)
	}
	// Time passing is not an exit either: back-date the stamp twice over.
	elapseResetWindow(t, up.CB)
	elapseResetWindow(t, up.CB)
	if st := up.CB.State(); st != "half-open" {
		t.Fatalf("parked breaker moved to %q: this round deliberately leaves the "+
			"pass-through state alone (see the file header) — changing it is a routing "+
			"decision about direct egress, not an observability fix", st)
	}
	if got := HalfOpenEntriesTotal(); got != parkedAt {
		t.Fatalf("the half-open counter advanced from %d to %d while the breaker sat "+
			"parked: a flat counter beside circuit=\"half-open\" is the ONLY signal "+
			"that distinguishes parked from probing", parkedAt, got)
	}
	// One charged failure is still the way out.
	a := &Attribution{}
	a.proxy.Store(up)
	a.Record(errors.New("dial tcp: i/o timeout"))
	if st := up.CB.State(); st != "open" {
		t.Fatalf("a charged failure left the parked breaker at %q, want %q", st, "open")
	}
}

// TestChaos133_EligibleViewMirrorsEligibleAcrossEveryGate is the FULL
// differential oracle, and it exists because the narrow one did not earn its
// keep. Mutations that made eligibleView drop the PROBE gate or the
// CREDENTIAL gate survived every other gate in this file: the first oracle
// only varied the breaker, which is the axis the fix touched, so it could not
// see the view predicate drifting on the two axes it merely copied.
//
// Drift there is not cosmetic. Eligible is what /api/diagnose turns into
// usable_count and OK, so a view predicate that ignored the credential gate
// would report a parent whose sealed credential this node cannot unwrap as a
// usable egress path — the exact misreport that row's own comment says it
// exists to prevent.
func TestChaos133_EligibleViewMirrorsEligibleAcrossEveryGate(t *testing.T) {
	const timeout = chaos133Timeout

	credStates := []string{
		CredentialNone, CredentialConfigured, CredentialUnusable,
		CredentialMismatch, CredentialRequiresReplacement,
	}
	probeStates := []string{ProbeUnprobed, ProbeHealthy, ProbeUnhealthy}
	breakerArms := []struct {
		name string
		arm  func(*Proxy)
	}{
		{"closed", func(*Proxy) {}},
		{"open inside the reset timeout", func(up *Proxy) { up.CB.RecordFailure() }},
		{"open past the reset timeout", func(up *Proxy) {
			up.CB.RecordFailure()
			elapseResetWindow(t, up.CB)
		}},
		{"half-open", func(up *Proxy) {
			up.CB.RecordFailure()
			elapseResetWindow(t, up.CB)
			up.CB.Allow()
		}},
	}

	for _, cs := range credStates {
		for _, ps := range probeStates {
			for _, ba := range breakerArms {
				// Two independent parents in the same arm: the oracle's call
				// may move its own breaker, never the subject's.
				p := newAttribPool(t, 1, timeout, "http://subject.test:3128", "http://oracle.test:3128")
				subject, oracle := p.proxies[0], p.proxies[1]
				for _, up := range []*Proxy{subject, oracle} {
					up.credState = cs
					up.setProbe(ProbeState{Status: ps, CheckedAt: nowRFC3339()})
					ba.arm(up)
				}
				want := oracle.eligible()
				got := subject.eligibleView()
				if got != want {
					t.Fatalf("cred=%s probe=%s breaker=%s: eligibleView() = %v, eligible() = %v — "+
						"the status surfaces would report a different verdict from the request path, "+
						"and usable_count/OK on /api/diagnose would move with it",
						cs, ps, ba.name, got, want)
				}
				if st := subject.CB.State(); ba.name != "half-open" && st == "half-open" {
					t.Fatalf("cred=%s probe=%s breaker=%s: asking eligibleView() moved the subject's "+
						"breaker to %q", cs, ps, ba.name, st)
				}
			}
		}
	}
}
