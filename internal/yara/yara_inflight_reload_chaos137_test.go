package yara

// yara_inflight_reload_chaos137_test.go — CHAOS-137: the in-flight gauge is
// the fail-closed saturation cap's ONLY backstop, and a rule reload used to
// corrupt it.
//
// yaraInflight is booked by charge() and given back by releaseCharge(), exactly
// once each, CAS-guarded (regexrunner.go). LoadDir used to end with a blind
// yaraInflight.Store(0), which is unsynchronized with every charge an abandoned
// match worker still holds: the worker releases later, so the gauge ends up
// negative by the number of outstanding charges and STAYS there until the next
// reload. yaraSaturationCheck decides with `inflight < limit`, so a gauge at -N
// admits N concurrent abandoned matches beyond the operator's configured cap —
// a fail-closed control loosened by an ordinary administrative action, since
// every WriteRule and DeleteRule ends in its own LoadDir (ui_security.go).
//
// These gates assert ABSOLUTE values rather than deltas, so each one pins the
// gauge to a known base first and restores the previous value on cleanup. Other
// tests in this package drive yaraInflight with Store() to simulate saturation
// and -shuffle can place them anywhere; the base/restore makes that harmless.

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

// pinInflightBase settles any draining worker, then zeroes the gauge for the
// duration of the test and restores what was there before.
func pinInflightBase(t *testing.T) {
	t.Helper()
	prev := inflightBaseline(t)
	yaraInflight.Store(0)
	t.Cleanup(func() { yaraInflight.Store(prev) })
}

// wedgeMatches replaces the match seam with one that blocks until the returned
// func is called, so a match can be held mid-flight deterministically instead
// of racing a real runaway regex. The seam is restored and every wedged worker
// released on cleanup, so no goroutine outlives the test.
func wedgeMatches(t *testing.T) (release func()) {
	t.Helper()
	gate := make(chan struct{})
	orig := yaraMatchFn
	yaraMatchFn = func(*regexp.Regexp, []byte) bool {
		<-gate
		return false
	}
	var closed bool
	release = func() {
		if !closed {
			closed = true
			close(gate)
		}
	}
	t.Cleanup(func() {
		yaraMatchFn = orig
		release()
	})
	return release
}

// abandonOneMatch drives ONE match through the real production path
// (scanCtx.matchRegex -> charge -> timer fires -> abandon) and returns the
// abandoned runner, still wedged inside the match and still holding its charge.
// This is exactly the state a ReDoS-shaped pattern leaves behind.
//
// The runner is created up front so the test keeps the pointer: matchRegex
// nils c.runner when it abandons one, and the pointer is what makes the
// release observable without polling a shared counter for a value that is
// legitimately transient.
func abandonOneMatch(t *testing.T) *regexRunner {
	t.Helper()
	c := &scanCtx{}
	c.runner = newRegexRunner(time.Hour) // matchRegex re-arms it below
	r := c.runner
	re := regexp.MustCompile(`chaos137-never-matches`)
	// Fails closed on the timeout under the default posture; the verdict is not
	// what this test is about, the charge the abandoned worker still holds is.
	_ = c.matchRegex(re, []byte("body"), 20*time.Millisecond)
	if c.runner != nil {
		t.Fatal("setup: the match was expected to time out and abandon its worker")
	}
	if !r.charged.Load() {
		t.Fatal("setup: an abandoned worker must still hold its in-flight charge")
	}
	return r
}

// settleInflight waits for the gauge to stop moving and returns where it
// settled. It deliberately does NOT wait for a particular value: the whole
// point of this round is that the gauge can settle somewhere it must never be,
// and a helper that waits for 0 would accept the transient 0 the blind reset
// produces on its way to -N.
func settleInflight(t *testing.T) int64 {
	t.Helper()
	last := yaraInflight.Load()
	stable := 0
	for i := 0; i < 300; i++ {
		time.Sleep(10 * time.Millisecond)
		now := yaraInflight.Load()
		if now == last {
			stable++
			if stable >= 5 {
				return now
			}
			continue
		}
		last, stable = now, 0
	}
	return last
}

// loadRuleDir writes one valid rule and reloads it through the real LoadDir,
// which is what every admin WriteRule/DeleteRule ends in.
func loadRuleDir(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	src := "rule CHAOS137Reload\n{\n    strings:\n        $a = \"EICAR\"\n    condition:\n        any of them\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "chaos137.yar"), []byte(src), 0o600); err != nil {
		t.Fatalf("write rule: %v", err)
	}
	y := &RuleSet{}
	if err := y.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if n := len(y.Names()); n != 1 {
		t.Fatalf("loaded %d rules, want 1 — the reload must be a real one", n)
	}
}

// TestCHAOS137_ReloadDuringAbandonedMatchKeepsTheGaugeHonest is the primary
// gate and the reproduction. Three real abandoned workers hold three charges; a
// rule reload lands between the charges and their releases; the gauge must
// still read 3, and must come back to exactly 0 once the workers finish —
// never negative.
//
// On the unfixed tree the reload drove it 3 -> 0 and the three releases then
// took it to -3, where it stayed.
func TestCHAOS137_ReloadDuringAbandonedMatchKeepsTheGaugeHonest(t *testing.T) {
	pinInflightBase(t)
	release := wedgeMatches(t)

	const charges = 3
	runners := make([]*regexRunner, 0, charges)
	for i := 0; i < charges; i++ {
		runners = append(runners, abandonOneMatch(t))
	}
	if got := yaraInflight.Load(); got != charges {
		t.Fatalf("setup: in-flight = %d, want %d abandoned charges outstanding", got, charges)
	}

	loadRuleDir(t)

	if got := yaraInflight.Load(); got != charges {
		t.Errorf("after reload: in-flight = %d, want %d — a reload must not write a counter "+
			"it does not own; the abandoned workers are still burning CPU and are exactly "+
			"what the cap exists to count", got, charges)
	}

	release()
	for _, r := range runners {
		waitReleased(t, r)
	}
	if got := settleInflight(t); got != 0 {
		t.Errorf("once every abandoned match had finished, in-flight settled at %d, want 0 — "+
			"a gauge below zero admits that many concurrent matches beyond the operator's "+
			"cap, because yaraSaturationCheck decides with inflight < limit", got)
	}
}

// TestCHAOS137_NegativeGaugeLoosensTheFailClosedCap is the consequence, stated
// as an executable claim rather than as prose: the saturation gate is computed
// from the gauge alone, so a gauge below zero is extra headroom. It is a
// CONTROL for the gate above — it does not depend on the fix, and documents
// precisely what the corruption bought an attacker.
func TestCHAOS137_NegativeGaugeLoosensTheFailClosedCap(t *testing.T) {
	pinInflightBase(t)
	prevMax := GetMaxInflight()
	t.Cleanup(func() { SetMaxInflight(prevMax) })
	SetMaxInflight(4)

	// At the cap the engine refuses, which is the fail-closed posture working.
	if saturated, _ := yaraSaturationCheck(4); !saturated {
		t.Fatal("inflight == limit must saturate: the cap is the fail-closed control")
	}
	// Three charges lost to a reload read as -3, and the same four concurrent
	// matches now sail through: 4 + (-3) = 1 < 4.
	if saturated, _ := yaraSaturationCheck(-3); saturated {
		t.Fatal("control: a negative gauge is expected to pass the gate — that is why it must be impossible")
	}
	if saturated, _ := yaraSaturationCheck(0); saturated {
		t.Fatal("an honest zero gauge must admit work")
	}
}

// TestCHAOS137_OrdinaryReloadLeavesTheGaugeAtZero is the negative control: the
// common case — a reload with nothing in flight — is unchanged by the fix, so
// removing the reset cannot be mistaken for having loosened anything.
func TestCHAOS137_OrdinaryReloadLeavesTheGaugeAtZero(t *testing.T) {
	pinInflightBase(t)
	loadRuleDir(t)
	if got := yaraInflight.Load(); got != 0 {
		t.Errorf("in-flight after an idle reload = %d, want 0", got)
	}
}

// TestCHAOS137_CompletedMatchesSurviveAReloadAtZero pins the OTHER direction:
// matches that ran to completion before the reload have already given their
// charges back, so the reload has nothing to forgive and the gauge is 0 both
// before and after. This is the state the removed reset was written for, and it
// needed no reset to reach.
func TestCHAOS137_CompletedMatchesSurviveAReloadAtZero(t *testing.T) {
	pinInflightBase(t)
	re := regexp.MustCompile(`chaos137-absent`)
	for i := 0; i < 3; i++ {
		if matchRegexWithTimeout(re, []byte("clean body"), 5*time.Second) {
			t.Fatal("a pattern that does not occur must not match")
		}
	}
	if got := yaraInflight.Load(); got != 0 {
		t.Fatalf("completed matches must release their charges: in-flight = %d, want 0", got)
	}
	loadRuleDir(t)
	if got := yaraInflight.Load(); got != 0 {
		t.Errorf("in-flight after reload = %d, want 0", got)
	}
}

// ── the backstop ──────────────────────────────────────────────────────────────

// TestCHAOS137_CapacityDecisionNeverReadsANegativeGauge pins the defence in
// depth. Removing the reload reset makes the counter correct; this makes the
// CAP robust against any future writer getting it wrong again, because the cap
// has no structural backstop of its own (unlike internal/scanner, whose bound
// is a channel semaphore with the counter beside it as a gauge).
func TestCHAOS137_CapacityDecisionNeverReadsANegativeGauge(t *testing.T) {
	pinInflightBase(t)
	before := InflightUnderflows()

	yaraInflight.Store(-7)
	if got := inflightForDecision(); got != 0 {
		t.Errorf("a capacity decision read %d from a gauge of -7, want 0 — a negative gauge "+
			"is headroom past the operator's cap and the clamp may only tighten", got)
	}
	if got := InflightUnderflows() - before; got != 1 {
		t.Errorf("underflow corrections = %d, want 1 — the correction must be reported, "+
			"not swallowed, or the bug it conceals is invisible", got)
	}

	// The honest path is untouched and costs no correction.
	yaraInflight.Store(11)
	if got := inflightForDecision(); got != 11 {
		t.Errorf("a capacity decision read %d from a gauge of 11, want 11", got)
	}
	if got := InflightUnderflows() - before; got != 1 {
		t.Errorf("underflow corrections = %d after a healthy read, want 1", got)
	}
}

// TestCHAOS137_InflightReportsTheRawGauge pins the other half of that decision:
// the OPERATOR surface must not launder a counter that has gone wrong. The
// clamp belongs to the capacity decision, where it can only fail safe; the
// gauge an operator reads stays honest, and yara_inflight_underflows is what
// explains a value they should never see.
func TestCHAOS137_InflightReportsTheRawGauge(t *testing.T) {
	pinInflightBase(t)
	yaraInflight.Store(-2)
	if got := Inflight(); got != -2 {
		t.Errorf("Inflight() = %d, want the raw -2 — the status surface must not hide a "+
			"counter that has gone wrong behind a clamp", got)
	}
}

// TestCHAOS137_SaturationStillRefusesAtTheCap is the regression control for the
// fix itself: the clamp and the removed reset must not have loosened the cap
// they exist to protect. An honest gauge at the limit still refuses, and the
// posture still decides the verdict.
func TestCHAOS137_SaturationStillRefusesAtTheCap(t *testing.T) {
	pinInflightBase(t)
	prevMax := GetMaxInflight()
	prevPosture := GetOnSaturation()
	t.Cleanup(func() {
		SetMaxInflight(prevMax)
		SetOnSaturation(prevPosture)
	})
	SetMaxInflight(4)

	SetOnSaturation(FailClosed)
	saturated, result := yaraSaturationCheck(inflightAt(t, 4))
	if !saturated || !result {
		t.Errorf("at the cap with fail_closed: saturated=%v result=%v, want true/true", saturated, result)
	}
	SetOnSaturation(FailOpenWithAlert)
	saturated, result = yaraSaturationCheck(inflightAt(t, 4))
	if !saturated || result {
		t.Errorf("at the cap with fail_open_with_alert: saturated=%v result=%v, want true/false", saturated, result)
	}
	// One below the cap is ordinary traffic and must never be refused.
	if saturated, _ := yaraSaturationCheck(inflightAt(t, 3)); saturated {
		t.Error("below the cap must not saturate: refusing clean traffic is the cost of over-tightening")
	}
}

// inflightAt sets the gauge and returns what a capacity decision would read
// from it, so the gates above exercise the real read path rather than passing a
// literal past it.
func inflightAt(t *testing.T, n int64) int64 {
	t.Helper()
	yaraInflight.Store(n)
	return inflightForDecision()
}
