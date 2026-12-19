package yara

// The on_timeout / on_saturation posture is a verdict about a RULE, not about
// one string. These tests pin that a match the engine could not complete
// (in-flight cap, timeout, contained panic) is UNKNOWN inside the condition,
// and that the posture is applied once to the rule's result. Applying it per
// string, as the engine used to, inverts under `not`: fail_closed admitted a
// body that `$a and not $re` should have blocked, and fail_open_with_alert
// blocked one it should have admitted.

import (
	"regexp"
	"testing"
	"time"
)

const negatedRule = "        $a = \"evil\"\n        $re = /vendor-signed-[0-9]+/"

// withPostures sets both postures and the timeout for one test and restores
// them, so no test leaks an engine setting into the next.
func withPostures(t *testing.T, onTimeout, onSaturation string, timeoutSecs, maxInflight int64) {
	t.Helper()
	oldTO, oldSat := GetOnTimeout(), GetOnSaturation()
	oldSecs, oldMax := GetTimeoutSecs(), GetMaxInflight()
	t.Cleanup(func() {
		SetOnTimeout(oldTO)
		SetOnSaturation(oldSat)
		SetTimeoutSecs(oldSecs)
		SetMaxInflight(oldMax)
	})
	SetOnTimeout(onTimeout)
	SetOnSaturation(onSaturation)
	SetTimeoutSecs(timeoutSecs)
	SetMaxInflight(maxInflight)
}

func fires(y *RuleSet, body string) bool { return len(y.Match([]byte(body))) > 0 }

// waitForReason polls until a yara_degraded alert with reason arrives and
// returns how many carry it. Alerts are dispatched asynchronously, so a
// previous test's stragglers (other reasons) may land in this recorder; only
// the reason under test is counted.
func waitForReason(rec *degradedRecorder, reason string) int {
	deadline := time.Now().Add(2 * time.Second)
	for {
		n := 0
		for _, d := range rec.details() {
			if d == reason {
				n++
			}
		}
		if n > 0 || time.Now().After(deadline) {
			return n
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestRulePosture_FailClosedTimeoutUnderNegationFires(t *testing.T) {
	base := inflightBaseline(t)
	withPostures(t, FailClosed, FailClosed, 1, 50)
	y := newYARASet(t, yaraRule("EvilUnlessVendor", negatedRule, "$a and not $re"))
	release := wedgeMatches(t)
	got := fires(y, "this body is evil")
	release()
	waitInflight(t, base) // the abandoned worker is gone before the seam is restored
	if !got {
		t.Fatal("on_timeout=fail_closed: a rule whose negated regex timed out did not fire, so the body was admitted")
	}
}

func TestRulePosture_FailClosedSaturationUnderNegationFires(t *testing.T) {
	withPostures(t, FailClosed, FailClosed, 5, 0) // cap 0: every regex is skipped
	y := newYARASet(t, yaraRule("EvilUnlessVendor", negatedRule, "$a and not $re"))
	if !fires(y, "this body is evil") {
		t.Fatal("on_saturation=fail_closed: a rule whose negated regex was skipped at the cap did not fire")
	}
}

func TestRulePosture_FailClosedPanicUnderNegationFires(t *testing.T) {
	injectMatchPanic(t)
	withPostures(t, FailClosed, FailClosed, 5, 50)
	y := newYARASet(t, yaraRule("EvilUnlessVendor", negatedRule, "$a and not $re"))
	if !fires(y, "this body is evil") {
		t.Fatal("a contained panic under fail_closed: a rule with the negated regex did not fire")
	}
}

// The mirror image: the operator chose availability, so an undetermined rule
// is admitted, and the alert that posture promises is sent.
func TestRulePosture_FailOpenUnderNegationAdmitsAndAlerts(t *testing.T) {
	rec := withDegradedHarness(t, true)
	withPostures(t, FailOpenWithAlert, FailOpenWithAlert, 5, 0)
	y := newYARASet(t, yaraRule("EvilUnlessVendor", negatedRule, "$a and not $re"))
	if fires(y, "this body is evil") {
		t.Fatal("on_saturation=fail_open_with_alert: an undetermined rule fired (blocked) under the admit posture")
	}
	if waitForReason(rec, yaraReasonSaturated) == 0 {
		t.Fatalf("the admit posture sent no saturated alert: %v", rec.details())
	}
}

// Controls: undetermined strings must not make a rule fire that a definite
// value already decides, and conditions without `not` keep their old results.
func TestRulePosture_DefiniteValuesStillDecide(t *testing.T) {
	withPostures(t, FailClosed, FailClosed, 5, 0) // every regex undetermined, fail_closed
	cases := []struct {
		cond, body string
		want       bool
	}{
		{"$a and not $re", "a clean body", false}, // false and unknown = false
		{"$a and $re", "a clean body", false},
		{"$a and $re", "this body is evil", true}, // unknown under fail_closed fires, as before
		{"$a or $re", "a clean body", true},
		{"any of them", "a clean body", true},
		{"all of them", "a clean body", false}, // $a is a definite miss
		{"all of them", "this body is evil", true},
		{"not $a", "this body is evil", false},
		{"$a", "a clean body", false},
	}
	for _, c := range cases {
		y := newYARASet(t, yaraRule("R", negatedRule, c.cond))
		if got := fires(y, c.body); got != c.want {
			t.Errorf("%q on %q under fail_closed: fired=%v, want %v", c.cond, c.body, got, c.want)
		}
	}

	SetOnSaturation(FailOpenWithAlert)
	for _, c := range []struct {
		cond, body string
		want       bool
	}{
		{"any of them", "a clean body", false},     // only the regex could match; admitted
		{"any of them", "this body is evil", true}, // $a is a definite hit
		{"$a and $re", "this body is evil", false},
		{"$a or $re", "this body is evil", true},
		{"all of them", "this body is evil", false},
	} {
		y := newYARASet(t, yaraRule("R", negatedRule, c.cond))
		if got := fires(y, c.body); got != c.want {
			t.Errorf("%q on %q under fail_open: fired=%v, want %v", c.cond, c.body, got, c.want)
		}
	}
}

func TestRulePosture_KleeneConnectives(t *testing.T) {
	F, T, U := triFalse, triTrue, triUnknown
	if triNot(U) != U || triNot(T) != F || triNot(F) != T {
		t.Error("not")
	}
	for _, c := range []struct{ a, b, and, or tri }{
		{F, F, F, F}, {F, T, F, T}, {F, U, F, U},
		{T, T, T, T}, {T, U, U, T}, {U, U, U, U},
	} {
		if triAnd(c.a, c.b) != c.and || triAnd(c.b, c.a) != c.and {
			t.Errorf("and(%d,%d)", c.a, c.b)
		}
		if triOr(c.a, c.b) != c.or || triOr(c.b, c.a) != c.or {
			t.Errorf("or(%d,%d)", c.a, c.b)
		}
	}
	hit := map[string]tri{"$a": T, "$u": U, "$f": F}
	for expr, want := range map[string]tri{
		"$a and not $u":    U,
		"$f and not $u":    F,
		"$a or not $u":     T,
		"$u or not $u":     U, // three-valued, not a tautology
		"not ( $f or $u )": U,
		"any of them":      T,
		"all of them":      F,
	} {
		if got := evalTriCondition(expr, hit); got != want {
			t.Errorf("%q = %d, want %d", expr, got, want)
		}
	}
	if !evalBoolCondition("$a and not $b", map[string]bool{"$a": true}) {
		t.Error("the two-valued form must keep its old results")
	}
}

// fail_open_with_alert is "admit + alert" on the timeout and panic paths too;
// fail_closed blocks and sends no degraded alert from them.
func TestRulePosture_TimeoutAndPanicAlertWhenAdmitted(t *testing.T) {
	base := inflightBaseline(t)
	rec := withDegradedHarness(t, true)
	withPostures(t, FailOpenWithAlert, FailClosed, 5, 50)
	release := wedgeMatches(t)
	ctx := &scanCtx{}
	got := ctx.matchRegex(regexp.MustCompile(`evil`), []byte("payload"), 5*time.Millisecond)
	ctx.closeRegexRunner()
	release()
	waitInflight(t, base)
	if got {
		t.Fatal("control: fail_open_with_alert admits a timed-out match")
	}
	if n := waitForReason(rec, yaraReasonTimeout); n != 1 {
		t.Fatalf("an admitted timeout sent %d %q alerts (all: %v), want 1", n, yaraReasonTimeout, rec.details())
	}
}

func TestRulePosture_PanicAlertsWhenAdmittedOnly(t *testing.T) {
	rec := withDegradedHarness(t, true)
	injectMatchPanic(t)
	withPostures(t, FailClosed, FailClosed, 5, 50)
	if !matchRegexWithTimeout(regexp.MustCompile(`evil`), []byte("x"), time.Second) {
		t.Fatal("control: a contained panic under fail_closed blocks")
	}
	SetOnTimeout(FailOpenWithAlert)
	if matchRegexWithTimeout(regexp.MustCompile(`evil`), []byte("x"), time.Second) {
		t.Fatal("control: a contained panic under fail_open_with_alert admits")
	}
	if n := waitForReason(rec, yaraReasonMatchPanic); n != 1 {
		t.Fatalf("%d %q alerts (all: %v), want exactly one: the admitted panic", n, yaraReasonMatchPanic, rec.details())
	}
}
