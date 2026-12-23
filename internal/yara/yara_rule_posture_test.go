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

// sawReason reports whether a yara_degraded alert with reason reached the
// sink. Alerts are dispatched on their own goroutines, so a previous test's
// stragglers can land here: presence is checked, never the count. The count
// this test caused is read from the subscriber probe, which fireYARADegraded
// calls synchronously on the matching goroutine.
func sawReason(rec *degradedRecorder, reason string) bool {
	deadline := time.Now().Add(2 * time.Second)
	for {
		for _, d := range rec.details() {
			if d == reason {
				return true
			}
		}
		if time.Now().After(deadline) {
			return false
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
	if rec.probes.Load() == 0 || !sawReason(rec, yaraReasonSaturated) {
		t.Fatalf("the admit posture sent no saturated alert (probes=%d, all: %v)", rec.probes.Load(), rec.details())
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

// A timeout alerts under both postures (CHAOS-136: it either let unscanned
// content through or blocked traffic nobody judged); the verdict differs.
// Counts come from the synchronous subscriber probe, so another test's late
// dispatch cannot change them.
func TestRulePosture_TimeoutVerdictFollowsThePostureAndAlerts(t *testing.T) {
	base := inflightBaseline(t)
	rec := withDegradedHarness(t, true)
	release := wedgeMatches(t)
	timeOut := func(posture string) (blocked bool, probes int64) {
		SetOnTimeout(posture)
		before := rec.probes.Load()
		ctx := &scanCtx{}
		blocked = ctx.matchRegex(regexp.MustCompile(`evil`), []byte("payload"), 5*time.Millisecond)
		ctx.closeRegexRunner()
		return blocked, rec.probes.Load() - before
	}
	withPostures(t, FailClosed, FailClosed, 5, 50)
	closedBlocked, closedProbes := timeOut(FailClosed)
	openBlocked, openProbes := timeOut(FailOpenWithAlert)
	release()
	waitInflight(t, base) // the abandoned workers are gone before the seam is restored
	if !closedBlocked || openBlocked {
		t.Fatalf("control: fail_closed blocked=%v (want true), fail_open blocked=%v (want false)", closedBlocked, openBlocked)
	}
	if closedProbes != 1 {
		t.Errorf("a blocked (fail_closed) timeout consulted the degraded alert %d times, want 1", closedProbes)
	}
	if openProbes != 1 || !sawReason(rec, yaraReasonTimeout) {
		t.Errorf("an admitted timeout: %d alert(s), reason seen=%v; want exactly 1 %q", openProbes, sawReason(rec, yaraReasonTimeout), yaraReasonTimeout)
	}
}

func TestRulePosture_PanicAlertsWhenAdmittedOnly(t *testing.T) {
	rec := withDegradedHarness(t, true)
	injectMatchPanic(t)
	withPostures(t, FailClosed, FailClosed, 5, 50)
	before := rec.probes.Load()
	if !matchRegexWithTimeout(regexp.MustCompile(`evil`), []byte("x"), time.Second) {
		t.Fatal("control: a contained panic under fail_closed blocks")
	}
	if n := rec.probes.Load() - before; n != 0 {
		t.Errorf("a blocked (fail_closed) panic consulted the degraded alert %d times, want 0", n)
	}
	SetOnTimeout(FailOpenWithAlert)
	before = rec.probes.Load()
	if matchRegexWithTimeout(regexp.MustCompile(`evil`), []byte("x"), time.Second) {
		t.Fatal("control: a contained panic under fail_open_with_alert admits")
	}
	if n := rec.probes.Load() - before; n != 1 || !sawReason(rec, yaraReasonMatchPanic) {
		t.Errorf("an admitted panic: %d alert(s), want exactly 1 %q", n, yaraReasonMatchPanic)
	}
}

// The exact resolution, including the shapes three-valued logic gets wrong.
func TestRulePosture_ExactResolution(t *testing.T) {
	T, F, U := triTrue, triFalse, triUnknown
	open := func(id string) undeterminedString { return undeterminedString{id: id} }
	closed := func(id string) undeterminedString { return undeterminedString{id: id, closed: true} }
	cases := []struct {
		name string
		expr string
		hit  map[string]tri
		unk  []undeterminedString
		want bool
	}{
		{"negation, fail_closed blocks", "$a and not $re", map[string]tri{"$a": T, "$re": U}, []undeterminedString{closed("$re")}, true},
		{"negation, fail_open admits", "$a and not $re", map[string]tri{"$a": T, "$re": U}, []undeterminedString{open("$re")}, false},
		{"definite miss decides", "$a and not $re", map[string]tri{"$a": F, "$re": U}, []undeterminedString{closed("$re")}, false},
		{"tautology fires under fail_open", "( $a and $re ) or ( $a and not $re )", map[string]tri{"$a": T, "$re": U}, []undeterminedString{open("$re")}, true},
		{"contradiction never fires under fail_closed", "$a and $re and not $re", map[string]tri{"$a": T, "$re": U}, []undeterminedString{closed("$re")}, false},
		{"mixed, no not: the open string decides", "$t and $s", map[string]tri{"$t": U, "$s": U}, []undeterminedString{open("$t"), closed("$s")}, false},
		{"mixed, or", "$t or $s", map[string]tri{"$t": U, "$s": U}, []undeterminedString{open("$t"), closed("$s")}, true},
		{"mixed with negation", "$t and not $s", map[string]tri{"$t": U, "$s": U}, []undeterminedString{closed("$t"), open("$s")}, false},
	}
	for _, c := range cases {
		if got := resolveUndetermined(c.expr, c.hit, c.unk); got != c.want {
			t.Errorf("%s: %q fired=%v, want %v", c.name, c.expr, got, c.want)
		}
	}

	// Past the exact bound: sound three-valued fallback.
	hit := map[string]tri{"$x": T}
	var allClosed, allOpen []undeterminedString
	for i := 0; i <= maxExactUndetermined; i++ {
		id := "$u" + string(rune('0'+i))
		hit[id] = U
		allClosed = append(allClosed, closed(id))
		allOpen = append(allOpen, open(id))
	}
	if !resolveUndetermined("$x and not $u0", hit, allClosed) {
		t.Error("fallback: an unknown result under fail_closed must fire")
	}
	if resolveUndetermined("$x and not $u0", hit, allOpen) {
		t.Error("fallback: an unknown result under fail_open must be admitted")
	}
	if !resolveUndetermined("$x or $u0", hit, allOpen) {
		t.Error("fallback: a definite true result must fire")
	}
}

// MatchDegraded tells a caller that an empty match list is not a completed
// inspection: true when a regex string was undetermined and its posture
// admitted the body, false when every string was decided or the posture was
// fail_closed (which blocks rather than admits).
func TestMatchDegraded_ReportsAnAdmittedUndeterminedString(t *testing.T) {
	withDegradedHarness(t, true)
	y := newYARASet(t, yaraRule("EvilUnlessVendor", negatedRule, "$a and not $re"))

	withPostures(t, FailOpenWithAlert, FailOpenWithAlert, 5, 0) // every regex undetermined, admitted
	matched, degraded := y.MatchDegraded([]byte("this body is evil"))
	if len(matched) != 0 || !degraded {
		t.Fatalf("admit posture: matched=%v degraded=%v, want no match and degraded", matched, degraded)
	}

	SetOnSaturation(FailClosed)
	if _, degraded := y.MatchDegraded([]byte("this body is evil")); degraded {
		t.Fatal("fail_closed: reported degraded, but nothing was admitted on an unfinished match")
	}

	SetMaxInflight(1000) // regexes complete
	if _, degraded := y.MatchDegraded([]byte("this body is evil")); degraded {
		t.Fatal("a completed match reported degraded")
	}
}
