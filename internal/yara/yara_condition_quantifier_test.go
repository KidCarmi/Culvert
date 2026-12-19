package yara

// `any of them` and `all of them` are quantifiers, not a whole-condition
// mode. The classifier used to pick the any/all fast path whenever the
// condition CONTAINED either phrase, discarding the rest of the expression:
// `any of them and not $benign` ignored the exclusion (a false positive on
// the very content the operator excluded), and `all of them or $critical`
// never fired on $critical alone (a missed detection). These tests pin that
// a quantifier inside a larger expression is evaluated as one operand.

import "testing"

func TestCondition_QuantifierInsideExpression(t *testing.T) {
	cases := []struct {
		name, strs, cond, body string
		want                   bool
	}{
		{"exclusion suppresses", `        $a = "evil"` + "\n" + `        $benign = "vendor-signed"`,
			"any of them and not $benign", "evil but vendor-signed", false},
		{"exclusion absent still fires", `        $a = "evil"` + "\n" + `        $benign = "vendor-signed"`,
			"any of them and not $benign", "this is evil", true},
		{"or-branch alone fires", `        $a = "alpha"` + "\n" + `        $b = "beta"` + "\n" + `        $crit = "ransom"`,
			"all of them or $crit", "ransom note", true},
		{"neither branch", `        $a = "alpha"` + "\n" + `        $b = "beta"` + "\n" + `        $crit = "ransom"`,
			"all of them or $crit", "alpha only", false},
		{"negated quantifier on clean body", `        $a = "evil"`,
			"not any of them", "clean body", true},
		{"negated quantifier on hit", `        $a = "evil"`,
			"not any of them", "evil body", false},
		{"parenthesised quantifier", `        $a = "evil"` + "\n" + `        $b = "worse"`,
			"(all of them) and not $a", "evil and worse", false},
		{"quantifier on the right", `        $a = "evil"` + "\n" + `        $benign = "vendor-signed"`,
			"not $benign and any of them", "evil but vendor-signed", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			y := newYARASet(t, yaraRule("R", tc.strs, tc.cond))
			if got := fires(y, tc.body); got != tc.want {
				t.Fatalf("condition %q on body %q: fired=%v, want %v", tc.cond, tc.body, got, tc.want)
			}
		})
	}
}

// The bare forms keep their allocation-free fast path; only an expression
// that contains a quantifier among other operands is a boolean expression.
func TestCondition_BareQuantifierKeepsFastPath(t *testing.T) {
	for cond, want := range map[string]yaraCondKind{
		"any of them":                    yaraAnyOfThem,
		"  ALL OF THEM  ":                yaraAllOfThem,
		"( any of them )":                yaraAnyOfThem,
		"((all of them))":                yaraAllOfThem,
		"any of them and not $benign":    yaraBoolExpr,
		"all of them or $crit":           yaraBoolExpr,
		"(any of them) or (all of them)": yaraBoolExpr,
	} {
		rules, err := parseYARASrc(yaraRule("R", `        $a = "x"`, cond))
		if err != nil || len(rules) != 1 {
			t.Fatalf("parse %q: %v (%d rules)", cond, err, len(rules))
		}
		if rules[0].condKind != want {
			t.Errorf("condition %q classified as %d, want %d", cond, rules[0].condKind, want)
		}
	}
}

// An operand the engine does not support (filesize, uint16, #count, module
// calls) makes the expression parser read false and stop. A quantifier
// condition that uses one therefore keeps the whole-condition quantifier
// approximation it always had: evaluating it as an expression would never
// fire, silently dropping detection for common community-rule shapes.
func TestCondition_UnsupportedOperandKeepsQuantifierDetection(t *testing.T) {
	for _, cond := range []string{
		"filesize < 1MB and any of them",
		"any of them and filesize < 1mb",
		"uint16(0) == 0x5A4D and any of them",
		"#a > 0 and any of them",
		"pe.is_dll() and all of them",
	} {
		y := newYARASet(t, yaraRule("R", `        $a = "evil"`, cond))
		if !fires(y, "this is evil") {
			t.Errorf("condition %q: a quantifier rule with an unsupported operand stopped firing", cond)
		}
	}
}

// A degraded regex inside a quantifier is resolved by the rule-level posture
// like any other operand. Under fail_closed the exclusion cannot be trusted,
// so the rule fires; under fail_open_with_alert it cannot be assumed absent,
// so the rule does not fire. The fail-open case is the one the old
// whole-condition classification got wrong: it fired on $a alone.
func TestCondition_QuantifierWithUndeterminedOperand(t *testing.T) {
	const strs = `        $a = "evil"` + "\n" + `        $re = /vendor-signed-[0-9]+/`
	for _, tc := range []struct {
		posture string
		want    bool
	}{{FailClosed, true}, {FailOpenWithAlert, false}} {
		t.Run(tc.posture, func(t *testing.T) {
			withPostures(t, tc.posture, tc.posture, 5, 0) // cap 0: every regex is skipped
			y := newYARASet(t, yaraRule("R", strs, "any of them and not $re"))
			if got := fires(y, "this is evil"); got != tc.want {
				t.Fatalf("on_saturation=%s: rule with a skipped negated regex fired=%v, want %v", tc.posture, got, tc.want)
			}
		})
	}
}
