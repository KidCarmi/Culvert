package main

// audit_pin_autoexclude_empty_counters_test.go — pins the "nothing recorded
// yet" early returns of the two labeled auto-exclude counters
// (autoexclude_resolve.go autoExcludeHitScopeCounter.writePrometheus and
// autoExcludeLearnCounter.writePrometheus). The process-global counters only
// ever grow, so a /metrics scrape reached those returns only when it ran
// before the first test that recorded a hit or a learn; with -shuffle that was
// true on some seeds and not others, and the coverage-equivalence audit saw
// both blocks flip. The pins drive test-local counters, so no global is read
// or written.

import (
	"strings"
	"testing"
)

// TestAuditPin_AutoExcludeHitCounterEmitsNothingWhenEmpty: an empty {scope}
// hit counter writes no series and no HELP/TYPE header (no zero-noise), and
// the same counter writes its series once a hit is recorded.
func TestAuditPin_AutoExcludeHitCounterEmitsNothingWhenEmpty(t *testing.T) {
	c := &autoExcludeHitScopeCounter{counts: make(map[string]*int64)}
	var empty strings.Builder
	c.writePrometheus(&empty)
	if empty.Len() != 0 {
		t.Fatalf("empty hit counter wrote %q, want nothing", empty.String())
	}

	c.record("profile-a") // control: the same counter is not mute
	var one strings.Builder
	c.writePrometheus(&one)
	for _, want := range []string{
		"# TYPE culvert_decrypt_autoexclude_hit_total counter\n",
		"culvert_decrypt_autoexclude_hit_total{scope=\"profile-a\"} 1\n",
	} {
		if !strings.Contains(one.String(), want) {
			t.Fatalf("hit counter after one hit wrote %q, want it to contain %q", one.String(), want)
		}
	}
}

// TestAuditPin_AutoExcludeLearnCounterEmitsNothingWhenEmpty: the same
// contract for the {reason,scope} learn counter.
func TestAuditPin_AutoExcludeLearnCounterEmitsNothingWhenEmpty(t *testing.T) {
	c := &autoExcludeLearnCounter{counts: make(map[string]*learnLabel)}
	var empty strings.Builder
	c.writePrometheus(&empty)
	if empty.Len() != 0 {
		t.Fatalf("empty learn counter wrote %q, want nothing", empty.String())
	}

	c.record("client_cert_required", "profile-a") // control
	var one strings.Builder
	c.writePrometheus(&one)
	for _, want := range []string{
		"# TYPE culvert_decrypt_autoexclude_total counter\n",
		"culvert_decrypt_autoexclude_total{reason=\"client_cert_required\",scope=\"profile-a\"} 1\n",
	} {
		if !strings.Contains(one.String(), want) {
			t.Fatalf("learn counter after one learn wrote %q, want it to contain %q", one.String(), want)
		}
	}
}
