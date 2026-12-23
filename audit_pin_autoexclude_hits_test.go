package main

// audit_pin_autoexclude_hits_test.go — pins the re-check in the {scope} hit
// counter's write-locked path (autoexclude_resolve.go recordSlow). The branch
// is taken only when another writer inserts the scope between record's RUnlock
// and Lock, which a race between goroutines produced on some runs and not
// others, so the coverage-equivalence audit saw it flip. The test calls the
// locked path directly for a scope that is already present.

import "testing"

// TestAuditPin_AutoExcludeHitRecheckCountsAnExistingScope: a scope that is
// already counted when the locked path runs is incremented, not re-inserted;
// a scope that is not yet counted is inserted once.
func TestAuditPin_AutoExcludeHitRecheckCountsAnExistingScope(t *testing.T) {
	c := &autoExcludeHitScopeCounter{counts: make(map[string]*int64)}
	c.record("profile-a")

	c.recordSlow("profile-a") // another writer got here first
	if got := *c.counts["profile-a"]; got != 2 {
		t.Fatalf("profile-a count = %d, want 2 — the locked path dropped the hit", got)
	}
	if len(c.order) != 1 {
		t.Fatalf("order = %v, want only profile-a — the locked path re-inserted an existing scope", c.order)
	}

	c.recordSlow("profile-b") // control: a genuinely new scope
	if got := *c.counts["profile-b"]; got != 1 || len(c.order) != 2 {
		t.Fatalf("new scope: count=%d order=%v, want 1 and [profile-a profile-b]", got, c.order)
	}
}
