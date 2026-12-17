package main

import (
	"strings"
	"testing"
)

// TestAuditPin_DecryptFailureRecheckCountsTheRacedSeries pins the write-locked
// re-check in decFailureCounter: a record whose read-locked lookup missed, but
// whose series another record created before it took the write lock, adds to
// that series instead of creating a second one.
//
// The branch is reached in production only by two records of a new series
// racing, so whether a test run covered it depended on scheduling. The test
// uses its own counter, not the process-wide decFailures.
func TestAuditPin_DecryptFailureRecheckCountsTheRacedSeries(t *testing.T) {
	c := &decFailureCounter{counts: make(map[string]*decFailureLabel)}
	const category, stage = "cert_untrusted", "handshake"
	k := category + "\x00" + stage

	c.record(category, stage) // the winner creates the series
	// The loser: its read-locked lookup ran before the winner's insert, so it
	// arrives at the locked path for a series that now exists.
	c.recordSlow(k, category, stage)

	if got := len(c.order); got != 1 {
		t.Fatalf("series registered %d times, want 1 (order=%q)", got, c.order)
	}
	if n := c.counts[k].n; n != 2 {
		t.Fatalf("series count = %d, want 2: the raced record was lost", n)
	}
	var b strings.Builder
	c.writePrometheus(&b)
	if got := strings.Count(b.String(), `fail_category="cert_untrusted"`); got != 1 {
		t.Fatalf("exposition has %d cert_untrusted series, want 1:\n%s", got, b.String())
	}
}
