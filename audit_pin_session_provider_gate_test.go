package main

// audit_pin_session_provider_gate_test.go — pins the lost-claim return of the
// session-provider log gate (session_provider_bounds.go
// noteSessionProviderRevoked). It runs only when another refusal claims the
// window between this one's read of the gate and its CompareAndSwap, which
// TestChaos88_RefusalAccountingIsExactUnderConcurrency's workers did on some
// runs only, so the coverage-equivalence audit saw it flip. The clock seam is
// called between the read and the CompareAndSwap, so the test claims the
// window there.

import (
	"sync/atomic"
	"testing"
)

// TestAuditPin_SessionProviderLogGateLostClaimStaysQuiet: a refusal whose
// window was claimed by a concurrent refusal must not overwrite that claim
// (it would re-open the window early), and must still be counted.
func TestAuditPin_SessionProviderLogGateLostClaimStaysQuiet(t *testing.T) {
	c72Setup(t, "deleted")

	base := int64(1) << 40
	var now atomic.Int64
	now.Store(base)
	var competitor atomic.Int64 // non-zero: claim the window inside the next clock read
	swapMonoNanos(t, func() int64 {
		if c := competitor.Swap(0); c != 0 {
			sessionProviderLogGate.Store(c)
		}
		return now.Load()
	})

	noteSessionProviderRevoked("corp", "alice", "192.0.2.10")
	if got := sessionProviderLogGate.Load(); got != base {
		t.Fatalf("first refusal did not claim the window: gate=%d want %d", got, base)
	}

	// The interval has elapsed, so this refusal would claim a new window, but
	// a concurrent refusal claims it first, at a slightly earlier instant.
	now.Store(base + int64(sessionProviderLogInterval) + 2)
	claimed := base + int64(sessionProviderLogInterval) + 1
	competitor.Store(claimed)
	noteSessionProviderRevoked("corp", "alice", "192.0.2.10")

	if got := sessionProviderLogGate.Load(); got != claimed {
		t.Fatalf("gate = %d, want the competitor's claim %d: a lost CompareAndSwap must leave it alone", got, claimed)
	}
	if got := sessionProviderRevokedCount(); got != 2 {
		t.Fatalf("revoked count = %d, want 2: a refusal whose log line was suppressed must still be counted", got)
	}
}
