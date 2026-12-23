package main

// audit_pin_ha_lease_backoff_test.go — pins the CHAOS-55 recovery loop's
// backoff doubling and its poll-ceiling clamp (ha_lease_recovery.go
// leaseRecoveryLoop). The existing gates reach that code only when the first
// recovery round happens to lose the race with the backend coming back, so the
// coverage-equivalence audit saw it flip between the sharded and unsharded
// runs. Here the backend stays down, so every round fails and the loop MUST
// double, clamp and sleep again.

import (
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/halease"
)

// TestAuditPin_HALeaseRecoveryBackoffClampsToPollCeiling holds the fencing
// backend down with a lease TTL whose poll ceiling is the 1 s floor, and waits
// for five further recovery attempts.
//
// With the clamp the cadence stays at the ceiling: at most 5 sleeps of
// 1 s × (1+jitter) ≈ 6 s. Without it the backoff would double past the ceiling
// (1, 2, 4, 8 s …): at least (1+2+4+8) s × (1-jitter) = 12 s for even four
// sleeps. The 10 s budget therefore separates the two by several seconds on
// either side; the wait polls an attempt counter rather than sleeping a fixed
// time, and the timers it waits on are the production ones, which always fire.
func TestAuditPin_HALeaseRecoveryBackoffClampsToPollCeiling(t *testing.T) {
	tempHADir(t)
	o := &outageProvider{Provider: halease.NewFake(2 * time.Second)}
	o.down.Store(true)

	h, cfg := resumingLeader(t, o, "cp-a")
	h.SetLeaseTTL(2 * time.Second)
	if c := h.recoveryPollCeiling(); c != haLeaseRecoveryMinBackoff {
		t.Fatalf("precondition: poll ceiling = %s, want the %s floor (TTL/2 = 1 s)", c, haLeaseRecoveryMinBackoff)
	}
	shortResumeBudget(h)
	h.ResumeAsLeader(cfg)
	t.Cleanup(h.Stop)
	if !h.leaseRecoveryActive() {
		t.Fatal("precondition: recovery loop must be armed for an unfenced leader")
	}

	const rounds = 5
	base := o.acquires.Load()
	start := time.Now()
	if !haWaitFor(10*time.Second, func() bool { return o.acquires.Load() >= base+rounds }) {
		t.Fatalf("only %d recovery attempts in %s — the backoff grew past the %s poll ceiling, "+
			"so a peer's whole tenure could fit between two observations",
			o.acquires.Load()-base, time.Since(start).Round(time.Millisecond), haLeaseRecoveryMinBackoff)
	}
	t.Logf("%d recovery attempts in %s", rounds, time.Since(start).Round(time.Millisecond))

	// The backend never came back: the node must still be unfenced and still
	// retrying — backing off must never mean giving up or taking authority.
	if h.WriteAllowed() {
		t.Fatal("a leader whose fencing backend never answered must have NO write authority")
	}
	if !h.leaseRecoveryActive() {
		t.Fatal("the recovery loop exited while the backend was still down")
	}
}
