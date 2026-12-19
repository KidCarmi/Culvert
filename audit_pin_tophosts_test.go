package main

import (
	"sync/atomic"
	"testing"
)

// TestAuditPin_TopHostsCountUntrackedHost pins hostCounter.count's untracked
// arm (store.go): a host the counter has never recorded reads as (0, false),
// distinguishable from a tracked host.
//
// The only callers are tests. TestTopHosts_ConcurrentRecordDecayAndTop's
// awaitReinforcement samples the hot hosts' counts while the flood's decay
// passes may have evicted them or before the hot workers first recorded them,
// so whether it ever read an absent host depended on scheduling.
func TestAuditPin_TopHostsCountUntrackedHost(t *testing.T) {
	hc := freshHostCounter()
	if c, ok := hc.count("never-recorded.example"); ok || c != 0 {
		t.Fatalf("untracked host: count = (%d, %v), want (0, false)", c, ok)
	}
	hc.Record("recorded.example")
	if c, ok := hc.count("recorded.example"); !ok || c != 1 {
		t.Fatalf("tracked host: count = (%d, %v), want (1, true)", c, ok)
	}
	if c, ok := hc.count("never-recorded.example"); ok || c != 0 {
		t.Fatalf("untracked host after another insert: count = (%d, %v), want (0, false)", c, ok)
	}
}

// TestAuditPin_DecayHalvesTheIncrementThatRacedIt pins halveCount's lost-swap
// arm (the decay pass in hostCounter.decayLocked): when a lock-free increment
// lands between the decay's read and its swap, the swap fails and the decay
// halves the NEW value, so the increment is not discarded.
//
// In production only a concurrent Record reaches it, so
// TestTopHosts_ConcurrentRecordDecayAndTop covered it in some runs and not
// others. The pin's swap function performs that increment itself and then
// reports the lost swap, once.
func TestAuditPin_DecayHalvesTheIncrementThatRacedIt(t *testing.T) {
	count := int64(9)
	calls := 0
	racedCAS := func(addr *int64, oldV, newV int64) bool {
		calls++
		if calls == 1 {
			atomic.AddInt64(addr, 1) // the concurrent Record: 9 -> 10
			return false
		}
		return atomic.CompareAndSwapInt64(addr, oldV, newV)
	}
	if got := halveCount(&count, racedCAS); got != 5 || atomic.LoadInt64(&count) != 5 {
		t.Fatalf("halveCount after a raced increment = %d (stored %d), want 5: half of the re-read 10, not of the stale 9", got, count)
	}
	if calls != 2 {
		t.Fatalf("swap attempted %d times, want 2 (one lost, one retried)", calls)
	}

	// Control: with nothing racing, one swap halves the value.
	plain := int64(9)
	if got := halveCount(&plain, atomic.CompareAndSwapInt64); got != 4 || plain != 4 {
		t.Fatalf("uncontended halveCount = %d (stored %d), want 4", got, plain)
	}
}
