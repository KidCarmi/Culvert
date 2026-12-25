package syslog

// Deterministic fixture for noteDelivered's clamp (equivalence-audit "pin each
// with an isolated test"). The retry after a lost CompareAndSwap ran only when
// a concurrent noteDrop moved the failure count between the clamp's Load and
// its CompareAndSwap, which racing senders produced on some runs only. The
// fixture makes the first CompareAndSwap lose to a recorded drop.

import (
	"sync/atomic"
	"testing"
)

// racedCounter is an atomic.Uint64 whose first CompareAndSwap loses because a
// drop is recorded just before it, as noteDrop's Add(1) would.
type racedCounter struct {
	atomic.Uint64
	raced bool
	cas   int
}

func (c *racedCounter) CompareAndSwap(oldV, newV uint64) bool {
	c.cas++
	if !c.raced {
		c.raced = true
		c.Add(1)
	}
	return c.Uint64.CompareAndSwap(oldV, newV)
}

// TestClampedSubtract_LostSwapKeepsTheRacingDrop: three failures were observed
// before the delivery, and a fourth lands during it. The retry must subtract
// only the three it observed, leaving the racing drop as the new count.
func TestClampedSubtract_LostSwapKeepsTheRacingDrop(t *testing.T) {
	var c racedCounter
	c.Store(3)
	if got := clampedSubtract(&c, 3); got != 1 {
		t.Fatalf("clampedSubtract = %d, want 1: the drop recorded during the delivery was lost", got)
	}
	if c.cas != 2 {
		t.Fatalf("CompareAndSwap calls = %d, want 2 (one lost, one retried)", c.cas)
	}
	if v := c.Load(); v != 1 {
		t.Fatalf("stored count = %d, want 1", v)
	}
}

// TestClampedSubtract_ClampsAtZero is the control: with no race, subtracting
// more than the count stores zero rather than wrapping.
func TestClampedSubtract_ClampsAtZero(t *testing.T) {
	var c atomic.Uint64
	c.Store(2)
	if got := clampedSubtract(&c, 5); got != 0 || c.Load() != 0 {
		t.Fatalf("clampedSubtract(2-5) = %d, stored %d; want 0 and 0", got, c.Load())
	}
}
