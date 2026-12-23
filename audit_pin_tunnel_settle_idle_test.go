package main

// audit_pin_tunnel_settle_idle_test.go — pins settleAfterForceClose's
// nothing-outstanding return (proxy_tunnel_drain.go). The only test that
// reached it, TestChaos57_SeveredTunnelStillRecordsItsAccounting, calls the
// settle right after force-closing a live relay: whether that relay had
// already decremented activeConns by then is a race, so the settle took the
// immediate return on some runs and the tick loop on others, and the
// coverage-equivalence audit saw the block flip. The pin owns activeConns and
// calls the settle with no tunnel outstanding.

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// settleProbeCtx records whether the settle consulted its context at all: the
// budget clamp reads Deadline and the wait loop reads Done.
type settleProbeCtx struct {
	context.Context
	consulted atomic.Bool
}

func (c *settleProbeCtx) Deadline() (time.Time, bool) {
	c.consulted.Store(true)
	return c.Context.Deadline()
}

func (c *settleProbeCtx) Done() <-chan struct{} {
	c.consulted.Store(true)
	return c.Context.Done()
}

// TestAuditPin_TunnelSettleWithNothingOutstandingReturnsZero: with no tunnel
// counted, the settle reports zero outstanding and returns before arming its
// budget or its wait loop (it never consults the context). The inner context
// is already cancelled so the call cannot linger whichever path it takes.
func TestAuditPin_TunnelSettleWithNothingOutstandingReturnsZero(t *testing.T) {
	isolateDrainRegistry(t)
	prev := atomic.SwapInt64(&activeConns, 0)
	t.Cleanup(func() { atomic.StoreInt64(&activeConns, prev) })

	inner, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := &settleProbeCtx{Context: inner}
	if remaining := settleAfterForceClose(ctx); remaining != 0 {
		t.Fatalf("settle with no tunnel outstanding reported %d remaining, want 0", remaining)
	}
	if ctx.consulted.Load() {
		t.Fatal("settle with no tunnel outstanding consulted its budget/wait context; it must return at once")
	}

	// Control: with one tunnel outstanding the same call does consult it.
	atomic.StoreInt64(&activeConns, 1)
	ctx = &settleProbeCtx{Context: inner}
	if remaining := settleAfterForceClose(ctx); remaining != 1 || !ctx.consulted.Load() {
		t.Fatalf("settle with one tunnel outstanding: remaining=%d consulted=%v, want 1/true", remaining, ctx.consulted.Load())
	}
}
