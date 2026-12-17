package main

// audit_pin_idp_watchdog_tick_test.go — pins the IdP metadata watchdog loop's
// tick arm (idp_metadata_health.go runIdPMetadataDegradationWatchdog). The real
// ticker fires every idpMetadataWatchdogInterval (2.5 min), so the arm ran only
// in test binaries that happened to live that long after startup launched the
// watchdog, and the coverage-equivalence audit saw it flip between the sharded
// and unsharded runs. Here the test owns the tick source.

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestAuditPin_IdPWatchdogTickRunsAGuardedRound delivers ticks through the
// watchdog's tick seam and asserts that a tick runs one round (the seeded
// degraded episode is alerted) and that cancellation stops the loop.
//
// Both ticks are sent on an unbuffered channel. The second send can complete
// only after the loop has returned from the first round and come back to its
// select, so the alert count read afterwards is ordered after that round.
func TestAuditPin_IdPWatchdogTickRunsAGuardedRound(t *testing.T) {
	resetIdPMetadataHealthForTest()
	t.Cleanup(func() { chaos118BoundedReset(t, "idpMetadata", resetIdPMetadataHealthForTest) })

	var alerts atomic.Int32
	prevAlert := fireIdPMetadataAlert
	fireIdPMetadataAlert = func(string) { alerts.Add(1) }
	t.Cleanup(func() { fireIdPMetadataAlert = prevAlert })

	ticks := make(chan time.Time)
	var stopped atomic.Bool
	prevTicker := idpMetadataWatchdogTicker
	idpMetadataWatchdogTicker = func() idpWatchdogTicks {
		return idpWatchdogTicks{C: ticks, stop: func() { stopped.Store(true) }}
	}
	t.Cleanup(func() { idpMetadataWatchdogTicker = prevTicker })

	idpMetadata.mu.Lock()
	ep := idpMetadataEpisodeLocked(idpEpisodeKey("corp", chaos87Ref(chaos87Source("corp"))))
	ep.firstFailure = time.Now().Add(-2 * idpMetadataDegradedAfter)
	ep.alerted = false
	ep.lastOutcome = idpMetaUnavailable
	idpMetadata.mu.Unlock()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runIdPMetadataDegradationWatchdog(ctx)
	}()

	ticks <- time.Now() // round 1
	ticks <- time.Now() // accepted only once round 1 has returned
	if got := alerts.Load(); got < 1 {
		t.Fatal("a watchdog tick ran no round: the episode past idpMetadataDegradedAfter was never alerted")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the watchdog loop did not return after its context was cancelled")
	}
	if !stopped.Load() {
		t.Error("the watchdog returned without releasing its tick source")
	}
}
