package syslog

import (
	"testing"
	"time"
)

// noteDrop's re-dating branch — a NON-edge drop that finds the recorded
// episode start older than the last delivery — was only ever executed by the
// concurrent senders in TestClose_EveryLineIsDeliveredOrDropped, and only when
// a drop happened to interleave with a delivery (measured: 1 run in 8 missed
// it). That made its coverage a scheduler outcome and flipped the
// sharded-vs-unsharded coverage audit. These gates drive the branch, and its
// negative control, through the atomics in the exact state the race produces,
// with the package clock pinned — the established pattern for this file's
// unschedulable windows (see TestStats_UnpublishedEpisodeStartIsNotDatedFromTheLastDelivery).

// TestNoteDrop_NonEdgeDropReDatesAnEpisodeCarriedPastADelivery pins the branch:
// a failure survived a delivery, so the count is non-zero while the recorded
// start predates that delivery and Stats (correctly) refuses to date it. The
// next drop is not the 0->1 edge, so only this branch can make the episode
// datable again; without it the outage could never reach the degradation
// window.
func TestNoteDrop_NonEdgeDropReDatesAnEpisodeCarriedPastADelivery(t *testing.T) {
	base := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	cur := base
	t.Cleanup(SetNowForTest(func() time.Time { return cur }))

	w := &Writer{}
	var notified []bool
	w.SetDeliveryObserver(func(delivered bool) { notified = append(notified, delivered) })

	staleStart := base.Add(-5 * time.Minute) // an episode a delivery has since ENDED
	lastSuccess := base.Add(-1 * time.Minute)
	w.failSinceNano.Store(staleStart.UnixNano())
	w.lastSuccessNano.Store(lastSuccess.UnixNano())
	w.consecutiveFail.Store(1) // the failure that survived the delivery's resolve
	w.drops.Store(1)

	if st := w.Stats(); !st.FailingSince.IsZero() {
		t.Fatalf("precondition: FailingSince = %s; a start older than the last success must be undatable", st.FailingSince)
	}

	w.noteDrop(&reasonQueueFull)

	st := w.Stats()
	if !st.FailingSince.Equal(base) {
		t.Fatalf("FailingSince = %s; want %s — a non-edge drop must re-date an episode whose start predates the last delivery, or the outage stays undatable forever", st.FailingSince, base)
	}
	if st.FailingSince.Before(st.LastSuccess) {
		t.Errorf("FailingSince %s predates LastSuccess %s", st.FailingSince, st.LastSuccess)
	}
	if st.ConsecutiveFailures != 2 || st.Drops != 2 {
		t.Errorf("ConsecutiveFailures/Drops = %d/%d; want 2/2", st.ConsecutiveFailures, st.Drops)
	}
	if !st.LastFailure.Equal(base) || st.LastFailureReason != ReasonQueueFull {
		t.Errorf("LastFailure = %s (%q); want %s (%q)", st.LastFailure, st.LastFailureReason, base, ReasonQueueFull)
	}
	if len(notified) != 1 || notified[0] {
		t.Errorf("observer notifications = %v; want exactly one failure notification", notified)
	}
}

// TestNoteDrop_NonEdgeDropKeepsACurrentEpisodesStart is the negative control:
// when the recorded start is AFTER the last delivery it already dates the
// current episode, and a further non-edge drop must leave it alone. Re-stamping
// unconditionally would satisfy the gate above while truncating every long
// outage to "failing since the latest drop", so it could never age past the
// degradation window.
func TestNoteDrop_NonEdgeDropKeepsACurrentEpisodesStart(t *testing.T) {
	base := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	cur := base
	t.Cleanup(SetNowForTest(func() time.Time { return cur }))

	w := &Writer{}
	w.lastSuccessNano.Store(base.Add(-time.Hour).UnixNano())
	w.noteDrop(&reasonWriteFail) // the 0->1 edge dates the episode at base

	cur = base.Add(10 * time.Minute)
	w.noteDrop(&reasonWriteFail)

	st := w.Stats()
	if !st.FailingSince.Equal(base) {
		t.Fatalf("FailingSince = %s; want %s — a non-edge drop re-dated an episode that was already correctly dated", st.FailingSince, base)
	}
	if st.ConsecutiveFailures != 2 {
		t.Errorf("ConsecutiveFailures = %d; want 2", st.ConsecutiveFailures)
	}
	if !st.LastFailure.Equal(cur) {
		t.Errorf("LastFailure = %s; want %s", st.LastFailure, cur)
	}
}
