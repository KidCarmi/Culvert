package main

// saas_feed_scheduler_cancel_pin_test.go — pins run's post-select
// cancellation guard (CI-REDESIGN §31).

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// cancelOnStopTimer is a fake timer whose Stop cancels the run's context: the
// loop's wake arm calls Stop, so the context is cancelled after the select has
// already chosen the wake and before the loop checks ctx.Err. That is the
// shutdown-during-wake ordering the guard exists for, produced on purpose.
type cancelOnStopTimer struct {
	*fakeSchedTimer
	cancel context.CancelFunc
}

func (c *cancelOnStopTimer) Stop() bool {
	c.cancel()
	return c.fakeSchedTimer.Stop()
}

// TestSaaSFeedScheduler_CancelAfterWakeSkipsTheRefresh pins that a context
// cancelled after the select chose a wake ends the loop without a refresh.
//
// Until now only a race reached this guard: tests that cancel while a wake or
// timer tick is still queued leave the select two ready cases, and Go picks
// one at random. The block was covered in 1 run of 8 in the §31 trial. Here
// the wake is the only ready case when the select is entered (the context is
// live and the timer never fires), so the order is fixed and run is called
// synchronously.
func TestSaaSFeedScheduler_CancelAfterWakeSkipsTheRefresh(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := &cancelOnStopTimer{fakeSchedTimer: newFakeSchedTimer(), cancel: cancel}
	var refreshes, notes atomic.Int64
	s := &saasFeedScheduler{
		refresh: func(context.Context) saasFeedRefreshOutcome {
			refreshes.Add(1)
			return refreshActivated
		},
		interval: func() time.Duration { return time.Hour },
		noteNext: func(time.Time) { notes.Add(1) },
		clock:    cancelOnStopClock{fakeSchedClock: &fakeSchedClock{now: time.Unix(0, 0)}, timer: timer},
		jitter:   func(d time.Duration) time.Duration { return d },
		wake:     make(chan struct{}, 1),
	}
	s.Wake()

	s.run(ctx) // returns: the guard ends the loop

	if ctx.Err() == nil {
		t.Fatal("the wake arm did not stop the timer: the fixture never cancelled")
	}
	if n := refreshes.Load(); n != 0 {
		t.Errorf("refresh ran %d time(s) after the context was cancelled; want 0", n)
	}
	if n := notes.Load(); n != 1 {
		t.Errorf("noteNext called %d times; want 1 (the initial schedule only)", n)
	}
}

// TestSaaSFeedScheduler_WakeWithLiveContextRefreshes is the control: the same
// fixture with a Stop that does not cancel refreshes once, so the pin above
// fails on the guard, not on the fixture.
func TestSaaSFeedScheduler_WakeWithLiveContextRefreshes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var refreshes atomic.Int64
	s := &saasFeedScheduler{
		refresh: func(context.Context) saasFeedRefreshOutcome {
			refreshes.Add(1)
			cancel() // end the loop after the one refresh this control expects
			return refreshActivated
		},
		interval: func() time.Duration { return time.Hour },
		noteNext: func(time.Time) {},
		clock:    &fakeSchedClock{timer: newFakeSchedTimer(), now: time.Unix(0, 0)},
		jitter:   func(d time.Duration) time.Duration { return d },
		wake:     make(chan struct{}, 1),
	}
	s.Wake()

	s.run(ctx)

	if n := refreshes.Load(); n != 1 {
		t.Errorf("refresh ran %d time(s) on a wake with a live context; want 1", n)
	}
}

// cancelOnStopClock hands the loop the cancelling timer.
type cancelOnStopClock struct {
	*fakeSchedClock
	timer schedTimer
}

func (c cancelOnStopClock) NewTimer(time.Duration) schedTimer { return c.timer }
