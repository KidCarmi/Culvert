package main

// ha_restart_authority_round6_test.go — ADR-0064 part C, review round 6: the
// poll window survives a restart of this node (R6-1, including an older-build
// standby), a standby without automatic failover is accepted at any time
// (R6-2), and a poll the standby already abandoned is not evidence.

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// pollAs sends a standby poll through the real gated handler with ctx.
func pollAs(t *testing.T, ctx context.Context, body map[string]any) error {
	t.Helper()
	req, _ := json.Marshal(body)
	h := gatedUnary("HASync", (&controlPlaneServer{}).HASync)
	_, err := h(nil, ctx, func(v any) error {
		*(v.(*json.RawMessage)) = req
		return nil
	}, nil)
	return err
}

// R6-1 (ported from the review's reproducer): incarnation 1 answers
// "proving" at t0, which restarts the standby's grace once; incarnation 1 then
// restarts. The standby's run is not ended by the rounds nobody answered, so
// incarnation 2's proving answers do NOT restart its grace again, and it
// reaches its failover threshold at about t0+5m15s. Incarnation 2 must not
// open a fresh window at t0+5m (deadline t0+8m): it reuses the persisted
// start, its polls are late, and with a 60 s stalled save it would otherwise
// expose the role at t0+6m — two leaders.
func TestR6_LeaderRestartMidRevalidationKeepsTheOriginalWindow(t *testing.T) {
	now := time.Now()
	prevD, prevS := haDecisionNow, haStartingNow
	haDecisionNow = func() time.Time { return now }
	haStartingNow = func() time.Time { return now }
	t.Cleanup(func() { haDecisionNow, haStartingNow = prevD, prevS })
	t0 := now

	// ── standby side: when does it reach its failover threshold? ──
	s := &standbyLoopState{h: &HAState{}, leaderAddr: "cp-leader"}
	answer := func(a haLeaderAnswer) { s.leaderAnswered = a; s.countSyncFailure() }
	answer(haAnsweredProving) // incarnation 1 at t0: the one grace restart
	now = t0.Add(4*time.Minute + 50*time.Second)
	answer(haNoAnswer) // incarnation 1 is gone: the run is not ended
	now = now.Add(5 * time.Second)
	answer(haNoAnswer)
	now = t0.Add(5 * time.Minute)
	answer(haAnsweredProving) // incarnation 2: NOT a grace restart
	var promoteAt time.Time
	for i := 0; i < 3 && promoteAt.IsZero(); i++ {
		now = now.Add(5 * time.Second)
		answer(haAnsweredProving)
		if s.failCount >= haStandbyMaxFail {
			promoteAt = now
		}
	}
	if promoteAt.IsZero() {
		t.Fatalf("setup: the standby did not reach its failover threshold (failCount=%d)", s.failCount)
	}

	// ── leader incarnation 1: opens the window at t0; its resume fails ──
	now = t0
	newRevalFixture(t, revalStandby)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: incarnation 1 must be revalidating")
	}
	prevResume := haBootResumeAsLeader
	haBootResumeAsLeader = func(*haConfig) bool { return false }
	_, _ = standbyPoll(t, map[string]any{"token": revalToken, "role": "standby", "term": 5})
	haBootResumeAsLeader = prevResume
	if globalHA.IsLeader() {
		t.Fatal("setup: incarnation 1's resume must fail")
	}

	// ── leader incarnation 2: a new process at t0+5m, same data directory ──
	now = t0.Add(5 * time.Minute)
	restartRevalNode(t)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: incarnation 2 must be revalidating")
	}
	haAfterResumeSaveHook = func() { haAfterResumeSaveHook = nil; now = now.Add(60 * time.Second) } // a slow disk
	t.Cleanup(func() { haAfterResumeSaveHook = nil })
	err := pollAs(t, context.Background(), map[string]any{"token": revalToken, "role": "standby", "term": 5})
	if globalHA.IsLeader() && now.After(promoteAt) {
		t.Fatalf("TWO LEADERS: incarnation 2 exposed the leader role at t0+%s, after the standby reached its "+
			"failover threshold at t0+%s", now.Sub(t0), promoteAt.Sub(t0))
	}
	if globalHA.IsLeader() || isCPLeaderProvingStatus(err) {
		t.Fatalf("incarnation 2 must measure the window from incarnation 1's start: a poll at t0+5m is late "+
			"(leader=%v answer=%v)", globalHA.IsLeader(), err)
	}
}

// R6-1, older-build standby: its poll states no role, it never restarts its
// grace on "proving", and its grace runs from this process's first starting
// answer. Its window is measured from this process's start.
func TestR6_AnOlderStandbysWindowRunsFromTheProcessStart(t *testing.T) {
	for name, c := range map[string]struct {
		startedAgo time.Duration
		resumes    bool
	}{
		"process started long ago": {haPollWindow + time.Minute, false},
		"control: recent start":    {30 * time.Second, true},
	} {
		t.Run(name, func(t *testing.T) {
			newRevalFixture(t, revalStandby)
			started := time.Now().Add(-c.startedAgo)
			haProcessStart = func() time.Time { return started }
			resumeLeadershipAttempt()
			_, _ = standbyPoll(t, map[string]any{"token": revalToken}) // no role: an older build
			if globalHA.IsLeader() != c.resumes {
				t.Fatalf("an older standby's poll with the process started %s ago: leader=%v, want %v",
					c.startedAgo, globalHA.IsLeader(), c.resumes)
			}
		})
	}
}

// The window record is removed when the revalidation resolves, so the next
// restart opens a fresh window.
func TestR6_TheWindowRecordIsClearedWhenTheRevalidationResolves(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	_, _ = standbyPoll(t, map[string]any{"token": revalToken, "role": "standby", "term": 5})
	if !globalHA.IsLeader() {
		t.Fatal("setup: the poll must resume")
	}
	if _, err := os.Stat(haRevalidationStartPath()); !os.IsNotExist(err) {
		t.Fatalf("the window record outlived the resolved revalidation (stat err=%v)", err)
	}
}

// The window is recorded before the first proving answer; when it cannot be,
// the poll counts for nothing and is answered "starting" (fail closed).
func TestR6_AWindowThatCannotBeRecordedFailsClosed(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	if err := os.MkdirAll(haRevalidationStartPath(), 0o700); err != nil { // the write's rename now fails
		t.Fatal(err)
	}
	err := pollAs(t, context.Background(), map[string]any{"token": revalToken, "role": "standby", "term": 5})
	if globalHA.IsLeader() || isCPLeaderProvingStatus(err) || !isCPStartingStatus(err) {
		t.Fatalf("an unrecorded window must fail closed: leader=%v answer=%v", globalHA.IsLeader(), err)
	}
}

// R6-2 (ported from the review's reproducer): with automatic failover OFF the
// standby never promotes, so a leader-side fault longer than the window must
// not leave the node waiting for an operator: a standby that states
// auto_failover=false is accepted at any time. Without the field (an older
// build, or auto-failover on) the late polls still do not count.
func TestR6_AStandbyWithoutAutoFailoverIsAcceptedAfterTheWindow(t *testing.T) {
	for name, body := range map[string]map[string]any{
		"auto_failover=false":                 {"token": revalToken, "role": "standby", "term": 5, "auto_failover": false},
		"control: field absent (fail closed)": {"token": revalToken, "role": "standby", "term": 5},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			prevD := haDecisionNow
			haDecisionNow = func() time.Time { return now }
			t.Cleanup(func() { haDecisionNow = prevD })
			newRevalFixture(t, revalStandby)
			resumeLeadershipAttempt()
			healAt := now.Add(150 * time.Second) // the leader's resume fails for 2.5 minutes
			prev := haBootResumeAsLeader
			haBootResumeAsLeader = func(cfg *haConfig) bool {
				if now.Before(healAt) {
					return false
				}
				return prev(cfg)
			}
			t.Cleanup(func() { haBootResumeAsLeader = prev })
			resumed := false
			for i := 0; i < 120 && !resumed; i++ { // ten minutes of polls every 5 s
				_, _ = standbyPoll(t, body)
				resumed = globalHA.IsLeader()
				now = now.Add(5 * time.Second)
			}
			if wantResume := body["auto_failover"] == false; resumed != wantResume {
				t.Fatalf("after ten minutes of healthy polls: resumed=%v, want %v", resumed, wantResume)
			}
		})
	}
}

// A poll the standby has already given up on (its context is done) is not
// evidence.
func TestR6_AnAbandonedPollIsNotEvidence(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = pollAs(t, ctx, map[string]any{"token": revalToken, "role": "standby", "term": 5})
	legacyAuthority.mu.Lock()
	recorded := !legacyAuthority.standbyPollAt.IsZero()
	legacyAuthority.mu.Unlock()
	if recorded || globalHA.IsLeader() {
		t.Fatalf("an abandoned poll was taken as evidence (recorded=%v leader=%v)", recorded, globalHA.IsLeader())
	}
}

// The standby's poll states whether it fails over by itself (additive).
func TestR6_TheStandbysPollStatesItsAutoFailover(t *testing.T) {
	p := newEligPair(t)
	var sent map[string]any
	p.s.client = &DataPlaneClient{callForTest: func(_ context.Context, _ string, req json.RawMessage) (json.RawMessage, error) {
		_ = json.Unmarshal(req, &sent)
		return nil, cpStartingStatus("HASync")
	}}
	p.s.guardedTick()
	if v, ok := sent["auto_failover"].(bool); !ok || v != p.h.Status().AutoFailover {
		t.Fatalf("the poll must state auto_failover=%v; sent %v", p.h.Status().AutoFailover, sent)
	}
}
