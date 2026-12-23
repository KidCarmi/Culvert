package main

// ha_promise_test.go — ADR-0064 part C, rule 2: the standby promise. The
// standby's restraint and persistence, the leader's acceptance and bound, the
// races the design review named (B1, H1, M1–M4) and the round-7 scenarios
// (C7-1, C7-2, R7-1, R7-2) as proofs that they cannot occur.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/halease"
)

// promiseRequestAnswer is a revalidating leader's starting answer carrying a
// request of term, signed with token.
func promiseRequestAnswer(token string, term uint64) error {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	dur := uint64(haPromiseDuration / time.Millisecond)
	r := haPromiseRequest{Nonce: nonce, Term: term, DurMS: dur, MAC: haPromiseMAC(token, haPromiseRequestLabel, nonce, term, dur)}
	return status.Errorf(codes.Unavailable, "%s; %s", status.Convert(cpStartingStatus("HASync")).Message(), r.marker())
}

// promiseClock replaces the standby's promise clock.
func promiseClock(t *testing.T) (advance func(time.Duration)) {
	t.Helper()
	var offset atomic.Int64
	prev := haPromiseNow
	haPromiseNow = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	t.Cleanup(func() { haPromiseNow = prev })
	return func(d time.Duration) { offset.Add(int64(d)) }
}

// askForPromise makes p's next round get a request (term 7, the bundle's).
func askForPromise(p *eligPair) {
	answer := promiseRequestAnswer(eligSharedSecret, 7)
	p.s.client = &DataPlaneClient{callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
		return nil, answer
	}}
	p.s.guardedTick()
}

func promised(h *HAState) bool { return h.promiseRemaining() > 0 }

// ── the standby ────────────────────────────────────────────────────────────

// The grant is persisted before it exists; a failed write refuses.
func TestPromise_TheStandbyPersistsBeforeItGrants(t *testing.T) {
	p := newEligPair(t)
	prev := haPromiseWrite
	haPromiseWrite = func(haPromiseRecord) error { return errors.New("disk full") }
	t.Cleanup(func() { haPromiseWrite = prev })
	askForPromise(p)
	if g, refused := p.h.promiseForPoll(); g != nil || promised(p.h) || !strings.Contains(refused, "write failed") {
		t.Fatalf("a promise that could not be persisted was granted: grant=%v refused=%q", g, refused)
	}
	haPromiseWrite = prev
	askForPromise(p)
	if g, _ := p.h.promiseForPoll(); g == nil || !promised(p.h) {
		t.Fatal("control: a persisted promise must be granted")
	}
	if _, err := os.Stat(haPromisePath()); err != nil {
		t.Fatalf("the promise is not on disk: %v", err)
	}
}

// A request not signed with this cluster's token is refused.
func TestPromise_AnUnauthenticatedRequestIsRefused(t *testing.T) {
	p := newEligPair(t)
	answer := promiseRequestAnswer("another-token", 7)
	p.s.client = &DataPlaneClient{callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
		return nil, answer
	}}
	p.s.guardedTick()
	if _, refused := p.h.promiseForPoll(); promised(p.h) || !strings.Contains(refused, "not authenticated") {
		t.Fatalf("an unauthenticated request was granted (refused=%q)", refused)
	}
}

// B1: a grant and a promotion are mutually exclusive, in either order.
func TestPromise_AGrantAndAManualPromoteNeverBothWin(t *testing.T) {
	t.Run("grant first", func(t *testing.T) {
		p := newEligPair(t)
		askForPromise(p)
		var pending errPromisePending
		if err := p.h.PromoteManually(); !errors.As(err, &pending) || p.h.IsLeader() {
			t.Fatalf("a manual promote after a grant: err=%v leader=%v, want promise_pending", err, p.h.IsLeader())
		}
	})
	t.Run("promotion first", func(t *testing.T) {
		p := newEligPair(t)
		p.h.promoted.Store(true) // a promote that passed its once-guard
		askForPromise(p)
		if _, refused := p.h.promiseForPoll(); promised(p.h) || !strings.Contains(refused, "promoted or promoting") {
			t.Fatalf("a grant during a promotion: promised=%v refused=%q", promised(p.h), refused)
		}
	})
	t.Run("concurrent", func(t *testing.T) {
		for i := 0; i < 20; i++ {
			p := newEligPair(t)
			p.leader.serve(p.good)
			p.s.guardedSyncOnce()
			answer := promiseRequestAnswer(eligSharedSecret, 7)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); p.h.considerPromiseRequest(answer, eligSharedSecret) }()
			go func() { defer wg.Done(); _ = p.h.PromoteManually() }()
			wg.Wait()
			if grant, _ := p.h.promiseForPoll(); grant != nil && p.h.IsLeader() {
				t.Fatalf("round %d: the standby both granted a promise and promoted", i)
			}
		}
	})
}

// break_promise is the operator's explicit override: it promotes, is audited,
// and clears the promise.
func TestPromise_BreakPromisePromotesAndIsAudited(t *testing.T) {
	p := newEligPair(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	askForPromise(p)
	prev := globalHA
	globalHA = p.h
	t.Cleanup(func() { globalHA = prev })
	ctx := context.WithValue(context.Background(), uiRoleKey{}, RoleAdmin)
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/cluster/ha/promote", strings.NewReader(`{"break_promise": true}`))
	w := httptest.NewRecorder()
	apiClusterHAPromote(w, req)
	if w.Code != http.StatusOK || !p.h.IsLeader() {
		t.Fatalf("break_promise: %d %q leader=%v", w.Code, w.Body.String(), p.h.IsLeader())
	}
	if d := findAuditEntry(t, "cluster.ha-promote", "self").Detail; !strings.Contains(d, "PROMISE BROKEN") {
		t.Errorf("the override must be audited; got %q", d)
	}
	if _, err := os.Stat(haPromisePath()); !os.IsNotExist(err) {
		t.Error("a broken promise must be removed from disk")
	}
}

// promisePagedLeaderSeq numbers the leader address of each invocation of the
// page test below, so a page is attributable to the invocation that raised it.
var promisePagedLeaderSeq atomic.Int64

// While promised: no automatic promotion, no manual-failover page.
func TestPromise_WhilePromisedTheStandbyNeitherPromotesNorPages(t *testing.T) {
	p := newEligPair(t)
	// Only THIS standby's pages count. Both producers of the page fire it with
	// `go alerts.Fire(...)`, and alerts.Fire loads the process-global sink in
	// that goroutine, at delivery time: a page another standby started before
	// this test (every eligibility pair pages for the same eligLeaderAddr) can
	// be delivered into the sink below under -shuffle. The page carries the
	// loop's leader address as Host, so this invocation gets an address of its
	// own and the sink counts only pages for it.
	own := fmt.Sprintf("promised-leader-%d.ha-promise.example:50051", promisePagedLeaderSeq.Add(1))
	p.s.leaderAddr = own
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	p.h.mu.Lock()
	p.h.peerAddr = own
	p.h.autoFailover = false // the page path
	p.h.mu.Unlock()
	var paged atomic.Int32
	alerts.SetSink(func(event string, a AlertPayload) {
		if event == "ha_manual_failover_required" && a.Host == own {
			paged.Add(1)
		}
	})
	t.Cleanup(func() { alerts.SetSink(fireAlert) })
	askForPromise(p)
	p.leader.down()
	p.s.client = &DataPlaneClient{callForTest: p.leader.call}
	for i := 0; i < 3*haStandbyMaxFail; i++ {
		p.s.guardedTick()
	}
	time.Sleep(100 * time.Millisecond)
	if paged.Load() != 0 || p.h.IsLeader() {
		t.Fatalf("while promised: paged=%d leader=%v", paged.Load(), p.h.IsLeader())
	}
}

// H1: the failure count runs up under the promise (the grace is long gone);
// when the promise ends without a sync, haStandbyMaxFail FRESH failed rounds
// are needed — a single failed round after the expiry does not promote.
func TestPromise_AnEndedPromiseRestartsTheFailureCount(t *testing.T) {
	p := newEligPair(t)
	advance := promiseClock(t)
	slAdvance := slClock(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	slAdvance(haStartingGrace + time.Minute) // a slow boot: the grace is over
	askForPromise(p)
	p.leader.down()
	p.s.client = &DataPlaneClient{callForTest: p.leader.call}
	for i := 0; i < 2*haStandbyMaxFail; i++ {
		p.s.guardedTick() // counted, restrained
	}
	if p.h.IsLeader() {
		t.Fatal("setup: promoted under the promise")
	}
	advance(haPromiseDuration + time.Second) // the promise ends (the leader committed; then a blip)
	// The round that sees the promise end restarts the count; it and the
	// next haStandbyMaxFail−1 failed rounds do not promote ...
	for i := 0; i < 1+(haStandbyMaxFail-1); i++ {
		p.s.guardedTick()
		if p.h.IsLeader() {
			t.Fatalf("failed round %d after the promise ended promoted the standby: the count did not restart", i+1)
		}
	}
	// ... and the next one, the haStandbyMaxFail-th fresh failure, does.
	p.s.guardedTick()
	if !p.h.IsLeader() {
		t.Fatal("control: haStandbyMaxFail fresh failures after the promise must promote an eligible standby")
	}
}

// M4 / R7-2: a promise on disk is honoured across a standby restart, before
// the promote context exists — also when the file is corrupt; a file of
// another token is not this cluster's.
func TestPromise_ARestartedStandbyHonoursThePromiseOnDisk(t *testing.T) {
	for name, c := range map[string]struct {
		content string
		honour  bool
	}{
		"this cluster's promise":     {fmt.Sprintf(`{"token_sha256":%q,"term":7,"nonce":"00","dur_ms":60000}`, haTokenFingerprint("tok")), true},
		"corrupt file (fail closed)": {"{not json", true},
		"another cluster's promise":  {fmt.Sprintf(`{"token_sha256":%q,"term":7}`, haTokenFingerprint("other")), false},
	} {
		t.Run(name, func(t *testing.T) {
			tempHADir(t)
			if err := os.WriteFile(haPromisePath(), []byte(c.content), 0o600); err != nil {
				t.Fatal(err)
			}
			h := &HAState{}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			h.StartAsStandby(ctx, "10.0.0.7:50051", "tok", ":50051", "", "", "", true, func() error { return nil })
			t.Cleanup(h.Stop)
			var pending errPromisePending
			err := h.PromoteManually()
			if got := errors.As(err, &pending); got != c.honour {
				t.Fatalf("after a restart: manual promote err=%v, want promise_pending=%v", err, c.honour)
			}
		})
	}
}

// M2: an auto-failover standby's promised time per episode is capped; a
// standby without automatic failover has no cap.
func TestPromise_TheEpisodeCapAppliesOnlyWithAutomaticFailover(t *testing.T) {
	for name, auto := range map[string]bool{"auto-failover": true, "no auto-failover": false} {
		t.Run(name, func(t *testing.T) {
			p := newEligPair(t)
			advance := promiseClock(t)
			p.h.mu.Lock()
			p.h.autoFailover = auto
			p.h.mu.Unlock()
			for elapsed := time.Duration(0); elapsed < haPromiseCap+2*haPromiseDuration; elapsed += 30 * time.Second {
				askForPromise(p)
				advance(30 * time.Second)
			}
			_, refused := p.h.promiseForPoll()
			if capped := strings.Contains(refused, "cap reached"); capped != auto {
				t.Fatalf("after %s of renewals: refused=%q, want capped=%v", haPromiseCap+2*haPromiseDuration, refused, auto)
			}
		})
	}
}

// M3: the scope is the term of the last bundle APPLIED in this standby stint
// (0: none) — never h.term, which a former leader carries from its own role.
func TestPromise_ScopeIsTheLastAppliedTerm(t *testing.T) {
	p := newEligPair(t)
	p.h.mu.Lock()
	p.h.term = 5 // a former leader of term 5 that joined a promoted peer
	p.h.mu.Unlock()
	p.h.considerPromiseRequest(promiseRequestAnswer(eligSharedSecret, 6), eligSharedSecret)
	if !promised(p.h) {
		t.Fatal("a standby with no bundle applied in this stint must grant on the token alone, whatever h.term says")
	}
	p.leader.serve(p.good) // LeaderTerm 7
	p.s.client = &DataPlaneClient{callForTest: p.leader.call}
	p.s.guardedSyncOnce()
	p.h.considerPromiseRequest(promiseRequestAnswer(eligSharedSecret, 6), eligSharedSecret)
	if _, refused := p.h.promiseForPoll(); !strings.Contains(refused, "term mismatch") {
		t.Fatalf("a request of another term than the last applied must be refused; refused=%q", refused)
	}
}

// R7-1 (lease half): a lease-mode standby never grants.
func TestPromise_ALeaseModeStandbyRefuses(t *testing.T) {
	p := newEligPair(t)
	p.h.SetLeaseProvider(halease.NewFake(time.Minute), "cp-standby")
	askForPromise(p)
	if _, refused := p.h.promiseForPoll(); promised(p.h) || !strings.Contains(refused, "lease-mode") {
		t.Fatalf("a lease-mode standby granted (refused=%q)", refused)
	}
}

// An applied sync ends the episode: the leader is serving.
func TestPromise_AnAppliedSyncEndsTheEpisode(t *testing.T) {
	p := newEligPair(t)
	askForPromise(p)
	p.leader.serve(p.good)
	p.s.client = &DataPlaneClient{callForTest: p.leader.call}
	p.s.guardedTick()
	if promised(p.h) {
		t.Fatal("an applied sync must end the promise")
	}
	if _, err := os.Stat(haPromisePath()); !os.IsNotExist(err) {
		t.Error("an ended promise must be removed from disk")
	}
}

// Mixed versions, older leader and new standby: no request ever arrives, so
// the standby never promises and fails over as before.
func TestPromise_AnOlderLeaderGetsTheStandbysOldBehaviour(t *testing.T) {
	p := newEligPair(t)
	advance := slClock(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	p.s.client = &DataPlaneClient{callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
		return nil, cpStartingStatus("HASync") // an older leader: no request
	}}
	for i := 0; i < 2*haStandbyMaxFail; i++ {
		p.s.guardedTick()
	}
	if promised(p.h) || p.h.IsLeader() {
		t.Fatal("setup: inside the grace nothing changes")
	}
	advance(haStartingGrace + time.Second)
	for i := 0; i <= haStandbyMaxFail && !p.h.IsLeader(); i++ {
		p.s.guardedTick()
	}
	if !p.h.IsLeader() {
		t.Fatal("with an older leader the standby must fail over after its grace, as before")
	}
}

// C7-2: a grant binds the standby from its persist, whether or not the
// standby ever reads the leader's answer to the poll that carried it.
func TestPromise_AGrantInAnAbandonedPollStillRestrains(t *testing.T) {
	p := newEligPair(t)
	answer := promiseRequestAnswer(eligSharedSecret, 7)
	calls := 0
	p.s.client = &DataPlaneClient{callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
		calls++
		if calls == 1 {
			return nil, answer
		}
		return nil, status.Error(codes.DeadlineExceeded, "the poll carrying the grant timed out")
	}}
	p.s.guardedTick() // the request
	p.s.guardedTick() // the grant goes out; the answer never comes back
	var pending errPromisePending
	if err := p.h.PromoteManually(); !errors.As(err, &pending) {
		t.Fatalf("the standby must be restrained by a grant it sent although the poll was abandoned: %v", err)
	}
}

// ── the leader ─────────────────────────────────────────────────────────────

// M4: only the recorded standby's grant counts.
func TestPromise_TheLeaderAcceptsAGrantOnlyFromTheRecordedStandby(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	other := map[string]any{"token": revalToken, "role": "standby", "term": 5, "standby_addr": "cp-other.reval.example:50051"}
	_, answer := standbyPoll(t, other)
	other["promise"] = grantFor(t, revalToken, answer)
	_, _ = standbyPoll(t, other)
	if globalHA.IsLeader() {
		t.Fatal("a grant from a poller that is not the recorded standby established authority")
	}
	if _, err := standbyGrantsPromise(t); err != nil || !globalHA.IsLeader() {
		t.Fatalf("control: the recorded standby's grant must: %v", err)
	}
}

// L2: a grant whose MAC does not verify, or for another nonce, is ignored.
func TestPromise_TheLeaderIgnoresAForgedOrStaleGrant(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	_, answer := standbyPoll(t, revalPoll())
	g := grantFor(t, revalToken, answer)
	forged := g
	forged.MAC = strings.Repeat("0", 64)
	body := revalPoll()
	body["promise"] = forged
	_, _ = standbyPoll(t, body)
	other := g
	other.Nonce = strings.Repeat("ab", 16)
	other.MAC = hex.EncodeToString(haPromiseMAC(revalToken, haPromiseGrantLabel, []byte(strings.Repeat("\xab", 16)), g.Term, g.DurMS))
	body["promise"] = other
	_, _ = standbyPoll(t, body)
	if globalHA.IsLeader() {
		t.Fatal("a forged or stale grant established authority")
	}
}

// C7-1: a new incarnation never resumes on the previous one's grant: its
// requests have new nonces, and its bound runs from its own request.
func TestPromise_ANewIncarnationNeedsItsOwnGrant(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	_, answer := standbyPoll(t, revalPoll())
	old := grantFor(t, revalToken, answer)
	restartRevalNode(t) // incarnation 2: same data directory, no promise state
	resumeLeadershipAttempt()
	body := revalPoll()
	body["promise"] = old
	for i := 0; i < 2; i++ { // the second poll meets incarnation 2's own outstanding request
		_, _ = standbyPoll(t, body)
	}
	if globalHA.IsLeader() {
		t.Fatal("incarnation 2 resumed on incarnation 1's grant")
	}
}

// L3: the standby's refusal reaches the leader's HA status.
func TestPromise_ARefusalIsShownOnTheLeader(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	body := revalPoll()
	body["promise_refused"] = "lease-mode standby"
	_, _ = standbyPoll(t, body)
	resumeLeadershipAttempt()
	st := haStatusJSON(t)
	if s, _ := st["promise_status"].(string); !strings.Contains(s, "lease-mode standby") {
		t.Fatalf("promise_status = %v", st["promise_status"])
	}
	if r, _ := st["authority_reason"].(string); !strings.Contains(r, "refused its promise") {
		t.Errorf("authority_reason = %q", r)
	}
}

// M1: a grant that arrives while an attempt is probing cancels the probe and
// is used at once — the probe never eats the bound.
func TestPromise_AGrantCancelsARunningProbe(t *testing.T) {
	var up atomic.Bool
	peer := startFakeHAPeer(t, func(ctx context.Context, _ map[string]any) (json.RawMessage, error) {
		if !up.Load() {
			return nil, status.Error(codes.Unavailable, "scripted peer: not up yet")
		}
		<-ctx.Done() // a peer that never answers the probe
		return nil, ctx.Err()
	})
	newRevalFixture(t, peer.addr) // the recorded standby; its probe hangs
	haProbePeerLeader = probePeerLeader
	prevDeadline := haProbeDeadline
	haProbeDeadline = func() time.Duration { return time.Minute }
	t.Cleanup(func() { haProbeDeadline = prevDeadline })
	resumeLeadershipAttempt()
	up.Store(true)
	haResumeAsync = func(func()) {} // the retry attempt below must be the one that uses the grant
	poll := map[string]any{"token": revalToken, "role": "standby", "term": 5, "standby_addr": peer.addr}
	_, answer := standbyPoll(t, poll)
	done := make(chan bool, 1)
	go func() { done <- resumeLeadershipAttempt() }() // probing
	waitForProbe(t)
	poll["promise"] = grantFor(t, revalToken, answer)
	_, _ = standbyPoll(t, poll)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the running probe was not cancelled by the grant: it eats the promise's bound")
	}
	if !globalHA.IsLeader() {
		t.Fatal("the attempt must resume on the grant once its probe is cancelled")
	}
}

func waitForProbe(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for haProbeCancel.Load() == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if haProbeCancel.Load() == nil {
		t.Fatal("setup: no probe started")
	}
	time.Sleep(50 * time.Millisecond)
}
