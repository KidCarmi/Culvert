package main

// ha_promise_final_test.go — ADR-0064 part C, rule 2, final review round:
// the real standby half against the real leader half (M1: a multi-homed or
// NATed standby, the IP-literal branch, the ignored-grant reason), the
// break_promise audit (Codex P2), the standby's own HA status (M2), the
// interrupted probe (L2) and the boundaries (L3).

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/peer"
)

// liveLeaderSeesStandbySync is the leader's previous life: the standby that
// advertises `advertised` syncs from it through the real HASync, its
// connection coming from src. The leader records the standby (and, from
// src, the IP it was observed from) as it does in production.
func liveLeaderSeesStandbySync(t *testing.T, advertised string, src net.Addr) {
	t.Helper()
	globalHA.mu.Lock()
	globalHA.role, globalHA.token, globalHA.term = "leader", revalToken, 5
	globalHA.peerAddr, globalHA.autoFailover = "cp-leader.reval.example:50051", true
	globalHA.mu.Unlock()
	req, _ := json.Marshal(map[string]any{"token": revalToken, "role": "standby", "term": 5, "standby_addr": advertised})
	ctx := context.Background()
	if src != nil {
		ctx = peer.NewContext(ctx, &peer.Peer{Addr: src})
	}
	if _, err := (&controlPlaneServer{}).HASync(ctx, req); err != nil {
		t.Fatalf("setup: the live leader must serve its standby: %v", err)
	}
	restartRevalNode(t) // the leader restarts: what it knows is what it persisted
}

// realStandbyGrants connects a REAL standby half (its sync loop, advertising
// `advertised`, polling from src) to the REAL leader half (the gated HASync
// of the revalidating globalHA) for a few rounds. It reports whether the
// leader resumed.
func realStandbyGrants(t *testing.T, advertised string, src net.Addr) bool {
	t.Helper()
	leader := globalHA
	sb := &HAState{}
	sb.mu.Lock()
	sb.role, sb.token, sb.autoFailover, sb.peerAddr, sb.since = "standby", revalToken, false, "cp-leader.reval.example:50051", time.Now()
	sb.pc = promoteContext{set: true, grpcAddr: advertised, onPromote: func() error { return nil }}
	sb.mu.Unlock()
	h := gatedUnary("HASync", (&controlPlaneServer{}).HASync)
	call := func(ctx context.Context, _ string, raw json.RawMessage) (json.RawMessage, error) {
		if src != nil {
			ctx = peer.NewContext(ctx, &peer.Peer{Addr: src})
		}
		out, err := h(nil, ctx, func(v any) error { *(v.(*json.RawMessage)) = raw; return nil }, nil)
		if err != nil {
			return nil, err
		}
		if leader.IsLeader() {
			// The grant resumed the leader inside this call, and its answer
			// is a state bundle. This test pins the handshake, not the
			// replication: an in-process standby would apply that bundle to
			// the process-global stores (the category store among them) and
			// leak into later tests (shuffle seed 1796369266018161171). The
			// answer is lost instead, as on a dropped connection.
			return nil, errors.New("test transport: bundle withheld after the leader resumed")
		}
		return out.(json.RawMessage), nil
	}
	s := &standbyLoopState{h: sb, ctx: context.Background(), leaderAddr: "cp-leader.reval.example:50051", token: revalToken,
		client: &DataPlaneClient{callForTest: call}}
	for i := 0; i < 4 && !leader.IsLeader(); i++ {
		s.guardedTick()
	}
	if !leader.IsLeader() && sb.promiseRemaining() <= 0 { // (a resumed leader's next answer ends the promise)
		t.Fatal("setup: the healthy standby must have granted its promise")
	}
	return leader.IsLeader()
}

func tcpFrom(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000} }

// M1 control: a standby on record by hostname resumes its leader end to end.
func TestPromise_E2E_AHostnameStandbyResumesItsLeader(t *testing.T) {
	newRevalFixture(t, revalStandby)
	liveLeaderSeesStandbySync(t, revalStandby, tcpFrom("10.0.0.2"))
	resumeLeadershipAttempt()
	assertRevalidating(t)
	if !realStandbyGrants(t, revalStandby, tcpFrom("10.0.0.2")) {
		t.Fatalf("a routine restart did not resume end to end: %s", promiseStatus())
	}
}

// M1 (the reviewer's TestZZReview_E2E_MultiHomedStandbyNeverResumes): a
// standby that advertises one IP and connects from another — multi-homed or
// NATed — granted its promise and the leader ignored it, so every routine
// restart needed an operator. The leader now records the IP the synced
// standby was observed from, and accepts the grant from it.
func TestPromise_E2E_AMultiHomedStandbyResumesItsLeader(t *testing.T) {
	newRevalFixture(t, "10.0.1.2:50051")
	liveLeaderSeesStandbySync(t, "10.0.1.2:50051", tcpFrom("10.0.0.2"))
	if cfg, err := loadHAConfig(); err != nil || cfg.StandbyObservedIP != "10.0.0.2" || !cfg.StandbySynced {
		t.Fatalf("the leader must persist the IP its synced standby was observed from; got %+v (err=%v)", cfg, err)
	}
	resumeLeadershipAttempt()
	assertRevalidating(t)
	if !realStandbyGrants(t, "10.0.1.2:50051", tcpFrom("10.0.0.2")) {
		t.Fatalf("the multi-homed standby's grant was ignored: %s", promiseStatus())
	}
}

// M1, the IP-literal branch: a standby on record by IP whose connection
// comes from that IP resumes its leader; one from any other source — not the
// advertised IP, not the observed one — is ignored, and the operator sees why.
func TestPromise_E2E_TheIPLiteralBranch(t *testing.T) {
	t.Run("from the advertised IP", func(t *testing.T) {
		newRevalFixture(t, "10.0.1.2:50051")
		liveLeaderSeesStandbySync(t, "10.0.1.2:50051", tcpFrom("10.0.1.2"))
		resumeLeadershipAttempt()
		if !realStandbyGrants(t, "10.0.1.2:50051", tcpFrom("10.0.1.2")) {
			t.Fatalf("the standby's grant from its own IP was ignored: %s", promiseStatus())
		}
	})
	t.Run("from another source", func(t *testing.T) {
		newRevalFixture(t, "10.0.1.2:50051")
		liveLeaderSeesStandbySync(t, "10.0.1.2:50051", tcpFrom("10.0.0.2"))
		resumeLeadershipAttempt()
		if realStandbyGrants(t, "10.0.1.2:50051", tcpFrom("10.0.0.9")) {
			t.Fatal("a grant from neither the recorded IP nor the observed one established authority")
		}
		assertIgnoredGrantShown(t, `observed "10.0.0.9"`)
	})
	// The remaining operator case: the leader never observed this standby
	// (its address was recorded before this version, or it has changed).
	t.Run("observed IP never recorded", func(t *testing.T) {
		newRevalFixture(t, "10.0.1.2:50051")
		resumeLeadershipAttempt()
		if realStandbyGrants(t, "10.0.1.2:50051", tcpFrom("10.0.0.2")) {
			t.Fatal("without a recorded observation, a grant from another source than the advertised IP must not count")
		}
		assertIgnoredGrantShown(t, `observed "10.0.0.2"`)
	})
}

// assertIgnoredGrantShown: promise_status and authority_reason say that, and
// why, the standby's grant was ignored.
func assertIgnoredGrantShown(t *testing.T, detail string) {
	t.Helper()
	assertRevalidating(t)
	resumeLeadershipAttempt() // the next attempt reports what it met
	st := haStatusJSON(t)
	s, _ := st["promise_status"].(string)
	if !strings.Contains(s, "grant was ignored") || !strings.Contains(s, "not the recorded standby") || !strings.Contains(s, detail) {
		t.Errorf("promise_status = %q", s)
	}
	if r, _ := st["authority_reason"].(string); !strings.Contains(r, "grant was ignored") || !strings.Contains(r, "not the recorded standby") {
		t.Errorf("authority_reason = %q", r)
	}
}

// ── Codex P2: the break_promise audit ──────────────────────────────────────

func breakPromiseRequest(t *testing.T, p *eligPair, actor string) int {
	t.Helper()
	prev := globalHA
	globalHA = p.h
	t.Cleanup(func() { globalHA = prev })
	ctx := context.WithValue(context.WithValue(context.Background(), uiRoleKey{}, RoleAdmin), uiUserKey{}, actor)
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/cluster/ha/promote", strings.NewReader(`{"break_promise": true}`))
	w := httptest.NewRecorder()
	apiClusterHAPromote(w, req)
	return w.Code
}

// uniqueActor is a short actor no other run wrote (audit actors are bounded
// for rendering).
func uniqueActor(prefix string) string { return prefix + strconv.FormatInt(time.Now().UnixNano(), 36) }

// auditByActor finds the entry of action written for this test's unique actor
// (the ring is bounded and shared — never assert on its length).
func auditByActor(action, actor string) (AuditEntry, bool) {
	entries := auditGet()
	for i := range entries {
		if entries[i].Action == action && entries[i].Actor == actor {
			return entries[i], true
		}
	}
	return AuditEntry{}, false
}

// A promise broken by the operator stays broken when the promotion then
// fails: the break is audited where it happens.
func TestPromise_ABreakIsAuditedEvenWhenThePromotionThenFails(t *testing.T) {
	p := newEligPair(t)
	askForPromise(p)
	p.h.mu.Lock()
	p.h.pc.onPromote = func() error { return errors.New("activation failed") }
	p.h.mu.Unlock()
	actor := uniqueActor("op-btf-")
	if code := breakPromiseRequest(t, p, actor); code == http.StatusOK || p.h.IsLeader() {
		t.Fatalf("setup: the activation must fail; got %d leader=%v", code, p.h.IsLeader())
	}
	if promised(p.h) {
		t.Fatal("setup: the promise must be broken")
	}
	e, ok := auditByActor("cluster.ha-promise-break", actor)
	if !ok || !strings.Contains(e.Detail, "PROMISE BROKEN") {
		t.Fatalf("a broken promise must be audited even when the promotion then fails; got %+v (found=%v)", e, ok)
	}
}

// break_promise with no promise held breaks nothing, and is not audited as a
// break.
func TestPromise_BreakPromiseWithNoPromiseHeldIsNotAuditedAsABreak(t *testing.T) {
	p := newEligPair(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	actor := uniqueActor("op-bn-")
	if code := breakPromiseRequest(t, p, actor); code != http.StatusOK || !p.h.IsLeader() {
		t.Fatalf("setup: the promotion must succeed; got %d", code)
	}
	if e, ok := auditByActor("cluster.ha-promise-break", actor); ok {
		t.Fatalf("no promise was held, yet a break was audited: %+v", e)
	}
	if e, ok := auditByActor("cluster.ha-promote", actor); !ok || strings.Contains(e.Detail, "PROMISE BROKEN") {
		t.Fatalf("the promotion's audit must not claim a break; got %+v (found=%v)", e, ok)
	}
}

// ── M2: the standby's own HA status ────────────────────────────────────────

// GET /api/cluster/ha on a standby shows its promise and its last refusal —
// here a still-valid grant whose renewal could not be persisted.
func TestPromise_TheStandbysHAStatusShowsItsPromise(t *testing.T) {
	p := newEligPair(t)
	askForPromise(p)
	failPromiseWrites(t)
	askForPromise(p) // the renewal: refused, the earlier grant still valid
	st := haStatusJSON(t)
	if s, _ := st["promise_remaining_s"].(float64); s <= 0 {
		t.Errorf("promise_remaining_s = %v, want > 0", st["promise_remaining_s"])
	}
	if r, _ := st["promise_refused"].(string); !strings.Contains(r, "write failed") {
		t.Errorf("promise_refused = %v", st["promise_refused"])
	}
}

func failPromiseWrites(t *testing.T) {
	t.Helper()
	prev := haPromiseWrite
	haPromiseWrite = func(haPromiseRecord) error { return errors.New("disk full") }
	t.Cleanup(func() { haPromiseWrite = prev })
}

// ── L3 ─────────────────────────────────────────────────────────────────────

// A renewal that cannot be persisted while an earlier grant is valid: the
// standby's next poll carries the grant AND the reason the renewal failed.
func TestPromise_AFailedRenewalSendsTheGrantWithItsReason(t *testing.T) {
	p := newEligPair(t)
	askForPromise(p)
	failPromiseWrites(t)
	askForPromise(p)
	var sent map[string]any
	p.s.client = &DataPlaneClient{callForTest: func(_ context.Context, _ string, raw json.RawMessage) (json.RawMessage, error) {
		_ = json.Unmarshal(raw, &sent)
		return nil, errors.New("unreachable")
	}}
	p.s.guardedTick()
	if sent["promise"] == nil || !strings.Contains(sentString(sent, "promise_refused"), "write failed") {
		t.Fatalf("the poll must carry the valid grant and the renewal's refusal; got promise=%v promise_refused=%v",
			sent["promise"], sent["promise_refused"])
	}
}

func sentString(m map[string]any, k string) string { s, _ := m[k].(string); return s }

// The leader keeps a valid grant that arrives with a refusal, and shows both.
func TestPromise_TheLeaderShowsAGrantWithItsRenewalRefusal(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	haResumeAsync = func(func()) {} // look at the state before the grant is used
	_, answer := standbyPoll(t, revalPoll())
	body := revalPoll()
	body["promise"] = grantFor(t, revalToken, answer)
	body["promise_refused"] = "write failed: disk full"
	_, _ = standbyPoll(t, body)
	if _, ok := takeValidGrant(); !ok {
		t.Fatal("the valid grant must be kept")
	}
	if s := promiseStatus(); !strings.Contains(s, "granted") || !strings.Contains(s, "write failed") {
		t.Fatalf("promise_status must show the grant and its renewal's refusal; got %q", s)
	}
}

// The episode (and its cap clock) starts with the first PERSISTED promise:
// requests whose write failed promised nothing and use none of the cap.
func TestPromise_AFailedWriteDoesNotStartTheEpisode(t *testing.T) {
	p := newEligPair(t) // automatic failover: the cap applies
	advance := promiseClock(t)
	prev := haPromiseWrite
	haPromiseWrite = func(haPromiseRecord) error { return errors.New("disk full") }
	for elapsed := time.Duration(0); elapsed < haPromiseCap+time.Minute; elapsed += 30 * time.Second {
		askForPromise(p)
		advance(30 * time.Second)
	}
	haPromiseWrite = prev
	askForPromise(p)
	if _, refused := p.h.promiseForPoll(); !promised(p.h) {
		t.Fatalf("failed writes promised nothing, so they must not use the episode's cap; refused=%q", refused)
	}
}

// S + D − M is the last instant NOT allowed, everywhere: a decision's
// evidence, a grant's acceptance and a held grant.
func TestPromise_TheBoundIsExclusive(t *testing.T) {
	at := time.Now()
	prev := haDecisionNow
	haDecisionNow = func() time.Time { return at }
	t.Cleanup(func() { haDecisionNow = prev })
	if err := (&haLeadershipAttempt{deadline: at}).evidenceCurrent(); !errors.Is(err, errLeadershipDecisionStale) {
		t.Errorf("a decision AT its deadline must be refused; got %v", err)
	}
	if err := (&haLeadershipAttempt{deadline: at.Add(time.Millisecond)}).evidenceCurrent(); err != nil {
		t.Errorf("control: a decision before its deadline is current; got %v", err)
	}
	resetLegacyAuthorityEvidence()
	t.Cleanup(resetLegacyAuthorityEvidence)
	legacyAuthority.mu.Lock()
	legacyAuthority.promise.granted, legacyAuthority.promise.deadline = true, at
	legacyAuthority.mu.Unlock()
	if _, ok := takeValidGrant(); ok {
		t.Error("a grant AT its bound must not be used")
	}
}

// ── L2: an interrupted probe ──────────────────────────────────────────────

// A probe cancelled before it finished proves nothing: it is inconclusive,
// never "nothing answers".
func TestPromise_ACancelledProbeIsInconclusive(t *testing.T) {
	newRevalFixture(t, revalStandby)
	haProbePeerLeader = func(_ *haConfig, addr string) haPeerProbe {
		(*haProbeCancel.Load())() // a grant arrived mid-probe
		return haPeerProbe{addr: addr, alive: true, detail: "cut short"}
	}
	if p := runPromiseProbe(&haConfig{}, revalStandby); !p.inconclusive || p.alive || p.leads {
		t.Fatalf("a cancelled probe must be inconclusive and claim nothing; got %+v", p)
	}
}

// The cancel is registered before the grant is re-checked: a grant already
// accepted means no probe is started at all.
func TestPromise_AGrantAlreadyHeldSkipsTheProbe(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	legacyAuthority.mu.Lock()
	legacyAuthority.promise.granted, legacyAuthority.promise.deadline = true, time.Now().Add(time.Minute)
	legacyAuthority.mu.Unlock()
	if p := runPromiseProbe(&haConfig{}, revalStandby); !p.inconclusive || f.probes.Load() != 0 {
		t.Fatalf("a probe ran although a grant was already held: %+v probes=%d", p, f.probes.Load())
	}
}

// An operator's assertion whose probe was interrupted applies nothing: it
// would otherwise treat "the probe did not finish" as "nothing answers".
func TestAssertion_AnInterruptedProbeAppliesNothing(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	assertRevalidating(t)
	haProbePeerLeader = func(_ *haConfig, addr string) haPeerProbe {
		if c := haProbeCancel.Load(); c != nil {
			(*c)() // a grant arrived mid-probe (and was no longer usable by the re-check)
		}
		return haPeerProbe{addr: addr, detail: "no answer before the cancel"}
	}
	if code, _ := postHAPromote(t); code == http.StatusOK || globalHA.IsLeader() {
		t.Fatalf("an assertion applied on an interrupted probe: %d leader=%v", code, globalHA.IsLeader())
	}
	assertRevalidating(t)
}
