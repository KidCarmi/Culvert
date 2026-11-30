package main

// ha_legacy_authority_test.go — ADR-0064 part C: a restarting LEGACY leader
// resumes only on evidence of exclusive authority; otherwise it fails closed
// for leadership-dependent operations and keeps independent services.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/KidCarmi/Culvert/internal/halease"
)

const (
	revalToken   = "ha-reval-token" // #nosec G101 -- synthetic test fixture
	revalStandby = "cp-standby.reval.example:50051"
)

// revalFixture is a node whose ha_config.json says it LEADS term 5 with a
// standby that has synced from it, about to run its boot resume.
type revalFixture struct {
	probes    atomic.Int32
	peerTerm  uint64 // what the peer answers the probe with
	peerLeads bool   // whether the peer answers as leader at all
	peerAlive bool   // whether it answers without leading (starting, refusing)
	probedAt  string // the address last probed
}

func newRevalFixture(t *testing.T, standbyAddr string) *revalFixture {
	t.Helper()
	tempHADir(t)
	restore := swapGlobalHA(t)
	resetLegacyAuthorityEvidence()
	f := &revalFixture{}
	prevAsync := haResumeAsync
	haResumeAsync = func(resume func()) { resume() } // deterministic; the slow-resume test replaces it
	t.Cleanup(func() { haResumeAsync = prevAsync })
	prevProbe, prevSpawn := haProbePeerLeader, haIntentRetrySpawn
	haProbePeerLeader = func(_ *haConfig, addr string) haPeerProbe {
		f.probes.Add(1)
		f.probedAt = addr
		return haPeerProbe{addr: addr, term: f.peerTerm, leads: f.peerLeads, alive: f.peerAlive && !f.peerLeads, detail: "scripted"}
	}
	haIntentRetrySpawn = func(func()) {} // the test drives the retries
	t.Cleanup(func() {
		globalHA.Stop()
		haProbePeerLeader, haIntentRetrySpawn = prevProbe, prevSpawn
		resetLegacyAuthorityEvidence()
		restore()
	})
	globalHA.SetResyncMaterial(resyncCtx(t), ":50051", "", "", "")
	if err := saveHAConfig(&haConfig{
		Enabled: true, Token: revalToken, PeerAddr: "cp-leader.reval.example:50051", Role: "leader",
		AutoFailover: true, Term: 5, StandbyAddr: standbyAddr,
	}); err != nil {
		t.Fatalf("persist leader config: %v", err)
	}
	return f
}

// revalPoll is the recorded standby's poll body.
func revalPoll() map[string]any {
	return map[string]any{"token": revalToken, "role": "standby", "term": 5, "standby_addr": revalStandby}
}

// grantFor builds the recorded standby's grant for the request a poll's
// answer carried (the MAC as the standby computes it).
func grantFor(t *testing.T, token string, answer error) haPromiseGrant {
	t.Helper()
	r, ok := parsePromiseRequest(answer)
	if !ok {
		t.Fatalf("the answer carries no promise request: %v", answer)
	}
	return haPromiseGrant{Nonce: hex.EncodeToString(r.Nonce), Term: r.Term, DurMS: r.DurMS,
		MAC: hex.EncodeToString(haPromiseMAC(token, haPromiseGrantLabel, r.Nonce, r.Term, r.DurMS))}
}

// standbyGrantsPromise runs the promise exchange as the recorded standby: its
// poll gets a request, its next poll carries the grant. It returns the answer
// to the second poll.
func standbyGrantsPromise(t *testing.T) (json.RawMessage, error) {
	t.Helper()
	_, answer := standbyPoll(t, revalPoll())
	body := revalPoll()
	body["promise"] = grantFor(t, revalToken, answer)
	return standbyPoll(t, body)
}

// standbyPoll sends an HASync through the REAL gated handler, as the peer.
func standbyPoll(t *testing.T, body map[string]any) (json.RawMessage, error) {
	t.Helper()
	req, _ := json.Marshal(body)
	h := gatedUnary("HASync", (&controlPlaneServer{}).HASync)
	out, err := h(nil, context.Background(), func(v any) error {
		*(v.(*json.RawMessage)) = req
		return nil
	}, nil)
	if err != nil {
		return nil, err
	}
	return out.(json.RawMessage), nil
}

func haGateRequest(method, path string) *httptest.ResponseRecorder {
	ctx := context.WithValue(context.Background(), uiRoleKey{}, RoleAdmin)
	w := httptest.NewRecorder()
	haWriteGateMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot) // reached the handler
	})).ServeHTTP(w, httptest.NewRequestWithContext(ctx, method, path, http.NoBody))
	return w
}

// assertRevalidating is the fail-closed state: not leader for anything that
// depends on leadership, independent services untouched, condition visible.
func assertRevalidating(t *testing.T) {
	t.Helper()
	if globalHA.IsLeader() || globalHA.Status().Role != "" {
		t.Fatalf("the node took an HA role without evidence of exclusive authority: %+v", globalHA.Status())
	}
	if ok, _ := haServingAllowed(); ok {
		t.Error("leader-gated RPCs must be refused while revalidating")
	}
	if ok, _ := haIssuanceAllowed(); ok {
		t.Error("CA issuance must be refused while revalidating")
	}
	if haLeadershipHeld() {
		t.Error("haLeadershipHeld must be false while revalidating")
	}
	if w := haGateRequest(http.MethodPost, "/api/policy"); w.Code != http.StatusServiceUnavailable ||
		!strings.Contains(w.Body.String(), "ha_write_hold") {
		t.Errorf("a distributed-configuration mutation must be refused with 503 ha_write_hold; got %d %s", w.Code, w.Body.String())
	}
	// Independent services: reads, and the recovery action, are not refused.
	if w := haGateRequest(http.MethodGet, "/api/policy"); w.Code != http.StatusTeapot {
		t.Errorf("a read must reach its handler while revalidating; got %d", w.Code)
	}
	if w := haGateRequest(http.MethodPost, "/api/cluster/ha/promote"); w.Code != http.StatusTeapot {
		t.Errorf("the promote endpoint (the recovery action) must stay reachable; got %d", w.Code)
	}
	rec := httptest.NewRecorder()
	apiHealthz(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", http.NoBody))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("/healthz = %d, want 503 so a load balancer does not route data planes here", rec.Code)
	}
	st := haStatusJSON(t)
	if st["authority"] != "revalidating" || st["authority_action"] == nil || st["leadership_held"] != false {
		t.Errorf("the condition and its recovery action must be on the HA status; got %v", st)
	}
}

// Evidence 1: no standby ever synced from this node — nothing else can lead.
func TestLegacyRestart_NoStandbyEverSyncedResumesAtOnce(t *testing.T) {
	f := newRevalFixture(t, "")
	if !resumeLeadershipAttempt() || !globalHA.IsLeader() {
		t.Fatal("a leader with no standby on record must resume without waiting")
	}
	if f.probes.Load() != 0 {
		t.Error("no peer exists to probe")
	}
}

// No evidence: the standby neither polls nor answers. Unreachable proves
// nothing (a healthy standby has no listener; so does a partitioned promoted one).
func TestLegacyRestart_SilentPeerFailsClosed(t *testing.T) {
	newRevalFixture(t, revalStandby)
	for i := 0; i < 3; i++ { // every retry: still no evidence, still gated
		if resumeLeadershipAttempt() {
			t.Fatalf("attempt %d decided the intent with no evidence", i)
		}
		assertRevalidating(t)
	}
}

// Evidence 2: the standby polls. The poll establishes authority AND is answered.
func TestLegacyRestart_StandbyPollEstablishesAuthorityAndIsAnswered(t *testing.T) {
	newRevalFixture(t, revalStandby)
	origStore := globalConfigStore
	t.Cleanup(func() { globalConfigStore = origStore; gcMarshalCache.reset(); gcDeltaRemainderCache.reset() })
	globalConfigStore = &ConfigStore{}
	gcMarshalCache.reset()
	gcDeltaRemainderCache.reset()
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"reval.example"}}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if resumeLeadershipAttempt() {
		t.Fatal("precondition: no evidence yet")
	}
	assertRevalidating(t)

	// Not evidence: a wrong token; another restarting leader's probe; a
	// standby of a LATER term than ours.
	for name, body := range map[string]map[string]any{
		"wrong token":             {"token": "nope", "role": "standby", "term": 5},
		"another leader's probe":  {"token": revalToken, "role": haRoleRevalidating, "term": 5},
		"standby of a later term": {"token": revalToken, "role": "standby", "term": 9},
	} {
		if _, err := standbyPoll(t, body); status.Code(err) != codes.Unavailable {
			t.Fatalf("%s: want the poll refused (Unavailable), got %v", name, err)
		}
		if globalHA.IsLeader() {
			t.Fatalf("%s established leadership", name)
		}
	}

	// A poll alone is not evidence: it is answered with a promise request.
	if _, err := standbyPoll(t, revalPoll()); globalHA.IsLeader() || !isCPStartingStatus(err) {
		t.Fatalf("a poll without a promise must not resume; got %v leader=%v", err, globalHA.IsLeader())
	}
	raw, err := standbyGrantsPromise(t)
	if err != nil {
		t.Fatalf("the poll carrying the standby's promise must be ANSWERED with a bundle: %v", err)
	}
	var bundle HAStateBundle
	if json.Unmarshal(raw, &bundle) != nil || bundle.LeaderTerm != 5 {
		t.Fatalf("want a bundle from the leader of term 5; got term %d", bundle.LeaderTerm)
	}
	if !globalHA.IsLeader() || globalHA.legacyRevalidationPending() {
		t.Fatal("the standby's promise must establish leadership automatically, with no operator act")
	}
	if st := haStatusJSON(t); st["authority"] != nil || st["leadership_held"] != true {
		t.Errorf("status must clear once authority is established; got %v", st)
	}
	if w := haGateRequest(http.MethodPost, "/api/policy"); w.Code != http.StatusTeapot {
		t.Errorf("mutations must be accepted again; got %d", w.Code)
	}
}

// Mixed versions, new leader and older standby: the older standby reads the
// request as a plain "starting" answer and never sends a promise, so the
// leader never resumes on rule 2 (fail closed) — however many polls arrive.
func TestLegacyRestart_AnOlderStandbyThatSendsNoPromiseDoesNotResume(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	for i := 0; i < 20; i++ {
		_, err := standbyPoll(t, map[string]any{"token": revalToken, "standby_addr": revalStandby}) // no role, no promise
		if !isCPStartingStatus(err) || haLeaderAnswerOf(err) != haAnsweredStarting {
			t.Fatalf("an older standby must read the answer as plain starting; got %v", err)
		}
	}
	if resumeLeadershipAttempt() || globalHA.IsLeader() {
		t.Fatal("polls without a promise established authority")
	}
	assertRevalidating(t)
}

// Evidence 3: the peer promoted while this node was down. Join it, automatically,
// idempotently — never two leaders.
func TestLegacyRestart_PeerLeadsLaterTermJoinsAsStandby(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	f.peerLeads, f.peerTerm = true, 6
	if !resumeLeadershipAttempt() {
		t.Fatal("joining the peer decides the intent")
	}
	st := globalHA.Status()
	if st.Role != "standby" || st.PeerAddr != revalStandby {
		t.Fatalf("want a standby of the promoted peer; got role=%q peer=%q", st.Role, st.PeerAddr)
	}
	cfg, err := loadHAConfig()
	if err != nil || cfg.Role != "standby" {
		t.Fatalf("the standby role must be persisted (a second restart must not resume as leader); got %+v err=%v", cfg, err)
	}
	if _, gated := globalHA.intentGate(); gated {
		t.Error("the gate must clear once the node holds the standby role")
	}
	// Idempotent: another attempt changes nothing.
	if !resumeLeadershipAttempt() || globalHA.Status().Role != "standby" {
		t.Fatal("a repeated attempt must leave the node a standby")
	}
}

// The peer answers as leader at a term that is NOT above ours (a standby that
// never synced, promoted by hand, starts its own term count). It leads all the
// same: this node yields and joins it — one leader, never two.
func TestLegacyRestart_PeerLeadsAnyTermJoinsAsStandby(t *testing.T) {
	for _, term := range []uint64{5, 1} {
		f := newRevalFixture(t, revalStandby)
		f.peerLeads, f.peerTerm = true, term
		if !resumeLeadershipAttempt() {
			t.Fatalf("peer term %d: joining decides the intent", term)
		}
		if st := globalHA.Status(); st.Role != "standby" {
			t.Fatalf("peer term %d: resumed as %q beside a peer that answers as leader: two leaders", term, st.Role)
		}
		globalHA.Stop()
	}
}

// "No standby ever synced from this node" rests on a DURABLE record, written
// before the first bundle is answered, not on standby_addr: a standby build
// that advertises no address has synced all the same.
func TestLegacyRestart_SyncedStandbyWithoutAnAddressStillBlocksTheShortcut(t *testing.T) {
	newRevalFixture(t, "")
	cfg, _ := loadHAConfig()
	cfg.StandbySynced = true
	if err := saveHAConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if resumeLeadershipAttempt() || globalHA.IsLeader() {
		t.Fatal("a leader that has served a standby resumed on 'no standby ever synced'")
	}
	assertRevalidating(t)
}

// Persist-before-answer: the record is written by the HASync that serves the
// first bundle, and a bundle is NOT served when it cannot be written.
func TestHASync_RecordsTheStandbySyncDurablyBeforeAnswering(t *testing.T) {
	tempHADir(t)
	restore := swapGlobalHA(t)
	t.Cleanup(func() { globalHA.Stop(); restore() })
	origStore := globalConfigStore
	t.Cleanup(func() { globalConfigStore = origStore; gcMarshalCache.reset(); gcDeltaRemainderCache.reset() })
	globalConfigStore = &ConfigStore{}
	gcMarshalCache.reset()
	gcDeltaRemainderCache.reset()
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"sync-record.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := globalHA.EnableAsLeader("cp-leader.example:50051", true); err != nil {
		t.Fatal(err)
	}
	token := globalHA.token
	poll := func() error {
		_, err := standbyPoll(t, map[string]any{"token": token, "role": "standby"}) // an old build: no standby_addr
		return err
	}

	// The data directory becomes unwritable: no record, so no bundle.
	origPath := clusterDBPathGlobal
	clusterDBPathGlobal = filepath.Join(t.TempDir(), "missing-dir", "cluster.json")
	if err := poll(); status.Code(err) != codes.Unavailable {
		t.Fatalf("a bundle was served although the standby-sync record could not be persisted: %v", err)
	}
	clusterDBPathGlobal = origPath

	if err := poll(); err != nil {
		t.Fatalf("HASync: %v", err)
	}
	cfg, err := loadHAConfig()
	if err != nil || !cfg.StandbySynced || cfg.StandbyAddr != "" {
		t.Fatalf("the sync must be recorded durably, independent of standby_addr; got %+v err=%v", cfg, err)
	}
}

// The resume a standby's grant triggers can be slower than the standby's
// HASync deadline. The poll is answered AT ONCE with the "starting" status —
// an answered round for the standby — and the resume completes in the
// background; resume latency never becomes a failed round.
func TestLegacyRestart_SlowResumeNeverCostsTheStandbyAFailedRound(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	release := make(chan struct{})
	done := make(chan struct{})
	prevResume := haBootResumeAsLeader
	haBootResumeAsLeader = func(cfg *haConfig) bool { <-release; return prevResume(cfg) } // slower than any deadline
	haResumeAsync = func(resume func()) { go func() { defer close(done); resume() }() }
	t.Cleanup(func() { haBootResumeAsLeader = prevResume })

	start := time.Now()
	_, err := standbyGrantsPromise(t)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the poll waited %s for the resume", elapsed)
	}
	if !isCPStartingStatus(err) || haLeaderAnswerOf(err) != haAnsweredStarting {
		t.Fatalf("while the resume runs the poll must be answered with the starting status (an answered round); got %v", err)
	}
	if globalHA.IsLeader() {
		t.Fatal("the test's resume was not slow")
	}
	close(release)
	<-done
	if !globalHA.IsLeader() {
		t.Fatal("the background resume must complete")
	}
}

// Break-glass: the standby is gone for good; the operator asserts leadership.
func TestLegacyRestart_OperatorAssertsLeadership(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	assertRevalidating(t)
	code, resp := postHAPromote(t)
	if code != http.StatusOK || resp["role"] != "leader" || !globalHA.IsLeader() {
		t.Fatalf("an operator must be able to assert leadership; got %d %v", code, resp)
	}
	if w, _ := resp["warning"].(string); !strings.Contains(w, "two leaders") {
		t.Errorf("the response must state the risk; got %q", w)
	}
	if d := promoteAuditDetail(t, 5+haAssertedTermStep); !strings.Contains(d, "operator asserted leadership") { // the assertion's new term
		t.Errorf("audit detail = %q", d)
	}
}

// Lease mode: the lease is the authority; this path never probes or waits.
func TestLegacyRestart_LeaseModeIsNotSubjectToIt(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	if v := legacyRestartAuthority(&haConfig{StandbyAddr: revalStandby, Term: 5}); v != legacyUndecided {
		t.Fatalf("control: legacy mode with a silent peer must be undecided, got %v", v)
	}
	n := f.probes.Load()
	globalHA.SetLeaseProvider(halease.NewFake(time.Minute), "cp-me")
	if v := legacyRestartAuthority(&haConfig{StandbyAddr: revalStandby, Term: 5}); v != legacyProceed {
		t.Fatalf("lease mode must proceed to the lease-gated resume, got %v", v)
	}
	if f.probes.Load() != n {
		t.Error("lease mode must not probe the peer")
	}
}

// A leader whose listener is up before the node is ready refuses with the
// agreed "starting" status. For a legacy standby that is an ANSWERED round: a
// restarting leader must never trigger its live standby's promotion.
func TestLegacyStandby_StartingLeaderIsAnAnsweredRound(t *testing.T) {
	p := newEligPair(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce() // synced: eligible to promote on a real outage
	p.s.client = &DataPlaneClient{callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
		return nil, cpStartingStatus("HASync")
	}}
	for i := 0; i < haStandbyMaxFail*3; i++ {
		if p.s.guardedTick() || p.h.IsLeader() {
			t.Fatalf("round %d: the standby promoted while its leader was merely starting", i)
		}
	}
	if got := p.h.Status().SyncFailCount; got != 0 {
		t.Errorf("sync_fail_count = %d, want 0: a starting leader answered", got)
	}
	// Control: an ordinary Unavailable is still an unreachable round.
	p.s.client = &DataPlaneClient{callForTest: p.leader.call}
	if !p.outage(haStandbyMaxFail) {
		t.Fatal("control: a leader that does not answer must still be replaced")
	}
}

// The grace is bounded, and what happens after it is the reason it is safe:
// the leader hangs in start-up beyond the grace, the standby promotes, and the
// old leader — when it finally finishes starting — must NOT resume leadership.
func TestLegacyStandby_StartingGraceExpiresAndTheLateLeaderJoinsAsStandby(t *testing.T) {
	p := newEligPair(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	p.s.client = &DataPlaneClient{callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
		return nil, cpStartingStatus("HASync") // exactly what the early listener answers while stores load
	}}
	for i := 0; i < haStandbyMaxFail+1; i++ {
		if p.s.guardedTick() {
			t.Fatalf("round %d: promoted inside the starting grace", i)
		}
	}
	// The leader has now been "starting" for longer than the grace.
	p.s.startingSince = time.Now().Add(-haStartingGrace - time.Second)
	for i := 1; i < haStandbyMaxFail; i++ {
		if p.s.guardedTick() {
			t.Fatalf("promoted after %d post-grace round(s); the threshold still applies", i)
		}
	}
	if !p.s.guardedTick() || !p.h.IsLeader() {
		t.Fatal("a leader hung in start-up beyond the grace must not block failover forever")
	}
	promotedTerm := p.h.Status().Term

	// The old leader finishes starting. Its file says it leads the old term.
	f := newRevalFixture(t, revalStandby)
	f.peerLeads, f.peerTerm = true, promotedTerm
	cfg, _ := loadHAConfig()
	cfg.Term = promotedTerm - 1
	if err := saveHAConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if !resumeLeadershipAttempt() {
		t.Fatal("the late leader must decide: join the promoted peer")
	}
	if st := globalHA.Status(); st.Role != "standby" {
		t.Fatalf("the late leader resumed as %q: two leaders", st.Role)
	}
}

// A leader that answers CULVERT_PUBLISH_NOT_AUTHORIZED holds the leader role
// without the fencing lease: alive, but possibly stale. A legacy standby
// treats it as alive only for the same bounded grace as a starting leader —
// unbounded, a stale holder would block failover for ever.
func TestLegacyStandby_HoldingLeaderIsAliveOnlyForTheGrace(t *testing.T) {
	p := newEligPair(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	p.s.client = &DataPlaneClient{callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
		return nil, cpPublishNotAuthorizedStatus("HASync", "this node holds the HA leader role without the fencing lease")
	}}
	for i := 0; i < haStandbyMaxFail*3; i++ {
		if p.s.guardedTick() || p.h.IsLeader() {
			t.Fatalf("round %d: promoted inside the grace against a leader that answers", i)
		}
	}
	if got := p.h.Status().SyncFailCount; got != 0 {
		t.Errorf("sync_fail_count = %d inside the grace, want 0", got)
	}
	// The stale holder keeps answering past the grace: failover is not blocked.
	p.s.startingSince = time.Now().Add(-haStartingGrace - time.Second)
	for i := 1; i < haStandbyMaxFail; i++ {
		if p.s.guardedTick() {
			t.Fatalf("promoted after %d post-grace round(s); the threshold still applies", i)
		}
	}
	if !p.s.guardedTick() || !p.h.IsLeader() {
		t.Fatal("a stale leader that only ever answers 'not authorized' blocked failover for ever")
	}
}
