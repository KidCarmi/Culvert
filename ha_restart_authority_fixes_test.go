package main

// ha_restart_authority_fixes_test.go — regressions from the review rounds of
// ADR-0064 part C (legacy restart authority): the standby-sync record, the
// live-leader refusal, the write hold and the ha_config.json writers.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/KidCarmi/Culvert/internal/halease"
)

// Simultaneous restart (legacy): both nodes come back with role=leader on disk
// (an earlier split brain). Each probes the other; neither is a standby, so
// neither hears a standby's poll, and neither answers as leader. Both stay
// gated — no automatic winner, no second leader.
func TestScenario_SimultaneousRestartOfTwoPersistedLeadersFailsClosed(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	f.peerLeads = false // the peer is itself revalidating: it serves no HASync
	if resumeLeadershipAttempt() {
		t.Fatal("node A decided with no evidence")
	}
	// The peer's probe arrives. It says what it is; it is not a standby's poll.
	if _, err := standbyPoll(t, map[string]any{"token": revalToken, "role": haRoleRevalidating, "term": 5}); err == nil {
		t.Fatal("a revalidating node answered another leader's probe as a leader")
	}
	assertRevalidating(t)
	if f.probes.Load() == 0 {
		t.Error("the node must have probed its peer")
	}
}

// LOW — a standby's poll is evidence only while it is fresh.
func TestReview_StaleStandbyPollIsNotEvidence(t *testing.T) {
	newRevalFixture(t, revalStandby)
	legacyAuthority.mu.Lock()
	legacyAuthority.standbyPollAt = time.Now().Add(-haStandbyPollFreshness - time.Second)
	legacyAuthority.mu.Unlock()
	if resumeLeadershipAttempt() || globalHA.IsLeader() {
		t.Fatal("a poll from before the freshness window established authority")
	}
	// A fresh one does, and the evidence is spent once the resume ends.
	legacyAuthority.mu.Lock()
	legacyAuthority.standbyPollAt = time.Now()
	legacyAuthority.mu.Unlock()
	if !resumeLeadershipAttempt() || !globalHA.IsLeader() {
		t.Fatal("control: a fresh poll must establish authority")
	}
	legacyAuthority.mu.Lock()
	spent := legacyAuthority.standbyPollAt.IsZero()
	legacyAuthority.mu.Unlock()
	if !spent {
		t.Error("the evidence must be reset when the resume attempt ends")
	}
}

// LOW — a SIGHUP reload changes distributed configuration and obeys the same
// hold as an admin write. The reload callback is an inline closure, so this
// pins the wiring at the source.
func TestReview_SighupReloadConsultsTheWriteHold(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	at := strings.Index(body, "newSighupReloader(sighup, func() {")
	if at < 0 {
		t.Fatal("the SIGHUP reload callback moved: update this wall")
	}
	end := strings.Index(body[at:], "applyHotReload(")
	if end < 0 || !strings.Contains(body[at:at+end], "haWriteHold()") {
		t.Fatal("the SIGHUP reload applies configuration without consulting haWriteHold")
	}
}

// HIGH 2 — a leader that cannot persist the standby-sync record answered a
// plain Unavailable, which the standby counted toward failover: a disk fault
// on a LIVE leader promoted its standby. The refusal is now marked and counts
// as an answer, with no bound.
func TestReview2_LeaderThatCannotRecordTheSyncIsNotTakenForDead(t *testing.T) {
	// The leader side: what it answers.
	tempHADir(t)
	restore := swapGlobalHA(t)
	origStore := globalConfigStore
	globalConfigStore = &ConfigStore{}
	gcMarshalCache.reset()
	gcDeltaRemainderCache.reset()
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"review2.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := globalHA.EnableAsLeader("cp-leader.example:50051", true); err != nil {
		t.Fatal(err)
	}
	token := globalHA.token
	good := clusterDBPathGlobal
	clusterDBPathGlobal = filepath.Join(t.TempDir(), "missing-dir", "cluster.json") // the disk fault
	_, refusal := standbyPoll(t, map[string]any{"token": token, "role": "standby"})
	clusterDBPathGlobal = good
	globalHA.Stop()
	restore()
	globalConfigStore = origStore
	gcMarshalCache.reset()
	gcDeltaRemainderCache.reset()
	if !isCPLeaderRefusedStatus(refusal) || haLeaderAnswerOf(refusal) != haAnsweredReply {
		t.Fatalf("the refusal must be a marked answer from a live leader; got %v (%v)", refusal, haLeaderAnswerOf(refusal))
	}

	// The standby side: that answer, for far longer than the starting grace.
	p := newEligPair(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	p.s.client = &DataPlaneClient{callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
		return nil, refusal
	}}
	p.s.startingSince = time.Now().Add(-haStartingGrace * 4) // no grace bounds this answer
	for i := 0; i < haStandbyMaxFail*4; i++ {
		if p.s.guardedTick() || p.h.IsLeader() {
			t.Fatalf("round %d: the standby promoted against a live leader with a disk fault (split brain)", i)
		}
	}
	if got := p.h.Status().SyncFailCount; got != 0 {
		t.Errorf("sync_fail_count = %d, want 0", got)
	}
}

// HIGH 2 — the sync record and the standby address have separate outcomes:
// once the record is durable, a failed address save never refuses a bundle.
func TestReview2_FailedAddressSaveNeverRefusesHASync(t *testing.T) {
	tempHADir(t)
	restore := swapGlobalHA(t)
	t.Cleanup(func() { globalHA.Stop(); restore() })
	origStore := globalConfigStore
	t.Cleanup(func() { globalConfigStore = origStore; gcMarshalCache.reset(); gcDeltaRemainderCache.reset() })
	globalConfigStore = &ConfigStore{}
	gcMarshalCache.reset()
	gcDeltaRemainderCache.reset()
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"review2.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := globalHA.EnableAsLeader("cp-leader.example:50051", true); err != nil {
		t.Fatal(err)
	}
	token := globalHA.token
	if _, err := standbyPoll(t, map[string]any{"token": token, "role": "standby", "standby_addr": "10.0.0.2:50051"}); err != nil {
		t.Fatalf("first poll: %v", err)
	}
	good := clusterDBPathGlobal
	clusterDBPathGlobal = filepath.Join(t.TempDir(), "missing-dir", "cluster.json")
	t.Cleanup(func() { clusterDBPathGlobal = good })
	for i := 0; i < 3; i++ { // a NEW address each time: every address save fails
		addr := "10.0.0." + string(rune('3'+i)) + ":50051"
		if _, err := standbyPoll(t, map[string]any{"token": token, "role": "standby", "standby_addr": addr}); err != nil {
			t.Fatalf("poll %d: a failed standby_addr save refused the bundle: %v", i, err)
		}
	}
}

// Codex P2 — IdP profile mutations are in the "auth" domain, which the write
// hold does not cover, but IdP profiles are distributed configuration and
// their handlers publish. They are gated; the login flows are not.
func TestReview2_IdPProfileMutationsObeyTheWriteHold(t *testing.T) {
	newRevalFixture(t, revalStandby)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: the node must be revalidating (write hold)")
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/idp"},
		{http.MethodPut, "/api/idp/some-profile"},
		{http.MethodDelete, "/api/idp/some-profile"},
		{http.MethodPost, "/api/idp/legacy-ldap/import"},
	} {
		if w := haGateRequest(c.method, c.path); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "ha_write_hold") {
			t.Errorf("%s %s during a hold = %d, want 503 ha_write_hold (it publishes IdP profiles)", c.method, c.path, w.Code)
		}
	}
	// Independent services stay available.
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/auth/login"},
		{http.MethodPost, "/api/auth/logout"},
		{http.MethodPost, "/api/auth/change-password"},
		{http.MethodPost, "/api/idp/test"},
		{http.MethodPost, "/api/idp/discover"},
		{http.MethodGet, "/api/idp"},
	} {
		if w := haGateRequest(c.method, c.path); w.Code != http.StatusTeapot {
			t.Errorf("%s %s during a hold = %d, want it to reach its handler", c.method, c.path, w.Code)
		}
	}
}

// LOW — the in-memory standby-synced record follows the persisted one across a
// promotion: a leftover from an earlier leadership of this process must not
// survive into a term whose file does not carry it.
func TestReview2_StandbySyncedInMemoryFollowsThePersistedValue(t *testing.T) {
	p := newEligPair(t)
	p.h.mu.Lock()
	p.h.standbySynced = true // a leftover from an earlier leadership of this process
	p.h.mu.Unlock()
	if err := p.h.PromoteManually(); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadHAConfig()
	p.h.mu.RLock()
	mem := p.h.standbySynced
	p.h.mu.RUnlock()
	if err != nil || mem != cfg.StandbySynced {
		t.Fatalf("after a promotion memory says standby_synced=%v, the file says %v (err=%v)", mem, cfg.StandbySynced, err)
	}
}

// MEDIUM M1 (the reviewer's TestZZ_IdPReadsDuringHold) — the IdP router is
// registered for every method under one "mutating" entry, so the write hold
// refused IdP READS.
func TestReview3_IdPReadsAreNotRefusedDuringAHold(t *testing.T) {
	newRevalFixture(t, revalStandby)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: the node must be revalidating (write hold)")
	}
	for _, path := range []string{"/api/idp/some-profile", "/api/idp/some-profile/groups", "/api/idp"} {
		if w := haGateRequest(http.MethodGet, path); w.Code != http.StatusTeapot {
			t.Errorf("GET %s during a hold = %d, want it to reach its handler", path, w.Code)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if w := haGateRequest(m, "/api/idp/some-profile"); w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s /api/idp/some-profile during a hold = %d, want 503", m, w.Code)
		}
	}
}

// Codex P2 — recordStandbySynced set the in-memory flag BEFORE its save, so a
// second HASync overlapping the first save skipped the save and was answered
// with a bundle while the record was not yet on disk.
func TestReview4_NoBundleLeavesBeforeTheSyncRecordIsDurable(t *testing.T) {
	tempHADir(t)
	restore := swapGlobalHA(t)
	t.Cleanup(func() { globalHA.Stop(); restore() })
	origStore := globalConfigStore
	t.Cleanup(func() { globalConfigStore = origStore; gcMarshalCache.reset(); gcDeltaRemainderCache.reset() })
	globalConfigStore = &ConfigStore{}
	gcMarshalCache.reset()
	gcDeltaRemainderCache.reset()
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"review4.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := globalHA.EnableAsLeader("cp-leader.example:50051", true); err != nil {
		t.Fatal(err)
	}
	token := globalHA.token

	entered, release := make(chan struct{}), make(chan struct{})
	saves := 0
	prevSave := haSaveStandbySynced
	t.Cleanup(func() { haSaveStandbySynced = prevSave })
	haSaveStandbySynced = func(h *HAState, cfg *haConfig, gen uint64) error {
		saves++ // serialized by the mutex under test; -race reports it otherwise
		if saves == 1 {
			close(entered)
			<-release
		}
		return prevSave(h, cfg, gen)
	}
	poll := func(out chan<- error) {
		_, err := standbyPoll(t, map[string]any{"token": token, "role": "standby"})
		out <- err
	}
	first, second := make(chan error, 1), make(chan error, 1)
	go poll(first)
	<-entered // the first save is in progress and not durable
	go poll(second)
	select {
	case err := <-second:
		t.Fatalf("a second HASync was answered (err=%v) while the standby-sync record was not yet durable", err)
	case <-time.After(300 * time.Millisecond):
	}
	if cfg, err := loadHAConfig(); err == nil && cfg != nil && cfg.StandbySynced {
		t.Fatal("setup: the record must not be on disk yet")
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first HASync: %v", err)
	}
	if err := <-second; err != nil {
		t.Fatalf("second HASync: %v", err)
	}
	if cfg, err := loadHAConfig(); err != nil || cfg == nil || !cfg.StandbySynced {
		t.Fatalf("the record must be durable once a bundle has left; got %+v (err=%v)", cfg, err)
	}
	if saves != 1 {
		t.Errorf("the record was saved %d times, want once", saves)
	}
}

// The promotion exception to "publishing needs leadership" cannot be held open
// and cannot be borrowed by a stale leader.
func TestPromotionCommitting_IsBoundedToPromoteAndClosedToAStaleLeader(t *testing.T) {
	isolateEligGlobals(t)
	restore := swapGlobalHA(t)
	t.Cleanup(func() { globalHA.Stop(); restore() })
	if n := haPromotionsInFlight.Load(); n != 0 {
		t.Fatalf("precondition: %d promotion(s) in flight", n)
	}

	// A promotion whose activation fails, and one whose activation PANICS,
	// both leave the counter at zero (the decrement is deferred in promote()).
	resetCrashGuardStateForTest()
	t.Cleanup(resetCrashGuardStateForTest)
	var sawInFlight bool
	for _, onPromote := range []func() error{
		func() error { sawInFlight = haPromotionCommitting(); return errors.New("listener: address in use") },
		func() error { panic("activation blew up") },
	} {
		h := newEligStandby(&atomic.Int32{})
		h.mu.Lock()
		h.pc.onPromote = onPromote
		h.mu.Unlock()
		globalHA = h
		if err := h.PromoteManually(); err == nil {
			t.Fatal("setup: the promotion must fail")
		}
		if n := haPromotionsInFlight.Load(); n != 0 {
			t.Fatalf("a failed promotion left %d promotion(s) in flight: the exception is held open", n)
		}
	}
	if !sawInFlight {
		t.Fatal("control: inside promote() the exception must be visible to the activation publish")
	}

	// A stale leader: role leader, lease held by another node. It is not a
	// standby, so promote() is never entered on it (PromoteManually refuses the
	// role before the counter moves), and its publish is refused.
	f := halease.NewFake(time.Minute)
	if granted, _, _ := f.Acquire(context.Background(), "cp-new-leader"); !granted {
		t.Fatal("seed acquire")
	}
	stale := &HAState{}
	stale.SetLeaseProvider(f, "cp-stale")
	stale.ResumeAsLeader(&haConfig{Enabled: true, Token: eligSharedSecret, PeerAddr: "peer:50051", Role: "leader", Term: 9})
	globalHA = stale
	if !stale.IsLeader() || stale.WriteAllowed() {
		t.Fatalf("setup: want the read-only leader stance (leader=%v write=%v)", stale.IsLeader(), stale.WriteAllowed())
	}
	if err := stale.PromoteManually(); err == nil {
		t.Fatal("a node that already holds the leader role must not enter promote()")
	}
	if haPromotionCommitting() {
		t.Fatal("a refused promotion of a stale leader opened the publish exception")
	}
	before := globalConfigStore.Version()
	if err := publishCurrentConfigSnapshot(); !errors.Is(err, errPublishWithoutLeadership) || globalConfigStore.Version() != before {
		t.Fatalf("a stale leader published (err=%v, v%d → v%d)", err, before, globalConfigStore.Version())
	}
}

// leaderForSyncRecordTest is a legacy leader (term 1) with a config store.
func leaderForSyncRecordTest(t *testing.T) (token string) {
	t.Helper()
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
	return globalHA.token
}

func diskStandbySynced(t *testing.T) bool {
	t.Helper()
	cfg, err := loadHAConfig()
	if err != nil || cfg == nil {
		t.Fatalf("load HA config: %v", err)
	}
	return cfg.StandbySynced
}

// Codex P1 — a resume re-persisted the config it had loaded AFTER the leader
// role was visible. An HASync served in that window recorded
// standby_synced=true; the resume's stale copy then took it away, and the
// in-memory flag stopped anyone repairing it. The next restart would have
// concluded that no standby ever synced, and resumed without revalidating.
func TestSyncRecord_ResumeDoesNotOverwriteIt(t *testing.T) {
	token := leaderForSyncRecordTest(t)
	cfg, err := loadHAConfig()
	if err != nil {
		t.Fatal(err)
	}
	globalHA.Stop()
	globalHA = &HAState{} // the restart
	polled := false
	haResumeExposedHook = func() {
		haResumeExposedHook = nil
		// The first HASync the exposed leader serves.
		if _, err := standbyPoll(t, map[string]any{"token": token, "role": "standby"}); err != nil {
			t.Errorf("HASync right after the resume exposed the role: %v", err)
		}
		polled = true
	}
	t.Cleanup(func() { haResumeExposedHook = nil })
	globalHA.ResumeAsLeader(cfg)
	if !globalHA.IsLeader() || !polled {
		t.Fatalf("setup: the resume must succeed and serve the poll (polled=%v)", polled)
	}
	if !diskStandbySynced(t) {
		t.Fatal("the resume's final save overwrote standby_synced=true with the copy it had loaded")
	}
}

// Round-3 L3 — the record is scoped to the leadership it was recorded under
// (HA token and term, as leader). Inside that scope a stale writer can never
// clear it; outside it nothing is inherited.
func TestSyncRecord_StaleWriterKeepsItAndOtherScopesDoNotInheritIt(t *testing.T) {
	tempHADir(t)
	base := haConfig{Enabled: true, Token: "tok-A", PeerAddr: "peer:50051", Role: "leader", Term: 4}
	synced := base
	synced.StandbySynced = true
	if err := saveHAConfig(&synced); err != nil {
		t.Fatal(err)
	}
	stale := base // snapshotted before the record was made
	if err := saveHAConfig(&stale); err != nil {
		t.Fatal(err)
	}
	if !diskStandbySynced(t) {
		t.Fatal("a stale writer of the same leadership cleared standby_synced")
	}
	if stale.StandbySynced {
		t.Error("the caller's struct must not be modified")
	}
	for name, other := range map[string]haConfig{
		"a new term (promotion)":      {Enabled: true, Token: "tok-A", PeerAddr: "peer:50051", Role: "leader", Term: 5},
		"a new token (fresh enable)":  {Enabled: true, Token: "tok-B", PeerAddr: "peer:50051", Role: "leader", Term: 4},
		"the standby role (demotion)": {Enabled: true, Token: "tok-A", PeerAddr: "peer:50051", Role: "standby", Term: 4},
	} {
		if err := saveHAConfig(&synced); err != nil {
			t.Fatal(err)
		}
		o := other
		if err := saveHAConfig(&o); err != nil {
			t.Fatal(err)
		}
		if diskStandbySynced(t) {
			t.Errorf("%s inherited standby_synced from another leadership", name)
		}
	}
}

// Codex P1 — every ha_config.json writer that snapshots under the HA lock and
// writes after it carries the transition generation: a write that a role
// transition has overtaken is dropped instead of putting the old role back.
func TestHAConfigWriters_AStaleWriteIsDroppedAfterARoleTransition(t *testing.T) {
	leaderForSyncRecordTest(t)
	h := globalHA
	h.mu.Lock()
	cfg, gen := h.snapshotConfigLocked(), h.transitionGen.Load() // a slow writer's snapshot: leader
	h.setTopologyLocked("standby", "cp-other.example:50051", haTransitionStandby)
	now := h.snapshotConfigLocked()
	h.mu.Unlock()
	if err := saveHAConfig(now); err != nil { // the transition persists its own state
		t.Fatal(err)
	}
	if err := h.saveConfigIfCurrent(cfg, gen); !errors.Is(err, errHAConfigStale) {
		t.Fatalf("a write snapshotted before the transition returned %v, want it dropped", err)
	}
	if got, err := loadHAConfig(); err != nil || got.Role != "standby" {
		t.Fatalf("the stale write put role %q back on disk (err=%v)", got.Role, err)
	}
	// Control: a current writer is not refused.
	h.mu.Lock()
	cfg, gen = h.snapshotConfigLocked(), h.transitionGen.Load()
	h.mu.Unlock()
	if err := h.saveConfigIfCurrent(cfg, gen); err != nil {
		t.Fatalf("a current write was refused: %v", err)
	}
}

// dpGetConfig is a data plane holding version k polling GetConfig.
func dpGetConfig(t *testing.T, k int64) (unchanged bool, snap ConfigSnapshot, err error) {
	t.Helper()
	conn := startBufconnCP(t)(t, clusterClientCallOptions()...)
	req, _ := json.Marshal(getConfigRequest{KnownVersion: k})
	var raw json.RawMessage
	if ierr := conn.Invoke(context.Background(), methodGetConfig, json.RawMessage(req), &raw); ierr != nil {
		return false, snap, ierr
	}
	var probe configUnchangedReply
	if json.Unmarshal(raw, &probe) == nil && probe.ConfigUnchanged {
		return true, snap, nil
	}
	if uerr := json.Unmarshal(raw, &snap); uerr != nil {
		t.Fatalf("decode snapshot: %v", uerr)
	}
	return false, snap, nil
}

// Stale-leader fencing (lease mode): a leader whose resume the lease DENIED and
// that has no standby to join keeps the leader role read-only (ADR-0005 S2).
// The lease is the authority, so that node distributes nothing: data planes
// and a standby get CULVERT_PUBLISH_NOT_AUTHORIZED and keep what they have.
func TestStaleLeader_DeniedLeaseResumeDistributesNothing(t *testing.T) {
	isolateEligGlobals(t)
	restore := swapGlobalHA(t)
	t.Cleanup(func() { globalHA.Stop(); restore() })
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"stale-leader.example"}}); err != nil {
		t.Fatal(err)
	}

	f := halease.NewFake(time.Minute)
	if granted, _, _ := f.Acquire(context.Background(), "cp-new-leader"); !granted {
		t.Fatal("seed acquire: another node holds the lease")
	}
	globalHA.SetLeaseProvider(f, "cp-stale")
	globalHA.SetResyncMaterial(resyncCtx(t), ":50051", "", "", "")
	globalHA.ResumeAsLeader(&haConfig{Enabled: true, Token: eligSharedSecret, PeerAddr: "peer:50051", Role: "leader", Term: 9})
	if !globalHA.IsLeader() || globalHA.WriteAllowed() {
		t.Fatalf("setup: want the read-only leader stance (leader=%v write=%v)", globalHA.IsLeader(), globalHA.WriteAllowed())
	}

	if haLeadershipHeld() {
		t.Error("a leader without the lease does not hold leadership")
	}
	if ok, why := haPublishAuthorized(); ok || !strings.Contains(why, "without the fencing lease") {
		t.Errorf("publishing must not be authorized; ok=%v why=%q", ok, why)
	}
	for _, k := range []int64{0, 1, globalConfigStore.Version()} {
		_, snap, err := dpGetConfig(t, k)
		if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), cpPublishRefusedMarker) {
			t.Fatalf("k=%d: a stale leader served configuration (v%d, blocked=%v, err=%v)", k, snap.Version, snap.BlockedHosts, err)
		}
	}
	conn := startBufconnCP(t)(t, clusterClientCallOptions()...)
	var raw json.RawMessage
	dreq, _ := json.Marshal(getConfigDeltaRequest{KnownVersion: 1})
	if err := conn.Invoke(context.Background(), methodGetConfigDelta, json.RawMessage(dreq), &raw); !strings.Contains(status.Convert(err).Message(), cpPublishRefusedMarker) {
		t.Errorf("GetConfigDelta from a stale leader: %v", err)
	}
	hreq, _ := json.Marshal(map[string]any{"token": eligSharedSecret, "role": "standby"})
	if err := conn.Invoke(context.Background(), methodHASync, json.RawMessage(hreq), &raw); !strings.Contains(status.Convert(err).Message(), cpPublishRefusedMarker) {
		t.Errorf("HASync from a stale leader: %v", err)
	}
	// A standby counts that refusal as a live leader holding, not as an outage.
	if got := haLeaderAnswerOf(status.Error(codes.Unavailable, cpPublishRefusedMarker+": x")); got != haAnsweredHolding {
		t.Errorf("standby classification = %v, want holding", got)
	}

	// Control: once the node holds the lease it distributes again.
	f.ExpireForTest()
	if !globalHA.acquireLeaseForLeadership("test") {
		t.Fatal("control: acquire after expiry")
	}
	epoch, err := globalHA.commitGrant("test")
	if err == nil {
		globalHA.mu.Lock()
		var page *haDeferredPage
		page, err = globalHA.exposeGrantLocked("test", epoch)
		globalHA.mu.Unlock()
		page.dispatch()
	}
	if err != nil {
		t.Fatalf("control: install grant: %v", err)
	}
	if _, snap, gerr := dpGetConfig(t, 0); gerr != nil || len(snap.BlockedHosts) != 1 {
		t.Fatalf("control: a fenced leader must serve (err=%v)", gerr)
	}
}
