package main

// ha_restart_authority_round2_test.go — regressions from the review of
// PR #2171 (ADR-0064 part C).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// postHAPromoteRaw is postHAPromote with the raw body (a refusal is plain text).
func postHAPromoteRaw(t *testing.T) (code int, body string) {
	t.Helper()
	ctx := context.WithValue(context.Background(), uiRoleKey{}, RoleAdmin)
	w := httptest.NewRecorder()
	apiClusterHAPromote(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/cluster/ha/promote", http.NoBody))
	return w.Code, w.Body.String()
}

// MEDIUM 1 (the reviewer's TestZZReview_AssertionIgnoresALeadingPeer) — an
// operator's assertion returned "proceed" before the peer was probed, so it
// made this node a leader while the peer demonstrably led: two leaders.
func TestAssertion_ProbesThePeerAndNeverOverridesALeadingOne(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	assertRevalidating(t)
	f.peerLeads, f.peerTerm = true, 6 // the standby has since promoted
	before := f.probes.Load()
	code, body := postHAPromoteRaw(t)
	if globalHA.IsLeader() {
		t.Fatalf("an operator assertion made this node leader (code %d) while the peer leads term 6; probes during the assertion=%d",
			code, f.probes.Load()-before)
	}
	if f.probes.Load() == before {
		t.Error("the assertion did not probe the peer")
	}
	if code != http.StatusConflict || !strings.Contains(body, "term 6") || !strings.Contains(body, revalStandby) {
		t.Errorf("the refusal must be 409 and name the peer and its term; got %d %q", code, body)
	}
	if role := globalHA.Status().Role; role != "standby" {
		t.Errorf("the node must have joined the leading peer as standby; role=%q", role)
	}
	if d := findAuditEntry(t, "cluster.ha-promote", "self").Detail; !strings.Contains(d, "REFUSED") || !strings.Contains(d, "term 6") {
		t.Errorf("the refused assertion must be audited; got %q", d)
	}
}

// MEDIUM 2 (the reviewer's TestZZReview_OperatorAssertionRecursOnEveryRestart)
// — the resume restored standby_addr and standby_synced under the same token
// and term, so "no standby ever synced" never applied again and a permanently
// gone standby meant an operator on EVERY restart.
func TestAssertion_StartsANewScopeSoLaterRestartsResumeByThemselves(t *testing.T) {
	newRevalFixture(t, revalStandby)
	if err := saveHAConfig(&haConfig{Enabled: true, Token: revalToken, PeerAddr: "cp-leader.reval.example:50051", Role: "leader",
		AutoFailover: true, Term: 5, StandbyAddr: revalStandby, StandbySynced: true}); err != nil {
		t.Fatal(err)
	}
	resumeLeadershipAttempt()
	assertRevalidating(t)
	if code, _ := postHAPromote(t); code != http.StatusOK || !globalHA.IsLeader() {
		t.Fatalf("the assertion failed: %d", code)
	}
	cfg, err := loadHAConfig()
	if err != nil || cfg.StandbyAddr != "" || cfg.StandbySynced || cfg.Term != 7 || cfg.FormerStandbyAddr != revalStandby {
		t.Fatalf("the assertion must start a new scope (term 7, no standby on record, the former one kept as a probe target); "+
			"got term=%d standby_addr=%q standby_synced=%v former=%q (err=%v)",
			cfg.Term, cfg.StandbyAddr, cfg.StandbySynced, cfg.FormerStandbyAddr, err)
	}
	if d := promoteAuditDetail(t, 7); !strings.Contains(d, "a new term") || !strings.Contains(d, "cleared") {
		t.Errorf("the audit entry must say what the assertion did; got %q", d)
	}
	// A routine restart, the standby still gone: no operator this time.
	globalHA.Stop()
	globalHA = &HAState{}
	globalHA.SetResyncMaterial(resyncCtx(t), ":50051", "", "", "")
	resetLegacyAuthorityEvidence()
	if !resumeLeadershipAttempt() || !globalHA.IsLeader() {
		after, _ := loadHAConfig()
		t.Fatalf("the restart after an operator assertion is gated again (standby_addr=%q standby_synced=%v)", after.StandbyAddr, after.StandbySynced)
	}
	// A standby that syncs again closes the shortcut again.
	if _, err := standbyPoll(t, map[string]any{"token": revalToken, "role": "standby"}); err != nil {
		t.Fatalf("a returning standby must be served: %v", err)
	}
	if !diskStandbySynced(t) {
		t.Fatal("a standby that syncs in the new scope must be recorded")
	}
}

// Codex P1 (the reviewer's TestZZReview_ClaimedResumeDoesNotPersistStaleLeader)
// — the resume saved its config before the claim check, with no transition
// generation, and ignored the result: an HA transition that claimed the node
// during the lease commit window had its persisted config replaced by the
// resume's old token and peer, which the next restart then restored.
func TestResume_ClaimedByATransitionNeverPersistsItsStaleConfig(t *testing.T) {
	leaderForSyncRecordTest(t)
	cfg, err := loadHAConfig()
	if err != nil {
		t.Fatal(err)
	}
	globalHA.Stop()
	globalHA = &HAState{} // the restart
	h := globalHA
	haBeforeResumeSaveHook = func() {
		haBeforeResumeSaveHook = nil
		// An operator joins this node to another leader right after the
		// resume's guard re-read the config.
		h.mu.Lock()
		h.setTopologyLocked("standby", "cp-other.example:50051", haTransitionStandby)
		h.token = "tok-new"
		now := h.snapshotConfigLocked()
		h.mu.Unlock()
		if err := saveHAConfig(now); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { haBeforeResumeSaveHook = nil })
	if h.ResumeAsLeaderIfUnclaimed(cfg, func() bool { return true }) {
		t.Fatal("the resume must lose to the transition")
	}
	got, err := loadHAConfig()
	if err != nil || got.Role != "standby" || got.Token != "tok-new" {
		t.Fatalf("the claimed resume overwrote the transition's config: role=%q token=%q (err=%v)", got.Role, got.Token, err)
	}
}

// Codex P1 — the save's error is never ignored: a resume that cannot persist
// the config it would lead under does not take the role.
func TestResume_AbortsWhenItsConfigCannotBeSaved(t *testing.T) {
	leaderForSyncRecordTest(t)
	cfg, err := loadHAConfig()
	if err != nil {
		t.Fatal(err)
	}
	globalHA.Stop()
	globalHA = &HAState{}
	good := clusterDBPathGlobal
	haBeforeResumeSaveHook = func() {
		haBeforeResumeSaveHook = nil
		clusterDBPathGlobal = filepath.Join(t.TempDir(), "missing-dir", "cluster.json") // the disk fault
	}
	t.Cleanup(func() { haBeforeResumeSaveHook = nil; clusterDBPathGlobal = good })
	resumed := globalHA.ResumeAsLeaderIfUnclaimed(cfg, func() bool { return true })
	clusterDBPathGlobal = good
	if resumed || globalHA.IsLeader() {
		t.Fatal("a resume whose HA config could not be saved took the leader role")
	}
}

// LOW 5 — the poll that proves a revalidating leader's authority was answered
// with the plain "starting" status, whose grace can already have run out
// during a long boot: that very poll then counted as a failure and could
// promote the standby. It now also carries a marker on which a standby
// restarts its grace (once per run: the bound is kept, see
// TestLegacyStandby_AStuckProvingLeaderIsStillBounded); a build that does not
// know the marker still reads "starting".
func TestLegacyStandby_TheProvingPollNeverPromotesHoweverLongTheBootWas(t *testing.T) {
	proving := cpProvingPollStatus()
	if !isCPStartingStatus(proving) {
		t.Fatal("an older standby must still read the proving answer as 'starting'")
	}
	if got := haLeaderAnswerOf(proving); got != haAnsweredProving {
		t.Fatalf("classification = %v, want the proving answer", got)
	}
	p := newEligPair(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	p.s.client = &DataPlaneClient{callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
		return nil, proving
	}}
	p.s.startingSince = time.Now().Add(-haStartingGrace * 3) // the leader's boot outlasted the grace
	for i := 0; i < haStandbyMaxFail*4; i++ {
		if p.s.guardedTick() || p.h.IsLeader() {
			t.Fatalf("round %d: the standby promoted on the leader's proving answer (the grace had run out during its boot)", i)
		}
	}
	if got := p.h.Status().SyncFailCount; got != 0 {
		t.Errorf("sync_fail_count = %d, want 0", got)
	}
}

// LOW 6 — a publish refused for want of leadership went through
// rejectPublish and paged config_snapshot_rejected ("reduce the oversized
// collection") on a node whose configuration has nothing wrong with it.
func TestPublishWithoutLeadership_DoesNotPageARejectedSnapshot(t *testing.T) {
	isolateEligGlobals(t)
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"no-leadership.example"}}); err != nil {
		t.Fatal(err)
	}
	prevHeld, prevFire := nodeLeadershipHeld, fireAlert
	var paged []string
	nodeLeadershipHeld = func() bool { return false }
	fireAlert = func(event string, _ AlertPayload) { paged = append(paged, event) }
	t.Cleanup(func() { nodeLeadershipHeld, fireAlert = prevHeld, prevFire })
	before := globalConfigStore.Version()
	err := publishCurrentConfigSnapshot()
	if !errors.Is(err, errPublishWithoutLeadership) || globalConfigStore.Version() != before {
		t.Fatalf("the publish must be refused and commit nothing; err=%v v%d → v%d", err, before, globalConfigStore.Version())
	}
	if len(paged) != 0 {
		t.Errorf("a refusal for want of leadership paged %v", paged)
	}
	// It stays operator-visible (CP status), in its own words.
	if msg, _ := globalConfigStore.LastPublishError(); !strings.Contains(msg, "leadership") || strings.Contains(msg, "oversized") {
		t.Errorf("the refusal must be visible in its own wording; got %q", msg)
	}
	if ok, why := globalConfigStore.ServableConfig(); !ok {
		t.Errorf("the committed configuration must stay servable; got %q", why)
	}
}

// Round 3, F2 (a) — the standby write hold of the previous round is gone: it
// refused settings that belong to the standby itself (its log level, its
// upstream proxy, its alert webhooks) with "make the change on the leader",
// where the change has no effect on the standby. A standby accepts admin
// writes as it did before this change.
func TestStandby_AdminWritesAreNotHeld(t *testing.T) {
	p := newEligPair(t) // p.h is a standby
	if p.h.Status().Role != "standby" {
		t.Fatal("setup: want a standby")
	}
	if reason, held := haWriteHold(); held {
		t.Fatalf("a standby is held: %q", reason)
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPut, "/api/settings/log-level"},
		{http.MethodPost, "/api/upstream"},
		{http.MethodPost, "/api/alerts/webhooks"},
		{http.MethodPost, "/api/policy"},
		{http.MethodGet, "/api/policy"},
		{http.MethodPost, "/api/cluster/ha/promote"},
	} {
		if w := haGateRequest(c.method, c.path); w.Code != http.StatusTeapot {
			t.Errorf("%s %s on a standby = %d %q, want it to reach its handler", c.method, c.path, w.Code, w.Body.String())
		}
	}
}

// LOW 7 — a SIGHUP reload was refused whole during the hold. Only its
// distributed part is: node-local settings (this node's upstream proxy pool)
// are an independent service and still apply.
func TestSighupReload_HoldGatesOnlyTheDistributedPart(t *testing.T) {
	snapshotConnAndRateLimitGlobals(t)
	snapshotUpstreamProxyAndPool(t)
	newRevalFixture(t, revalStandby)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: the node must be revalidating (write hold)")
	}
	rl.Configure(60, time.Minute)
	zero := 0
	fc := &FileConfig{}
	fc.Security.RateLimitRPM = &zero // distributed: would disable the limiter
	fc.Upstream.Proxies = []UpstreamEntry{{URL: "http://127.0.0.1:3128"}}
	applyHotReload(fc)
	if !rl.Enabled() || rl.Limit() != 60 {
		t.Fatal("a reload during the hold changed distributed configuration (the rate limit)")
	}
	if got := upstreamPool.YAMLEntries(); len(got) != 1 {
		t.Fatalf("a reload during the hold must still apply node-local settings; upstream YAML entries = %v", got)
	}
	// Control: with no hold the distributed part applies.
	globalHA.Stop()
	globalHA = &HAState{}
	globalHA.clearIntentUnknown()
	applyHotReload(fc)
	if rl.Enabled() {
		t.Fatal("control: with no hold the reload must apply the rate limit")
	}
}

// Codex P2 (GUI/API parity) — a revalidating node holds no HA role, so the
// status says enabled=false: the legacy panel hid the only promote button and
// offered a FRESH enable, which mints a new HA token. A static assertion, as
// for the other legacy-panel guards: what has to hold is that none is deleted.
func TestLegacyHAPanel_OffersTheAssertionWhileRevalidating(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(pkgSourceDir(), "static", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	_, load, found := strings.Cut(page, "async function loadHA(isCP) {")
	if !found {
		t.Fatal("loadHA moved: update this wall")
	}
	reval := strings.Index(load, "if (r.authority === 'revalidating') {")
	enabled := strings.Index(load, "if (r.enabled) {")
	if reval < 0 || enabled < 0 || reval > enabled {
		t.Fatal("loadHA must handle the revalidating state BEFORE the enabled/disabled branch")
	}
	if branch := load[reval:enabled]; !strings.Contains(branch, "disabledSec.style.display = 'none';") || !strings.Contains(branch, "return;") {
		t.Error("while revalidating the fresh-enable form must be hidden: enabling again mints a new HA token")
	}
	if !strings.Contains(page, `id="ha-assert-btn" data-click="assertHALeadership"`) {
		t.Error("the authority banner offers no assert control")
	}
	for _, action := range []string{"case 'assertHALeadership': assertHALeadership(); break;", "case 'promoteHA':         promoteHA(); break;"} {
		if !strings.Contains(page, action) {
			t.Errorf("the click dispatch table lacks %q: the button would do nothing", action)
		}
	}
	_, fn, found := strings.Cut(page, "async function assertHALeadership() {")
	fn, _, _ = strings.Cut(fn, "\n}\n")
	if !found || !strings.Contains(fn, "confirmDanger(") || !strings.Contains(fn, "confirmWord: 'ASSERT'") || !strings.Contains(fn, "'/api/cluster/ha/promote', { method: 'POST' }") {
		t.Error("the assertion must use the Tier-3 confirmation ceremony and the promote endpoint")
	}
}
