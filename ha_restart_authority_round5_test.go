package main

// ha_restart_authority_round5_test.go — ADR-0064 part C, fail closed in legacy
// mode: the poll window, the refused enable over a held role, the standby
// save under its generation, no page on Stop, and the boot write hold armed
// before the Control Plane listener binds.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
)

// openPollWindowAt opens this revalidation's poll window at the given moment
// (as the first proving answer would have).
func openPollWindowAt(at time.Time) {
	legacyAuthority.mu.Lock()
	legacyAuthority.firstProvingAt = at
	legacyAuthority.mu.Unlock()
}

// ── the poll window ────────────────────────────────────────────────────────

// A poll after the window is not evidence: it is answered with the plain
// starting status (never "proving"), starts no resume, and the node stays
// revalidating — it does not resume by itself on time-based evidence.
func TestLegacyRestart_APollAfterTheWindowDoesNotResume(t *testing.T) {
	newRevalFixture(t, revalStandby)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: the node must be revalidating")
	}
	openPollWindowAt(time.Now().Add(-haPollWindow - time.Second))
	var spawned int
	haResumeAsync = func(resume func()) { spawned++; resume() }
	_, err := standbyPoll(t, map[string]any{"token": revalToken, "role": "standby", "term": 5})
	if globalHA.IsLeader() {
		t.Fatal("a poll after the window resumed leadership: the standby could already be promoting")
	}
	if !isCPStartingStatus(err) || isCPLeaderProvingStatus(err) {
		t.Fatalf("a late poll must get the plain starting answer (bounded by the standby's grace); got %v", err)
	}
	if spawned != 0 {
		t.Errorf("a late poll started %d resume attempt(s)", spawned)
	}
	if resumeLeadershipAttempt() || globalHA.IsLeader() {
		t.Fatal("the retry resumed on a late poll")
	}
	assertRevalidating(t)
}

// Control: a poll inside the window proves authority and resumes.
func TestLegacyRestart_APollInsideTheWindowResumes(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	openPollWindowAt(time.Now().Add(-haPollWindow + 10*time.Second))
	if _, err := standbyPoll(t, map[string]any{"token": revalToken, "role": "standby", "term": 5}); err != nil && !isCPStartingStatus(err) {
		t.Fatalf("poll: %v", err)
	}
	if !globalHA.IsLeader() {
		t.Fatal("a poll inside the window must establish authority")
	}
}

// The window is well inside the standby's grace, with room for the commit.
func TestLegacyRestart_ThePollWindowFitsInsideTheStandbysGrace(t *testing.T) {
	if haPollCommitDeadline+haStandbyMaxFail*10*time.Second >= haStartingGrace {
		t.Fatalf("a poll-based decision may take effect until %s after the first proving answer; the standby may "+
			"promote from %s on: no margin", haPollCommitDeadline, haStartingGrace)
	}
}

// ── R5-4: a fresh enable never replaces a held role ────────────────────────

// The node joins its promoted peer; an HA enable that lands afterwards is
// refused (409 through the API) and neither the role nor the persisted
// standby config with the cluster's token is replaced.
func TestCommit_AnEnableAfterAJoinIsRefused(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	f.peerLeads, f.peerTerm = true, 6
	if !resumeLeadershipAttempt() || globalHA.Status().Role != "standby" {
		t.Fatalf("setup: the node must join the peer; got %+v", globalHA.Status())
	}
	if _, err := globalHA.EnableAsLeader("cp-fresh.reval.example:50051", false); !errors.Is(err, errHARoleHeld) {
		t.Fatalf("EnableAsLeader over a held role: err=%v, want errHARoleHeld", err)
	}
	if st := globalHA.Status(); st.Role != "standby" || globalHA.token != revalToken {
		t.Fatalf("the enable replaced the held role: %+v", st)
	}
	cfg, err := loadHAConfig()
	if err != nil || cfg.Role != "standby" || cfg.Token != revalToken {
		t.Fatalf("the persisted standby config was replaced: %+v (err=%v)", cfg, err)
	}
}

// startAsStandby persists under the generation of its own transition: a
// transition that overtook it between its unlock and its save has persisted
// its own config, which the standby's write must not replace.
func TestCommit_TheStandbySaveIsGenerationGuarded(t *testing.T) {
	tempHADir(t)
	restore := swapGlobalHA(t)
	t.Cleanup(func() { globalHA.Stop(); restore() })
	h := globalHA
	haBeforeStandbySaveHook = func() {
		haBeforeStandbySaveHook = nil
		h.mu.Lock()
		h.setTopologyLocked("leader", "cp-other.example:50051", haTransitionEnable)
		h.token = "tok-overtaking"
		now := h.snapshotConfigLocked()
		h.mu.Unlock()
		if err := saveHAConfig(now); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { haBeforeStandbySaveHook = nil })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.StartAsStandby(ctx, "10.0.0.7:50051", "tok-standby", ":50051", "", "", "", false, func() error { return nil })
	cfg, err := loadHAConfig()
	if err != nil || cfg.Role != "leader" || cfg.Token != "tok-overtaking" {
		t.Fatalf("the standby save replaced the config of a transition that overtook it: %+v (err=%v)", cfg, err)
	}
}

// ── R5-5: no CRITICAL page while stopping ──────────────────────────────────

func TestLeaseRecovery_AForeignHolderSeenWhileStoppingDoesNotPage(t *testing.T) {
	tempHADir(t)
	var mu sync.Mutex
	var fired []string
	alerts.SetSink(func(event string, _ AlertPayload) {
		mu.Lock()
		fired = append(fired, event)
		mu.Unlock()
	})
	t.Cleanup(func() { alerts.SetSink(fireAlert) })
	h := &HAState{}
	h.SetResyncMaterial(context.Background(), ":50051", "", "", "")
	h.mu.Lock()
	h.setTopologyLocked("leader", "10.0.0.9:50051", haTransitionResume)
	h.standbyAddr, h.token, h.stopping = "10.0.0.7:50051", "tok", true
	h.mu.Unlock()
	h.handleForeignFenceHolder("cp-b", 3)
	time.Sleep(200 * time.Millisecond) // the alerts are fired on goroutines
	mu.Lock()
	defer mu.Unlock()
	for _, e := range fired {
		if e == "ha_resume_unfenced" {
			t.Fatalf("a node that is merely stopping paged %q (CRITICAL, operator action required)", e)
		}
	}
}

// ── Codex P2: the boot write hold ──────────────────────────────────────────

// A persisted legacy leader whose first Control Plane bind fails keeps
// booting (the admin API comes up) before the authority decision runs. The
// distributed-configuration write hold is armed BEFORE the listener, so a
// write during the delay is refused; node-local settings stay writable; and
// the hold is disarmed when the decision resolves.
func TestLegacyBoot_TheWriteHoldIsArmedBeforeTheFirstBind(t *testing.T) {
	tempHADir(t)
	restore := swapGlobalHA(t)
	t.Cleanup(func() { globalHA.Stop(); restore() })
	clusterDB := cpIsolateActivation(t)
	cpChaosSetup(t)
	cpInsecure(t)
	resumes := cpRecordBootResumes(t)
	// No standby ever synced: once the listener binds the decision resolves
	// at once (rule 1), which must disarm the hold.
	if err := saveHAConfig(&haConfig{Enabled: true, Role: "leader", PeerAddr: "10.0.0.9:50051", Token: "tok", Term: 3}); err != nil {
		t.Fatal(err)
	}
	port, release := occupyPort(t)
	defer release()
	cfg := clusterStartupConfig{ClusterDBPath: clusterDB, CPAddr: fmt.Sprintf("127.0.0.1:%d", port)}
	startControlPlaneWithHAResume(cfg, context.Background())
	if resumes.Load() != 0 {
		t.Fatal("setup: the decision ran before any bind")
	}
	if w := haGateRequest(http.MethodPost, "/api/policy"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a distributed write during the delayed bind = %d %q, want 503 ha_write_hold", w.Code, w.Body.String())
	}
	if w := haGateRequest(http.MethodPut, "/api/settings/log-level"); w.Code != http.StatusTeapot {
		t.Errorf("a node-local write during the delayed bind = %d, want it to reach its handler", w.Code)
	}
	release()
	cpWaitFor(t, 15*time.Second, "the delayed bind and decision", func() bool { return resumes.Load() == 1 })
	if w := haGateRequest(http.MethodPost, "/api/policy"); w.Code != http.StatusTeapot {
		t.Fatalf("the hold must be disarmed once the decision resolves; got %d %q", w.Code, w.Body.String())
	}
}

// A join refused because the node is stopping ends the attempt as decided:
// nothing is re-probed during Stop.
func TestLegacyRestart_AJoinDuringStopIsDecided(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	f.peerLeads, f.peerTerm = true, 6
	globalHA.mu.Lock()
	globalHA.stopping = true
	globalHA.mu.Unlock()
	t.Cleanup(func() { globalHA.mu.Lock(); globalHA.stopping = false; globalHA.mu.Unlock() })
	before := f.probes.Load()
	if !resumeLeadershipAttempt() {
		t.Fatal("a join refused by a stop must end the attempt as decided, not leave it to be retried")
	}
	if n := f.probes.Load() - before; n != 1 {
		t.Errorf("the attempt probed %d time(s) during the stop, want 1", n)
	}
	if globalHA.Status().Role != "" {
		t.Errorf("a stopping node entered a role: %+v", globalHA.Status())
	}
}
