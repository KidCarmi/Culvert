package main

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

// TestWriteHold_UnreadableThenRecoveredLegacyLeaderIsHeldThroughTheProbe
// (Codex, #2171): an HA config unreadable at boot never armed the boot hold,
// and a retry that then read a legacy leader config probed its peer before
// the episode was marked legacy, so a distributed write reached its handler
// in both windows — and was overwritten when the node joined its promoted
// peer. Any open intent episode now holds distributed writes.
func TestWriteHold_UnreadableThenRecoveredLegacyLeaderIsHeldThroughTheProbe(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	f.peerAlive = true // answers without leading: the attempt stays undecided
	leader, err := loadHAConfig()
	if err != nil {
		t.Fatal(err)
	}
	leader.StandbySynced = true // a standby synced from it: resuming needs evidence
	if err := saveHAConfig(leader); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(haConfigPath(), []byte(`{"enabled": true, "role": "lea`), 0o600); err != nil {
		t.Fatal(err)
	}

	if resumeLeadershipAttempt() {
		t.Fatal("an unreadable HA config was treated as decided")
	}
	held := func(when string) {
		t.Helper()
		if w := haGateRequest(http.MethodPost, "/api/policy"); w.Code != http.StatusServiceUnavailable ||
			!strings.Contains(w.Body.String(), "ha_write_hold") {
			t.Errorf("%s: a distributed write = %d %s, want 503 ha_write_hold", when, w.Code, w.Body.String())
		}
	}
	held("while the HA config is unreadable")
	if w := haGateRequest(http.MethodGet, "/api/policy"); w.Code != http.StatusTeapot {
		t.Errorf("a read must reach its handler while the HA config is unreadable; got %d", w.Code)
	}

	// The read recovers a legacy leader config: the write is held DURING the
	// probe of the peer, before the attempt marks the episode legacy.
	if err := saveHAConfig(leader); err != nil {
		t.Fatal(err)
	}
	prev := haProbePeerLeader
	var duringProbe int
	haProbePeerLeader = func(cfg *haConfig, addr string) haPeerProbe {
		duringProbe = haGateRequest(http.MethodPost, "/api/policy").Code
		return prev(cfg, addr)
	}
	t.Cleanup(func() { haProbePeerLeader = prev })

	if resumeLeadershipAttempt() {
		t.Fatal("a peer answering without leading decided the attempt")
	}
	if f.probes.Load() == 0 {
		t.Fatal("setup: the recovered leader config was not probed")
	}
	if duringProbe != http.StatusServiceUnavailable {
		t.Errorf("a distributed write during the probe of a recovered legacy leader config = %d, want 503", duringProbe)
	}
	held("after the undecided attempt")
}
