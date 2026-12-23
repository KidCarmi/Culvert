package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/audit"
)

func withDPLastGoodConfigTestGlobals(t *testing.T) {
	t.Helper()
	origDataDir := dataDir
	origState, _ := dpLastGoodConfigSnapshotState.Load().(dpLastGoodConfigSnapshotStatus)
	dataDir = t.TempDir()
	dpLastGoodConfigSnapshotState.Store(dpLastGoodConfigSnapshotStatus{})
	t.Cleanup(func() {
		dataDir = origDataDir
		dpLastGoodConfigSnapshotState.Store(origState)
	})
}

func TestDPLastGoodConfigSnapshot_RoundTripPreservesIdPProfiles(t *testing.T) {
	withDPLastGoodConfigTestGlobals(t)
	snap := ConfigSnapshot{
		Version:               42,
		ProxyBaseURL:          presencePtr("https://proxy.example.com"),
		TrustForwardedHeaders: presencePtr(true),
		IdPProfiles: []*IdPProfile{{
			ID:      "oidc",
			Name:    "OIDC",
			Type:    IdPTypeOIDC,
			Enabled: false,
			OIDC: &OIDCProfileConfig{
				Issuer:       "https://idp.example",
				ClientID:     "culvert",
				ClientSecret: "secret",
			},
		}},
	}

	persistDPLastGoodConfigSnapshot(snap)
	path := filepath.Join(dataDir, dpLastGoodConfigSnapshotFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read persisted snapshot: %v", err)
	}
	var onDisk ConfigSnapshot
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatalf("unmarshal persisted snapshot: %v", err)
	}
	if len(onDisk.IdPProfiles) != 1 || onDisk.IdPProfiles[0].OIDC.ClientSecret != "secret" {
		t.Fatalf("persisted IdP profile lost write-only fields: %+v", onDisk.IdPProfiles)
	}

	loaded, err := loadDPLastGoodConfigSnapshot()
	if err != nil {
		t.Fatalf("load last-good snapshot: %v", err)
	}
	if loaded.Version != 42 || derefOr(loaded.ProxyBaseURL, "<absent>") != *snap.ProxyBaseURL {
		t.Fatalf("loaded snapshot = %+v, want version/base URL from persisted snapshot", loaded)
	}
}

func TestDPLastGoodConfig_MergeCPAddressesSeedsFailoverPeers(t *testing.T) {
	got := mergeCPAddresses("cp1:50051", []string{"cp2:50051", "cp1:50051", "  cp3:50051  ", ""})
	if got != "cp1:50051,cp2:50051,cp3:50051" {
		t.Fatalf("mergeCPAddresses = %q, want configured address followed by cached peers", got)
	}
}

func TestDPLastGoodConfigDiagnostics_CPDownRequiresLocalSnapshot(t *testing.T) {
	origDP := audit.DPMode()
	origClient := activeDPClient.Load()
	origPollFailing := dpControlPlanePollFailing.Load()
	origState, _ := dpLastGoodConfigSnapshotState.Load().(dpLastGoodConfigSnapshotStatus)
	audit.SetDPMode(true)
	activeDPClient.Store(&DataPlaneClient{})
	dpControlPlanePollFailing.Store(true)
	dpLastGoodConfigSnapshotState.Store(dpLastGoodConfigSnapshotStatus{})
	t.Cleanup(func() {
		audit.SetDPMode(origDP)
		activeDPClient.Store(origClient)
		dpControlPlanePollFailing.Store(origPollFailing)
		dpLastGoodConfigSnapshotState.Store(origState)
	})

	if got := checkDPLastGoodConfigSnapshot(); got.Status != diagFail {
		t.Fatalf("status without local snapshot = %q, want fail", got.Status)
	}
	dpLastGoodConfigSnapshotState.Store(dpLastGoodConfigSnapshotStatus{Loaded: true, SavedVersion: 7})
	if got := checkDPLastGoodConfigSnapshot(); got.Status != diagWarn {
		t.Fatalf("status with local snapshot while CP down = %q, want warn", got.Status)
	}
	dpControlPlanePollFailing.Store(false)
	if got := checkDPLastGoodConfigSnapshot(); got.Status != diagOK {
		t.Fatalf("status with healthy CP polling = %q, want ok", got.Status)
	}
}

// TestCheckConfigSnapshotApply_ContentRejectionIsVisible covers the gap
// checkDPLastGoodConfigSnapshot leaves: CP reachable + polling healthy, but
// the last snapshot's CONTENT was rejected. Without this check that state
// reads as a plain ok on the operator contract even though the node is
// stuck on stale policy/auth config.
func TestCheckConfigSnapshotApply_ContentRejectionIsVisible(t *testing.T) {
	origDP := audit.DPMode()
	origFailing := configSnapshotApplyFailing.Load()
	audit.SetDPMode(true)
	t.Cleanup(func() {
		audit.SetDPMode(origDP)
		configSnapshotApplyFailing.Store(origFailing)
	})

	markConfigSnapshotApplyOK()
	if got := checkConfigSnapshotApply(); got.Status != diagOK {
		t.Fatalf("status after successful apply = %q, want ok", got.Status)
	}

	markConfigSnapshotApplyRejected()
	got := checkConfigSnapshotApply()
	if got.Status != diagFail {
		t.Fatalf("status after rejected apply = %q, want fail", got.Status)
	}
	if got.OperatorAction == "" {
		t.Fatalf("rejected apply check has no operator action")
	}

	markConfigSnapshotApplyOK()
	if got := checkConfigSnapshotApply(); got.Status != diagOK {
		t.Fatalf("status after recovery = %q, want ok", got.Status)
	}
}
