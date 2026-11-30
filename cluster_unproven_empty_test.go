package main

// cluster_unproven_empty_test.go — W-RC2b follow-up (CLU-010): an EMPTY store
// on a control plane is published as an authoritative clear only when that
// empty state is proven — loaded from an existing file that parsed as empty,
// or produced by a mutation in this process. A store that came up empty
// because its file is missing or unreadable restored nothing; publishing it as
// [] would wipe every data plane (and its last-known-good file) on the strength
// of a failed load.
//
// Each test is an ESTABLISHED control plane: the setting is persisted and a
// data plane has applied it through the real poll. The control plane then
// restarts with the setting's file gone or corrupt, makes its activation
// publish, and the data plane polls again (real fetchAndApply). The data plane
// must still enforce its copy.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// cupWantDataPlaneKeeps polls and requires the data plane to have applied the
// committed version while still holding want entries, and its last-known-good
// snapshot not to carry the field as an explicit wipe.
func cupWantDataPlaneKeeps(t *testing.T, dp *DataPlaneClient, poll func(), wire string, count func() int, want int) {
	t.Helper()
	committed := globalConfigStore.Version()
	poll()
	if got := dp.lastVersion.Load(); got != committed {
		t.Fatalf("the data plane is at v%d after the poll, the control plane committed v%d", got, committed)
	}
	if n := count(); n != want {
		t.Errorf("after a control-plane restart that restored no %s, a data plane that applied v%d holds %d entr(y/ies), "+
			"want its %d: an unproven empty store was published as an authoritative clear", wire, committed, n, want)
	}
	raw, err := os.ReadFile(dpLastGoodConfigSnapshotPath())
	if err != nil {
		t.Fatalf("read last-known-good snapshot: %v", err)
	}
	var m map[string]json.RawMessage
	ccpMust(t, json.Unmarshal(raw, &m))
	if string(m[wire]) == "[]" {
		t.Errorf("the data plane's last-known-good snapshot now carries %s=[]: a restart would replay the wipe", wire)
	}
}

// TestClusterUnprovenEmpty_MissingPolicyFileDoesNotWipeDataPlaneRules: the
// control plane restarts with its policy file removed. PolicyStore.Load treats
// a missing file as a fresh install (success, empty), which restored nothing.
func TestClusterUnprovenEmpty_MissingPolicyFileDoesNotWipeDataPlaneRules(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(t.TempDir(), "policy.json")
	orig := policyStore
	t.Cleanup(func() { policyStore = orig })
	established := &PolicyStore{}
	ccpMust(t, established.Load(path))
	policyStore = established
	ppCreate(t, "cup-rule")
	dp, poll := cspDataPlane(t)
	poll()
	saved := policyStore.List()
	if len(saved) != 1 {
		t.Fatalf("control: the established control plane runs %d rules, want 1", len(saved))
	}

	// Restart with the file gone: a fresh store loads the configured path.
	ccpMust(t, os.Remove(path))
	restarted := &PolicyStore{}
	ccpMust(t, restarted.Load(path))
	policyStore = restarted
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("activation publish: %v", err)
	}
	policyStore.ReplaceAll(saved) // the separate data plane's own rules
	cupWantDataPlaneKeeps(t, dp, poll, "policy_rules", func() int { return len(policyStore.List()) }, 1)
}

// TestClusterUnprovenEmpty_CorruptBandwidthFileDoesNotWipeDataPlanePolicies:
// the control plane restarts with bandwidth.json corrupt. NewManager logs the
// parse error and comes up empty, which restored nothing.
func TestClusterUnprovenEmpty_CorruptBandwidthFileDoesNotWipeDataPlanePolicies(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(t.TempDir(), "bandwidth.json")
	globalBandwidth = NewBandwidthManager(path) // cspIsolateSettingStores restores the original
	_, err := globalBandwidth.Add(BandwidthPolicy{Name: "cup-bw", MaxBytesPerSec: 1 << 20, LabelSelector: map[string]string{"site": "a"}})
	ccpMust(t, err)
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	dp, poll := cspDataPlane(t)
	poll()
	saved := globalBandwidth.List()
	if len(saved) != 1 {
		t.Fatalf("control: the established control plane holds %d bandwidth policies, want 1", len(saved))
	}

	ccpMust(t, os.WriteFile(path, []byte("{not json"), 0o600))
	globalBandwidth = NewBandwidthManager(path)
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("activation publish: %v", err)
	}
	globalBandwidth.ReplaceAll(saved) // the separate data plane's own policies
	cupWantDataPlaneKeeps(t, dp, poll, "bandwidth_policies", func() int { return len(globalBandwidth.List()) }, 1)
}
