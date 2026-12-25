package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// CHAOS-147 beside the snapshot-carried mode (F13): the mode decides what the
// list means, so an absent list must never arrive with a mode of its own. A
// control plane that restored nothing runs the default block mode; applied to
// a data plane's kept allow-list it would open every host the list omits.
func TestChaos147_AbsentListLeavesTheModeAlone(t *testing.T) {
	c147FreshStore(t, filepath.Join(t.TempDir(), "blocklist.txt"))
	snap := CurrentConfigSnapshot()
	if snap.BlockedHosts != nil || snap.BlocklistMode != "" {
		t.Fatalf("an unrestored control plane publishes list=%v mode=%q; want both absent", snap.BlockedHosts, snap.BlocklistMode)
	}

	dp := c147FreshStore(t, filepath.Join(t.TempDir(), "blocklist.txt"))
	ccpMust(t, dp.ReplaceFeedEntriesAndMode([]string{"allowed.example"}, "allow"))
	for _, mode := range []string{"", "block"} { // "block" beside null: never honoured either
		snap.BlocklistMode = mode
		applySnapshotBlocklist(snap)
		if dp.Mode() != "allow" || dp.IsBlocked("allowed.example") || !dp.IsBlocked("other.example") {
			t.Fatalf("mode %q beside an absent list changed the kept allow-list: mode=%q", mode, dp.Mode())
		}
	}
}

// Exceptions have their own file and authority: a control plane whose
// administrator only ever excepted hosts still publishes them.
func TestChaos147_ExceptionsApplyBesideAnAbsentList(t *testing.T) {
	dp := c147FreshStore(t, filepath.Join(t.TempDir(), "blocklist.txt"))
	dp.ReplaceFeedEntries([]string{"evil.example", "excepted.example"})
	applySnapshotBlocklist(ConfigSnapshot{BlocklistAlwaysAllowed: []string{"excepted.example"}})
	if !dp.IsBlocked("evil.example") || dp.IsBlocked("excepted.example") {
		t.Fatal("want the list kept and the control plane's exception installed")
	}
}

// Allow mode with no entries is a configured policy, not a failed restore:
// withheld, a new data plane would run the default and allow everything. It
// must hold on the change, after a restart, and for a node whose sidecar was
// written before the list file was written with it.
func TestChaos147_EmptyAllowListIsPublished(t *testing.T) {
	assert := func(t *testing.T, when string) {
		t.Helper()
		if s := CurrentConfigSnapshot(); s.BlockedHosts == nil || s.BlocklistMode != "allow" {
			t.Fatalf("%s: published list=%v mode=%q; want an explicit empty allow-list", when, s.BlockedHosts, s.BlocklistMode)
		}
	}
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	ccpMust(t, c147FreshStore(t, path).SetModeErr("allow"))
	assert(t, "after the change")
	c147FreshStore(t, path)
	assert(t, "after a restart")
	ccpMust(t, os.Remove(path))
	c147FreshStore(t, path)
	assert(t, "sidecar without a list file")
}

// A changed mode is persisted with the list it proves, so allow then block
// stays the administrator's policy after a restart; setting the mode already
// in force proves nothing.
func TestChaos147_OnlyAChangedModeProvesTheList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	b := c147FreshStore(t, path)
	ccpMust(t, b.SetModeErr("block"))
	if b.ContentsAuthoritative() {
		t.Fatal("setting the default mode again proved an unrestored list")
	}
	ccpMust(t, b.SetModeErr("allow"))
	ccpMust(t, b.SetModeErr("block"))
	r := blocklist.New()
	if err := r.Load(path); err != nil || !r.ContentsAuthoritative() {
		t.Fatalf("after a restart: load=%v authoritative=%v", err, r.ContentsAuthoritative())
	}
}

// The last-good file completes an absence only with entries the node holds.
// Recording [] would turn "never told" into a clear on the next start, which
// a promoted standby would publish to the fleet.
func TestChaos147_LastGoodNeverInventsAClear(t *testing.T) {
	b := c147FreshStore(t, filepath.Join(t.TempDir(), "blocklist.txt"))
	var snap ConfigSnapshot
	keepLastGoodBlocklist(&snap)
	if snap.BlockedHosts != nil {
		t.Fatalf("an empty, never-told node recorded %v", snap.BlockedHosts)
	}
	ccpMust(t, b.ReplaceFeedEntriesAndMode([]string{"a.example"}, "allow"))
	keepLastGoodBlocklist(&snap)
	if len(snap.BlockedHosts) != 1 || snap.BlocklistMode != "allow" {
		t.Fatalf("recorded list=%v mode=%q; want the kept entry with its mode", snap.BlockedHosts, snap.BlocklistMode)
	}
}

// A control plane that starts without its blocklist commits absent over no
// baseline, and every later unrelated publish commits absent over absent.
// Neither may advertise a fingerprint: a data plane that kept its list would
// be reported as drifted and told to resync on every poll.
func TestChaos147_AbsentOverNoBaselineAdvertisesNoFingerprint(t *testing.T) {
	d := buildBlocklistDelta(0, 1, nil, nil, blocklistSyncedFingerprint(nil), 1)
	if !d.Resync || d.FP != "" {
		t.Errorf("absent over no baseline: resync=%v fingerprint=%q; want a resync marker with none", d.Resync, d.FP)
	}

	cspControlPlane(t)
	ccpIsolateExtra(t)
	c147FreshStore(t, filepath.Join(t.TempDir(), "blocklist.txt"))
	dp := blocklist.New()
	dp.ReplaceFeedEntries([]string{"kept.example"})
	for _, when := range []string{"first publish", "unrelated publish"} {
		ccpMust(t, publishCurrentConfigSnapshot())
		v := globalConfigStore.Version()
		nodeMetricsMu.Lock()
		saved := nodeMetrics
		nodeMetrics = map[string]MetricsReport{"dp1": {ConfigVersion: v, SyncedFP: dp.SyncedFingerprint()}}
		nodeMetricsMu.Unlock()
		fc := computeFleetConvergence()
		nodeMetricsMu.Lock()
		nodeMetrics = saved
		nodeMetricsMu.Unlock()
		if len(fc.Nodes) != 1 || fc.Nodes[0].FPMismatch || !fc.Nodes[0].Converged {
			t.Errorf("%s: a data plane that kept its list reads as drifted: %+v", when, fc.Nodes)
		}
	}
}
