package blocklist

import (
	"path/filepath"
	"testing"
)

// Owner decision 2 of 2026-12-19 (CFG-001): a managed data plane may keep
// local intelligence only through independently attributed sources that
// cannot weaken the control plane's policy, and a local refresh or removal
// never overwrites or removes the control plane's entries. On a governed
// store an entry the control plane supplies is the control plane's: a local
// feed that also lists it does not take its attribution, so removing that
// feed's entries leaves it enforced.

const provFeed = "https://local.feed/list.txt"

func provDataPlane(t *testing.T, cpHosts ...string) *Store {
	t.Helper()
	s := governedStore(t, true)
	must(t, s.ApplyControlPlane(ControlPlaneState{Hosts: cpHosts, Mode: "block"}))
	return s
}

func TestProvenance_LocalFeedRemovalKeepsControlPlaneEntries(t *testing.T) {
	s := provDataPlane(t, "cp.example", "*.cpwild.example")
	s.MergeFromLines([]string{"cp.example", "*.cpwild.example", "local.example"}, provFeed)
	if n := s.RemoveByFeedSource(provFeed); n != 1 {
		t.Errorf("removing the local feed's entries removed %d, want 1 (local.example only)", n)
	}
	for _, h := range []string{"cp.example", "x.cpwild.example"} {
		if !s.IsBlocked(h) {
			t.Errorf("%s is ALLOWED after the admin removed a local feed that also listed it: the control plane blocks it", h)
		}
	}
	if s.IsBlocked("local.example") {
		t.Error("control: the local feed's own entry must go with the feed")
	}
}

// A control-plane install keeps a local feed's restrictions (block mode):
// they are the node's own, attributed intelligence, and only restrict.
func TestProvenance_ControlPlaneInstallKeepsLocalFeedEntries(t *testing.T) {
	s := provDataPlane(t, "cp.example")
	s.MergeFromLines([]string{"local.example"}, provFeed)
	must(t, s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"cp2.example"}, Mode: "block"}))
	if !s.IsBlocked("local.example") {
		t.Error("a control-plane install wiped the local feed's entry")
	}
	if s.IsBlocked("cp.example") {
		t.Error("control: the control plane's removed entry must go")
	}
	if n := s.CountByFeedSource(provFeed); n != 1 {
		t.Errorf("the local entry's attribution was lost: CountByFeedSource = %d, want 1", n)
	}
}

// A host a local feed listed first and the control plane then supplies is the
// control plane's from then on: by full install and by delta.
func TestProvenance_ControlPlaneClaimsAnOverlappingLocalEntry(t *testing.T) {
	s := provDataPlane(t)
	s.MergeFromLines([]string{"both.example", "delta.example"}, provFeed)
	must(t, s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"both.example"}, Mode: "block"}))
	s.ApplyDelta([]string{"delta.example"}, nil)
	s.RemoveByFeedSource(provFeed)
	for _, h := range []string{"both.example", "delta.example"} {
		if !s.IsBlocked(h) {
			t.Errorf("%s is ALLOWED: the control plane supplies it, yet removing a local feed removed it", h)
		}
	}
}

// Under the control plane's allow mode a local feed entry is a grant: an
// install never re-injects one, whatever it carried in block mode.
func TestProvenance_AllowModeInstallGrantsNoLocalFeedEntry(t *testing.T) {
	s := provDataPlane(t, "cp.example")
	s.MergeFromLines([]string{"local.example"}, provFeed)
	must(t, s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"allowed.example"}, Mode: "allow"}))
	if !s.IsBlocked("local.example") {
		t.Error("the local feed's entry is ALLOWED under the control plane's allow mode: a grant the control plane never made")
	}
	if s.IsBlocked("allowed.example") {
		t.Error("control: the control plane's allowed host must be allowed")
	}
}

// The reconstructed last-known-good list is the control plane's: no local
// feed entry, so a replay never turns one into a control-plane entry.
func TestProvenance_ControlPlaneEntriesExcludeLocalFeedEntries(t *testing.T) {
	s := provDataPlane(t, "cp.example")
	s.MergeFromLines([]string{"local.example"}, provFeed)
	for _, h := range s.ControlPlaneEntries() {
		if h == "local.example" {
			t.Fatal("the reconstructed control-plane list carries a local feed entry")
		}
	}
}

// Local intelligence and its attribution survive a restart and the
// last-known-good replay that follows it.
func TestProvenance_LocalFeedEntriesSurviveRestartAndReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	s := governedStore(t, true)
	_ = s.Load(path)
	must(t, s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"cp.example"}, Mode: "block"}))
	s.MergeFromLines([]string{"cp.example", "local.example"}, provFeed)
	must(t, s.SaveErr())

	r := governedStore(t, true)
	must(t, r.Load(path))
	must(t, r.ApplyControlPlane(ControlPlaneState{Hosts: []string{"cp.example"}, Mode: "block"})) // the replay
	r.RemoveByFeedSource(provFeed)
	if !r.IsBlocked("cp.example") {
		t.Error("after a restart, removing the local feed removed the control plane's entry")
	}
	if r.IsBlocked("local.example") {
		t.Error("after a restart the local feed's entry lost its attribution (it survived its feed's removal)")
	}
}

// Negative control: a store no control plane governs keeps stamping a feed's
// attribution on entries it already holds, so pre-attribution entries
// converge (standalone behaviour is unchanged).
func TestProvenance_UngovernedStoreStillConvergesAttribution(t *testing.T) {
	s := governedStore(t, false)
	s.Add("legacy.example")
	s.MergeFromLines([]string{"legacy.example"}, provFeed)
	if n := s.CountByFeedSource(provFeed); n != 1 {
		t.Errorf("an ungoverned store no longer attributes an existing entry to the feed that lists it (count %d)", n)
	}
}

// The "remove unattributed entries" cleanup is a local removal: on a governed
// store an unattributed entry is the control plane's (or of unknown origin),
// so the cleanup removes none, and invents no provenance for it.
func TestProvenance_UnattributedCleanupKeepsControlPlaneEntries(t *testing.T) {
	s := provDataPlane(t, "cp.example", "*.cpwild.example")
	if n := s.RemoveUnattributedFeedEntries(); n != 0 {
		t.Errorf("the unattributed cleanup removed %d entries on a managed data plane, want 0", n)
	}
	for _, h := range []string{"cp.example", "x.cpwild.example"} {
		if !s.IsBlocked(h) {
			t.Errorf("%s is ALLOWED after a local cleanup: the control plane blocks it", h)
		}
	}
	if n := s.CountByFeedSource(""); n != 0 {
		t.Errorf("the cleanup invented provenance: %d entries now attributed", n)
	}
}

// A control-plane delta that removes a host a local feed lists keeps the
// local restriction in block mode, exactly as a full install does.
func TestProvenance_DeltaRemovalKeepsLocalFeedEntry(t *testing.T) {
	s := provDataPlane(t, "cp.example")
	s.MergeFromLines([]string{"local.example"}, provFeed)
	s.ApplyDelta(nil, []string{"local.example", "cp.example"})
	if !s.IsBlocked("local.example") {
		t.Error("a control-plane delta removed the local feed's entry")
	}
	if s.IsBlocked("cp.example") {
		t.Error("control: the control plane's removed entry must go")
	}
}

// Negative control: a standalone store's unattributed cleanup is unchanged.
func TestProvenance_UngovernedUnattributedCleanupUnchanged(t *testing.T) {
	s := governedStore(t, false)
	s.Add("legacy.example")
	if n := s.RemoveUnattributedFeedEntries(); n != 1 {
		t.Errorf("a standalone store's unattributed cleanup removed %d, want 1", n)
	}
}

// The governed install plans its local-attribution work under the read lock
// (so the write lock IsBlocked waits on stays O(overlap)). A local change that
// lands between the plan and the write lock must not be undone by the stale
// plan: a purged local entry is not re-injected (it would come back with no
// attribution, a restriction no local operation could remove again).
func TestProvenance_StalePlanIsRedoneUnderTheWriteLock(t *testing.T) {
	s := provDataPlane(t, "cp.example")
	s.MergeFromLines([]string{"purged.example", "kept.example"}, provFeed)
	s.MergeFromLines([]string{"other.example"}, "https://other.feed/list.txt")

	newExact, newWildcards, fp := feedEntryMaps([]string{"cp.example"})
	s.modeMu.Lock()
	plan := s.planLocalEntries(newExact, newWildcards, "block")
	s.RemoveByFeedSource(provFeed)                                            // lands between the plan and the lock
	s.MergeFromLines([]string{"kept.example"}, "https://other.feed/list.txt") // re-listed by another feed
	s.mu.Lock()
	s.installFeedEntriesLocked(newExact, newWildcards, fp, true, plan)
	s.mu.Unlock()
	s.modeMu.Unlock()

	if s.IsBlocked("purged.example") {
		t.Error("a stale plan re-injected an entry the admin purged in the meantime")
	}
	for _, h := range []string{"kept.example", "other.example", "cp.example"} {
		if !s.IsBlocked(h) {
			t.Errorf("%s is ALLOWED after the install", h)
		}
	}
	if n := s.CountByFeedSource("https://other.feed/list.txt"); n != 2 {
		t.Errorf("the other feed's attribution was lost: %d, want 2", n)
	}
}
