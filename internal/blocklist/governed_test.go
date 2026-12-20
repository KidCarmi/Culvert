package blocklist

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
)

// A control plane's allow mode names the ONLY hosts its fleet may reach. A data
// plane's own manual block, re-injected into the enforcement set after a CP
// apply, would be read in allow mode as one more ALLOWED host: a local
// restriction silently becomes a grant the control plane never made.
func TestApplyControlPlane_AllowModeNeverEnforcesManualEntries(t *testing.T) {
	s := New()
	s.AddManual("local-block.example") // the DP admin's restriction (block mode)
	if err := s.ReplaceFeedEntriesAndMode([]string{"allowed.example"}, "allow"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !s.IsBlocked("local-block.example") {
		t.Fatal("CP allow mode ALLOWS the DP's manual block: a local restriction became a grant the CP never made")
	}
	if s.IsBlocked("allowed.example") {
		t.Fatal("control: the CP's allowed host must stay allowed")
	}
	if !s.manual["local-block.example"] {
		t.Fatal("the admin's attribution must survive (it is enforced again if the CP returns to block mode)")
	}
	// Back to block mode: the admin's restriction is enforced again.
	if err := s.ReplaceFeedEntriesAndMode([]string{"cp-block.example"}, "block"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !s.IsBlocked("local-block.example") || !s.IsBlocked("cp-block.example") {
		t.Fatal("block mode must enforce the CP's entries and the admin's manual block")
	}
}

// In allow mode a CP delta that REMOVES a host revokes access to it. A manual
// mark on the same host must not keep it allowed.
func TestApplyDelta_AllowModeRemovalIgnoresManualMark(t *testing.T) {
	s := New()
	s.AddManual("both.example")
	if err := s.ReplaceFeedEntriesAndMode([]string{"both.example", "other.example"}, "allow"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if s.IsBlocked("both.example") {
		t.Fatal("control: the CP allows both.example")
	}
	s.ApplyDelta(nil, []string{"both.example"})
	if !s.IsBlocked("both.example") {
		t.Fatal("the CP revoked both.example but the DP still ALLOWS it because an admin once marked it manual")
	}
}

func governedStore(t *testing.T, on bool) *Store {
	t.Helper()
	s := New()
	s.SetControlPlaneGoverned(func() bool { return on })
	return s
}

// Under the control plane's allow mode every local writer that would add to
// the enforcement set adds a grant, so none of them may.
func TestGoverned_LocalAdditionsAreInertUnderAllowMode(t *testing.T) {
	s := governedStore(t, true)
	if err := s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"allowed.example"}, Mode: "allow"}); err != nil {
		t.Fatal(err)
	}
	s.AddManual("manual.example")
	if _, err := s.AddManualBulkErr([]string{"bulk.example", "*.wild.example"}); err != nil {
		t.Fatal(err)
	}
	s.Add("restored.example")
	if n := s.MergeFromLines([]string{"feed.example"}, "https://local.feed/list.txt"); n != 0 {
		t.Errorf("a local feed merged %d entries under the CP's allow mode", n)
	}
	for _, h := range []string{"manual.example", "bulk.example", "x.wild.example", "restored.example", "feed.example"} {
		if !s.IsBlocked(h) {
			t.Errorf("%s is ALLOWED: a local addition widened the CP's allow-list", h)
		}
	}
	if !s.manual["manual.example"] || !s.manual["bulk.example"] {
		t.Error("the admin's manual attribution must be kept (enforced again in block mode)")
	}
	if s.IsBlocked("allowed.example") {
		t.Error("control: the CP's allowed host must stay allowed")
	}
}

// In block mode a local addition is only a restriction: it is enforced.
func TestGoverned_LocalAdditionsRestrictUnderBlockMode(t *testing.T) {
	s := governedStore(t, true)
	if err := s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"cp.example"}, Mode: "block"}); err != nil {
		t.Fatal(err)
	}
	s.AddManual("manual.example")
	s.MergeFromLines([]string{"feed.example"}, "https://local.feed/list.txt")
	for _, h := range []string{"cp.example", "manual.example", "feed.example"} {
		if !s.IsBlocked(h) {
			t.Errorf("%s is not blocked: a local restriction was lost", h)
		}
	}
	if s.IsBlocked("other.example") {
		t.Error("control: an unlisted host is not blocked in block mode")
	}
}

// The mode and the exceptions have no local writer on a governed store.
func TestGoverned_ModeAndExceptionsHaveNoLocalWriter(t *testing.T) {
	s := governedStore(t, true)
	if err := s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"cp.example"}, Mode: "block",
		Exceptions: []string{"cp-ex.example"}, ExceptionsSet: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetModeErr("allow"); !errors.Is(err, ErrControlPlaneGoverned) || s.Mode() != "block" {
		t.Errorf("SetModeErr on a governed store: err=%v mode=%q, want ErrControlPlaneGoverned and block", err, s.Mode())
	}
	if err := s.AddExceptionErr("local-ex.example"); !errors.Is(err, ErrControlPlaneGoverned) {
		t.Errorf("AddExceptionErr on a governed store: %v", err)
	}
	if err := s.RemoveExceptionErr("cp-ex.example"); !errors.Is(err, ErrControlPlaneGoverned) {
		t.Errorf("RemoveExceptionErr on a governed store: %v", err)
	}
	if got := s.ListExceptions(); len(got) != 1 || got[0] != "cp-ex.example" {
		t.Errorf("exceptions changed by refused local writes: %v", got)
	}
}

// A store no control plane governs (standalone, control plane, HA pair) keeps
// every local door, allow-mode grants included.
func TestGoverned_UngovernedStoreKeepsLocalDoors(t *testing.T) {
	for _, s := range []*Store{New(), governedStore(t, false)} {
		if err := s.SetModeErr("allow"); err != nil {
			t.Fatal(err)
		}
		s.AddManual("granted.example")
		if err := s.AddExceptionErr("ex.example"); err != nil {
			t.Fatal(err)
		}
		if s.IsBlocked("granted.example") || s.IsBlocked("ex.example") || !s.IsBlocked("other.example") {
			t.Error("an ungoverned allow-list must allow exactly its entries and exceptions")
		}
	}
}

// Absent exceptions are not an update; an explicit empty set is "none".
func TestApplyControlPlane_ExceptionsPresence(t *testing.T) {
	s := New()
	s.AddException("kept.example")
	if err := s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"kept.example"}}); err != nil {
		t.Fatal(err)
	}
	if s.IsBlocked("kept.example") {
		t.Fatal("absent exceptions (older CP) dropped the last-known exception")
	}
	if err := s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"kept.example"},
		Exceptions: []string{" CP-EX.example "}, ExceptionsSet: true}); err != nil {
		t.Fatal(err)
	}
	if !s.IsBlocked("kept.example") || len(s.ListExceptions()) != 1 || s.ListExceptions()[0] != "cp-ex.example" {
		t.Fatalf("a CP exception set did not replace the node's: %v", s.ListExceptions())
	}
	if err := s.ApplyControlPlane(ControlPlaneState{Hosts: nil, ExceptionsSet: true}); err != nil {
		t.Fatal(err)
	}
	if len(s.ListExceptions()) != 0 {
		t.Fatalf("an explicit empty CP set must clear the exceptions: %v", s.ListExceptions())
	}
}

// An unknown mode is refused before anything changes.
func TestApplyControlPlane_UnknownModeChangesNothing(t *testing.T) {
	s := New()
	s.Add("before.example")
	if err := s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"after.example"}, Mode: "ALLOW",
		ExceptionsSet: true, Exceptions: []string{"before.example"}}); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
	if !s.IsBlocked("before.example") || s.IsBlocked("after.example") || s.Mode() != "block" || len(s.ListExceptions()) != 0 {
		t.Error("a refused apply changed the store")
	}
}

// Restart and control-plane unavailability: the governed state is read back
// from disk alone, and local writers stay bounded with no control plane.
func TestApplyControlPlane_GovernedStateSurvivesRestartWithoutControlPlane(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	s := governedStore(t, true)
	if err := s.Load(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if err := s.ApplyControlPlane(ControlPlaneState{Mode: "block", Hosts: []string{"cp-block.example"}}); err != nil {
		t.Fatal(err)
	}
	s.AddManual("local-block.example") // a restriction, in block mode
	if err := s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"allowed.example", "excepted-listed.example"}, Mode: "allow",
		Exceptions: []string{"cp-ex.example"}, ExceptionsSet: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveErr(); err != nil {
		t.Fatal(err)
	}

	restarted := governedStore(t, true) // the CP is unreachable: nothing re-applies
	if err := restarted.Load(path); err != nil {
		t.Fatal(err)
	}
	if restarted.Mode() != "allow" {
		t.Fatalf("restart lost the CP's mode: %q", restarted.Mode())
	}
	for host, wantBlocked := range map[string]bool{
		"allowed.example": false, "cp-ex.example": false,
		"local-block.example": true, "cp-block.example": true, "other.example": true,
	} {
		if got := restarted.IsBlocked(host); got != wantBlocked {
			t.Errorf("after restart without a CP, IsBlocked(%s)=%v, want %v", host, got, wantBlocked)
		}
	}
	restarted.AddManual("offline-add.example")
	restarted.MergeFromLines([]string{"offline-feed.example"}, "https://local.feed/list.txt")
	if !restarted.IsBlocked("offline-add.example") || !restarted.IsBlocked("offline-feed.example") {
		t.Error("with the CP unreachable a local addition widened its allow-list")
	}
	if err := restarted.SetModeErr("block"); !errors.Is(err, ErrControlPlaneGoverned) {
		t.Errorf("with the CP unreachable the mode accepted a local change: %v", err)
	}
}
