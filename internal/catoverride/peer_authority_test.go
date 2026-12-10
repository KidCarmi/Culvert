package catoverride

// peer_authority_test.go — CLU-010 peer installs. A non-nil override set in a
// peer's configuration snapshot is the leader's authority (the leader
// publishes only a proven set and sends an unproven one as absent), so
// installing it proves the set whatever it held before: an empty set over an
// empty, unproven one, or a set equal to what the store already holds. The
// operator bulk install keeps "only a change proves" (R1).

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceAllFromPeer_EmptyOverUnprovenEmptyProvesAndPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "category_overrides.json")
	s := New()
	awMust(t, s.Load(path))
	if s.EmptyAuthoritative() {
		t.Fatal("precondition: a missing file made the empty set authoritative")
	}
	awMust(t, s.ReplaceAllFromPeer(Overrides{}))
	if _, auth := s.GetForPublish(); !auth {
		t.Fatal("a peer's empty override set installed over an unproven empty one stayed unproven: a promoted standby would publish category_overrides as absent")
	}
	awMust(t, s.Save())
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the proven empty set was not written, so a restart loses its authority: %v", err)
	}
	r := New()
	awMust(t, r.Load(path))
	if !r.EmptyAuthoritative() {
		t.Fatal("after a restart the peer-installed empty set is unproven")
	}
}

func TestReplaceAllFromPeer_IdenticalSetProves(t *testing.T) {
	s, _ := awSeeded(t)
	awMust(t, s.ReplaceAllFromPeer(s.Get()))
	if !s.EmptyAuthoritative() {
		t.Fatal("a peer's set equal to the unproven contents stayed unproven")
	}
}

func TestReplaceAllFromPeer_InvalidSetInstallsAndProvesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "category_overrides.json")
	s := New()
	awMust(t, s.Load(path))
	if err := s.ReplaceAllFromPeer(Overrides{Added: map[string]string{"": "AI"}}); err == nil {
		t.Fatal("an invalid peer set was accepted")
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a refused peer set proved the store")
	}
}

// The operator path is unchanged (negative control, CLU-010 R1).
func TestReplaceAll_EmptyOverUnprovenEmptyStaysUnproven(t *testing.T) {
	path := filepath.Join(t.TempDir(), "category_overrides.json")
	s := New()
	awMust(t, s.Load(path))
	awMust(t, s.ReplaceAll(Overrides{}))
	awMust(t, s.Save())
	if s.EmptyAuthoritative() {
		t.Fatal("R1: an operator empty-over-empty install proved the set")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("R2: an unproven empty set was written")
	}
}
