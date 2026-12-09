package catgroup

// peer_authority_test.go — CLU-010 peer installs. A non-nil list in a peer's
// configuration snapshot is the leader's authority (the leader publishes only
// proven lists and sends an unproven one as absent), so installing it proves
// the set whatever it held before: an empty set over an empty, unproven one,
// or contents equal to what the store already holds. The operator bulk
// install keeps "only a change proves" (R1).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceAllFromPeer_EmptyOverUnprovenEmptyProvesAndPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "category_groups.json")
	s := New()
	awMust(t, s.Load(path))
	if s.EmptyAuthoritative() {
		t.Fatal("precondition: a missing file made the empty set authoritative")
	}
	s.ReplaceAllFromPeer([]Group{})
	if _, auth := s.ListForPublish(); !auth {
		t.Fatal("a peer's empty group list installed over an unproven empty one stayed unproven: a promoted standby would publish category_groups as absent")
	}
	awMust(t, s.SaveErr())
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the proven empty set was not written, so a restart loses its authority: %v", err)
	}
	var env storeEnvelope
	if err := json.Unmarshal(data, &env); err != nil || len(env.Groups) != 0 {
		t.Fatalf("file holds %q (%v), want an empty group list", data, err)
	}
	r := New()
	awMust(t, r.Load(path))
	if !r.EmptyAuthoritative() {
		t.Fatal("after a restart the peer-installed empty set is unproven")
	}
}

func TestReplaceAllFromPeer_IdenticalContentsProve(t *testing.T) {
	s, _ := awSeeded(t)
	s.ReplaceAllFromPeer(s.List())
	if !s.EmptyAuthoritative() {
		t.Fatal("a peer's list equal to the unproven contents stayed unproven")
	}
}

// The operator path is unchanged (negative control, CLU-010 R1).
func TestReplaceAll_EmptyOverUnprovenEmptyStaysUnproven(t *testing.T) {
	path := filepath.Join(t.TempDir(), "category_groups.json")
	s := New()
	awMust(t, s.Load(path))
	s.ReplaceAll(nil)
	awMust(t, s.SaveErr())
	if s.EmptyAuthoritative() {
		t.Fatal("R1: an operator empty-over-empty install proved the set")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("R2: an unproven empty set was written")
	}
}
