package bandwidth

// peer_authority_test.go — CLU-010 peer installs. A non-nil list in a peer's
// configuration snapshot is the leader's authority (the leader publishes only
// proven lists and sends an unproven one as absent), so installing it proves
// the set even when it is empty over an empty, unproven one. The operator bulk
// install keeps "only a change proves" (R1).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceAllFromPeer_EmptyOverUnprovenEmptyProvesAndPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bandwidth.json")
	m := NewManager(path)
	if m.EmptyAuthoritative() {
		t.Fatal("precondition: a missing file made the empty set authoritative")
	}
	m.ReplaceAllFromPeer([]Policy{})
	if _, auth := m.ListForPublish(); !auth {
		t.Fatal("a peer's empty policy list installed over an unproven empty one stayed unproven: a promoted standby would publish bandwidth_policies as absent")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the proven empty set was not written, so a restart loses its authority: %v", err)
	}
	var onDisk []Policy
	if err := json.Unmarshal(data, &onDisk); err != nil || len(onDisk) != 0 {
		t.Fatalf("file holds %q (%v), want an empty list", data, err)
	}
	if !NewManager(path).EmptyAuthoritative() {
		t.Fatal("after a restart the peer-installed empty set is unproven")
	}
}

// The operator path is unchanged (negative control, CLU-010 R1).
func TestReplaceAll_EmptyOverUnprovenEmptyStaysUnproven(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bandwidth.json")
	m := NewManager(path)
	m.ReplaceAll(nil)
	if m.EmptyAuthoritative() {
		t.Fatal("R1: an operator empty-over-empty install proved the set")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("R2: an unproven empty set was written")
	}
}
