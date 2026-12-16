package main

// ADR-0064 part D7a: a leader that leaves the leader role preserves its last
// commit — the committed bytes with their own tuple and its record — durably
// before its first resync mark, and nothing else does.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/preserved"
)

// ledStore is a leading store over dir with two commits on its lineage.
func ledStore(t *testing.T, dir string) *ConfigStore {
	t.Helper()
	s := armedAncestryStore(t, dir, true)
	if err := s.activateLineage("leader", true); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.Update(ConfigSnapshot{}); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func readPreserved(t *testing.T, dir string) (preserved.Snapshot, bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, haPreservedFile))
	if os.IsNotExist(err) {
		return preserved.Snapshot{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	p, err := preserved.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return p, true
}

func TestPreserve_ALedCommitIsPreservedWithItsOwnTupleBeforeTheResync(t *testing.T) {
	dir := t.TempDir()
	s := ledStore(t, dir)
	l, v, digest, tag, tagged := s.lineage, s.snap.Version, s.digest, s.tag, s.tagged
	s.endLedLineage()
	if _, ok := readPreserved(t, dir); ok {
		t.Fatal("written at demotion, under the HA lock: the write belongs to the resync")
	}
	var preservedFirst bool
	prev := ancestryWriteFile
	t.Cleanup(func() { ancestryWriteFile = prev })
	ancestryWriteFile = func(p string, d []byte, m os.FileMode) error {
		_, preservedFirst = readPreserved(t, dir)
		return prev(p, d, m)
	}
	if err := s.beginStandbyResync(ancestry.Lineage{0xee}); err != nil {
		t.Fatal(err)
	}
	if !preservedFirst {
		t.Fatal("the resync mark was written before the led commit was preserved")
	}
	p, ok := readPreserved(t, dir)
	if !ok {
		t.Fatal("nothing preserved")
	}
	if p.Lineage != l || p.Version != v || p.Digest != digest || p.Tagged != tagged || p.Tag != tag {
		t.Fatalf("preserved tuple (%x, %d, tagged %v) is not the commit's own (%s, %d, tagged %v)", p.Lineage, p.Version, p.Tagged, l, v, tagged)
	}
	var snap ConfigSnapshot
	if err := json.Unmarshal(p.Bytes, &snap); err != nil || snap.Version != v || snap.Lineage != l.String() || snap.Digest != "" {
		t.Fatalf("the preserved bytes are not the committed bytes: %+v %v", snap, err)
	}
	rec, err := ancestry.Decode(p.Record)
	if err != nil {
		t.Fatal(err)
	}
	if seg := rec.Segments[len(rec.Segments)-1]; seg.Lineage != l || seg.Last != v || rec.State != ancestry.Normal {
		t.Fatalf("the preserved record is not the record at demotion: %+v", rec)
	}
	if st := s.preservedSnapshotStatus(); st["present"] != true || st["version"] != v || st["lineage"] != l.String() {
		t.Fatalf("status: %v", st)
	}
	if again := armedAncestryStore(t, dir, true); again.preservedSnapshotStatus()["version"] != v {
		t.Fatal("a restart does not load the preserved snapshot")
	}
}

// The role transition decides: leaving the leader role captures, anything
// else does not (a standby's boot commit is never preserved).
func TestPreserve_OnlyLeavingTheLeaderRoleCaptures(t *testing.T) {
	for _, tc := range []struct {
		from string
		want bool
	}{{"leader", true}, {"", false}} {
		dir := t.TempDir()
		origStore := globalConfigStore
		t.Cleanup(func() { globalConfigStore = origStore })
		globalConfigStore = ledStore(t, dir)
		restore := swapGlobalHA(t)
		h := globalHA
		h.mu.Lock()
		h.role = tc.from
		h.setTopologyLocked("standby", "10.0.0.9:50051", haTransitionStandby)
		h.mu.Unlock()
		restore()
		if got := globalConfigStore.preserve != nil; got != tc.want || !globalConfigStore.lineage.IsZero() {
			t.Fatalf("from role %q: captured %v, want %v (lineage %s)", tc.from, got, tc.want, globalConfigStore.lineage)
		}
	}
}

// Nothing of its own to preserve: the file already there is kept.
func TestPreserve_NothingNewKeepsTheFileItHas(t *testing.T) {
	dir := t.TempDir()
	s := ledStore(t, dir)
	first := s.snap.Version
	s.endLedLineage()
	_ = s.beginStandbyResync(ancestry.Lineage{0xee})
	want, err := os.ReadFile(filepath.Join(dir, haPreservedFile))
	if err != nil {
		t.Fatal(err)
	}
	for name, demote := range map[string]func(){
		"a lineage with no commit of its own": func() {
			_ = s.activateLineage("leader again", true)
			s.endLedLineage()
		},
		"an end that is not a demotion": func() {
			_ = s.activateLineage("leader again", true)
			_ = s.Update(ConfigSnapshot{})
			s.endLineage()
		},
	} {
		demote()
		_ = s.beginStandbyResync(ancestry.Lineage{0xee})
		got, err := os.ReadFile(filepath.Join(dir, haPreservedFile))
		if err != nil || !bytes.Equal(got, want) {
			p, _ := readPreserved(t, dir)
			t.Fatalf("%s: replaced the preserved snapshot (v%d, first v%d, lineage %x): %v", name, p.Version, first, p.Lineage, err)
		}
	}
}

// A failed write never holds the resync, and keeps the earlier file.
func TestPreserve_AFailedWriteKeepsTheEarlierFileAndTheResyncProceeds(t *testing.T) {
	dir := t.TempDir()
	s := ledStore(t, dir)
	first := s.snap.Version
	s.endLedLineage()
	_ = s.beginStandbyResync(ancestry.Lineage{0xee})
	_ = s.activateLineage("leader again", true)
	_ = s.Update(ConfigSnapshot{})
	s.endLedLineage()
	prev := preservedWriteFile
	t.Cleanup(func() { preservedWriteFile = prev })
	preservedWriteFile = func(string, []byte, os.FileMode) error { return errors.New("disk refused") }
	if err := s.beginStandbyResync(ancestry.Lineage{0xee}); err != nil {
		t.Fatalf("a failed preserve held the resync: %v", err)
	}
	if readAncestry(t, dir).State != ancestry.Resyncing {
		t.Fatal("the resync mark was not written")
	}
	if p, _ := readPreserved(t, dir); p.Version != first {
		t.Fatalf("the earlier preserved snapshot was not kept: v%d", p.Version)
	}
	if s.preserve != nil {
		t.Fatal("a failed capture is retried on a later resync, possibly over newer state")
	}
}

// Bytes that no longer hash to the commit's digest are never preserved: the
// digest is checked, never recomputed.
func TestPreserve_BytesThatDoNotMatchTheDigestAreNotPreserved(t *testing.T) {
	dir := t.TempDir()
	s := ledStore(t, dir)
	s.endLedLineage()
	s.preserve.snap.UpdatedAt = "relabelled"
	_ = s.beginStandbyResync(ancestry.Lineage{0xee})
	if _, ok := readPreserved(t, dir); ok {
		t.Fatal("preserved bytes that are not the committed bytes")
	}
}

func TestPreserve_AnUnreadableFileIsReported(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, haPreservedFile), []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st := armedAncestryStore(t, dir, true).preservedSnapshotStatus()
	if st["present"] != false || st["error"] == nil {
		t.Fatalf("status of an unreadable file: %v", st)
	}
	if !bytes.Contains([]byte(st["error"].(string)), []byte("preserved")) {
		t.Fatalf("error: %v", st["error"])
	}
}
