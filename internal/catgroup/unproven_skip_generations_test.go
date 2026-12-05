package catgroup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// unprovenGroups is a tracked store on a first run: no file, so the empty
// set restored nothing and is not authority (CLU-010).
func unprovenGroups(t *testing.T) (*Store, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "category_groups.json")
	s := New()
	tr := storegen.New()
	s.SetGenerations(tr)
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	return s, tr, path
}

// A bulk install of an empty set over an unproven empty one changes nothing,
// so it proves nothing and its save is skipped (CLU-010 R1/R2). Memory still
// equals what a restart rebuilds from the missing file, so the store is not
// ahead of it: before, the install's generation was never cleared and every
// later commit on the node was recorded not durable.
func TestGenerations_UnprovenEmptyInstallIsNotAhead(t *testing.T) {
	s, tr, path := unprovenGroups(t)
	s.ReplaceAll(nil)
	if err := s.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("an unproven empty set was written (stat err %v)", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("an empty install over an unproven empty set left the store ahead of its missing file")
	}
}

// Negative control: a real change whose write fails stays ahead.
func TestGenerations_UnprovenThenUnsavedChangeStaysAhead(t *testing.T) {
	s, tr, path := unprovenGroups(t)
	failWrites(t)
	s.ReplaceAll([]Group{{ID: "u1", Name: "real", Categories: []string{"ai"}}})
	if err := s.SaveErr(); err == nil {
		t.Fatal("the probe write did not fail")
	}
	if !tr.IsAhead(path) {
		t.Fatal("an unsaved real change is not ahead")
	}
}

// Negative control: a proven empty set (a change emptied it) is written.
func TestGenerations_ProvenEmptyIsWritten(t *testing.T) {
	s, tr, path := unprovenGroups(t)
	if err := s.MutateDurable(nil, func() error { _, err := s.Add("g", []string{"ai"}); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.MutateDurable(nil, func() error { return s.Delete("g") }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a proven empty set was not written: %v", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after the proven empty set's write landed")
	}
}
