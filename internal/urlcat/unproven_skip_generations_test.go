package urlcat

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// unprovenCategories is a tracked store on a first run: no file, so the
// built-in seed restored nothing and is not authority (CLU-010).
func unprovenCategories(t *testing.T) (*Store, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "url_categories.json")
	s := New(nil)
	tr := storegen.New()
	s.SetGenerations(tr)
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	return s, tr, path
}

// A bulk install of the seed over the seed (a rollback or import of a
// version captured before any change) proves nothing, so its save is
// skipped (CLU-010 R1/R2). Memory still equals what a restart rebuilds from
// the missing file, so the store is not ahead of it.
func TestGenerations_UnprovenNoChangeInstallIsNotAhead(t *testing.T) {
	s, tr, path := unprovenCategories(t)
	if err := s.ReplaceAllChecked(s.All()); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the unproven seed was written (stat err %v)", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("the seed installed over itself left the store ahead of its missing file")
	}
}

// Negative control: a real change whose write fails stays ahead.
func TestGenerations_UnprovenThenUnsavedChangeStaysAhead(t *testing.T) {
	s, tr, path := unprovenCategories(t)
	probeWrites(t, tr, path, errors.New("gen-probe: disk full"))
	if err := s.ReplaceAllChecked([]Entry{{Name: "real", Hosts: []string{"a.example"}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveErr(); err == nil {
		t.Fatal("the probe write did not fail")
	}
	if !tr.IsAhead(path) {
		t.Fatal("an unsaved real change is not ahead")
	}
}

// Negative control: a proven empty taxonomy (a change emptied it) is written.
func TestGenerations_ProvenEmptyIsWritten(t *testing.T) {
	s, tr, path := unprovenCategories(t)
	if err := s.ReplaceAllChecked(nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a proven empty taxonomy was not written: %v", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after the proven empty taxonomy's write landed")
	}
}
