package catoverride

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// unprovenOverrides is a tracked store on a first run: no file, so the empty
// set restored nothing and is not authority (CLU-010).
func unprovenOverrides(t *testing.T) (*Store, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "category_overrides.json")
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
// ahead of it.
func TestGenerations_UnprovenEmptyInstallIsNotAhead(t *testing.T) {
	s, tr, path := unprovenOverrides(t)
	if err := s.ReplaceAll(Overrides{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err != nil {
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
	s, tr, path := unprovenOverrides(t)
	probeWrites(t, tr, path, errors.New("gen-probe: disk full"))
	if err := s.ReplaceAll(Overrides{Added: map[string]string{"real.example": "CRM"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err == nil {
		t.Fatal("the probe write did not fail")
	}
	if !tr.IsAhead(path) {
		t.Fatal("an unsaved real change is not ahead")
	}
}

// Negative control: a proven empty set (a change emptied it) is written.
func TestGenerations_ProvenEmptyIsWritten(t *testing.T) {
	s, tr, path := unprovenOverrides(t)
	if err := s.ReplaceAll(Overrides{Added: map[string]string{"real.example": "CRM"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceAll(Overrides{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a proven empty set was not written: %v", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after the proven empty set's write landed")
	}
}
