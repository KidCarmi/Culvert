package sslbypass

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// unprovenMatcher is a tracked matcher on a first run: no file, so the empty
// list restored nothing and is not authority (CLU-010).
func unprovenMatcher(t *testing.T) (*Matcher, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ssl_bypass.json")
	m := &Matcher{}
	tr := storegen.New()
	m.SetGenerations(tr)
	if err := m.Load(path); err != nil {
		t.Fatal(err)
	}
	return m, tr, path
}

func failMatcherWrites(t *testing.T) {
	t.Helper()
	prev := writeFile
	writeFile = func(string, []byte, os.FileMode) error { return errors.New("gen-probe: disk full") }
	t.Cleanup(func() { writeFile = prev })
}

// An empty list set over an unproven empty one changes nothing, so it proves
// nothing and its save is skipped (CLU-010 R1/R2). Memory still equals what a
// restart rebuilds from the missing file, so the matcher is not ahead of it.
func TestGenerations_UnprovenEmptyInstallIsNotAhead(t *testing.T) {
	m, tr, path := unprovenMatcher(t)
	if err := m.Set(nil); err != nil {
		t.Fatal(err)
	}
	if err := m.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("an unproven empty list was written (stat err %v)", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("an empty install over an unproven empty list left the matcher ahead of its missing file")
	}
}

// Negative control: a real change whose write fails stays ahead.
func TestGenerations_UnprovenThenUnsavedChangeStaysAhead(t *testing.T) {
	m, tr, path := unprovenMatcher(t)
	failMatcherWrites(t)
	if err := m.Set([]string{"*.real.example"}); err != nil {
		t.Fatal(err)
	}
	if err := m.SaveErr(); err == nil {
		t.Fatal("the probe write did not fail")
	}
	if !tr.IsAhead(path) {
		t.Fatal("an unsaved real change is not ahead")
	}
}

// Negative control: a proven empty list (a change emptied it) is written.
func TestGenerations_ProvenEmptyIsWritten(t *testing.T) {
	m, tr, path := unprovenMatcher(t)
	if err := m.Set([]string{"*.real.example"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(nil); err != nil {
		t.Fatal(err)
	}
	if err := m.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a proven empty list was not written: %v", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after the proven empty list's write landed")
	}
}
