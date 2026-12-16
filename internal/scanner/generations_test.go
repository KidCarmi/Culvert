package scanner

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

func trackedScanner(t *testing.T) (*ContentScanner, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "content_scan.json")
	s := New(1 << 20)
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if err := s.Add("seed-[0-9]+"); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	tr := storegen.New()
	s.SetGenerations(tr)
	return s, tr, path
}

// Every change is ahead until its save lands; removing an absent pattern is
// not a change.
func TestGenerations_EveryChangeIsAheadUntilItsSave(t *testing.T) {
	s, tr, path := trackedScanner(t)
	for _, c := range []struct {
		name   string
		change func()
	}{ // ordered: Remove takes away what Add put in
		{"Set", func() { _ = s.Set([]string{"a-[0-9]+"}) }},
		{"Add", func() { _ = s.Add("b-[0-9]+") }},
		{"Remove", func() { s.Remove("b-[0-9]+") }},
		{"SetBypassHosts", func() { s.SetBypassHosts([]string{"mirror.example"}) }},
	} {
		c.change()
		if !tr.IsAhead(path) {
			t.Fatalf("%s not marked", c.name)
		}
		if err := s.Save(); err != nil {
			t.Fatal(err)
		}
		if tr.IsAhead(path) {
			t.Fatalf("%s: ahead after the save landed", c.name)
		}
	}
	s.Remove("absent-[0-9]+")
	if tr.IsAhead(path) {
		t.Fatal("a no-op Remove marked the file")
	}
}

// Callers keep a change whose save failed: it stays ahead.
func TestGenerations_FailedSaveStaysAhead(t *testing.T) {
	s, tr, path := trackedScanner(t)
	s.SetWriteFileForTest(func(string, []byte) error { return errors.New("gen-probe: disk full") })
	_ = s.Add("c-[0-9]+")
	if err := s.Save(); err == nil {
		t.Fatal("setup: the save did not fail")
	}
	if !tr.IsAhead(path) {
		t.Fatal("a change whose save failed is not ahead")
	}
}

// Loading the file (envelope with bypass hosts) is not a change. A load that
// raced a save, or began while a change awaited its save, is.
func TestGenerations_LoadIsNotAChangeUnlessItRaced(t *testing.T) {
	s, tr, path := trackedScanner(t)
	s.SetBypassHosts([]string{"mirror.example"})
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("a load of the file marked it ahead")
	}
	prev := readFile
	readFile = func(p string) ([]byte, error) {
		data, err := prev(p) // the reload reads the file...
		_ = s.Add("raced-[0-9]+")
		if serr := s.Save(); serr != nil { // ...then a racing change and its save land
			t.Error(serr)
		}
		return data, err
	}
	err := s.Load(path) // installs the older read
	readFile = prev
	if err != nil {
		t.Fatal(err)
	}
	if !tr.IsAhead(path) {
		t.Fatal("a load that raced a landed save was recorded durable")
	}
	_ = s.Save()
	_ = s.Add("unsaved-[0-9]+")
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if !tr.IsAhead(path) {
		t.Fatal("a load that began while a change awaited its save was recorded durable")
	}
}
