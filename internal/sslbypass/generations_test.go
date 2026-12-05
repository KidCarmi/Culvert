package sslbypass

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

func trackedMatcher(t *testing.T) (*Matcher, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ssl_bypass.json")
	m := &Matcher{}
	if err := m.Load(path); err != nil {
		t.Fatal(err)
	}
	if err := m.Add("*.seed.example"); err != nil {
		t.Fatal(err)
	}
	if err := m.SaveErr(); err != nil {
		t.Fatal(err)
	}
	tr := storegen.New()
	m.SetGenerations(tr)
	return m, tr, path
}

// Every change is ahead until its save lands; a no-op is not a change.
func TestGenerations_EveryChangeIsAheadUntilItsSave(t *testing.T) {
	m, tr, path := trackedMatcher(t)
	for _, c := range []struct {
		name   string
		change func()
	}{ // ordered: Remove takes away what Add put in
		{"Set", func() { _ = m.Set([]string{"*.a.example"}) }},
		{"Add", func() { _ = m.Add("*.b.example") }},
		{"Remove", func() { m.Remove("*.b.example") }},
	} {
		name := c.name
		c.change()
		if !tr.IsAhead(path) {
			t.Fatalf("%s not marked", name)
		}
		if err := m.SaveErr(); err != nil {
			t.Fatal(err)
		}
		if tr.IsAhead(path) {
			t.Fatalf("%s: ahead after the save landed", name)
		}
	}
	_ = m.Add("*.a.example") // already present
	m.Remove("*.absent.example")
	if tr.IsAhead(path) {
		t.Fatal("a no-op Add or Remove marked the file")
	}
}

// Callers keep a change whose save failed: it stays ahead.
func TestGenerations_FailedSaveStaysAhead(t *testing.T) {
	m, tr, path := trackedMatcher(t)
	prev := writeFile
	writeFile = func(string, []byte, os.FileMode) error { return errors.New("gen-probe: disk full") }
	t.Cleanup(func() { writeFile = prev })
	_ = m.Add("*.c.example")
	if err := m.SaveErr(); err == nil {
		t.Fatal("setup: the save did not fail")
	}
	if !tr.IsAhead(path) {
		t.Fatal("a change whose save failed is not ahead")
	}
}

// Loading the file is not a change. A load that raced a save, or began while
// a change awaited its save, is.
func TestGenerations_LoadIsNotAChangeUnlessItRaced(t *testing.T) {
	m, tr, path := trackedMatcher(t)
	if err := m.Load(path); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("a load of the file marked it ahead")
	}
	prev := readFile
	readFile = func(p string) ([]byte, error) {
		data, err := prev(p) // the reload reads the file...
		_ = m.Add("*.raced.example")
		if serr := m.SaveErr(); serr != nil { // ...then a racing change and its save land
			t.Error(serr)
		}
		return data, err
	}
	err := m.Load(path) // installs the older read
	readFile = prev
	if err != nil {
		t.Fatal(err)
	}
	if !tr.IsAhead(path) {
		t.Fatal("a load that raced a landed save was recorded durable")
	}
	_ = m.SaveErr()
	_ = m.Add("*.unsaved.example")
	if err := m.Load(path); err != nil {
		t.Fatal(err)
	}
	if !tr.IsAhead(path) {
		t.Fatal("a load that began while a change awaited its save was recorded durable")
	}
}

// Saves are serialized: a save that snapshots first lands first, so the
// file always ends with the newest snapshot.
func TestGenerations_SavesAreSerialized(t *testing.T) {
	m, _, path := trackedMatcher(t)
	prev := writeFile
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	writeFile = func(p string, data []byte, mode os.FileMode) error {
		first := false
		once.Do(func() { first = true })
		if first {
			close(entered)
			<-release // hold the first (older) save inside its write
		}
		return prev(p, data, mode)
	}
	t.Cleanup(func() { writeFile = prev })

	done := make(chan struct{})
	go func() { _ = m.SaveErr(); close(done) }() // snapshots [seed]
	<-entered
	_ = m.Add("*.newer.example")
	second := make(chan struct{})
	go func() { _ = m.SaveErr(); close(second) }() // must wait for the first
	// Serialized, the second save cannot finish while the first is held, so
	// this waits out the timer. Unserialized, it lands first, and releasing
	// the older save afterwards renames its stale snapshot last.
	select {
	case <-second:
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	<-done
	<-second
	fresh := &Matcher{}
	if err := fresh.Load(path); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(fresh.List(), "*.newer.example") {
		t.Fatalf("file holds %v: an older snapshot was renamed last", fresh.List())
	}
}
