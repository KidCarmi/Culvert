package main

import (
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// trackedPolicy is a private store (never the global) loaded from a fresh
// file and holding one saved rule.
func trackedPolicy(t *testing.T) (*PolicyStore, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	ps := &PolicyStore{}
	if err := ps.Load(path); err != nil {
		t.Fatal(err)
	}
	ps.Add(lkgRule())
	if err := ps.SaveErr(); err != nil {
		t.Fatal(err)
	}
	tr := storegen.New()
	ps.SetGenerations(tr)
	return ps, tr, path
}

// Every rule mutation bumps the version, and the bump marks the file ahead
// until a save lands.
func TestPolicyStoreGenerations_MutationIsAheadUntilItsSave(t *testing.T) {
	ps, tr, path := trackedPolicy(t)
	r := lkgRule()
	r.Name = "second"
	ps.Add(r)
	if !tr.IsAhead(path) {
		t.Fatal("Add not marked: a commit capturing it before its save would be recorded durable")
	}
	if err := ps.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after the save landed")
	}
	ps.ReplaceAll([]PolicyRule{lkgRule()})
	if !tr.IsAhead(path) {
		t.Fatal("ReplaceAll not marked")
	}
}

// Loading an existing file is not a change. A reload over an unsaved change
// stays ahead: that change's save may still be in flight and land after the
// install, so only the next landed save clears it.
func TestPolicyStoreGenerations_LoadIsNotAChange(t *testing.T) {
	ps, tr, path := trackedPolicy(t)
	if err := ps.Load(path); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("a load of the file marked it ahead")
	}
	r := lkgRule()
	r.Name = "unsaved"
	ps.Add(r)
	if err := ps.Load(path); err != nil {
		t.Fatal(err)
	}
	if !tr.IsAhead(path) {
		t.Fatal("a reload over an unsaved change was recorded durable")
	}
	if err := ps.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after the next save landed")
	}
}

// Adopting a path with no file is a change: the current rules are on no
// disk until the adopt-save lands. A failed adopt-save stays ahead.
func TestPolicyStoreGenerations_AdoptedPathAheadUntilSaved(t *testing.T) {
	ps, tr, _ := trackedPolicy(t)
	missing := filepath.Join(t.TempDir(), "no-such-dir", "policy.json")
	if err := ps.Load(missing); err != nil {
		t.Fatal(err)
	}
	if !tr.IsAhead(missing) {
		t.Fatal("rules adopted onto a path whose save failed are not ahead")
	}
	fresh := filepath.Join(t.TempDir(), "policy.json")
	if err := ps.Load(fresh); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(fresh) {
		t.Fatal("ahead after the adopt-save landed")
	}
}

// A SIGHUP reload races admin saves: Load reads the file, a mutation and its
// save land, then Load installs what it read. Memory (the old file) differs
// from the file (the saved change), so the load must not record "durable".
// The race is staged at Load's two sampling points.
func TestPolicyStoreGenerations_ReloadRacingASaveIsNotDurable(t *testing.T) {
	ps, tr, path := trackedPolicy(t)
	base := ps.loadBaseline(path) // Load: before the read
	r := lkgRule()
	r.Name = "raced"
	ps.Add(r) // a concurrent admin change...
	if err := ps.SaveErr(); err != nil {
		t.Fatal(err) // ...and its save land before the install
	}
	ps.mu.Lock()
	ps.markLoadedLocked(base, true) // Load: the install of the older read
	ps.mu.Unlock()
	if !tr.IsAhead(path) {
		t.Fatal("a reload that raced a landed save was recorded durable")
	}

	// A save in flight when the read began may land after the install.
	ps.Add(lkgRule())
	base = ps.loadBaseline(path)
	ps.mu.Lock()
	ps.markLoadedLocked(base, true)
	ps.mu.Unlock()
	if !tr.IsAhead(path) {
		t.Fatal("a reload that began while a change awaited its save was recorded durable")
	}
}
