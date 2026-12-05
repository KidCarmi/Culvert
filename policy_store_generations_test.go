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

// Loading an existing file is not a change: it clears an unsaved one, since
// memory is the file again.
func TestPolicyStoreGenerations_LoadIsNotAChange(t *testing.T) {
	ps, tr, path := trackedPolicy(t)
	r := lkgRule()
	r.Name = "unsaved"
	ps.Add(r)
	if err := ps.Load(path); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("a load of the file left it ahead")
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
