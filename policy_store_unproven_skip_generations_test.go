package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// unprovenPolicy is a private tracked store (never the global) adopted onto a
// path with no file: the empty rulebase restored nothing and is not
// authority (CLU-010).
func unprovenPolicy(t *testing.T, path string) (*PolicyStore, *storegen.Tracker) {
	t.Helper()
	ps := &PolicyStore{}
	tr := storegen.New()
	ps.SetGenerations(tr)
	if err := ps.Load(path); err != nil {
		t.Fatal(err)
	}
	return ps, tr
}

// An empty rulebase installed over an unproven empty one (a rollback or
// import of a version captured before any change) changes nothing, so it
// proves nothing and its save is skipped (CLU-010 R1/R2). Memory still equals
// what a restart rebuilds from the missing file, so the store is not ahead.
func TestPolicyStoreGenerations_UnprovenEmptyInstallIsNotAhead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	ps, tr := unprovenPolicy(t, path)
	ps.ReplaceAll(nil)
	if err := ps.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("an unproven empty rulebase was written (stat err %v)", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("an empty install over an unproven empty rulebase left the store ahead of its missing file")
	}
}

// The failed-persist rollback reinstates the unproven empty rulebase; the
// next save is skipped and memory again equals the missing file.
func TestPolicyStoreGenerations_RollbackToUnprovenEmptyIsNotAheadAfterSkip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	ps, tr := unprovenPolicy(t, path)
	prev, prevAuth := ps.listWithAuth()
	ps.Add(lkgRule())
	ps.restoreAfterFailedPersist(prev, prevAuth)
	if err := ps.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the restored unproven rulebase was written (stat err %v)", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("the rollback to the unproven empty rulebase left the store ahead after its skipped save")
	}
}

// Negative control: a real change whose write fails stays ahead.
func TestPolicyStoreGenerations_UnprovenThenUnsavedChangeStaysAhead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-such-dir", "policy.json")
	ps, tr := unprovenPolicy(t, path)
	ps.ReplaceAll([]PolicyRule{lkgRule()})
	if err := ps.SaveErr(); err == nil {
		t.Fatal("the write into a missing directory did not fail")
	}
	if !tr.IsAhead(path) {
		t.Fatal("an unsaved real change is not ahead")
	}
}

// Negative control: a proven empty rulebase (a change emptied it) is written.
func TestPolicyStoreGenerations_ProvenEmptyIsWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	ps, tr := unprovenPolicy(t, path)
	ps.ReplaceAll([]PolicyRule{lkgRule()})
	ps.ReplaceAll(nil)
	if err := ps.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a proven empty rulebase was not written: %v", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after the proven empty rulebase's write landed")
	}
}
