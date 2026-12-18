package main

// audit_pin_storage_ledger_test.go — pins registerConfigLedgerPath's lazy
// creation of the target map (storage_health.go). The map is nil only before
// the first registration in a process: withConfigLedgerTargetsForTest restores
// a non-nil copy, so once any ledger test has run the branch is unreachable
// for the rest of the binary and the coverage-equivalence audit saw it flip
// with test order. This test starts from the nil map itself.

import (
	"path/filepath"
	"slices"
	"testing"
)

// TestAuditPin_FirstLedgerRegistrationAppliesHeldLoadDivergence reproduces the
// startup order the ledger documents: a store's load diverges BEFORE any
// target is registered, so the note is held; the first registration must
// create the target map and turn the held note into a load-diverged ledger entry.
func TestAuditPin_FirstLedgerRegistrationAppliesHeldLoadDivergence(t *testing.T) {
	ledgerTestSetup(t)
	storageWrites.mu.Lock()
	storageWrites.ledgerTargets = nil
	storageWrites.mu.Unlock()

	path := filepath.Join(t.TempDir(), "sub", "..", "policy.json")
	noteConfigStoreLoadDiverged(path)
	if got := storageLedgerSnapshot().LoadDiverged; len(got) != 0 {
		t.Fatalf("a load divergence noted before registration must be held, not applied; ledger = %v", got)
	}

	registerConfigLedgerPath(path)

	storageWrites.mu.Lock()
	base, ok := storageWrites.ledgerTargets[filepath.Clean(path)]
	n := len(storageWrites.ledgerTargets)
	storageWrites.mu.Unlock()
	if !ok || n != 1 {
		t.Fatalf("first registration: targets has %d entries, cleaned path present=%v; want exactly it", n, ok)
	}
	if base != "policy.json" {
		t.Errorf("registered base name = %q, want policy.json", base)
	}
	snap := storageLedgerSnapshot()
	if !slices.Contains(snap.LoadDiverged, "policy.json") {
		t.Fatalf("load-diverged after registering = %v, want policy.json — memory differs from the file", snap.LoadDiverged)
	}
	if snap.Registered != 1 {
		t.Errorf("registered targets = %d, want 1", snap.Registered)
	}
}
