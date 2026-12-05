package main

// config_store_generations.go — the generation-race PR (G1): a commit is
// recorded durable only when no tracked configuration store's memory is
// ahead of its last landed write.
//
// The durability ledger learns a store write's outcome when the write fails
// or lands. A publish that captures a store's new memory while that store's
// save is still running was therefore recorded durable, and stayed so when
// the save then failed (the "race the ledger cannot see", durability plan
// §5.1; the owner decided to close it). Each tracked store now bumps a
// mutation generation under its write lock and records the generation its
// write carried once the write lands (internal/storegen), so the commit sees
// "memory ahead of the file" at once.
//
// Coverage is declared per ledger target (configLedgerTarget.gen) and pinned
// by TestConfigStoreGenerations_EveryLedgerTargetIsClassified: a store is
// tracked here or its window is closed another way (named), so a gap is
// never silent.

import (
	"path/filepath"
	"sync/atomic"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// genCoverage says how a ledger target's mutation-to-save window is closed.
type genCoverage int

const (
	genUnclassified genCoverage = iota
	// genTracked: the store reports mutation and saved generations.
	genTracked
	// genClosedByLock: the store mutates and saves under the lock capture
	// reads, or writes the file before it swaps memory, so a commit can
	// never capture memory the file does not already hold or is not
	// holding the capture out for.
	genClosedByLock
	// genAdminTickets: admin_settings.json, whose detached saves carry
	// completion tickets (admin_settings_save_ticket.go).
	genAdminTickets
)

// configStoreGenerationInjectors are the stores that report generations,
// keyed by ledger owner. Every genTracked target has exactly one entry.
var configStoreGenerationInjectors = map[string]func(*storegen.Tracker){
	"bl":                       func(t *storegen.Tracker) { bl.SetGenerations(t) },
	"globalThreatFeed":         func(t *storegen.Tracker) { globalThreatFeed.SetGenerations(t) },
	"policyStore":              func(t *storegen.Tracker) { policyStore.SetGenerations(t) },
	"globalCategoryGroups":     func(t *storegen.Tracker) { globalCategoryGroups.SetGenerations(t) },
	"globalDecryptionProfiles": func(t *storegen.Tracker) { globalDecryptionProfiles.SetGenerations(t) },
	"catStore":                 func(t *storegen.Tracker) { catStore.SetGenerations(t) },
	"globalCategoryOverrides":  func(t *storegen.Tracker) { globalCategoryOverrides.SetGenerations(t) },
	"sslBypass":                func(t *storegen.Tracker) { sslBypass.SetGenerations(t) },
	"dpiScanner":               func(t *storegen.Tracker) { dpiScanner.SetGenerations(t) },
	"session":                  func(t *storegen.Tracker) { sessionSecretGens.Store(t) },
	ledgerOwnerClusterStore:    func(t *storegen.Tracker) { globalClusterStore.SetGenerations(t) },
}

// configStoreGens is the armed tracker; nil until startup arms it.
var configStoreGens atomic.Pointer[storegen.Tracker]

// armConfigStoreGenerations starts generation tracking on every tracked
// store with a fresh tracker. Runs as the first step of the startup store
// phase, before any store loads and before the background feed writers that
// phase starts; a load is not a mutation, so nothing is recorded for it.
func armConfigStoreGenerations() {
	t := storegen.New()
	for _, inject := range configStoreGenerationInjectors {
		inject(t)
	}
	configStoreGens.Store(t)
}

// retainConfigStoreGenerations drops generations of files no ledger target
// names any more (a hot reload rebound the store), so a retired file never
// holds the commit not durable. Called with every ledger registration.
func retainConfigStoreGenerations(paths []string) {
	configStoreGens.Load().Retain(paths)
}

// configStoreGenerationsAhead reports whether any tracked store's memory is
// ahead of its last landed write. False until armed.
func configStoreGenerationsAhead() bool {
	return configStoreGens.Load().AnyAhead()
}

// configStoreFilesAhead returns the base names of the tracked files whose
// memory is ahead (sanitized, as every ledger name is).
func configStoreFilesAhead() []string {
	ahead := configStoreGens.Load().Ahead()
	if len(ahead) == 0 {
		return nil
	}
	out := make([]string, 0, len(ahead))
	for _, p := range ahead {
		out = append(out, sanitizeLog(filepath.Base(p)))
	}
	return out
}
