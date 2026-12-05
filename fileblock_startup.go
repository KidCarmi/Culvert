package main

// fileblock_startup.go — startup-time loader for the file-blocking slice
// (PR3 follow-up pilot, Phase 1).
//
// Responsibility:
//   - read an already-resolved fileBlockStartupConfig
//   - populate the package-global fileBlocker store (extensions + persistence path)
//   - populate the package-global globalProfileStore (named file-type profiles)
//   - return a non-fatal error for the one recoverable failure path; callers
//     decide whether to surface or suppress
//
// The two stores remain package-global for this pilot. Movement into a
// subpackage is a follow-up decision dependent on pilot outcomes.

import (
	"fmt"
	"path/filepath"

	"github.com/KidCarmi/Culvert/internal/fileblock"
)

// loadFileBlocking initialises fileBlocker (extension list + persistence
// path) and globalProfileStore (named file-type profiles) from cfg. Returns
// an error for the one recoverable failure path — globalProfileStore.Load —
// which the caller may log as a warning without aborting startup.
//
// Behaviour matches the pre-pilot init body byte-for-byte: extensions are
// seeded from config or defaults, then SetPath overrides with the persisted
// file if present; profiles are loaded from the resolved path.
func loadFileBlocking(cfg fileBlockStartupConfig) error {
	loadFileBlockerExtensions(cfg.Extensions)
	logger.Printf("FileBlock: %d extension(s) in profile", fileBlocker.Count())

	if err := globalProfileStore.Load(cfg.ProfilesPath); err != nil {
		// Non-fatal: original code falls back to in-memory defaults.
		noteStoreLoadFailed(cfg.ProfilesPath, err)
		return fmt.Errorf("profile store %q: %w", cfg.ProfilesPath, err)
	}
	logger.Printf("FileProfiles: %d profile(s) loaded from %s", len(globalProfileStore.List()), cfg.ProfilesPath)
	return nil
}

// loadFileBlockerExtensions populates fileBlocker from the explicit
// extension list or defaults, then wires the persistence path. SetPath
// loads the on-disk file if present, overriding the in-memory seed so
// UI-added extensions survive restarts.
//
// The built-in defaults are a SEED, not authority (CLU-010): a control
// plane publishes a set that holds only them as absent (data planes keep
// their own; a fresh one seeds the same defaults) and never persists it.
// Extensions from this node's configuration are a seed too (owner decision:
// YAML-seeded configuration does not automatically become fleet authority):
// unproven until an operator changes them or adopts them explicitly (POST
// /api/cluster/seeded-lists/adopt). Before the decision they installed as a
// change.
func loadFileBlockerExtensions(exts []string) {
	fileBlockSeedFromConfig.Store(len(exts) > 0)
	if len(exts) > 0 {
		fileBlocker.SeedDefaults(exts)
	} else {
		fileBlocker.SeedDefaults(fileblock.DefaultBlockedExts)
	}
	fileBlocker.SetPath(filepath.Join(dataDir, "fileblock.json"))
	// An unreadable or unparsable file leaves the seed in memory.
	noteStoreLoadFailed(fileBlocker.Path(), fileBlocker.LoadErr())
}
