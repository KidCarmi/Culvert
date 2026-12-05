package main

// policy_store_generations.go — write-generation tracking for the running
// policy store (internal/storegen): whether the rules changed after the
// file's last landed write, so a configuration commit that captures an
// unsaved change is recorded not durable.
//
// Marks: bumpVersion (every rule mutation, under mu), and Load adopting a
// path with no file (the current rules are on no disk yet). Captured while
// saveTo snapshots (saveMu held, so saves land in generation order) and
// recorded saved once the write lands. A Load of an existing file records
// that memory is the file, unless it backfilled IDs: those stay ahead until
// the migration save lands. A failed save keeps the file ahead; the callers'
// rollbacks (ReplaceAll of the previous rules) are mutations too and stay
// ahead until a save lands, which errs toward "not durable".

import "github.com/KidCarmi/Culvert/internal/storegen"

// SetGenerations injects the write-generation tracker.
func (ps *PolicyStore) SetGenerations(t *storegen.Tracker) {
	ps.mu.Lock()
	ps.gens = t
	ps.mu.Unlock()
}

// markLoadedLocked records the load of ps.path: memory is the file when
// same, a change otherwise. Caller holds mu for writing.
func (ps *PolicyStore) markLoadedLocked(same bool) {
	if !same {
		ps.gens.Mutated(ps.path)
		return
	}
	ps.gens.Saved(ps.path, ps.gens.Capture(ps.path))
}
