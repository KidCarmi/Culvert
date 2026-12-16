package decryptprofile

// generations.go — write-generation tracking (internal/storegen): whether
// memory changed after the file's last landed write, so a configuration
// commit that captures an unsaved change is recorded not durable.
//
// Marks: reindexLocked (every content change, under mu). Captured while
// saveErrLocked snapshots (saveMu held, so saves land in generation order)
// and recorded saved once the write lands, or when the save is skipped for
// an unproven set (markSkippedLocked). A Load records that memory is the
// file it read; a MutateDurable rollback records it when memory equalled the
// file before the mutation (mutMu serializes every writer, so nothing else
// changed it in between).

import "github.com/KidCarmi/Culvert/internal/storegen"

// SetGenerations injects the write-generation tracker.
func (s *Store) SetGenerations(t *storegen.Tracker) {
	s.mu.Lock()
	s.gens = t
	s.mu.Unlock()
}

// markLoadedLocked records that memory equals the file just loaded. Caller
// holds mu for writing.
func (s *Store) markLoadedLocked() { s.gens.Saved(s.path, s.gens.Capture(s.path)) }

// markSkippedLocked records a save skipped because the set is unproven
// (CLU-010 R2: the empty set, or only the seeded recommended-h2) as landed:
// the skip leaves the file as it stands, and memory already equals what a
// restart rebuilds from it. Only a change proves the set (R1) and only a
// rollback of an unlanded change restores "unproven", so an unproven set is
// what this process started with, unchanged: no file existed (a restart
// rebuilds the same empty set and, on that first run, the same seed), or
// the file could not be loaded, which the durability ledger already holds
// as load-diverged until a write lands (the generation ledger never
// recorded that load either). Without this, a bulk install that changed
// nothing (an empty set over an empty one, the seed over the seed) left its
// generation bumped and the store ahead for the life of the process. Caller
// holds saveMu and mu (read), the locks the unproven decision was made
// under, so the captured generation is exactly the memory judged unproven.
func (s *Store) markSkippedLocked() { s.gens.Saved(s.path, s.gens.Capture(s.path)) }

// aheadNow reports whether memory is ahead of the file. Caller holds mutMu.
func (s *Store) aheadNow() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gens.IsAhead(s.path)
}

// markRevertedIf records, after a rollback, that memory equals the file
// again when it did before the mutation (clean). Caller holds mutMu.
func (s *Store) markRevertedIf(clean bool) {
	if !clean {
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.gens.Saved(s.path, s.gens.Capture(s.path))
}
