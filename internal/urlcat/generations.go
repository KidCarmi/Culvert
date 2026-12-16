package urlcat

// generations.go — write-generation tracking (internal/storegen): whether
// memory changed after the file's last landed write, so a configuration
// commit that captures an unsaved change is recorded not durable.
//
// Marks: invalidateFingerprintLocked (every content change, under mu,
// including AddHost's incremental fold). Captured while saveErrLocked
// snapshots (saveMu held, so saves land in generation order) and recorded
// saved once the write lands, or when the save is skipped for an unproven
// taxonomy (markSkippedLocked). A Load records that memory is the file it read;
// a mutateDurable rollback records it when memory equalled the file before
// the mutation (mutMu serializes every writer, so nothing else changed it in
// between). The legacy self-saving mutators discard their save error; a
// failed one leaves the file ahead until a later save lands.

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

// markSkippedLocked records a save skipped because the taxonomy is unproven
// (CLU-010 R2: empty, or only the seeded built-ins) as landed: the skip
// leaves the file as it stands, and memory already equals what a restart
// rebuilds from it. Only a change proves the taxonomy (R1) and only a
// rollback of an unlanded change restores "unproven", so an unproven
// taxonomy is the seed this process built from a missing file (plus the
// start-up UT1 names), unchanged, and every start rebuilds the same seed.
// An unreadable or unparseable file is fatal at start-up
// (loadURLCategories), so no unproven taxonomy runs over one. Without this,
// a bulk install that changed nothing (the seed over the seed) left its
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
