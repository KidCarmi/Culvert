package catoverride

// generations.go — write-generation tracking (internal/storegen): whether
// memory changed after the file's last landed write, so a configuration
// commit that captures an unsaved change is recorded not durable.
//
// Marks: every assignment of the live set (ReplaceAll, ReplaceAllDurable,
// under mu). Captured while saveLocked snapshots (saveMu held, so saves land
// in generation order) and recorded saved once the write lands. A save
// skipped because the set is an unproven empty one (CLU-010 R2) records the
// generation captured with that decision as landed: the skip leaves the file
// as it stands, and memory already equals what a restart rebuilds from it.
// Only a change proves the set (R1, changesAuthority) and only a rollback of
// an unlanded replacement restores "unproven", so an unproven set is the
// empty set this process started with, unchanged: no file existed (a
// restart rebuilds the same empty set), or the file could not be loaded,
// which the durability ledger already holds as load-diverged until a write
// lands (noteStoreLoadFailed; the generation ledger never recorded that load
// either). Without it, an empty install over an empty set left the store
// ahead for the life of the process. A Load
// records that memory is the file it read; a ReplaceAllDurable rollback
// records it when memory equalled the file before the replacement (mutMu
// serializes every writer, so nothing else changed it in between). A
// caller that rolls back with ReplaceAll after its own failed Save (the SaaS
// feed overrides API) marks a change: the file stays ahead until the next
// save lands, which errs toward "not durable".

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
