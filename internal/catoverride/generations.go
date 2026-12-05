package catoverride

// generations.go — write-generation tracking (internal/storegen): whether
// memory changed after the file's last landed write, so a configuration
// commit that captures an unsaved change is recorded not durable.
//
// Marks: every assignment of the live set (ReplaceAll, ReplaceAllDurable,
// under mu). Captured while saveLocked snapshots (saveMu held, so saves land
// in generation order) and recorded saved once the write lands. A Load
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
