package scanner

// generations.go — write-generation tracking (internal/storegen): whether
// the patterns or bypass hosts changed after the file's last landed write,
// so a configuration commit that captures an unsaved change is recorded not
// durable.
//
// Marks: Set, SetBypassHosts, Add, and Remove when it changes the list
// (under mu). Captured while Save snapshots (saveMu held, so saves land in
// generation order) and recorded saved once the write lands. Seed (the
// unproven start-up seed from the node's configuration, CLU-010) keeps a
// scanner that was not ahead not ahead: Save leaves an unproven list out of
// the file, and every start seeds the same list again. AdoptSeed marks the
// list changed before its save; a failed adoption save takes the authority
// back and, when nothing else was waiting, the mark with it. Callers keep a
// change whose save failed (no rollback), so it stays ahead until a later
// save lands. A Load records that memory is the file only when nothing was
// waiting for a save when its read began and nothing changed since;
// otherwise a racing save may hold other content, and the file stays ahead
// until a save lands.

import "github.com/KidCarmi/Culvert/internal/storegen"

// SetGenerations injects the write-generation tracker.
func (s *ContentScanner) SetGenerations(t *storegen.Tracker) {
	s.mu.Lock()
	s.gens = t
	s.mu.Unlock()
}

// loadBaseline is the tracker state of the path just before Load reads it.
type loadBaseline struct {
	clean bool   // nothing was waiting for a save when the read began
	gen   uint64 // the mutation generation when the read began
}

func (s *ContentScanner) loadBaseline() loadBaseline {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return loadBaseline{clean: !s.gens.IsAhead(s.path), gen: s.gens.Capture(s.path)}
}

// markLoadedLocked records the load just installed. Caller holds mu for
// writing.
func (s *ContentScanner) markLoadedLocked(base loadBaseline) {
	if !base.clean || s.gens.Capture(s.path) != base.gen {
		s.gens.Mutated(s.path)
		return
	}
	s.gens.Saved(s.path, s.gens.Capture(s.path))
}
