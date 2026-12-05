package sslbypass

// generations.go — write-generation tracking (internal/storegen): whether
// the patterns changed after the file's last landed write, so a
// configuration commit that captures an unsaved change is recorded not
// durable.
//
// Marks: Set, and Add or Remove when they change the list (under mu).
// Captured while SaveErr snapshots (saveMu held, so saves land in generation
// order) and recorded saved once the write lands. A save skipped because the
// list is an unproven empty one (CLU-010 R2) records the generation captured
// with that decision as landed: the skip leaves the file as it stands, and
// memory already equals what a restart rebuilds from it. Only a change
// proves the list (R1) and nothing restores "unproven", so an unproven list
// is what this process started with, unchanged: the empty list over a
// missing file, or the configuration seed (Seed) over a missing or parsed
// empty file, which every start seeds again from the same configuration (an
// unreadable or unparseable file is fatal at start-up, loadInspectionRules).
// Seed therefore keeps a matcher that was not ahead not ahead. AdoptSeed
// marks the list changed before its save, and a failed adoption save takes
// the authority back and, when nothing else was waiting, the mark with it:
// the list is again the unproven seed a restart rebuilds. Without the skip
// rule, an empty Set over an empty list left the
// matcher ahead for the life of the process. Callers keep a change whose
// save failed (no rollback), so it stays ahead until a later save lands. A
// Load records that memory is the file only when nothing was waiting for a
// save when its read began and nothing changed since; otherwise a racing save
// may hold other content, and the file stays ahead until a save lands.

import "github.com/KidCarmi/Culvert/internal/storegen"

// SetGenerations injects the write-generation tracker.
func (m *Matcher) SetGenerations(t *storegen.Tracker) {
	m.mu.Lock()
	m.gens = t
	m.mu.Unlock()
}

// loadBaseline is the tracker state of the path just before Load reads it.
type loadBaseline struct {
	clean bool   // nothing was waiting for a save when the read began
	gen   uint64 // the mutation generation when the read began
}

func (m *Matcher) loadBaseline() loadBaseline {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return loadBaseline{clean: !m.gens.IsAhead(m.path), gen: m.gens.Capture(m.path)}
}

// markLoadedLocked records the load just installed. Caller holds mu for
// writing.
func (m *Matcher) markLoadedLocked(base loadBaseline) {
	if !base.clean || m.gens.Capture(m.path) != base.gen {
		m.gens.Mutated(m.path)
		return
	}
	m.gens.Saved(m.path, m.gens.Capture(m.path))
}
