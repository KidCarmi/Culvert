package main

// policy_store_generations.go — write-generation tracking for the running
// policy store (internal/storegen): whether the rules changed after the
// file's last landed write, so a configuration commit that captures an
// unsaved change is recorded not durable.
//
// Marks: bumpVersion (every rule mutation, under mu), and Load adopting a
// path with no file (the current rules are on no disk yet). Captured while
// saveTo snapshots (saveMu held, so saves land in generation order) and
// recorded saved once the write lands, or when the save is skipped for an
// unproven empty rulebase (markSkippedLocked). A Load of an existing file records
// that memory is the file, unless it backfilled IDs (ahead until the
// migration save lands) or raced a save or mutation (markLoadedLocked). A
// failed save keeps the file ahead; the callers' rollbacks (ReplaceAll of
// the previous rules) are mutations too and stay ahead until a save lands,
// which errs toward "not durable".

import "github.com/KidCarmi/Culvert/internal/storegen"

// SetGenerations injects the write-generation tracker.
func (ps *PolicyStore) SetGenerations(t *storegen.Tracker) {
	ps.mu.Lock()
	ps.gens = t
	ps.mu.Unlock()
}

// policyLoadBaseline is the tracker state of a path just before Load reads
// it. A SIGHUP reload runs Load concurrently with admin and snapshot saves
// (no lock spans the read and the install), so a save can land, or a
// mutation happen, between the two.
type policyLoadBaseline struct {
	clean bool   // no change was waiting for a save when the read began
	gen   uint64 // the mutation generation when the read began
}

// loadBaseline samples path before Load reads it.
func (ps *PolicyStore) loadBaseline(path string) policyLoadBaseline {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return policyLoadBaseline{clean: !ps.gens.IsAhead(path), gen: ps.gens.Capture(path)}
}

// markSkippedLocked records a save of path skipped because the rulebase is
// an unproven empty one (CLU-010 R2) as landed: the skip leaves the file as
// it stands, and memory already equals what a restart rebuilds from it. Only
// a change proves the rulebase (R1, bumpVersionFrom) and only the rollback
// of an unlanded change restores "unproven" (restoreAfterFailedPersist;
// ErrReplacedNotSynced is never rolled back), so an unproven empty rulebase
// is the empty one this process adopted with a path that had no file
// (adoptMissingPath), unchanged: a restart rebuilds the same empty, unproven
// rulebase. An unreadable or unparseable file is fatal at start-up and a
// failed hot reload adopts neither its path nor its rules, so no unproven
// rulebase runs over a file that holds anything. Only the store's current
// path is marked: a save snapshotted for a path a reload has since replaced
// says nothing about the current one (saveTo). Without this, an empty
// install over an empty rulebase (a rollback or import of a version captured
// before any change), or the rollback of a failed first write, left the
// generation bumped and the store ahead for the life of the process. Caller
// holds saveMu and mu (read), the locks the unproven decision was made
// under, so the captured generation is exactly the memory judged unproven.
func (ps *PolicyStore) markSkippedLocked(path string) {
	if path != ps.path {
		return
	}
	ps.gens.Saved(path, ps.gens.Capture(path))
}

// markLoadedLocked records the load of ps.path. Memory is the file only when
// the load changed nothing (no ID backfill), nothing was waiting for a save
// when the read began (no in-flight save could still replace the file read)
// and nothing was mutated since (no save of a newer change could have landed
// before the install). Otherwise it is a change, ahead until a save lands:
// a lost race errs toward "not durable", never toward "durable". Caller
// holds mu for writing.
func (ps *PolicyStore) markLoadedLocked(base policyLoadBaseline, unchanged bool) {
	if !unchanged || !base.clean || ps.gens.Capture(ps.path) != base.gen {
		ps.gens.Mutated(ps.path)
		return
	}
	ps.gens.Saved(ps.path, ps.gens.Capture(ps.path))
}
