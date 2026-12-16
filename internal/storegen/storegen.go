package storegen

import (
	"path/filepath"
	"sort"
	"sync"
)

// Tracker holds a mutation generation and a saved generation per path.
type Tracker struct {
	mu    sync.Mutex
	paths map[string]*gens
}

type gens struct {
	mutated uint64
	saved   uint64
}

// New returns an empty tracker.
func New() *Tracker { return &Tracker{paths: map[string]*gens{}} }

func key(path string) string { return filepath.Clean(path) }

// entryLocked returns path's entry, creating it. Caller holds t.mu.
func (t *Tracker) entryLocked(path string) *gens {
	g, ok := t.paths[path]
	if !ok {
		g = &gens{}
		t.paths[path] = g
	}
	return g
}

// Mutated records a change to the memory path's store persists. A no-op on a
// nil tracker or an empty path (persistence disabled).
func (t *Tracker) Mutated(path string) {
	if t == nil || path == "" {
		return
	}
	t.mu.Lock()
	t.entryLocked(key(path)).mutated++
	t.mu.Unlock()
}

// Capture returns the generation a write that serializes memory now will
// hold. Zero on a nil tracker or an empty path.
func (t *Tracker) Capture(path string) uint64 {
	if t == nil || path == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.entryLocked(key(path)).mutated
}

// Saved records that a write holding generation gen landed. It keeps the
// highest generation recorded. That describes the file only when the store
// serializes its saves (see the package documentation): an older snapshot
// renamed over a newer one would undo the newer save on disk.
func (t *Tracker) Saved(path string, gen uint64) {
	if t == nil || path == "" {
		return
	}
	t.mu.Lock()
	if g := t.entryLocked(key(path)); gen > g.saved {
		g.saved = gen
	}
	t.mu.Unlock()
}

// Retain forgets every path not in keep: a store rebound to another file
// (a hot reload) leaves its old file's generations behind, and they no longer
// describe anything memory holds. A no-op on a nil tracker.
func (t *Tracker) Retain(keep []string) {
	if t == nil {
		return
	}
	set := make(map[string]struct{}, len(keep))
	for _, p := range keep {
		if p != "" {
			set[key(p)] = struct{}{}
		}
	}
	t.mu.Lock()
	for p := range t.paths {
		if _, ok := set[p]; !ok {
			delete(t.paths, p)
		}
	}
	t.mu.Unlock()
}

// Ahead returns, sorted, the paths whose memory changed after the last write
// that landed. Empty on a nil tracker.
func (t *Tracker) Ahead() []string {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	var out []string
	for p, g := range t.paths {
		if g.mutated > g.saved {
			out = append(out, p)
		}
	}
	t.mu.Unlock()
	sort.Strings(out)
	return out
}

// IsAhead reports whether path's memory changed after its last landed write.
// A store that rolls a refused mutation back samples it first: memory that
// was not ahead before the mutation equals the file again after the rollback,
// and the store records that with Saved(path, Capture(path)). False on a nil
// tracker or an empty path.
func (t *Tracker) IsAhead(path string) bool {
	if t == nil || path == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	g, ok := t.paths[key(path)]
	return ok && g.mutated > g.saved
}

// AnyAhead reports whether any path's memory is ahead of its last landed
// write, without allocating.
func (t *Tracker) AnyAhead() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, g := range t.paths {
		if g.mutated > g.saved {
			return true
		}
	}
	return false
}
