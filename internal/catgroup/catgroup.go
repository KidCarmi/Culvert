// Package catgroup is the named category-group engine: bundles of URL
// categories (e.g. "AI", "Marketing", "Messaging") under a single name
// (e.g. "Prod Allowed") that policy rules reference instead of individual
// categories, enabling Zero Trust postures like: Auth Users → Prod Allowed
// → Allow, Deny Any Any. Extracted from package main's categorygroup.go per
// a recorded ADR-0002-style design (post-program extraction).
//
// Performance: each group maintains a pre-computed catSet (map[string]bool)
// for O(1) membership checks on the proxy hot path. The set is rebuilt on
// every mutation (admin edit, UT1 sync, cluster sync) — never during
// request evaluation. All category names are normalized to lowercase.
//
// Concurrency: RWMutex protects the authoritative store, and every writer
// republishes an immutable readView that the per-request matchers read with no
// lock at all (see readView). Write path (ReplaceAll) builds the new map
// outside the lock, then swaps the pointer under a brief Lock.
//
// package main keeps: the `globalCategoryGroups` singleton, the API
// handlers, cluster sync, rollback, and — deliberately — the HOST-level
// match (`categoryGroupMatchesHost`): resolving a host to its category is
// the two-tier catStore+communityDB fusion that lives in main (same verdict
// as the urlcat extraction), so this engine exposes the pure
// MatchesCategory instead.
package catgroup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/KidCarmi/Culvert/internal/storegen"
)

// writeFile is the persistence primitive, swappable ONLY for fault injection in
// package-internal tests (the ErrReplacedNotSynced branch cannot be induced
// through the real filesystem deterministically). Production behavior is always
// fileutil.AtomicWrite.
var writeFile = fileutil.AtomicWrite

// ErrPersist marks a durable-persistence failure surfaced by MutateDurable
// AFTER the in-memory mutation was rolled back: nothing durable changed and the
// in-memory store was restored to the pre-mutation truth. Handlers map it to a
// 5xx — never a success.
var ErrPersist = errors.New("category groups: durable persistence failed")

// ErrNameTaken marks a name-collision refusal (create against an existing name,
// or rename onto a name a DIFFERENT group owns). Handlers map it to a 409 —
// the server-authoritative refusal, checked under the store lock so a
// concurrent create/rename cannot slip past a handler-level pre-check.
var ErrNameTaken = errors.New("name already in use")

// VersionConflictError is the optimistic-concurrency failure returned by
// MutateDurable when the caller's asserted store generation no longer matches:
// another admin mutated the store since the caller loaded it. The mutation
// never ran. Mirrors package main's policyVersionConflictError contract.
type VersionConflictError struct {
	Current  int64 // the store generation at the locked moment of the check
	Asserted int64 // the caller's ?ifVersion= assertion
}

func (e *VersionConflictError) Error() string {
	return fmt.Sprintf("the category groups changed since you loaded them (your version %d, current %d) — reload and reapply your change", e.Asserted, e.Current)
}

// storeEnvelope is the durable persistence unit (2D-A fence correction):
// object CONTENT and the concurrency EPOCH land in ONE atomic write, so an
// acknowledged mutation can never leave new content with an old durable
// generation (the divergence a separate best-effort sidecar permitted — most
// directly through ErrReplacedNotSynced, where the objects file had landed
// and the sidecar write was never reached). Because the envelope is one
// AtomicWrite, the landed-content doctrine now covers the epoch too: if the
// replacement landed, the new version landed with it, and a restart can never
// revalidate a token issued for an earlier content epoch.
//
// Backward compatibility: a legacy bare-array file (optionally with the
// retired path+".meta" version sidecar) still loads; the first durable save
// migrates to the envelope and removes the superseded sidecar. A binary
// predating the envelope cannot read it (it degrades to an unmarshal error
// and an empty store — recorded downgrade residual; rules reference objects
// by stable ID, so matching degrades fail-closed, never to a wrong object).
type storeEnvelope struct {
	SchemaVersion int     `json:"schema_version"`
	Version       int64   `json:"version"`
	Groups        []Group `json:"groups"`
}

// storeMeta is the RETIRED legacy sidecar shape (path+".meta") — read only
// when loading a legacy bare-array file, never written.
type storeMeta struct {
	Version int64 `json:"version"`
}

// isLegacyArrayFile reports whether the persisted bytes are the legacy
// bare-array format (pre-envelope).
func isLegacyArrayFile(data []byte) bool {
	for _, b := range data {
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		case '[':
			return true
		default:
			return false
		}
	}
	return false
}

// Group is a named bundle of URL category names.
type Group struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Categories []string `json:"categories"`
	CreatedAt  string   `json:"created_at,omitempty"`
	UpdatedAt  string   `json:"updated_at,omitempty"`

	// catSet is a pre-computed lowercase set for O(1) membership checks.
	// Not serialized — rebuilt on Load/Add/Update/ReplaceAll.
	catSet map[string]bool
}

// Store manages persistent category groups with O(1) lookups.
type Store struct {
	mu     sync.RWMutex
	groups map[string]*Group // keyed by lowercase name
	order  []string          // insertion order for stable list output
	path   string

	// emptyAuth: the current groups, EMPTY included, came from a parsed file
	// or a CHANGE in this process (EmptyAuthoritative). Set by Load; by
	// MutateDurable — the ONE place an admin mutation proves the set, after
	// its steps succeeded and changed the groups (timestamps aside), before
	// it persists, while it holds the commit lock ListForPublish takes (the
	// memory mutators never assert it themselves, so none can forget it);
	// by ReplaceAll only when the install changes the groups; and by
	// ReplaceAllFromPeer always (a peer's list is the leader's authority).
	// MutateDurable's rollback puts the previous value back. Only a change
	// proves the set (CLU-010 R1): a step or install that changed nothing
	// keeps whatever it had.
	emptyAuth atomic.Bool

	// byID maps each group's stable ID to its CURRENT lowercase name key in
	// groups, so an ID-addressed lookup is one map probe instead of a walk of
	// every group.
	//
	// It exists because of MatchesCategoryByID, which is on the PROXY REQUEST
	// PATH: categoryGroupMatchesHostScratch (categorygroup.go) calls it once
	// per category-group access rule per proxied request, and it resolved the
	// id by ranging the whole groups map comparing g.ID — with mu held for
	// reading across the entire walk. groups is keyed by NAME, so the
	// AUTHORITATIVE, rename-safe link was the O(#groups) path while the
	// denormalized-name fallback it exists to supersede was already an O(1)
	// probe through GetByName. Every rule saved through the admin API that
	// references an existing group gets its ID stamped (stampObjectRefIDs,
	// ui_policy.go), so in production essentially every category-group rule
	// took the slow path.
	//
	// Measured on the shipped store (4-core Xeon @2.10GHz, go1.26.8, medians
	// of n=3), one resolve: 4 groups 111ns, 16 176ns, 64 336ns, 256 1321ns,
	// 1000 4650ns — linear at ~4.6ns/group — against a flat ~77ns for the
	// name path at every size. maxSnapCategoryGroups caps the store at 1000,
	// so a 20-rule category posture charged ~93us of CPU per request inside
	// the request goroutine, under one process-wide read lock.
	//
	// It is DERIVED, never authoritative: groups is the truth and this is
	// rebuilt from it wholesale at the one content-mutation chokepoint
	// (bumpRevLocked), so it cannot drift out of lockstep. Rebuilding is
	// O(#groups) on an admin-rate path.
	byID map[string]string

	// version is the DURABLE per-store mutation generation (2D-A object
	// concurrency): bumped on every successful admin mutation and on bulk
	// installs (ReplaceAll), persisted ATOMICALLY WITH THE CONTENT in the
	// storeEnvelope so it stays monotonic across restarts and can never
	// diverge from the objects it fences, surfaced on the list read, and
	// asserted by MutateDurable's optional ifVersion fence. Distinct from rev
	// below (a process-local memo signal): version is a client-visible fence
	// value.
	version int64

	// mutMu serializes EVERY runtime writer of the fenced domain — admin
	// mutations (MutateDurable: fence check + mutation + persist + rollback as
	// one critical section) AND bulk installs (ReplaceAll from cluster sync /
	// import / rollback). No writer can alter contents or version between a
	// client's version comparison and its protected mutation, so a stale
	// assertion can never false-pass around a bulk install (2D-A fence
	// correction, Blocker B). Readers and the proxy hot path never touch it.
	// Startup-only writers (Load, before listeners) are exempt by ordering.
	mutMu sync.Mutex

	// saveMu is the durable-PUBLICATION serializer (2D-A publication-ordering
	// correction; PolicyStore.saveMu's sibling): it covers SNAPSHOT → marshal
	// → AtomicWrite as one unit, so publications land in acquisition order and
	// each one writes the store state CURRENT at its own snapshot. Without it,
	// an older Save could snapshot S1, pause, lose the race to a MutateDurable
	// that persisted S2 and returned a confirmed 2xx, then resume and rename
	// its stale S1 envelope over S2 — an acknowledged mutation silently
	// destroyed on disk. Acquiring the lock only around the write (after the
	// snapshot) would NOT restore the invariant: the stale snapshot would
	// still be published late. LOCK ORDER: mutMu → saveMu → mu. EVERY runtime
	// persistence entry goes through mutMu first (public SaveErr acquires it;
	// MutateDurable holds it across the whole transaction and calls the
	// internal saveErrLocked, which must never reacquire mutMu — the
	// commit-boundary correction, so a standalone save can never publish an
	// in-flight mutation's memory). Nothing takes mu and then saveMu or
	// mutMu, and nothing takes saveMu and then mutMu, so the order is
	// acyclic.
	saveMu sync.Mutex

	// rev counts successful mutations (Load/Add/Update/Delete/Rename/
	// ReplaceAll). It is a PROCESS-LOCAL change signal for memoization only
	// ("contents may have changed since revision N") — never an identity:
	// callers that need a durable, restart-stable identity must hash the
	// group CONTENTS (the QB-2 lesson from urlcat's retired revision
	// counter). Atomic so readers never touch mu.
	//
	// This field stays the authoritative counter that writers increment under
	// mu; Revision() serves its value out of the published view instead, so a
	// reader can never pair new contents with an old signal (see readView).
	rev atomic.Uint64

	// gens tracks whether memory changed after the file's last landed write
	// (internal/storegen; generations.go). Injected by the application; nil
	// tracks nothing. Read and written under mu.
	gens *storegen.Tracker

	// view is the lock-free read side of the per-request group match
	// (MatchesCategoryByID / MatchesCategory / GetByName / GetByID) and of
	// Revision(). See readView.
	view atomic.Pointer[readView]
}

// readView is the immutable read-side projection of the store, published under
// s.mu and consumed WITHOUT any lock by the per-request matchers.
//
// Why it exists. package main's matchDestNorm calls
// categoryGroupMatchesHostScratch ONCE PER RULE that carries a destination
// category group, inside the policy scan every proxied request walks. Each such
// call used to cost one s.mu.RLock/RUnlock pair — two atomic read-modify-writes
// on ONE shared word, so every request wrote the same cache line once per
// category-group rule purely to read tables that in steady state never change.
// That is not a constant cost but a THROUGHPUT CEILING, the same shape already
// found and fixed in internal/threatfeed, internal/urlcat, internal/connlimit,
// the IP filter and topHosts. Measured on a 4-core Xeon @2.80GHz, 64 groups,
// BenchmarkMatchesCategory_UnknownNameParallel: 30.6 ns/op at GOMAXPROCS=1
// against 103.7 ns/op at 4 — 1.2x throughput for 4x the cores, i.e.
// essentially flat. (The byID index above already made the ID leg O(1); this
// view removes the lock from every leg.)
//
// The view answers each lookup with one atomic pointer load and one map probe.
//
// The contract that makes the lock-free read safe is simple and load-bearing:
//
//	A Group or map reachable from a PUBLISHED readView is never mutated in place.
//
// Every writer that changes a group installs a REPLACEMENT *Group (Update,
// UpdateByID and Rename copy-on-write rather than editing the live value, which
// is also what retires the unsynchronized read of g.catSet that GetByName's
// returned pointer used to expose) or a replacement map, and publishes through
// bumpRevLocked before releasing s.mu. Readers therefore observe one
// self-consistent generation.
//
// rev travels INSIDE the view so contents and the memo change-signal are ONE
// publication. Published separately they could be observed out of step, and the
// damaging order is real: a reader that loaded the bumped counter and then the
// pre-publication contents would memoize STALE contents under the NEW
// revision — permanently stale, because the counter will not move again. In the
// view there is no interleaving to get wrong.
//
// The view ALIASES each group pointer rather than cloning the groups, so
// publishing is O(groups) pointer writes on an admin-sized set and nothing more.
type readView struct {
	byName map[string]*Group // lowercase name → group
	byID   map[string]*Group // stable ID → group ("" IDs are not indexed)
	rev    uint64            // s.rev as of this publication
}

// publishLocked republishes the read view from the authoritative fields.
// Callers MUST hold s.mu for WRITING, and must have already applied their rev
// bump and byID rebuild — bumpRevLocked, the one content-mutation chokepoint,
// ends with this call. TestReadView_EveryMutatorRepublishes pins that
// behaviourally while TestReadView_EveryWriterPublishes pins it structurally.
//
// byID is projected through groupByIDLocked, so the view resolves an ID exactly
// as the locked writers do (including the deterministic duplicate-ID choice and
// the fail-closed recheck).
func (s *Store) publishLocked() {
	byName := make(map[string]*Group, len(s.groups))
	for key, g := range s.groups {
		byName[key] = g
	}
	byID := make(map[string]*Group, len(s.byID))
	for id := range s.byID {
		if g := s.groupByIDLocked(id); g != nil {
			byID[id] = g
		}
	}
	s.view.Store(&readView{byName: byName, byID: byID, rev: s.rev.Load()})
}

// readState returns the current read view. The nil branch materialises it on
// first use so a Store assembled as a struct literal — the shape this package's
// whitebox tests build — still resolves; New() and every mutator publish
// eagerly, so production never reaches it after startup.
//
// That branch takes s.mu, so readState (and therefore the matchers, GetByName,
// GetByID and Revision) must not be called by in-package code that already
// holds the lock. Nothing does today: every in-package caller is a reader that
// never takes the lock itself.
func (s *Store) readState() *readView {
	if v := s.view.Load(); v != nil {
		return v
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.view.Load(); v == nil {
		s.publishLocked()
	}
	return s.view.Load()
}

// Version returns the durable per-store mutation generation (the ifVersion
// fence value clients echo back on mutations).
func (s *Store) Version() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.version
}

// Revision returns the process-local mutation counter. Monotonic within a
// process; resets on restart — a memo key, not an identity.
//
// Served from the published view, so the counter a caller reads and the
// contents it can observe are the SAME generation (see readView).
func (s *Store) Revision() uint64 { return s.readState().rev }

// New builds an empty store.
func New() *Store {
	s := &Store{groups: make(map[string]*Group), byID: make(map[string]string)}
	s.publishLocked() // no other reference exists yet; no lock needed
	return s
}

// bumpRevLocked records a CONTENT mutation of the group set. Caller holds mu
// for writing.
//
// It is the ONE chokepoint for the derived state that must describe the same
// store state: the memo/change revision, the byID index, and the lock-free
// readView that carries both to the per-request matchers. All three are
// published in the same write-locked section that installs the contents, so a
// reader that can observe new groups already sees the advanced revision and an
// index that resolves them — the invariant ReplaceAll's own comment records for
// rev ("value and change signal are never out of step"), extended to the index
// and the view.
//
// Every writer previously spelled this as a bare s.rev.Add(1); routing all of
// them through here is what makes drift impossible rather than a discipline
// someone has to remember. catgroup_byid_index_test.go pins that no bare
// s.rev.Add(1) survives outside this function.
func (s *Store) bumpRevLocked() {
	s.rev.Add(1)
	s.gens.Mutated(s.path) // every content change (Load undoes it: markLoadedLocked)
	s.reindexByIDLocked()
	s.publishLocked()
}

// reindexByIDLocked rebuilds byID from groups. Caller holds mu for writing.
//
// Wholesale rather than incremental: the incremental form has to be right in
// five places (add, delete, rename-in-place, rename-to-new-key, bulk install)
// and is the shape that drifts, while this is O(#groups) map inserts on an
// admin-rate path against a store capped at 1000 entries.
func (s *Store) reindexByIDLocked() {
	idx := make(map[string]string, len(s.groups))
	for key, g := range s.groups {
		if g.ID == "" {
			continue // pre-ID legacy group: addressable by name only
		}
		// Deterministic on a duplicate ID rather than map-order dependent. No
		// supported path produces one (IDs are server-minted per group), so
		// this only keeps a corrupted file's behaviour reproducible.
		if cur, dup := idx[g.ID]; !dup || key < cur {
			idx[g.ID] = key
		}
	}
	s.byID = idx
}

// groupByIDLocked resolves a stable ID to its live group, or nil. Caller holds
// mu (read or write).
//
// The g.ID != id recheck is defence in depth: byID is derived state, and a
// wrong answer here would mean a rule matching a DIFFERENT group's categories
// — so a stale or corrupted index must degrade to "not resolved" (the
// fail-closed answer the match path already handles) rather than to a
// confident wrong group.
func (s *Store) groupByIDLocked(id string) *Group {
	key, ok := s.byID[id]
	if !ok {
		return nil
	}
	if g := s.groups[key]; g != nil && g.ID == id {
		return g
	}
	return nil
}

// normCats normalizes a category list to lowercase, trimmed, deduplicated.
func normCats(cats []string) []string {
	seen := make(map[string]bool, len(cats))
	out := make([]string, 0, len(cats))
	for _, c := range cats {
		c = strings.ToLower(strings.TrimSpace(c))
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// buildCatSet creates the O(1) lookup map from a category list.
// An empty category name is never admitted. normCats already drops empties on
// every caller's path, but restoreSnapshot rebuilds from a List() value copy
// rather than re-normalizing, so making it structural here is what lets
// categoryGroupMatchesHostScratch skip the whole resolve for an UNCATEGORIZED
// host (catgroup.go's catSet[""] is false by construction, not by inheritance).
func buildCatSet(cats []string) map[string]bool {
	m := make(map[string]bool, len(cats))
	for _, c := range cats {
		if c = CategoryKey(c); c != "" {
			m[c] = true
		}
	}
	return m
}

// Load reads groups from a JSON file and pre-computes catSets.
func (s *Store) Load(path string) error {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()

	data, err := os.ReadFile(path) // #nosec G304 -- operator-configured path
	if err != nil {
		if os.IsNotExist(err) || path == "" {
			return nil // first run — no file (or no persistence configured)
		}
		// A file that EXISTS but cannot be read (permissions, I/O) is not a
		// first run: reporting it as one left the store empty, and every
		// group-scoped rule matching nothing, with no error at all.
		obs.Printf("CategoryGroups: cannot read %s", path)
		return fmt.Errorf("category groups: read: %w", err)
	}
	// Format sniff (2D-A fence correction): the envelope couples content +
	// epoch; a legacy bare array is still accepted, with its version taken
	// from the retired sidecar (absent ⇒ 0 — safe for LEGACY files only,
	// because every mutation acknowledged under the envelope model persists
	// its epoch atomically with the content, so a changed-content/lost-epoch
	// state is no longer producible by this store).
	groups, loadedVersion, err := decodeGroupsFile(path, data)
	if err != nil {
		return err
	}

	built := make(map[string]*Group, len(groups))
	order := make([]string, 0, len(groups))
	migrated := 0
	for i := range groups {
		g := &groups[i]
		g.Categories = normCats(g.Categories)
		g.catSet = buildCatSet(g.Categories)
		// Backfill a stable ID for legacy groups persisted before IDs existed,
		// so ID addressing (GetByID / ?id= update+delete) is reliable and
		// survives renames — mirrors PolicyRule's one-time ID migration.
		if g.ID == "" {
			g.ID = uuid.NewString()[:12]
			migrated++
		}
		key := strings.ToLower(g.Name)
		built[key] = g
		order = append(order, key)
	}

	s.mu.Lock()
	s.groups = built
	s.order = order
	s.version = loadedVersion
	// Bump BEFORE unlock (round 19 follow-up): the mutex release publishes
	// the new contents, so any reader that can observe them already sees the
	// advanced revision — value and change signal are never out of step.
	s.bumpRevLocked()
	s.emptyAuth.Store(true) // a parsed existing file proves the set, empty included
	if migrated == 0 {
		s.markLoadedLocked() // memory is the file; backfilled IDs stay ahead until the Save below lands
	}
	s.mu.Unlock()

	obs.Printf("CategoryGroups: loaded %d group(s) from %s", len(groups), path)
	// Persist newly-assigned IDs so they survive restart (idempotent: a second
	// load finds all IDs present and writes nothing).
	if migrated > 0 {
		s.Save()
		obs.Printf("CategoryGroups: assigned stable IDs to %d legacy group(s)", migrated)
	}
	return nil
}

// Save persists the current groups to disk (atomic write). Best-effort legacy
// wrapper for old non-critical callers; the hardened v2 mutation path
// (MutateDurable) uses the error-returning SaveErr and rolls back on failure.
func (s *Store) Save() { _ = s.SaveErr() }

// SaveErr is the error-returning persistence core (2D-A durable-or-nothing):
// callers that must know whether the durable write landed use it directly.
// Content and the fence epoch are ONE envelope in ONE atomic write, so they
// can never diverge durably — including under ErrReplacedNotSynced, where the
// landed replacement carries the new epoch with the new content. The retired
// legacy sidecar is removed once the envelope has landed (it would otherwise
// carry a stale epoch a future downgrade-then-upgrade could resurrect).
//
// SaveErr is the PUBLIC entry: it acquires mutMu FIRST (2D-A commit-boundary
// correction), so a standalone save orders against the whole mutation domain
// and can never observe — let alone publish — the memory state of an
// in-flight MutateDurable transaction: fn's uncommitted content paired with
// the not-yet-advanced epoch. Without this, a caller-side Save (the
// production ReplaceAll+Save bulk shape) racing an admin mutation could
// persist uncommitted-new-content + old-epoch; if that mutation then failed
// its own publication and rolled back, the failed, unacknowledged mutation
// stayed on disk. MutateDurable already holds mutMu and calls saveErrLocked
// directly — mutMu is not reentrant, so an internal SaveErr call from inside
// the mutation path would deadlock and must never be added.
func (s *Store) SaveErr() error {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	return s.saveErrLocked()
}

// saveErrLocked is the INTERNAL publication helper. LOCK OWNERSHIP CONTRACT:
// the caller MUST hold mutMu (public SaveErr acquires it; MutateDurable holds
// it across the whole transaction) — it is never called bare, and it must
// NOT reacquire mutMu.
//
// The WHOLE helper runs under saveMu — snapshot included, not just the
// write. Publications therefore form one monotonic order: a publication that
// acquires saveMu after another completed snapshots the CURRENT (equal or
// newer) state, so durable state never goes backwards, and once MutateDurable
// has returned success for epoch N no older in-flight Save can replace the
// envelope with epoch < N. Every runtime persistence path routes through here
// (Save is a thin wrapper over SaveErr), so no caller sits outside the
// ordering domain. Lock order within: saveMu → mu(RLock).
func (s *Store) saveErrLocked() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	s.mu.RLock()
	path := s.path
	// An unproven empty group set is never written (CLU-010 R2): the file
	// would parse as an existing empty set and the next restart would publish
	// category_groups: [] to every data plane. The file stays as it was.
	if path == "" || (len(s.groups) == 0 && !s.emptyAuth.Load()) {
		s.markSkippedLocked() // memory is what a restart rebuilds from the file as it stands
		s.mu.RUnlock()
		return nil
	}
	groups := make([]Group, 0, len(s.order))
	for _, key := range s.order {
		if g, ok := s.groups[key]; ok {
			groups = append(groups, Group{
				ID: g.ID, Name: g.Name, Categories: g.Categories,
				CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt,
			})
		}
	}
	env := storeEnvelope{SchemaVersion: 1, Version: s.version, Groups: groups}
	gens, gen := s.gens, s.gens.Capture(path)
	s.mu.RUnlock()

	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal category groups: %w", err)
	}
	// Bucket-4 durability hardening: fileutil.AtomicWrite gives unique
	// tmp + chmod + fsync(file) + rename + best-effort fsync(parent
	// dir) — replaces the previous os.WriteFile+os.Rename which was
	// atomic-via-rename but NOT fsynced (P6.1 UC-1).
	werr := writeFile(path, data, 0o600)
	if werr == nil || errors.Is(werr, fileutil.ErrReplacedNotSynced) {
		_ = os.Remove(path + ".meta") // superseded legacy sidecar (best-effort)
		gens.Saved(path, gen)         // the content landed (an unsynced directory is the ledger's)
	}
	if werr != nil {
		return fmt.Errorf("write category groups: %w", werr)
	}
	return nil
}

// MutateDurable runs ONE admin mutation with the OPTIONAL expected-version
// fence AND the durable persist evaluated in the same serialized critical
// section (the 2B.0a/2B.0b contract transposed to the object store):
//
//   - ifVersion == nil: no fence — the mutation proceeds (still serialized,
//     still durable-or-nothing). Legacy name-addressed callers land here.
//   - ifVersion != nil: compared against the store generation BEFORE fn runs;
//     a mismatch returns *VersionConflictError and the mutation never runs.
//   - fn applies the in-memory mutation through the normal store methods; its
//     error is returned verbatim (validation/not-found → the handler's 4xx).
//   - On fn success the generation bumps and SaveErr persists content + epoch
//     as ONE atomic envelope. A pre-replacement persist failure restores the
//     pre-mutation in-memory state (objects AND generation) and returns the
//     failure wrapped in ErrPersist — confirmed 2xx therefore means
//     restart-durable, epoch included.
//   - ErrReplacedNotSynced follows the repository's landed-content doctrine
//     (the renamed file already carries the new objects; rolling memory back
//     would contradict the visible file and a restart would activate the
//     "failed" state anyway): proceed as success with a warning. Because the
//     envelope is one write, the landed content CARRIES the new epoch — a
//     restart can never re-expose the pre-mutation token.
//
// Bulk install writers (ReplaceAll) hold the SAME mutMu, so nothing can alter
// the fenced domain between the version comparison and the mutation.
func (s *Store) MutateDurable(ifVersion *int64, fn func() error) error {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()

	s.mu.RLock()
	cur := s.version
	s.mu.RUnlock()
	if ifVersion != nil && *ifVersion != cur {
		return &VersionConflictError{Current: cur, Asserted: *ifVersion}
	}
	prev, prevAuth := s.listWithAuth() // value snapshot (and its authority) for the rollback path
	clean := !s.aheadNow()             // memory equals the file before the mutation (mutMu held)
	if err := fn(); err != nil {
		// fn is ATOMIC-or-nothing too: a composed mutation (content update +
		// rename) that fails partway (e.g. rename collision after the content
		// applied) must not half-land — restore the pre-mutation state.
		s.restoreSnapshot(prev, cur, prevAuth)
		s.markRevertedIf(clean)
		return err
	}
	s.mu.Lock()
	// Bump the LIVE value, never "captured + 1": with all writers serialized
	// they are equal, but the live increment stays monotonic even if a future
	// writer class were ever to slip outside the serialization domain (§7).
	s.version++
	// The ONE place an admin mutation proves the set (CLU-010; see the
	// field): only when the steps changed the groups, timestamps aside.
	if !s.emptyAuth.Load() && !sameGroupValues(prev, s.listLocked()) {
		s.emptyAuth.Store(true)
	}
	s.mu.Unlock()
	// mutMu is already held for the whole transaction — call the internal
	// publication helper directly (public SaveErr would self-deadlock).
	if err := s.saveErrLocked(); err != nil {
		if errors.Is(err, fileutil.ErrReplacedNotSynced) {
			obs.Warnf("CategoryGroups: mutation persisted but parent-dir sync failed: %v", err)
			return nil
		}
		s.restoreSnapshot(prev, cur, prevAuth)
		s.markRevertedIf(clean)
		return fmt.Errorf("%w: %w", ErrPersist, err)
	}
	return nil
}

// restoreSnapshot reinstalls a pre-mutation value snapshot and generation (the
// MutateDurable rollback path). Rebuilds indexes like ReplaceAll but does NOT
// bump version (the failed mutation never happened), and puts back whether
// the empty state was authoritative (EmptyAuthoritative).
func (s *Store) restoreSnapshot(groups []Group, version int64, emptyAuth bool) {
	built := make(map[string]*Group, len(groups))
	order := make([]string, 0, len(groups))
	for i := range groups {
		g := groups[i] // copy, as ReplaceAll — the store owns what it publishes
		g.catSet = buildCatSet(g.Categories)
		key := strings.ToLower(g.Name)
		built[key] = &g
		order = append(order, key)
	}
	s.mu.Lock()
	s.groups = built
	s.order = order
	s.version = version
	s.bumpRevLocked() // contents may have changed twice (mutate + restore) — memo readers must refresh
	s.emptyAuth.Store(emptyAuth)
	s.mu.Unlock()
}

// EmptyAuthoritative reports whether an EMPTY group set is a real state
// rather than a failed or missing restore: true once Load parsed an existing file, or once any
// mutation has changed the contents in this process. A cluster control plane
// publishes an empty list as an explicit clear only when this is true
// (CLU-010); otherwise it is sent as absent and data planes keep their copy.
func (s *Store) EmptyAuthoritative() bool { return s.emptyAuth.Load() }

// List returns a copy of all groups (safe for JSON serialization).
func (s *Store) List() []Group {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listLocked()
}

// ListForPublish returns List and the empty authority read under ONE
// lock (CLU-010): the control plane's capture decides whether an empty list
// is a clear from the authority of exactly the contents it publishes. Every
// write of the authority happens under the same lock, in the critical
// section that writes the contents it describes; reading the two with
// separate calls would let a failed first write interleave and publish [] for
// a change that was rolled back.
//
// It also observes only COMPLETED durable mutations: it takes mutMu, which
// MutateDurable holds across apply → persist → rollback, so a
// capture can never publish a mutation whose write then fails and is rolled
// back (a phantom entry, or the wipe of the last one, that nothing would
// republish). Lock order mutMu → mu, as every writer. Never call it while
// holding mutMu.
func (s *Store) ListForPublish() ([]Group, bool) {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	return s.listWithAuth()
}

// listWithAuth is List plus the empty authority under one read lock, with no
// mutMu: the rollback snapshot MutateDurable takes while holding mutMu.
func (s *Store) listWithAuth() ([]Group, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listLocked(), s.emptyAuth.Load()
}

// listLocked is List's body; the caller holds mu (read or write).
func (s *Store) listLocked() []Group {
	out := make([]Group, 0, len(s.order))
	for _, key := range s.order {
		if g, ok := s.groups[key]; ok {
			out = append(out, Group{
				ID: g.ID, Name: g.Name, Categories: g.Categories,
				CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt,
			})
		}
	}
	return out
}

// Snapshot is one coherent read of the whole list contract: the groups, the
// derived name list, and the durable fence version, all describing the SAME
// store state (POST-2D-A COHERENT-READ CORRECTION DISCOVERED DURING 2D-B
// REVIEW).
type Snapshot struct {
	Groups  []Group
	Names   []string
	Version int64
}

// SnapshotView captures groups + names + version under ONE hold of the read
// lock. List()/Names()/Version() assembled by a caller are three independent
// reads — a writer landing between any two hands the client rows from one
// state paired with the fence version of another, and an edit from that pair
// passes the ifVersion fence against content the client never saw. Handlers
// serving the fenced list contract must use this, never the trio.
//
// COMMITTED-SNAPSHOT rule (transactional-read correction): SnapshotView also
// acquires mutMu FIRST. MutateDurable's fn mutates the store under mu and
// RELEASES mu before the version bump and the durable publication, and a
// persist failure rolls everything back to the pre-mutation state at the
// SAME version — so a snapshot taken inside that window returns mutated rows
// paired with the UNBUMPED version, and after the rollback a client edit
// derived from those phantom rows PASSES the ifVersion fence against the
// restored tree. Holding mutMu makes the snapshot wait until the open
// transaction reaches success or rollback; it then describes committed truth
// only. Cold admin read — hot-path accessors never touch mutMu. Lock order:
// mutMu → mu (the store's established order).
func (s *Store) SnapshotView() Snapshot {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := Snapshot{
		Groups:  make([]Group, 0, len(s.order)),
		Names:   make([]string, 0, len(s.order)),
		Version: s.version,
	}
	for _, key := range s.order {
		if g, ok := s.groups[key]; ok {
			snap.Groups = append(snap.Groups, Group{
				ID:         g.ID,
				Name:       g.Name,
				Categories: append([]string(nil), g.Categories...),
				CreatedAt:  g.CreatedAt,
				UpdatedAt:  g.UpdatedAt,
			})
			snap.Names = append(snap.Names, g.Name)
		}
	}
	return snap
}

// GetByName returns a group by name (case-insensitive). O(1), lock-free, off
// the published view. Returns nil if not found.
//
// The returned pointer is safe to read concurrently, and now actually is: a
// published *Group is never mutated in place (readView), so the caller reads an
// immutable snapshot. Before the view, Update/UpdateByID/Rename edited the live
// value a previous caller still held, which made reading its catSet or Name a
// data race the comment here claimed was impossible.
func (s *Store) GetByName(name string) *Group {
	return s.readState().byName[strings.ToLower(name)]
}

// Add creates a new category group. Returns error if name already exists.
func (s *Store) Add(name string, categories []string) (*Group, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	cats := normCats(categories)
	key := strings.ToLower(name)
	now := time.Now().UTC().Format(time.RFC3339)

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.groups[key]; exists {
		return nil, fmt.Errorf("group %q already exists: %w", name, ErrNameTaken)
	}

	g := &Group{
		ID:         uuid.NewString()[:12],
		Name:       name,
		Categories: cats,
		catSet:     buildCatSet(cats),
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	s.groups[key] = g
	s.order = append(s.order, key)
	s.bumpRevLocked()
	return g, nil
}

// Update replaces the categories in an existing group. Returns error if not found.
func (s *Store) Update(name string, categories []string) error {
	cats := normCats(categories)
	key := strings.ToLower(strings.TrimSpace(name))

	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.groups[key]
	if !ok {
		return fmt.Errorf("group %q not found", name)
	}
	// Copy-on-write: g may already be reachable from a published view, where it
	// is immutable by contract (readView). Edit a replacement and install it.
	ng := *g
	ng.Categories = cats
	ng.catSet = buildCatSet(cats)
	ng.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.groups[key] = &ng
	s.bumpRevLocked()
	return nil
}

// Delete removes a group by name. Returns error if not found.
func (s *Store) Delete(name string) error {
	key := strings.ToLower(strings.TrimSpace(name))

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.groups[key]; !ok {
		return fmt.Errorf("group %q not found", name)
	}
	delete(s.groups, key)
	// Remove from order.
	for i, k := range s.order {
		if k == key {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	s.bumpRevLocked()
	return nil
}

// GetByID returns a copy of the group with the given stable ID, or nil. ID
// addressing is rename-safe (the name key is mutable; the ID is not). O(1),
// lock-free, off the published view's byID index.
func (s *Store) GetByID(id string) *Group {
	if id == "" {
		return nil
	}
	g := s.readState().byID[id]
	if g == nil {
		return nil
	}
	cp := *g
	cp.catSet = nil // internal index; not part of the public copy
	return &cp
}

// UpdateByID replaces the categories of the group with the given stable ID.
// Rename-safe counterpart to Update — the edit lands on the intended group even
// if its name changed. Returns error if no group carries the id.
func (s *Store) UpdateByID(id string, categories []string) error {
	if id == "" {
		return fmt.Errorf("id is required")
	}
	cats := normCats(categories)
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.groupByIDLocked(id)
	if g == nil {
		return fmt.Errorf("group id %q not found", id)
	}
	// Copy-on-write, as Update — g may be published (readView). byID maps the
	// id to its name key, which the replacement keeps.
	ng := *g
	ng.Categories = cats
	ng.catSet = buildCatSet(cats)
	ng.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.groups[s.byID[id]] = &ng
	s.bumpRevLocked()
	return nil
}

// DeleteByID removes the group with the given stable ID. Returns the removed
// group's name (for audit/reference bookkeeping) or an error if not found.
func (s *Store) DeleteByID(id string) (string, error) {
	if id == "" {
		return "", fmt.Errorf("id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.byID[id]
	g := s.groupByIDLocked(id)
	if !ok || g == nil {
		return "", fmt.Errorf("group id %q not found", id)
	}
	name := g.Name
	delete(s.groups, key)
	for i, k := range s.order {
		if k == key {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	s.bumpRevLocked()
	return name, nil
}

// Rename changes the display name of the group with the given stable ID,
// re-keying the name map and the order slice (references-by-id S2: rules link by
// ID, so the rename is safe — the caller cascades the denormalized name onto
// referencing rules). Validates the new name is non-empty and not already taken
// by a DIFFERENT group. Returns the OLD name (for audit + the caller's cascade).
// A case-only change updates the display name in place without a collision check.
func (s *Store) Rename(id, newName string) (oldName string, err error) {
	newName = strings.TrimSpace(newName)
	if id == "" {
		return "", fmt.Errorf("id is required")
	}
	if newName == "" {
		return "", fmt.Errorf("name is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	curKey := s.byID[id]
	cur := s.groupByIDLocked(id)
	if cur == nil {
		return "", fmt.Errorf("group id %q not found", id)
	}
	oldName = cur.Name
	newKey := strings.ToLower(newName)
	now := time.Now().UTC().Format(time.RFC3339)
	// Copy-on-write, as Update — cur may be published (readView), so the new
	// display name goes onto a replacement rather than onto the live value.
	// Built before the collision check so the refusal path installs nothing.
	ng := *cur
	ng.Name = newName
	ng.UpdatedAt = now
	if newKey == curKey {
		// Same key (no change or case-only) — the name map keeps its key.
		s.groups[curKey] = &ng
		s.bumpRevLocked()
		return oldName, nil
	}
	if _, taken := s.groups[newKey]; taken {
		return "", fmt.Errorf("a group named %q already exists: %w", newName, ErrNameTaken)
	}
	delete(s.groups, curKey)
	s.groups[newKey] = &ng
	for i, k := range s.order {
		if k == curKey {
			s.order[i] = newKey
			break
		}
	}
	s.bumpRevLocked()
	return oldName, nil
}

// MatchesCategoryByID is MatchesCategory keyed by the group's stable ID
// (references-by-id S2 hot-path match). resolved=true iff a group with that id
// EXISTS; matched is whether that group contains the (already-resolved) category.
// The ID is AUTHORITATIVE: a resolved group returns its own membership result so
// the caller does NOT fall back to a possibly-stale denormalized name (which
// could match a DIFFERENT group). Empty id / not found ⇒ resolved=false so the
// caller may fall back to the name.
//
// Lock-free and O(1): one atomic view load, one byID probe, one catSet probe.
// It is called once per category-group rule inside the policy scan, so both
// properties matter — the byID index retired the O(groups) scan, and the
// published view retires the per-call s.mu.RLock. See readView for the
// measured figures.
func (s *Store) MatchesCategoryByID(id, category string) (matched, resolved bool) {
	return s.MatchesCategoryKeyByID(id, CategoryKey(category))
}

// CategoryKey derives the catSet lookup key for a category name. It is the
// SINGLE definition of that derivation, shared with buildCatSet, so a caller
// that memoizes a key cannot drift from the keys the sets are built with.
func CategoryKey(category string) string { return strings.ToLower(category) }

// MatchesCategoryKeyByID is MatchesCategoryByID taking the catSet KEY the
// caller already holds — CategoryKey(category) — instead of the display-cased
// category name.
//
// WHY THE PRE-KEYED FORM EXISTS. The key depends on the REQUEST (the
// destination host's resolved category), not on the rule, while this function
// is called ONCE PER category-group rule inside the policy scan every proxied
// request walks. Deriving it here therefore multiplied a request-invariant cost
// by the rule count — and it is an ALLOCATING cost, because strings.ToLower
// returns its input unchanged only for an all-lowercase string and EVERY
// shipped category name is display-cased ("Social Media", "Gambling", "HR &
// Recruiting", ...), so the fast path never applied to a real taxonomy.
//
// Measured on a 4-core Xeon @2.80GHz (go1.27.3), the end-to-end policy scan at
// 20 ID-stamped category-group rules against a CATEGORIZED destination
// (BenchmarkPolicyEvaluate_CategoryGroupByID, alloc_objects profile at
// memprofilerate=1): 20 allocs/op and 320 B/op, 91% of every allocation the
// scan made, all of them this one line. Hoisting the derivation to the
// per-scan scratch (package main's hostCatScratch.fusionCatKey) makes the scan
// allocation-free — a CONSTANT, not a function of the rule count, which is the
// same contract TestBenchGate_PolicyEvalAllocs already holds the plain-FQDN
// path to.
//
// This is a pure hoist: the key is byte-identical to the one the string form
// derives, so no membership decision can change. The lowering now happens
// before the byID probe rather than after, which also means a DANGLING id no
// longer pays for a key it never uses; resolved/matched are unaffected.
//
// The empty-key arm keeps MatchesCategoryByID's exact shape and position: a
// resolved group with an UNCATEGORIZED host reports (false, true), so the
// caller does NOT fall back to the stale denormalized name. CategoryKey("")
// is "", so the two forms agree on that input too.
func (s *Store) MatchesCategoryKeyByID(id, catKey string) (matched, resolved bool) {
	if id == "" {
		return false, false
	}
	g := s.readState().byID[id]
	if g == nil {
		return false, false
	}
	if catKey == "" {
		return false, true
	}
	return g.catSet[catKey], true
}

// ReplaceAll atomically replaces all groups (used by cluster config sync,
// config import, and config-version rollback). Builds catSets outside the
// store lock for zero contention.
//
// SERIALIZATION (2D-A fence correction, Blocker B): ReplaceAll holds the SAME
// mutMu as MutateDurable, so a bulk install can never interleave between a
// client's ifVersion comparison and its protected mutation — the two writer
// classes observe exactly one serial order, and the fence generation cannot
// alias across them.
func (s *Store) ReplaceAll(groups []Group) { s.replaceAll(groups, false) }

// ReplaceAllFromPeer is ReplaceAll for a group list received in a peer's
// configuration snapshot. A non-nil list in a peer snapshot IS the leader's
// authority: the leader publishes only a proven list and sends an unproven
// one as absent. So this install asserts authority whatever the store held,
// an empty list over an empty, unproven one or contents equal to the current
// ones included; the caller's Save then writes it, so a promoted standby
// publishes the leader's clear and a restart restores it. Only the
// snapshot-apply path calls it; a local rollback or import keeps the "only a
// change proves" rule (CLU-010 R1).
func (s *Store) ReplaceAllFromPeer(groups []Group) { s.replaceAll(groups, true) }

// replaceAll is ReplaceAll's body; peer asserts authority whatever the
// contents.
func (s *Store) replaceAll(groups []Group, peer bool) {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	built := make(map[string]*Group, len(groups))
	order := make([]string, 0, len(groups))
	for i := range groups {
		// COPY, never &groups[i]: a published *Group is immutable by contract
		// (readView), and aliasing the CALLER's backing array cannot honour
		// that — a second ReplaceAll of the same slice (or any caller that
		// keeps and edits it) would write a group the lock-free matchers are
		// reading. The normalization below then lands on store-owned memory,
		// which is also why the caller's slice no longer gets its IDs
		// backfilled in place; no call site reads them back, and Save()
		// persists them from the store.
		g := groups[i]
		g.Categories = normCats(g.Categories)
		g.catSet = buildCatSet(g.Categories)
		if g.ID == "" { // backfill for groups arriving without an ID (old import/CP)
			g.ID = uuid.NewString()[:12]
		}
		key := strings.ToLower(g.Name)
		built[key] = &g
		order = append(order, key)
	}

	s.mu.Lock()
	// Only a change proves the set (CLU-010 R1): an install of the groups the
	// store already holds — an empty set over an empty one, a rollback or
	// import of a version captured before any change — keeps the authority.
	// A peer's set is authority as sent.
	before := s.listLocked()
	s.groups = built
	s.order = order
	if !s.emptyAuth.Load() && (peer || !sameGroupValues(before, s.listLocked())) {
		s.emptyAuth.Store(true)
	}
	// Bulk install = a content change: advance the client-visible fence so any
	// admin edit loaded against the pre-install contents conflicts instead of
	// silently overwriting the installed truth.
	s.version++
	// Bump BEFORE unlock (round 19 follow-up): the mutex release publishes
	// the new contents, so any reader that can observe them already sees the
	// advanced revision — value and change signal are never out of step.
	s.bumpRevLocked()
	s.mu.Unlock()
}

// sameGroupValues reports whether a and b hold the same groups in the same
// order (ID, name, categories), timestamps aside.
func sameGroupValues(a, b []Group) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Name != b[i].Name || !slices.Equal(a[i].Categories, b[i].Categories) {
			return false
		}
	}
	return true
}

// ContainsCategory returns true if any group references the given category name.
// Used for referential integrity when deleting a base category.
func (s *Store) ContainsCategory(catName string) (groupName string, found bool) {
	cat := strings.ToLower(strings.TrimSpace(catName))
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.groups {
		if g.catSet[cat] {
			return g.Name, true
		}
	}
	return "", false
}

// MatchesCategory reports whether the named group contains the given
// (already-resolved) category. This is the engine half of the hot-path
// group match: package main's categoryGroupMatchesHost resolves host →
// category through its two-tier fusion, then calls this O(1) check.
// Unknown group = no match (fail-closed); empty category never matches.
//
// Lock-free, off the published view, so the name fallback no longer writes
// s.mu's cache line once per category-group rule per request. An earlier shape
// resolved the group through a locked GetByName and then read g.catSet with no
// lock held, racing Update / UpdateByID, which REASSIGNED the field of the live
// group under the write lock (the race detector reported that exact pair:
// proxy traffic evaluating an un-migrated category-group rule concurrent with
// an admin edit of that group). That race is now retired by ownership rather
// than by locking: a group reachable from a published view is never mutated in
// place, because every writer installs a copy-on-write replacement.
func (s *Store) MatchesCategory(groupName, category string) bool {
	return s.MatchesCategoryKey(groupName, CategoryKey(category))
}

// MatchesCategoryKey is MatchesCategory taking the catSet KEY the caller
// already holds. See MatchesCategoryKeyByID for why the pre-keyed form exists;
// this is the same hoist on the denormalized-NAME fallback leg, which an
// un-migrated rule (no DestCategoryGroupID) still takes.
//
// The GROUP NAME is deliberately still lowered here. It is a per-RULE value,
// not a request-invariant one, so the scratch cannot hoist it — retiring that
// allocation means precomputing a normalized group name on the rule at publish
// time, the way normFQDN is precomputed, which is a separate change with a
// separate blast radius. It costs nothing on the ID leg that production takes
// (stampObjectRefIDs stamps every rule saved against an existing group) and
// nothing for an all-lowercase group name on either leg.
func (s *Store) MatchesCategoryKey(groupName, catKey string) bool {
	if catKey == "" {
		return false
	}
	g := s.readState().byName[strings.ToLower(groupName)]
	if g == nil {
		return false
	}
	return g.catSet[catKey]
}

// MemberFunc reports whether the destination host belongs to the named
// category (a MEMBERSHIP question, not a classification). It receives each of
// a group's normalized (lowercase) category names in turn.
type MemberFunc func(category string) bool

// MatchesMemberKeyByID is MatchesCategoryKeyByID with MEMBERSHIP semantics: the
// group matches when the host belongs to ANY category in it, not only when its
// single classification winner (catKey) is one of them. Same ID-authoritative
// resolved/matched contract as MatchesCategoryKeyByID.
//
// WHY. A host can belong to several categories at once — the shipped taxonomy
// is many-to-many, and an admin category whose PARENT-suffix pattern covers a
// built-in category's exact host makes the host a member of both — while
// classification answers with exactly one of them. Deciding the group from the
// winner alone dropped every other category the host belongs to, so a Block
// rule on a group holding a non-winning category stopped matching (fail-open)
// while a single-category rule on that same category, which already used
// membership, still blocked.
//
// catKey is the classification winner's key (CategoryKey of the caller's
// resolved category). It is probed first, O(1), off the catSet: the winner is
// always a member, so this is a pure fast path, and it is also what guarantees
// no host that matched under the old winner-only semantics stops matching. Only
// when it misses is member consulted, once per remaining group category. An
// empty catKey (an UNCATEGORIZED host) is in no category, so it never matches
// and member is never called — the same shape MatchesCategoryKeyByID has.
//
// Lock-free like every matcher here (one view load, one byID probe). member
// must not retain its argument; it is called synchronously and does not escape,
// so a caller's closure stays on the caller's stack.
func (s *Store) MatchesMemberKeyByID(id, catKey string, member MemberFunc) (matched, resolved bool) {
	if id == "" {
		return false, false
	}
	g := s.readState().byID[id]
	if g == nil {
		return false, false
	}
	return g.matchesMember(catKey, member), true
}

// MatchesMemberKey is MatchesMemberKeyByID on the denormalized-NAME fallback
// leg (un-migrated rules with no group ID), with MatchesCategoryKey's
// unknown-group-fails-closed contract.
func (s *Store) MatchesMemberKey(groupName, catKey string, member MemberFunc) bool {
	if catKey == "" {
		return false
	}
	g := s.readState().byName[strings.ToLower(groupName)]
	if g == nil {
		return false
	}
	return g.matchesMember(catKey, member)
}

// matchesMember is the shared body of the membership matchers. g.Categories is
// normCats output on every install path (Load, Add, Update, UpdateByID,
// ReplaceAll, and restoreSnapshot from a List of those), so each entry is
// already its own catSet key; the winner key was probed via the catSet and is
// skipped rather than asked twice.
func (g *Group) matchesMember(catKey string, member MemberFunc) bool {
	if catKey == "" {
		return false
	}
	if g.catSet[catKey] {
		return true
	}
	if member == nil {
		return false
	}
	for _, c := range g.Categories {
		if c != "" && c != catKey && member(c) {
			return true
		}
	}
	return false
}

// Names returns all group names (for UI dropdowns).
func (s *Store) Names() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.order))
	for _, key := range s.order {
		if g, ok := s.groups[key]; ok {
			out = append(out, g.Name)
		}
	}
	return out
}

// Path reports the persistence path ("" = persistence disabled).
func (s *Store) Path() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.path
}

// SetPathForTest points persistence at path without loading.
func (s *Store) SetPathForTest(path string) {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
}

// decodeGroupsFile decodes either file shape: a LEGACY bare array (its fence
// generation comes from the retired .meta sidecar; absent ⇒ 0) or the
// durable envelope, whose schema discriminator is LOAD-BEARING (fail-closed
// format validation): exactly schema_version 1 is accepted — missing/zero,
// negative, and unknown/future versions are refused with an explicit error,
// since a future envelope must never be silently parsed with today's struct
// (fields it relies on would be dropped and the truncated state re-persisted
// as if authoritative). A negative persisted fence generation is impossible
// for this store to have written and is refused rather than installed.
func decodeGroupsFile(path string, data []byte) ([]Group, int64, error) {
	if isLegacyArrayFile(data) {
		var groups []Group
		if err := json.Unmarshal(data, &groups); err != nil {
			obs.Printf("CategoryGroups: unmarshal error from %s", path)
			return nil, 0, err
		}
		var meta storeMeta
		if mdata, merr := os.ReadFile(path + ".meta"); merr == nil { // #nosec G304 -- sibling of the operator-configured path
			_ = json.Unmarshal(mdata, &meta)
		}
		return groups, meta.Version, nil
	}
	var env storeEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		obs.Printf("CategoryGroups: unmarshal error from %s", path)
		return nil, 0, err
	}
	if env.SchemaVersion != 1 {
		obs.Printf("CategoryGroups: unsupported envelope schema_version %d in %s (this binary supports 1)", env.SchemaVersion, path)
		return nil, 0, fmt.Errorf("category groups: unsupported envelope schema_version %d (want 1)", env.SchemaVersion)
	}
	if env.Version < 0 {
		obs.Printf("CategoryGroups: invalid negative persisted version %d in %s", env.Version, path)
		return nil, 0, fmt.Errorf("category groups: invalid negative persisted version %d", env.Version)
	}
	return env.Groups, env.Version, nil
}
