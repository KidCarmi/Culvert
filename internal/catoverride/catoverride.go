// Package catoverride is the admin-owned category-override engine for the signed
// SaaS URL-category feed (F3a-1, per roadmap/FEEDS-DISTRIBUTION-F3-DESIGN.md §7.2).
//
// It holds the three override kinds an administrator layers ON TOP of the
// feed-owned snapshot — additions, recategorizations, and tombstones — and the
// PURE composition function that folds them into an effective host→category view
// the policy engine reads. The override keys carry the SAME suffix semantics as a
// feed entry (a key `example.com` covers `example.com` and every subdomain,
// matching the engine's per-category suffix walk, F0 §7.5).
//
// SCOPE (F3a-1): this package is the schema, normalization/validation boundary,
// persistence (a schema-versioned, strict-decoded envelope via
// fileutil.AtomicWrite), and the pure composition. It carries NO API, NO CP→DP
// wire, NO GUI, and NO downloader — those are later slices. Normalization is
// delegated to internal/urlcatfeed so the override host/category grammar is
// byte-identical to the feed producer/verifier.
package catoverride

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/storegen"
)

// SchemaVersion is the on-disk envelope schema for overrides.json. A file
// carrying a HIGHER version was written by a newer binary this one cannot safely
// interpret, so Load fails closed rather than silently mis-reading it (the
// downgrade guard, F3a §A.5.1).
const SchemaVersion = 1

// Overrides is the admin-owned override set. Maps key on the NORMALIZED host
// (urlcatfeed.NormalizeHost) and values are CANONICAL category names
// (urlcatfeed.CanonicalCategoryName). All three kinds carry host+subdomain suffix
// scope (F0 §7.5).
type Overrides struct {
	Added         map[string]string `json:"added,omitempty"`         // host → category to insert
	Recategorized map[string]string `json:"recategorized,omitempty"` // host → category to repoint
	Tombstones    []string          `json:"tombstones,omitempty"`    // hosts to suppress (self + subdomains)
}

// fileEnvelope is the schema-versioned on-disk form. The schema marker is what
// lets a future migration/upgrade tell an old file from a new one and lets this
// binary refuse a file from a newer one (fail-closed downgrade guard).
type fileEnvelope struct {
	SchemaVersion int       `json:"schema_version"`
	Overrides     Overrides `json:"overrides"`
}

// Distinct load errors so callers/tests can assert the exact class.
var (
	// ErrSchemaTooNew is returned by Load when the file's schema_version exceeds
	// this binary's SchemaVersion — a downgrade into a binary that cannot safely
	// interpret the newer schema. Fail closed; never mutate the file.
	ErrSchemaTooNew = errors.New("catoverride: overrides file schema is newer than this binary supports")
	// ErrUnknownField is returned when the file carries JSON keys the contract
	// does not define (strict decode).
	ErrUnknownField = errors.New("catoverride: overrides file has unknown fields")
	// ErrPersist marks a durable full-set replacement failure: the replacement
	// was rolled back and the previous override set is live in memory AND on a
	// reload (2D-B.0b, the 2D-A doctrine).
	ErrPersist = errors.New("catoverride: override persistence failed")
)

// RevisionConflictError reports a failed optimistic-revision fence on the
// full-set replacement: the client asserted the override revision it loaded
// (the caller-supplied content fingerprint) and the current set differs. Same
// structured-409 contract as the other 2D fences.
type RevisionConflictError struct {
	Current  string
	Asserted string
}

func (e *RevisionConflictError) Error() string {
	return fmt.Sprintf("override revision conflict: current %s, asserted %s", e.Current, e.Asserted)
}

// writeFile is the persistence seam (tests inject failures / ErrReplacedNotSynced).
var writeFile = fileutil.AtomicWrite

// Store holds the current overrides with race-safe access and file persistence.
type Store struct {
	mu   sync.RWMutex
	ov   Overrides
	path string

	// gens tracks whether memory changed after the file's last landed write
	// (internal/storegen; generations.go). Injected by the application; nil
	// tracks nothing. Read and written under mu.
	gens *storegen.Tracker

	// mutMu serializes EVERY runtime writer — the fenced durable replacement,
	// the memory-only ReplaceAll (cluster apply / import / rollback), and
	// standalone Save — so the fence comparison, the replacement and the
	// durable publication are one transaction, no standalone save can publish
	// an in-flight replacement, and no bulk install can interleave (the 2D-A
	// fence + commit-boundary doctrine; 2D-B.0b). Startup-only Load is exempt
	// by ordering.
	mutMu sync.Mutex

	// saveMu is the durable-publication serializer: saveLocked runs snapshot →
	// marshal → AtomicWrite as one unit under it, so publications land in
	// acquisition order. LOCK ORDER (acyclic): mutMu → saveMu → mu; every
	// runtime persistence entry goes through mutMu first; saveLocked never
	// reacquires mutMu.
	saveMu sync.Mutex

	// emptyAuth: the current set, an EMPTY one included, came from an
	// existing file that parsed or a committed replacement in this process. A
	// missing, unreadable, corrupt, invalid or schema-newer file restored
	// nothing and leaves it false (EmptyAuthoritative). Guarded by mu.
	emptyAuth bool
}

// EmptyAuthoritative reports whether an EMPTY override set is proven
// (CLU-010): true once an existing file parsed, or a full-set replacement
// (ReplaceAllDurable, ReplaceAll) committed in this process. A control plane
// publishes an empty set as a clear only when this is true; an unproven empty
// set is published as absent, so data planes keep their own copy.
func (s *Store) EmptyAuthoritative() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.emptyAuth
}

// New builds an empty store.
func New() *Store { return &Store{} }

// SetPathForTest points persistence at path without loading (test helper +
// used by callers that construct-then-Load).
func (s *Store) SetPathForTest(path string) {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
}

// Path reports the persistence path ("" ⇒ persistence disabled).
func (s *Store) Path() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.path
}

// Load reads the schema-versioned envelope from path. A missing file is the
// normal first-run state (empty overrides, no error). A present file is STRICTLY
// decoded (unknown fields rejected), its schema is checked (a newer schema fails
// closed via ErrSchemaTooNew), and its overrides are normalized + validated
// before they become live — a structurally-corrupt or invalid file returns an
// error and leaves the store empty, never partially applied.
func (s *Store) Load(path string) error {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()

	data, err := os.ReadFile(path) // #nosec G304 -- operator-configured data-dir path
	if err != nil {
		if os.IsNotExist(err) {
			return nil // first run
		}
		return fmt.Errorf("catoverride: read %s: %w", path, err)
	}

	env, err := decodeEnvelope(data)
	if err != nil {
		return err
	}
	if env.SchemaVersion > SchemaVersion {
		return fmt.Errorf("%w: file=%d supported=%d", ErrSchemaTooNew, env.SchemaVersion, SchemaVersion)
	}
	norm, err := Normalize(env.Overrides)
	if err != nil {
		return fmt.Errorf("catoverride: invalid overrides in %s: %w", path, err)
	}

	s.mu.Lock()
	s.ov = norm
	s.emptyAuth = true
	s.markLoadedLocked() // memory is the file
	s.mu.Unlock()
	return nil
}

// decodeEnvelope strictly decodes the envelope bytes: unknown fields and trailing
// data are rejected so a malformed or newer-shaped file cannot be silently
// half-read.
func decodeEnvelope(data []byte) (fileEnvelope, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var env fileEnvelope
	if err := dec.Decode(&env); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return fileEnvelope{}, fmt.Errorf("%w: %v", ErrUnknownField, err)
		}
		return fileEnvelope{}, fmt.Errorf("catoverride: decode envelope: %w", err)
	}
	// Require EOF after the envelope: dec.More() is not a reliable whole-input
	// check (a trailing "}" or "]" can slip past it), so a SECOND decode must fail
	// with io.EOF for the input to be exactly one envelope. Any trailing token —
	// junk, a second value, or a stray closer — is rejected.
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return fileEnvelope{}, errors.New("catoverride: trailing data after overrides envelope")
	}
	return env, nil
}

// Save persists the current overrides as the schema-versioned envelope via an
// atomic (temp+fsync+rename+parent-fsync) write. A no-path store is a no-op.
// PUBLIC entry: acquires mutMu first (commit-boundary doctrine) so a
// standalone save can never observe — or publish — an in-flight durable
// replacement; the durable primitive holds mutMu and calls saveLocked
// directly (mutMu is not reentrant — never call Save from inside it).
func (s *Store) Save() error {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	return s.saveLocked()
}

// saveLocked is the internal publication helper. Caller MUST hold mutMu. The
// whole helper runs under saveMu — snapshot included — so publications form
// one monotonic order.
func (s *Store) saveLocked() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	s.mu.RLock()
	path := s.path
	env := fileEnvelope{SchemaVersion: SchemaVersion, Overrides: cloneOverrides(s.ov)}
	unproven := overridesEmpty(s.ov) && !s.emptyAuth
	gens, gen := s.gens, s.gens.Capture(path)
	s.mu.RUnlock()
	// An unproven empty set is never written (CLU-010 R2): the file would
	// parse as an existing empty set and the next restart would publish
	// category_overrides: {} to every data plane. The file stays as it was.
	if path == "" || unproven {
		gens.Saved(path, gen) // skipped: memory is what a restart rebuilds from the file as it stands (generations.go)
		return nil
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	werr := writeFile(path, data, 0o600)
	if werr == nil || errors.Is(werr, fileutil.ErrReplacedNotSynced) {
		gens.Saved(path, gen) // the content landed (an unsynced directory is the ledger's)
	}
	return werr
}

// ReplaceAllDurable is the fenced durable FULL-SET replacement (2D-B.0b):
//
//	fence (optional expected revision, computed by the caller-supplied revOf
//	over the CURRENT set) → normalize/validate the target → replace → durable
//	save → success — all under mutMu, one serialization domain, no detached
//	check, no TOCTOU, no last-write-wins.
//
// revOf is the caller's canonical content-revision function (production: the
// saasFeedOverridesFingerprint that is already the durable authority
// revision truth). Fence mismatch ⇒ *RevisionConflictError (nothing ran).
// Validation failure ⇒ error, current set untouched. Persistence failure ⇒
// the previous set is restored (memory AND a reload agree) + ErrPersist —
// a failed full-set replacement is never present after restart.
// ErrReplacedNotSynced follows the landed-content doctrine. On success the
// stored (normalized) set is returned for the caller's response/recompose.
func (s *Store) ReplaceAllDurable(expectedRev *string, next Overrides, revOf func(Overrides) string) (Overrides, error) {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()

	if expectedRev != nil {
		s.mu.RLock()
		cur := revOf(cloneOverrides(s.ov))
		s.mu.RUnlock()
		if *expectedRev != cur {
			return Overrides{}, &RevisionConflictError{Current: cur, Asserted: *expectedRev}
		}
	}
	norm, err := Normalize(next)
	if err != nil {
		return Overrides{}, err
	}
	clean := !s.aheadNow() // memory equals the file before the replacement (mutMu held)
	s.mu.Lock()
	prev, prevAuth := s.ov, s.emptyAuth
	s.ov = norm
	s.emptyAuth = changesAuthority(prev, norm, prevAuth)
	s.gens.Mutated(s.path)
	s.mu.Unlock()
	if werr := s.saveLocked(); werr != nil {
		if errors.Is(werr, fileutil.ErrReplacedNotSynced) {
			return cloneOverrides(norm), nil // landed-content success
		}
		s.mu.Lock()
		s.ov = prev
		s.emptyAuth = prevAuth
		s.mu.Unlock()
		s.markRevertedIf(clean)
		return Overrides{}, fmt.Errorf("%w: %w", ErrPersist, werr)
	}
	return cloneOverrides(norm), nil
}

// Get returns a deep copy of the current overrides (safe to mutate/serialize).
func (s *Store) Get() Overrides {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneOverrides(s.ov)
}

// GetForPublish returns Get and the empty authority read under ONE lock
// (CLU-010): the control plane's capture decides whether an empty override
// set is a clear from the authority of exactly the set it publishes. Every
// write of the authority happens under mu in the critical section that
// writes the set it describes (a durable replacement's rollback restores
// both together); reading them with separate calls would let a failed
// replacement interleave and publish an empty set for a change that was
// rolled back.
//
// It also observes only COMPLETED durable mutations: it takes mutMu, which
// ReplaceAllDurable holds across apply → persist → rollback, so a
// capture can never publish a mutation whose write then fails and is rolled
// back (a phantom entry, or the wipe of the last one, that nothing would
// republish). Lock order mutMu → mu, as every writer. Never call it while
// holding mutMu.
func (s *Store) GetForPublish() (Overrides, bool) {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneOverrides(s.ov), s.emptyAuth
}

// ReplaceAll validates then wholesale-replaces the override set. An empty set is
// a legitimate value (clears every override) — the store-level counterpart to the
// wire deletion-propagation the later CP→DP slice adds. Invalid input is rejected
// and the current set is left untouched (all-or-nothing). Holds mutMu so a bulk
// install (import / rollback; the cluster apply uses ReplaceAllFromPeer) orders
// against the fenced durable replacement; memory-only — the callers' separate
// Save() reacquires the domain and publishes the current committed state.
func (s *Store) ReplaceAll(o Overrides) error { return s.replaceAll(o, false) }

// ReplaceAllFromPeer is ReplaceAll for an override set received in a peer's
// configuration snapshot. A non-nil set in a peer snapshot IS the leader's
// authority: the leader publishes only a proven set and sends an unproven one
// as absent. So this install asserts authority whatever the store held, an
// empty set over an empty, unproven one or a set equal to the current one
// included; the caller's Save then writes it, so a promoted standby publishes
// the leader's clear and a restart restores it. An invalid set is refused
// and changes nothing. Only the snapshot-apply path calls it; a local
// rollback or import keeps the "only a change proves" rule (CLU-010 R1).
func (s *Store) ReplaceAllFromPeer(o Overrides) error { return s.replaceAll(o, true) }

// replaceAll is ReplaceAll's body; peer asserts authority whatever the
// contents (through changesAuthority, the owner's one proving decision).
func (s *Store) replaceAll(o Overrides, peer bool) error {
	norm, err := Normalize(o)
	if err != nil {
		return err
	}
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	s.mu.Lock()
	s.emptyAuth = changesAuthority(s.ov, norm, s.emptyAuth || peer)
	s.ov = norm
	s.gens.Mutated(s.path) // memory-only: ahead until the caller's Save lands
	s.mu.Unlock()
	return nil
}

// changesAuthority is the empty authority after prev is replaced by next:
// only a change proves the set (CLU-010 R1). A set installed over an equal
// one (an empty set over an empty one — a rollback or import of a set that
// was never restored — or any identical replacement) changed nothing and
// keeps auth; any other replacement asserts it. Every mutator (ReplaceAll,
// ReplaceAllDurable, and ReplaceAllFromPeer, which passes auth true because a
// peer's set is the leader's authority) decides through here, the one place
// this owner proves.
func changesAuthority(prev, next Overrides, auth bool) bool {
	return auth || !overridesEqual(prev, next)
}

// overridesEqual reports whether a and b hold the same overrides (nil and
// empty alike). Tombstones compare in order: a reordered list counts as a
// change, which only ever errs toward proving an operator's write.
func overridesEqual(a, b Overrides) bool {
	return maps.Equal(a.Added, b.Added) && maps.Equal(a.Recategorized, b.Recategorized) &&
		slices.Equal(a.Tombstones, b.Tombstones)
}

// overridesEmpty reports whether o holds no override of any kind.
func overridesEmpty(o Overrides) bool {
	return len(o.Added) == 0 && len(o.Recategorized) == 0 && len(o.Tombstones) == 0
}

// cloneOverrides deep-copies an Overrides value.
func cloneOverrides(o Overrides) Overrides {
	out := Overrides{}
	if len(o.Added) > 0 {
		out.Added = make(map[string]string, len(o.Added))
		for k, v := range o.Added {
			out.Added[k] = v
		}
	}
	if len(o.Recategorized) > 0 {
		out.Recategorized = make(map[string]string, len(o.Recategorized))
		for k, v := range o.Recategorized {
			out.Recategorized[k] = v
		}
	}
	if len(o.Tombstones) > 0 {
		out.Tombstones = append([]string(nil), o.Tombstones...)
	}
	return out
}

// ComposeView folds the overrides onto a feed-owned snapshot and returns the
// effective host→category view (F0 §7.2). It is PURE and deterministic: the
// snapshot is not mutated, and repeated calls on equal input return equal output.
//
// Precedence (admin layer 1 over feed layer 2): every override key carries
// host+subdomain SUFFIX scope (F0 §7.5), so an override key GOVERNS ITS WHOLE
// SUBTREE. Start from the feed snapshot and drop every entry that is equal to or a
// subdomain of a tombstone OR of an added/recategorized key — a descendant feed
// host must not survive in a different category than the override that covers it
// (which the policy engine's per-category suffix walk could otherwise match in
// both, F0 §7.4). Then insert the recategorizations and additions. Validate
// already forbids tombstoning a host the admin also asserts, so no override erases
// another.
//
// Note: this makes each override key the sole authority over its subtree. A
// residual ancestor/descendant conflict between an override key and a feed
// ANCESTOR outside its subtree (e.g. an override for `app.example.com` while the
// feed keeps `example.com` in another category) is an override↔feed interaction
// that can only be detected against the live feed at activation (F3b), since
// overrides are validated in isolation here.
func ComposeView(feed map[string]string, o Overrides) map[string]string {
	suppressed := newSuffixSuppressor(o)
	out := make(map[string]string, len(feed))
	for host, cat := range feed {
		if suppressed.covers(host) {
			continue
		}
		out[host] = cat
	}
	for host, cat := range o.Recategorized {
		out[host] = cat
	}
	for host, cat := range o.Added {
		out[host] = cat
	}
	return out
}

// SealedKeys returns the set of override boundary keys — the hosts an override
// makes AUTHORITATIVE for their whole subtree (recategorizations, additions, and
// tombstones). A membership suffix-walk that reaches one of these keys must STOP
// there rather than climbing to an ancestor baseline category: the override is
// the sole authority for the key and its subdomains, so an ancestor category it
// did not assert must not leak back in. This mirrors the keys ComposeMembership
// makes authoritative (out[host] replacement + subtree suppression), so the two
// stay consistent by construction.
func SealedKeys(o Overrides) map[string]bool {
	sealed := make(map[string]bool, len(o.Recategorized)+len(o.Added)+len(o.Tombstones))
	for host := range o.Recategorized {
		sealed[host] = true
	}
	for host := range o.Added {
		sealed[host] = true
	}
	for _, host := range o.Tombstones {
		sealed[host] = true
	}
	return sealed
}

// ComposeMembership is ComposeView over a host→CATEGORIES map: the membership
// companion used when the baseline taxonomy is many-to-many (a host in several
// categories at once). Suppression and insertion semantics are IDENTICAL to
// ComposeView — same tombstone/assert-key suffix suppression, same override
// insertion — so the two compositions always agree on which keys survive.
//
// An override key is the sole authority over its subtree, so an inserted
// recategorization/addition replaces the WHOLE membership list for its key with
// the single override category. A tombstone removes every category for the
// covered subtree. That keeps a removal a real removal: a multi-category host
// cannot survive a tombstone through one of its other categories.
func ComposeMembership(feed map[string][]string, o Overrides) map[string][]string {
	suppressed := newSuffixSuppressor(o)
	out := make(map[string][]string, len(feed))
	for host, cats := range feed {
		if suppressed.covers(host) {
			continue
		}
		cp := make([]string, len(cats))
		copy(cp, cats)
		out[host] = cp
	}
	for host, cat := range o.Recategorized {
		out[host] = []string{cat}
	}
	for host, cat := range o.Added {
		out[host] = []string{cat}
	}
	return out
}

// suffixSuppressor is the set of override boundary keys whose SUBTREE a
// composition suppresses out of the feed layer: the tombstones UNIONED with the
// assert keys (recategorizations + additions). The union is exact rather than a
// simplification — the predicate it replaces was "covered by a tombstone OR
// covered by an assert key", and set membership distributes over that OR, so one
// probe answers both and the walk below runs once per feed host instead of twice.
type suffixSuppressor struct {
	keys map[string]struct{}
	// maxLen is the longest key in the set. It is the HOST-LENGTH bound on the
	// walk in covers: a key can only ever equal a candidate of the SAME length,
	// so any candidate longer than this cannot match and must not be hashed.
	// Without it the walk hashed every ancestor suffix of the host, which sums to
	// O(len(host)^2) on a dot-dense authority — trading a quadratic in the
	// override count for a quadratic in the host length, which is precisely the
	// failure mode the CHAOS-69 doctrine exists to refuse ("a bound is a property
	// of the POSITION as well as the value"). Override keys are NormalizeHost-
	// bounded to 253 octets, so this caps the hashing at a constant regardless of
	// how long the composed host is.
	maxLen int
}

// newSuffixSuppressor collects every key a composition makes authoritative over
// its own subtree. Same key set as SealedKeys by construction (that is the point
// — the keys ComposeView/ComposeMembership suppress-then-reinsert are exactly the
// keys a membership suffix-walk must stop at), but kept as its own unexported
// probe type so the public SealedKeys contract and this internal fast path can
// change independently. A no-op override set returns the zero value, which covers
// nothing and allocates nothing.
func newSuffixSuppressor(o Overrides) suffixSuppressor {
	n := len(o.Tombstones) + len(o.Recategorized) + len(o.Added)
	if n == 0 {
		return suffixSuppressor{}
	}
	s := suffixSuppressor{keys: make(map[string]struct{}, n)}
	add := func(host string) {
		s.keys[host] = struct{}{}
		if len(host) > s.maxLen {
			s.maxLen = len(host)
		}
	}
	for _, host := range o.Tombstones {
		add(host)
	}
	for host := range o.Recategorized {
		add(host)
	}
	for host := range o.Added {
		add(host)
	}
	return s
}

// covers reports whether host is covered by any override key — equal to it or a
// subdomain of it, the host+subdomain scope of an override key (F0 §7.5).
//
// This walks the HOST's ancestor suffixes and probes the key set — the idiom
// checkSuffixConflicts already uses in validate.go — instead of scanning the key
// list once per feed host. That is the whole optimization: suppression is now
// O(labels(host)) and allocation-free rather than O(overrides) with a `"."+key`
// concatenation per (host, key) pair. Composition walks the ENTIRE feed snapshot
// (up to urlcatfeed.MaxArtifactSize of entries) on every activation, every
// override-only recompose, and every bulk-apply reference validation, so the old
// form was quadratic in feed x overrides and shed F x M transient strings
// whenever a key exceeded the compiler's 32-byte stack concat buffer.
//
// EQUIVALENCE: `strings.HasSuffix(host, "."+key)` holds exactly when key is the
// remainder of host after one of host's dots, so enumerating those remainders and
// probing the set decides the same predicate. The equality arm is the first probe.
// The degenerate empty key is preserved too: it matched only a trailing-dot host
// before, and here only such a host yields "" as its final remainder.
func (s suffixSuppressor) covers(host string) bool {
	if len(s.keys) == 0 {
		return false
	}
	if len(host) <= s.maxLen {
		if _, ok := s.keys[host]; ok {
			return true // host == key
		}
	}
	for i := strings.IndexByte(host, '.'); i >= 0; i = strings.IndexByte(host, '.') {
		host = host[i+1:]
		// Skipping, not stopping: the remainders shrink as the walk advances, so
		// one that is still too long to match says nothing about the next.
		if len(host) > s.maxLen {
			continue
		}
		if _, ok := s.keys[host]; ok {
			return true
		}
	}
	return false
}

// sortedHosts returns the keys of an override map in deterministic order.
func sortedHosts(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
