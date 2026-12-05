// Package urlcat is the admin-managed URL-category engine: named categories
// with lowercase host-set indexing for O(labels) membership checks during
// policy evaluation, JSON file persistence, and the built-in + embedded-SaaS
// default seed list. Extracted from package main's policy.go per ADR-0002
// (policy.go decomposition Phase A).
//
// package main keeps the surfaces: the `catStore` singleton, the TWO-TIER
// category resolution (matchCategory / lookupHostCategory compose this store
// with the community BadgerDB feed), the API handlers, cluster sync, and
// config-version rollback — all through aliases.
package urlcat

import (
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/hostutil"
	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/KidCarmi/Culvert/internal/storegen"
)

// MaxHostsPerCategory is the post-mutation size bound for ONE category,
// enforced at the store boundary (2D-B §11) so no write path — POST, PUT,
// single-host AddHost, or a future caller — can grow a category past it.
const MaxHostsPerCategory = 10000

// ErrPersist marks a durable-mutation failure: the mutation was rolled back
// and nothing changed, in memory or on disk (2D-B.0a, the 2D-A doctrine).
var ErrPersist = errors.New("url category persistence failed")

// ErrNameExists is the strict-create refusal: the v2 "Create category" path
// must never silently update an existing category (2D-B §10).
var ErrNameExists = errors.New("category name already exists")

// ErrTooManyHosts is the MaxHostsPerCategory bound refusal.
var ErrTooManyHosts = fmt.Errorf("category cannot contain more than %d hosts", MaxHostsPerCategory)

// RevisionConflictError reports a failed optimistic-revision fence: the
// client asserted the semantic taxonomy revision (ContentFingerprint) it
// loaded, and the store's current revision differs. Mirrors the 2D-A
// VersionConflictError shape so handlers render the same structured 409.
// The fingerprint is ABA-blind by design (an A→B→A round trip restores the
// same identity) — accepted for this fence per the 2D-B §7 decision: equality
// means the CURRENT semantic taxonomy is equivalent to what the operator
// loaded, which is exactly what the fence protects.
type RevisionConflictError struct {
	Current  string // the store's current ContentFingerprint
	Asserted string // the revision the caller asserted
}

func (e *RevisionConflictError) Error() string {
	return fmt.Sprintf("taxonomy revision conflict: current %s, asserted %s", e.Current, e.Asserted)
}

// writeFile is the persistence seam (tests inject failures / ErrReplacedNotSynced).
var writeFile = fileutil.AtomicWrite

// Category names a URL category referenced by policy rules.
type Category string

// Built-in category names (the policy engine's rule vocabulary).
const (
	Social    Category = "Social Media"
	Malicious Category = "Malicious"
	News      Category = "News"
	Streaming Category = "Streaming"
	Gambling  Category = "Gambling"
	Adult     Category = "Adult"
	Any       Category = "Any"
)

// Entry is one named URL category with its list of host patterns.
type Entry struct {
	Name    string   `json:"name"`
	Hosts   []string `json:"hosts"`
	BuiltIn bool     `json:"builtIn"` // seeded from built-in defaults; editable by admin
}

// forwardView is the IMMUTABLE read view of the two FORWARD indices — the pair
// MatchesHost / MatchesHostAdmin probe. It exists because those two are the
// per-RULE half of destination-category resolution: package main's
// hostCatScratch.matchesCategory (policy_hostcat.go) calls one of them once per
// category-scoped access rule per proxied request, and deliberately does not
// memoize the result.
//
// THE FINDING. Each call took s.mu.RLock purely to read one OUTER map entry.
// RLock/RUnlock are two atomic read-modify-writes on one shared word, so every
// request in the process wrote the same cache line once per category rule — not
// a constant cost but a THROUGHPUT CEILING, the shape already closed in
// internal/threatfeed, internal/connlimit, internal/blocklist, the IP filter
// and internal/rewrite. Measured on a 4-core Xeon @2.30GHz against the shipped
// default taxonomy (BenchmarkStoreMatchesHost_Parallel, medians of n=5):
// 90.5 / 130.1 / 142.5 ns/op at GOMAXPROCS 1 / 2 / 4 — four cores delivered
// 0.63x the throughput of ONE, i.e. adding cores SUBTRACTED throughput. A CPU
// profile of the 4-core run put 80.6% of ALL samples in the RLock/RUnlock
// atomic (41.1% RLock + 39.8% RUnlock cumulative) against ~15% doing the real
// work. Reading the view instead is a single atomic POINTER LOAD, with no
// read-modify-write on any shared word.
//
// WHY A VIEW AND NOT THE internal/blocklist hotRW SHARD. Sharding spreads the
// contention; a view removes it, and the hard half of the view's contract was
// ALREADY satisfied here. addHostToIndexes has cloned-and-swapped the touched
// category's INNER host set since it was written, with its comment recording
// exactly why ("probed OUTSIDE the lock by MatchesHost/MatchesHostAdmin ...
// never mutated in place"), and rebuildIndex builds every map fresh. So no
// inner set reachable from a published view was ever mutated in place; only the
// OUTER map was, in one statement, in one function. Sharding would also have
// meant either copying blocklist's unexported hotRW — a second dialect of one
// mechanism, the rot risk internal/storeguard was extracted to avoid — or
// extracting it, which is a wider change than this finding warrants.
//
// THE CONTRACT IS ONE LINE AND IT IS A SECURITY CONTRACT, NOT A COST ONE:
// a map reachable from a published forwardView is NEVER mutated in place, and
// every writer of s.index / s.adminIndex must call publishForwardLocked before
// releasing s.mu. A category host that silently never matches is a policy rule
// that silently never fires — a Deny rule keyed on that category fails OPEN.
// There are exactly TWO such writers (rebuildIndex, addHostToIndexes) and both
// are pinned per writer by TestForwardView_EveryWriterRepublishes, with
// TestForwardView_WriterInventoryIsComplete failing when a third appears.
//
// The outer maps hold ONE ENTRY PER CATEGORY and the inner sets are ALIASED,
// never copied, so a publish is O(categories) — bounded by the category count,
// not the host count (the shipped taxonomy is 27 categories over 657 patterns,
// and MaxHostsPerCategory alone is 10000). That is what makes clone-on-publish
// affordable on the one incremental writer, AddHost, which the legacy SaaS feed
// sync calls once per merged host; the bound is pinned by
// TestBenchGate_AddHostBulkLoadIsLinear.
type forwardView struct {
	index      map[string]map[string]bool
	adminIndex map[string]map[string]bool
}

// Store manages URL categories with thread-safe, file-backed persistence.
// index maps lowercase(category-name) → set of lowercase host strings for O(1)
// host membership checks during policy evaluation. adminIndex is the same,
// restricted to admin-created (BuiltIn=false) categories — the signed-feed
// F3b-4 cutover consults it so the SaaS taxonomy (BuiltIn=true) is served by
// the atomic effective view instead of double-served from here.
type Store struct {
	mu      sync.RWMutex
	entries []*Entry
	// emptyAuth: the current entries, EMPTY included, came from a parsed file
	// or a mutation in this process (EmptyAuthoritative). A failed durable
	// mutation's rollback puts the previous value back. CLU-010 widens it from
	// "empty" to "contents": the built-in taxonomy Load seeds for a missing
	// file, and the UT1 names start-up seeds, are not authority (false), so a
	// control plane publishes a seed-only taxonomy as absent and never
	// persists it; a bulk install that leaves the entries unchanged keeps the
	// value it had (R1). Mutations prove it in ONE place (proveIfChanged,
	// called by both mutation wrappers when the step changed the contents);
	// no memory mutator asserts it itself.
	emptyAuth  atomic.Bool
	index      map[string]map[string]bool // lowercase cat → lowercase host set (ALL entries)
	adminIndex map[string]map[string]bool // same, BuiltIn=false entries only
	// fwd is the lock-free publication of index+adminIndex above, consumed
	// ONLY by MatchesHost / MatchesHostAdmin. See forwardView for the
	// contract; a nil view means "no categories", the same answer a
	// zero-value Store's nil maps already gave.
	fwd atomic.Pointer[forwardView]
	// hostIndex / adminHostIndex are the REVERSE direction: lowercase host
	// pattern → the position of the first entry that declares it. They serve
	// LookupHost / LookupHostAdmin; see patternRef.
	hostIndex      map[string]patternRef
	adminHostIndex map[string]patternRef
	path           string

	// gens tracks whether memory changed after the file's last landed write
	// (internal/storegen; generations.go). Injected by the application; nil
	// tracks nothing. Read and written under mu.
	gens *storegen.Tracker

	// fp is the REVISION-KEYED memo of the semantic ContentFingerprint. It is
	// filled lazily by the first reader after a mutation, never by the writer
	// (see invalidateFingerprintLocked for why), and a cached entry is valid
	// exactly while its rev still equals s.rev.
	fp atomic.Pointer[fingerprintCache]
	// fpMu single-flights the O(taxonomy) computation so a burst of concurrent
	// readers after a mutation pays for ONE hash, not one per goroutine. Lock
	// order is fpMu → s.mu (read); no writer ever takes fpMu.
	fpMu sync.Mutex

	// rev counts semantic mutations (every path that changes the
	// fingerprint). PROCESS-LOCAL change signal for memo/fence keys ONLY —
	// never an identity (the QB-2 lesson: identities must be content-derived
	// and restart-stable; this counter exists precisely because the content
	// fingerprint is ABA-blind, an A→B→A round trip restoring the same
	// string). Bumped INSIDE the write-lock critical section, so the unlock
	// that publishes new content also publishes the advanced revision.
	rev atomic.Uint64

	// mutMu serializes EVERY runtime writer of the taxonomy — the fenced v2
	// durable primitives, the legacy self-persisting mutators, standalone
	// Save/SaveErr, and bulk installs (ReplaceAll from cluster sync / config
	// import / rollback) — so no writer can alter contents between a client's
	// revision comparison and its protected mutation, and no standalone save
	// can observe (or publish) an in-flight mutation's memory (the 2D-A
	// fence + commit-boundary doctrine transposed; 2D-B.0a). Readers and the
	// proxy hot path never touch it. Startup-only writers (Load, before
	// listeners) are exempt by ordering.
	mutMu sync.Mutex

	// saveMu is the durable-PUBLICATION serializer: saveErrLocked runs
	// snapshot → marshal → AtomicWrite as one unit under it, so publications
	// land in acquisition order and each writes the state CURRENT at its own
	// snapshot — an older save can never resume and rename a stale file over
	// a newer acknowledged publication. LOCK ORDER (acyclic):
	// mutMu → {saveMu, fpMu} → mu. Every runtime persistence entry goes
	// through mutMu first (public SaveErr acquires it; the durable primitives
	// hold it across the whole transaction and call saveErrLocked, which must
	// never reacquire mutMu). Nothing takes mu then any other store lock;
	// nothing takes saveMu or fpMu then mutMu.
	saveMu sync.Mutex
}

// Revision returns the process-local semantic-mutation counter. Monotonic
// within a process; resets on restart — a fence key, not an identity.
func (s *Store) Revision() uint64 { return s.rev.Load() }

// publishForwardLocked installs the CURRENT s.index / s.adminIndex as the
// lock-free read view. Caller must hold s.mu for writing (or be the sole owner
// during construction).
//
// It ALIASES both maps rather than copying them, which is what makes it O(1)
// here: every caller has just finished producing maps nothing else references,
// so the aliasing is safe by construction and the whole cost of the view falls
// on whoever had to produce a fresh outer map in the first place.
func (s *Store) publishForwardLocked() {
	s.fwd.Store(&forwardView{index: s.index, adminIndex: s.adminIndex})
}

// forward returns the published read view, or nil when nothing has been
// published yet (a zero-value &Store{}). Callers treat nil as "no categories",
// which is byte-identical to what the zero-value Store's nil maps answered
// before the view existed — pinned by TestForwardView_ZeroValueStoreMatchesNothing.
func (s *Store) forward() *forwardView { return s.fwd.Load() }

// patternRef locates one host pattern inside s.entries: entry position, then
// position within that entry's Hosts. Positions — not the resolved strings —
// because the ORDER is the resolution rule (see lookupIn), and because two
// int32s per pattern keeps the index small on a taxonomy with tens of
// thousands of hosts.
type patternRef struct {
	entry int32
	host  int32
}

// less reports whether r precedes o in the entry-then-host scan order that
// LookupHost's original nested loop walked.
func (r patternRef) less(o patternRef) bool {
	if r.entry != o.entry {
		return r.entry < o.entry
	}
	return r.host < o.host
}

// fingerprintDomain versions the ContentFingerprint framing. Bump it whenever
// the framed field set or encoding changes — consumers pin the returned value
// as an identity, so two framings must never collide. v2 (QB-2.1): entries
// are framed in RESOLVER SEQUENCE order, no longer sorted by name.
const fingerprintDomain = "culvert-urlcat-content-fp-v3"

// ContentFingerprint returns a deterministic semantic identity of the
// taxonomy: equal iff the RESOLUTION-RELEVANT content is equal, stable across
// restart/reload of identical persisted state (unlike a process-local
// revision counter). Consumed by the policy-learning category epoch
// (ADR-0025 §6, epoch scheme v2).
//
// Covered (exactly the state that can change a Lookup*/Matches* result):
//   - the ENTRY SEQUENCE ORDER (QB-2.1: LookupHost/LookupHostAdmin scan
//     s.entries in order and return the FIRST match, so order is
//     resolution-relevant whenever category patterns overlap; entries are
//     framed in sequence, never sorted — a reorder that cannot change any
//     resolution (no overlaps) still changes the identity, an accepted
//     CONSERVATIVE false-stale: safer than missing a real semantic change),
//   - every entry's Name in ORIGINAL case (the resolvers return it verbatim,
//     and downstream consumers key on it),
//   - the BuiltIn flag (it decides admin-tier membership: LookupHostAdmin /
//     MatchesHostAdmin see only BuiltIn=false entries),
//   - the entry's host patterns, lowercased RAW — the trailing dot is KEPT
//     (v3, Codex round 26): the host→category resolver (LookupHost, the path
//     Learning consumes) compares strings.ToLower(pattern) with NO trailing-
//     dot trim while the incoming host IS trimmed, so a "example.com."
//     spelling is a DEAD pattern there and switching a live pattern to it is
//     resolution-relevant — the fingerprint must move. (The category→hosts
//     matcher MatchesHost trims, so for it this is a conservative
//     false-stale — the accepted direction. The two matchers have disagreed
//     on this spelling since before the reverse index existed; the
//     fingerprint mirrors the resolver Learning actually uses.)
//     De-duplicated and sorted — WITHIN-entry host order stays canonical
//     because it can only affect the matchedBy display string, and Learning
//     consumes the resolved category, never matchedBy.
//
// Excluded by contract: process-local counters, timestamps, mutation history,
// map iteration order, host pattern CASE and exact-duplicate patterns
// (matchedBy display only), empty patterns, and display-only or metrics
// state. Framing
// is length-prefixed under fingerprintDomain, so field boundaries are
// unambiguous.
//
// The value is memoized on the semantic-mutation revision: in steady state a
// read is two atomic loads, and the hash is recomputed at most once per
// mutation BATCH by the first reader that needs it (single-flighted through
// fpMu). Computation happens under the READ lock, so it never stalls the
// request path's category lookups; a zero-value store (pre-Load window)
// answers on demand and caches at revision 0.
//
// Freshness is exact, not best-effort: every semantic mutation advances s.rev
// inside the writer's critical section, so a reader that can observe new
// content necessarily observes the advanced revision, misses the memo, and
// recomputes. A cached entry can therefore never describe superseded content
// (s.rev is monotonic, so a revision names exactly one content state). That
// is load-bearing beyond performance — the policy-learning category epoch
// pins this value, and a fingerprint that failed to move after a taxonomy
// edit would leave recommendations reported FRESH against a taxonomy their
// evidence was never observed under.
func (s *Store) ContentFingerprint() string {
	if c := s.fp.Load(); c != nil && c.rev == s.rev.Load() {
		return c.fp
	}
	s.fpMu.Lock()
	defer s.fpMu.Unlock()
	// Re-check: a concurrent reader may have published while we queued.
	if c := s.fp.Load(); c != nil && c.rev == s.rev.Load() {
		return c.fp
	}
	// Read rev and entries under the SAME read lock: no writer can be inside
	// its critical section, so the pair is consistent and the published entry
	// is exactly the content of that revision.
	s.mu.RLock()
	rev := s.rev.Load()
	fp := computeFingerprint(s.entries)
	s.mu.RUnlock()
	s.fp.Store(&fingerprintCache{rev: rev, fp: fp})
	return fp
}

// fingerprintCache is one memoized (revision, fingerprint) pair.
type fingerprintCache struct {
	rev uint64
	fp  string
}

// invalidateFingerprintLocked advances the semantic-mutation revision, which
// both publishes the change signal and invalidates the fingerprint memo.
// Caller must hold s.mu (write) — the unlock that publishes the new content
// also publishes the advanced revision, so value and change signal are never
// out of step.
//
// It deliberately does NOT compute the hash. computeFingerprint is
// O(all host patterns) with per-entry sorting and allocation, and AddHost —
// which the SaaS feed merge calls ONCE PER MERGED HOST (saas_feed.go) — runs
// this inside the write lock every category lookup on the request path
// contends on. Hashing here reintroduced exactly the O(hosts × patterns)
// write-lock stall that addHostToIndexes exists to avoid (measured 17x on the
// shipped default taxonomy and 133x at 50k patterns), and it did so
// unconditionally — including in the default posture, where Policy Learning
// is disabled and nothing ever reads the fingerprint at all.
func (s *Store) invalidateFingerprintLocked() {
	s.rev.Add(1)
	s.gens.Mutated(s.path) // every content change (Load undoes it: markLoadedLocked)
}

// computeFingerprint derives the canonical content hash (see
// ContentFingerprint for the field contract). Pure function of entries.
func computeFingerprint(entries []*Entry) string {
	type frameEntry struct {
		name    string
		builtIn bool
		hosts   []string
	}
	// Entries are framed in s.entries SEQUENCE order (QB-2.1) — the exact
	// order the resolvers scan — so a reorder is an identity change.
	fes := make([]frameEntry, 0, len(entries))
	for _, e := range entries {
		hs := make([]string, 0, len(e.Hosts))
		seen := make(map[string]bool, len(e.Hosts))
		for _, h := range e.Hosts {
			// Mirror LookupHost's comparison exactly: lowercase, NO trailing-
			// dot trim (v3, Codex round 26 — supersedes the earlier trim,
			// which mirrored the category→hosts matcher instead and made a
			// live→dead "example.com"→"example.com." pattern edit invisible
			// to the fingerprint even though it changes what LookupHost — the
			// resolver Learning consumes — returns for that host).
			hl := strings.ToLower(h)
			if hl != "" && !seen[hl] {
				seen[hl] = true
				hs = append(hs, hl)
			}
		}
		sort.Strings(hs)
		fes = append(fes, frameEntry{name: e.Name, builtIn: e.BuiltIn, hosts: hs})
	}
	h := sha256.New()
	var n [8]byte
	frame := func(v string) {
		binary.BigEndian.PutUint64(n[:], uint64(len(v)))
		h.Write(n[:])
		h.Write([]byte(v))
	}
	frame(fingerprintDomain)
	for i := range fes {
		frame(fes[i].name)
		if fes[i].builtIn {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
		binary.BigEndian.PutUint64(n[:], uint64(len(fes[i].hosts)))
		h.Write(n[:])
		for _, hh := range fes[i].hosts {
			frame(hh)
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// New builds a store over entries and its derived host index.
func New(entries []*Entry) *Store {
	s := &Store{entries: entries}
	s.rebuildIndex()
	return s
}

// patternKey is the index key of a configured host pattern, for the forward
// (category→hosts, membership) and the reverse (host→pattern, classification)
// indices alike: the canonical form the request host is matched in —
// hostutil.NormalizeHost (IDNA → A-label, lower-cased, one trailing dot
// removed; RFC 1034 §3.1) of the pattern with surrounding whitespace trimmed.
//
// It must equal the request side's canonicalisation, not just resemble it:
// every probe (MatchesHostNorm, lookupIn) looks up hostutil.NormalizeHost(host),
// so a pattern keyed in any other form is a DEAD pattern. Hosts are stored
// verbatim by Set, ReplaceAll, Load and the API's create/replace, so the old
// key (ToLower+TrimSuffix only) left a Unicode IDN ("bücher.example") or a
// whitespace-padded pattern matching nothing — a category Block rule over it
// enforced nothing — while the signed-feed effective view, which keys the same
// patterns through NormalizeHost(TrimSpace) (BuiltInHostMemberships) and
// documents MatchesHost's exact semantics, matched them. On an IDNA failure
// NormalizeHost falls back to exactly the old key, so a pattern that does not
// IDNA-encode is keyed as before. Stored patterns stay verbatim (matchedBy and
// the persisted/wire form are unchanged); only the index key moves.
//
// It is the single definition because the two directions must agree: package
// main short-circuits a category-group rule to "no match" when no tier
// classifies the host, which is sound only while every member is classified
// (TestPatternKey_ClassificationCoversMembership).
func patternKey(h string) string { return hostutil.NormalizeHost(strings.TrimSpace(h)) }

// rebuildIndex reconstructs every derived index from s.entries and
// invalidates the cached content fingerprint.
// Caller must hold s.mu (write or be the sole owner).
//
// It is the maintenance path for every mutation EXCEPT a single-host append:
// Set/Delete/RemoveHost rebuild wholesale rather than patching individual
// index keys, because the positional hostIndex below cannot be patched
// incrementally for those shapes (deleting a category shifts every later
// entry position; a removed pattern's replacement winner is not enumerable
// from the index). A full rebuild is O(total patterns), but each of those
// mutators also calls Save(), which marshals the entire store to JSON and
// atomically rewrites the file — so the rebuild is noise next to the work
// already being done. AddHost alone folds incrementally (addHostToIndexes):
// the SaaS feed sync calls it once per merged host, and a wholesale rebuild
// there would stall the request path once per host (see that function).
func (s *Store) rebuildIndex() {
	s.invalidateFingerprintLocked()
	idx := make(map[string]map[string]bool, len(s.entries))
	admin := make(map[string]map[string]bool)
	hostIdx := make(map[string]patternRef)
	adminHostIdx := make(map[string]patternRef)
	for ei, e := range s.entries {
		key := strings.ToLower(e.Name)
		set := make(map[string]bool, len(e.Hosts))
		for hi, h := range e.Hosts {
			// ONE key for both directions (patternKey). The forward
			// (membership) set and the reverse (classification) index used
			// to disagree on a trailing dot, so a pattern "example.com." made
			// example.com a MEMBER of its category while no tier CLASSIFIED
			// it; package main's category-group matcher answers "no group"
			// for an unclassified host, so a destCategoryGroup Deny rule let
			// through what the equivalent destCategory rule blocked
			// (fail-open, surfaced by #2016).
			pk := patternKey(h)
			if pk == "" {
				// An empty or whitespace-only pattern names no host. Keyed, it
				// would be reachable by the suffix walk of a host that still
				// ends in a dot after NormalizeHost (it drops only one); the
				// effective view skips it too (BuiltInHostMemberships).
				continue
			}
			set[pk] = true

			ref := patternRef{entry: int32(ei), host: int32(hi)}
			// First declaration wins: entries are walked in order, so an
			// already-present key was declared by an earlier (entry, host)
			// position and therefore outranks this one.
			if _, dup := hostIdx[pk]; !dup {
				hostIdx[pk] = ref
			}
			if !e.BuiltIn {
				if _, dup := adminHostIdx[pk]; !dup {
					adminHostIdx[pk] = ref
				}
			}
		}
		idx[key] = set
		if !e.BuiltIn {
			admin[key] = set
		}
	}
	s.index = idx
	s.adminIndex = admin
	s.hostIndex = hostIdx
	s.adminHostIndex = adminHostIdx
	// Publish the forward pair for the lock-free MatchesHost / MatchesHostAdmin
	// read path. Free here: idx and admin were just built and nothing else
	// references them, so the view aliases rather than copies.
	s.publishForwardLocked()
}

// defaultCategoriesJSON is the embedded SaaS category seed list.
//
//go:embed default_categories.json
var defaultCategoriesJSON []byte

// DefaultEntries returns the built-in hardcoded categories merged with the
// embedded SaaS category seed list.
func DefaultEntries() []*Entry {
	// Start with the built-in hardcoded categories.
	entries := []*Entry{
		{Name: "Social Media", BuiltIn: true, Hosts: []string{
			"facebook.com", "twitter.com", "x.com", "instagram.com",
			"tiktok.com", "linkedin.com", "reddit.com", "snapchat.com", "pinterest.com",
		}},
		{Name: "Malicious", BuiltIn: true, Hosts: []string{
			"malware.com", "phishing.com", "eicar.org",
		}},
		{Name: "News", BuiltIn: true, Hosts: []string{
			"cnn.com", "bbc.com", "bbc.co.uk", "reuters.com", "nytimes.com",
			"theguardian.com", "foxnews.com", "nbcnews.com", "apnews.com",
		}},
		{Name: "Streaming", BuiltIn: true, Hosts: []string{
			"netflix.com", "youtube.com", "twitch.tv", "hulu.com",
			"disneyplus.com", "spotify.com", "primevideo.com",
		}},
		{Name: "Gambling", BuiltIn: true, Hosts: []string{
			"bet365.com", "pokerstars.com", "draftkings.com", "fanduel.com",
		}},
		{Name: "Adult", BuiltIn: true, Hosts: []string{}},
	}

	// Merge embedded SaaS categories (AI, Marketing, Messaging, etc.).
	var saas []Entry
	if json.Unmarshal(defaultCategoriesJSON, &saas) == nil {
		for i := range saas {
			e := &saas[i]
			e.BuiltIn = true
			entries = append(entries, e)
		}
	}
	return entries
}

// DefaultBusinessCategoryNames returns the sorted names of the embedded SaaS
// BUSINESS category seed list ONLY (default_categories.json) — deliberately
// excluding the hardcoded non-business built-ins (Social Media, Malicious,
// News, Streaming, Gambling, Adult). This is the fail-closed seed for the
// policy-learning recommendable-category allowlist (ADR-0025 M4): a category
// must be on this list (or a future governed surface's) before the learning
// engine may propose an Allow rule for it.
func DefaultBusinessCategoryNames() []string {
	var saas []Entry
	if json.Unmarshal(defaultCategoriesJSON, &saas) != nil {
		return nil // fail closed: no parse ⇒ nothing recommendable
	}
	names := make([]string, 0, len(saas))
	for i := range saas {
		if saas[i].Name != "" {
			names = append(names, saas[i].Name)
		}
	}
	sort.Strings(names)
	return names
}

// Load reads categories from a JSON file. If the file does not exist the
// built-in defaults are seeded in memory. The seed restored nothing, so it is
// not authority (CLU-010): it is not written to disk (the next start seeds
// the same deterministic taxonomy; references are by name) and a control
// plane publishes it as absent. The first change proves and persists it.
func (s *Store) Load(path string) error {
	s.path = path
	data, err := os.ReadFile(path) // #nosec G304 -- operator-configured path
	if err != nil {
		if os.IsNotExist(err) {
			s.mutMu.Lock()
			s.mu.Lock()
			s.entries = DefaultEntries()
			s.rebuildIndex()
			s.emptyAuth.Store(false)
			// The seed is never written, and every start rebuilds the same
			// seed from the missing file: memory is not ahead of the file, so
			// the generation ledger does not record later commits as undurable
			// on its account.
			s.markLoadedLocked()
			s.mu.Unlock()
			s.mutMu.Unlock()
			return nil
		}
		return err
	}
	var entries []*Entry
	if err := json.Unmarshal(data, &entries); err != nil {
		return err
	}
	s.mu.Lock()
	s.entries = entries
	s.rebuildIndex()
	s.emptyAuth.Store(true)
	s.markLoadedLocked() // memory is the file
	s.mu.Unlock()
	return nil
}

// Save atomically persists categories to disk. Best-effort legacy wrapper
// (errors discarded — the pre-2D-B contract); the fenced v2 durable
// primitives use the error-returning path and roll back on failure.
func (s *Store) Save() { _ = s.SaveErr() }

// SaveErr is the PUBLIC error-returning persistence entry. It acquires mutMu
// FIRST (the 2D-A commit-boundary doctrine), so a standalone save orders
// against the whole mutation domain and can never observe — let alone
// publish — an in-flight durable mutation's memory. The durable primitives
// already hold mutMu and call saveErrLocked directly; mutMu is not
// reentrant, so an internal SaveErr call from inside the mutation domain
// would deadlock and must never be added.
func (s *Store) SaveErr() error {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	return s.saveErrLocked()
}

// saveErrLocked is the INTERNAL publication helper. LOCK OWNERSHIP CONTRACT:
// the caller MUST hold mutMu. The WHOLE helper runs under saveMu — snapshot
// included — so publications form one monotonic order and each writes the
// state current at its own snapshot. The on-disk format stays the legacy
// bare JSON array (2D-B §7: no new envelope — the optimistic fence is the
// restart-stable ContentFingerprint, derived from content, so nothing
// beyond the content needs to persist).
func (s *Store) saveErrLocked() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	s.mu.RLock()
	path := s.path
	// An unproven taxonomy (empty, or only the seeded built-ins) is never
	// written (CLU-010 R2): the file would parse as a restored list and the
	// next restart would publish it to every data plane as authoritative.
	if path == "" || !s.emptyAuth.Load() {
		s.markSkippedLocked() // memory is what a restart rebuilds from the file as it stands
		s.mu.RUnlock()
		return nil
	}
	data, err := json.MarshalIndent(s.entries, "", "  ")
	gens, gen := s.gens, s.gens.Capture(path)
	s.mu.RUnlock()
	if err != nil {
		return fmt.Errorf("marshal url categories: %w", err)
	}
	// Bucket-4 durability hardening: fileutil.AtomicWrite gives unique
	// tmp + chmod + fsync(file) + rename + best-effort fsync(parent
	// dir) — replaces the previous os.WriteFile+os.Rename which was
	// atomic-via-rename but NOT fsynced (P6.1 UC-1).
	werr := writeFile(path, data, 0o600)
	if werr == nil || errors.Is(werr, fileutil.ErrReplacedNotSynced) {
		gens.Saved(path, gen) // the content landed (an unsynced directory is the ledger's)
	}
	if werr != nil {
		return fmt.Errorf("write url categories: %w", werr)
	}
	return nil
}

// snapshotEntries deep-copies the current entries for the rollback path.
// It returns the authority of exactly those entries (one read lock), the
// pair restoreEntries reinstates together.
func (s *Store) snapshotEntries() ([]*Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Entry, len(s.entries))
	for i, e := range s.entries {
		cp := *e
		cp.Hosts = append([]string(nil), e.Hosts...)
		out[i] = &cp
	}
	return out, s.emptyAuth.Load()
}

// restoreEntries reinstalls a pre-mutation snapshot (rollback). rebuildIndex
// re-derives every index and invalidates the fingerprint memo, so the
// semantic revision returns to the pre-mutation identity automatically (the
// fingerprint is content-derived).
func (s *Store) restoreEntries(prev []*Entry, emptyAuth bool) {
	s.mu.Lock()
	s.entries = prev
	s.rebuildIndex()
	s.emptyAuth.Store(emptyAuth)
	s.mu.Unlock()
}

// proveIfChanged is the ONE place a mutation proves the taxonomy (CLU-010):
// both mutation wrappers (mutateDurable, mutateLegacy) call it after their
// step succeeded and before they persist, and no memory mutator asserts the
// authority itself — so a mutator cannot forget it (Codex P1 on #2216: the
// fenced ReplaceHostsDurable did, and an operator's edit of a seeded
// category was neither persisted nor published). changed is evaluated under
// mu (write): a step that changed nothing — the seed edited to itself, a
// host already present — leaves an unproven taxonomy unproven (R1), so it
// is still neither written nor published. The caller holds mutMu, which
// AllForPublish takes, so no capture observes the contents before their
// authority.
func (s *Store) proveIfChanged(changed func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.emptyAuth.Load() && changed() {
		s.emptyAuth.Store(true)
	}
}

// sameEntryPtrs reports whether a and b hold the same categories, in the
// same order, with the same hosts and built-in flags.
func sameEntryPtrs(a, b []*Entry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].BuiltIn != b[i].BuiltIn || !slices.Equal(a[i].Hosts, b[i].Hosts) {
			return false
		}
	}
	return true
}

// mutateLegacy is the LEGACY mutation wrapper (Set, Delete, AddHost,
// RemoveHost): the step, the proof, best-effort persistence (errors
// discarded — the pre-2D-B contract), all under mutMu. The change test is
// the semantic revision, which a step advances exactly when it changes the
// contents (every memory mutator returns before touching the index when it
// changes nothing). It is O(1) on purpose: the legacy SaaS feed merge calls
// AddHost once per merged host, and a full snapshot compare per call would
// reintroduce the O(hosts x patterns) stall addHostToIndexes exists to
// avoid.
func (s *Store) mutateLegacy(fn func() error) error {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	rev := s.rev.Load()
	if err := fn(); err != nil {
		return err
	}
	s.proveIfChanged(func() bool { return s.rev.Load() != rev })
	_ = s.saveErrLocked() // legacy best-effort persistence
	return nil
}

// mutateDurable is the shared fenced transaction core (2D-B.0a; the 2D-A
// MutateDurable contract transposed to the name-keyed taxonomy):
//
//	fence (optional expected ContentFingerprint) → memory mutation → durable
//	publish → success — all under mutMu, so the comparison, the mutation and
//	the publication are one serialized transaction (no TOCTOU) and no other
//	writer or standalone save can interleave.
//
// Fence mismatch ⇒ *RevisionConflictError (nothing ran). fn error ⇒ rollback,
// nothing changed. Persist failure ⇒ rollback + ErrPersist — memory AND a
// restart both see the pre-mutation taxonomy, so a failed durable mutation
// can never be recomposed into the effective policy view by a caller that
// honors the error. ErrReplacedNotSynced follows the landed-content
// doctrine: the renamed file already carries the new taxonomy, so memory is
// kept and success reported.
func (s *Store) mutateDurable(expectedRev *string, fn func() error) error {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	if expectedRev != nil {
		if cur := s.ContentFingerprint(); *expectedRev != cur {
			return &RevisionConflictError{Current: cur, Asserted: *expectedRev}
		}
	}
	prev, prevAuth := s.snapshotEntries()
	clean := !s.aheadNow() // memory equals the file before the mutation (mutMu held)
	if err := fn(); err != nil {
		return err // memory-only mutators are atomic per operation; nothing landed
	}
	s.proveIfChanged(func() bool { return !sameEntryPtrs(prev, s.entries) })
	if err := s.saveErrLocked(); err != nil {
		if errors.Is(err, fileutil.ErrReplacedNotSynced) {
			obs.Warnf("URLCategories: mutation persisted but parent-dir sync failed: %v", err)
			return nil
		}
		s.restoreEntries(prev, prevAuth)
		s.markRevertedIf(clean)
		return fmt.Errorf("%w: %w", ErrPersist, err)
	}
	return nil
}

// AdoptSeed makes the current, unproven taxonomy (the seeded built-ins and
// UT1 names) authority as it stands (CLU-010 seeded-configuration adoption)
// and persists it through the durable save. check runs under the mutation
// lock with the current entries; its error refuses the adoption unchanged
// (the caller's content fence). It reports false, with no error, when the
// taxonomy is already authority (nothing to adopt). A failed save takes the
// authority back (mutMu serializes every writer, so nothing changed in
// between) and returns ErrPersist; ErrReplacedNotSynced landed the content
// and is success.
func (s *Store) AdoptSeed(check func(current []Entry) error) (bool, error) {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	clean := !s.aheadNow() // memory equals the file before the adoption (mutMu held)
	s.mu.Lock()
	if s.emptyAuth.Load() {
		s.mu.Unlock()
		return false, nil
	}
	if err := check(s.allLocked()); err != nil {
		s.mu.Unlock()
		return false, err
	}
	s.emptyAuth.Store(true)
	s.gens.Mutated(s.path) // the file is behind memory until the save lands
	s.mu.Unlock()
	if err := s.saveErrLocked(); err != nil && !errors.Is(err, fileutil.ErrReplacedNotSynced) {
		s.mu.Lock()
		s.emptyAuth.Store(false)
		s.mu.Unlock()
		s.markRevertedIf(clean)
		return false, fmt.Errorf("%w: %w", ErrPersist, err)
	}
	return true, nil
}

// CreateDurable is the fenced v2 "create category" primitive — STRICT create
// (2D-B §10): an existing case-insensitive name is refused with ErrNameExists,
// never silently updated. Enforces MaxHostsPerCategory.
func (s *Store) CreateDurable(expectedRev *string, name string, hosts []string) error {
	return s.mutateDurable(expectedRev, func() error {
		if len(hosts) > MaxHostsPerCategory {
			return ErrTooManyHosts
		}
		if hosts == nil {
			hosts = []string{}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, e := range s.entries {
			if strings.EqualFold(e.Name, name) {
				return ErrNameExists
			}
		}
		s.entries = append(s.entries, &Entry{Name: name, Hosts: hosts, BuiltIn: false})
		s.rebuildIndex()
		return nil
	})
}

// ReplaceHostsDurable is the fenced v2 "replace category hosts" primitive.
// The category must exist; its BuiltIn flag is preserved INSIDE the
// transaction (the legacy handler's read-then-write of the flag had a
// window). Enforces MaxHostsPerCategory (the legacy PUT lacked the cap —
// 2D-B §11 closes the contract at the store boundary).
func (s *Store) ReplaceHostsDurable(expectedRev *string, name string, hosts []string) error {
	return s.mutateDurable(expectedRev, func() error {
		if len(hosts) > MaxHostsPerCategory {
			return ErrTooManyHosts
		}
		if hosts == nil {
			hosts = []string{}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, e := range s.entries {
			if strings.EqualFold(e.Name, name) {
				if !slices.Equal(e.Hosts, hosts) { // an identical list is no change
					e.Hosts = hosts
					s.rebuildIndex()
				}
				return nil
			}
		}
		return fmt.Errorf("category %q not found", name)
	})
}

// DeleteDurable is the fenced v2 "delete category" primitive.
func (s *Store) DeleteDurable(expectedRev *string, name string) error {
	return s.mutateDurable(expectedRev, func() error { return s.deleteMem(name) })
}

// AddHostDurable is the fenced v2 single-host add. Enforces the post-mutation
// MaxHostsPerCategory bound (the legacy AddHost could grow past the cap).
func (s *Store) AddHostDurable(expectedRev *string, category, host string) error {
	return s.mutateDurable(expectedRev, func() error { return s.addHostMem(category, host) })
}

// RemoveHostDurable is the fenced v2 single-host remove.
func (s *Store) RemoveHostDurable(expectedRev *string, category, host string) error {
	return s.mutateDurable(expectedRev, func() error { return s.removeHostMem(category, host) })
}

// BuiltInFlag reports whether the named category (case-insensitive) exists
// and carries the BuiltIn flag. Cheap read accessor — no host copying.
func (s *Store) BuiltInFlag(name string) (builtIn, found bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.entries {
		if strings.EqualFold(e.Name, name) {
			return e.BuiltIn, true
		}
	}
	return false, false
}

// EmptyAuthoritative reports whether an EMPTY category set is a real state
// rather than a failed or missing restore: true once Load parsed an existing file, or once any
// mutation has changed the contents in this process. A cluster control plane
// publishes an empty list as an explicit clear only when this is true
// (CLU-010); otherwise it is sent as absent and data planes keep their copy.
func (s *Store) EmptyAuthoritative() bool { return s.emptyAuth.Load() }

// All returns a copy of all category entries.
func (s *Store) All() []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.allLocked()
}

// AllForPublish returns All and the empty authority read under ONE
// lock (CLU-010): the control plane's capture decides whether an empty list
// is a clear from the authority of exactly the contents it publishes. Every
// write of the authority happens under the same lock, in the critical
// section that writes the contents it describes; reading the two with
// separate calls would let a failed first write interleave and publish [] for
// a change that was rolled back.
//
// It also observes only COMPLETED durable mutations: it takes mutMu, which
// mutateDurable holds across apply → persist → rollback, so a
// capture can never publish a mutation whose write then fails and is rolled
// back (a phantom entry, or the wipe of the last one, that nothing would
// republish). Lock order mutMu → mu, as every writer. Never call it while
// holding mutMu.
func (s *Store) AllForPublish() ([]Entry, bool) {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.allLocked(), s.emptyAuth.Load()
}

// allLocked is All's body; the caller holds mu (read or write).
func (s *Store) allLocked() []Entry {
	out := make([]Entry, len(s.entries))
	for i, e := range s.entries {
		cp := *e
		cp.Hosts = append([]string(nil), e.Hosts...)
		out[i] = cp
	}
	return out
}

// SnapshotWithRevision returns a copy of all category entries TOGETHER WITH
// the semantic ContentFingerprint of exactly those entries, captured under one
// hold of the read lock (2D-B final coherency correction, Blocker A). All()
// followed by ContentFingerprint() is two independent reads — a writer landing
// between them hands the caller superseded rows paired with the successor's
// revision, and a client editing from that pair passes the fence against
// content it never saw. This is the ONLY read the v2 state contract may use.
//
// COMMITTED-SNAPSHOT rule (transactional-read correction): the snapshot also
// acquires mutMu FIRST, so a management read can never observe an IN-FLIGHT
// durable transaction — mutateDurable mutates memory inside fn (releasing mu)
// before the durable publication, and a persist failure rolls the memory
// back, so a snapshot taken in that window would describe taxonomy that was
// never durably acknowledged, never recomposed into the effective view, and
// may vanish on rollback. A management GET describes committed/current
// management truth, not intermediate mutation memory; it waits for the open
// transaction to reach success or rollback. This is a COLD admin read — the
// hot-path lookups (LookupHost/MatchesHost/ContentFingerprint) never touch
// mutMu.
//
// Lock order is the store's established order: mutMu → fpMu → mu. fpMu is
// held so the memo single-flight stays intact (a valid memo is reused; a
// computed pair is published for the next reader), and the entries copy
// happens under the SAME mu.RLock as the rev/fingerprint capture, so no
// writer's critical section can land between the rows and the revision that
// names them.
func (s *Store) SnapshotWithRevision() (entries []Entry, revision string) {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	s.fpMu.Lock()
	defer s.fpMu.Unlock()
	s.mu.RLock()
	out := make([]Entry, len(s.entries))
	for i, e := range s.entries {
		cp := *e
		cp.Hosts = append([]string(nil), e.Hosts...)
		out[i] = cp
	}
	rev := s.rev.Load()
	var fp string
	if c := s.fp.Load(); c != nil && c.rev == rev {
		fp = c.fp
	} else {
		fp = computeFingerprint(s.entries)
	}
	s.mu.RUnlock()
	s.fp.Store(&fingerprintCache{rev: rev, fp: fp})
	return out, fp
}

// ValidateEntries is the CANONICAL full-set bulk validation seam (2D-B final
// correction, Blocker C): every category in a bulk candidate must satisfy the
// same MaxHostsPerCategory bound the admin write paths enforce (raw len, the
// exact check setMem/addHostMem/CreateDurable/ReplaceHostsDurable apply).
// Every RUNTIME bulk installer — cluster snapshot apply, config import,
// config-version rollback — must judge its whole candidate through this (or
// ReplaceAllChecked) BEFORE installing anything: an over-cap category rejects
// the WHOLE candidate, never truncated, never partially applied. Startup Load
// is the one deliberate exemption (legacy compatibility: a pre-cap on-disk
// file keeps loading; no runtime path may re-create what it grandfathers).
func ValidateEntries(entries []Entry) error {
	for i := range entries {
		if len(entries[i].Hosts) > MaxHostsPerCategory {
			return fmt.Errorf("category %q has %d hosts: %w", entries[i].Name, len(entries[i].Hosts), ErrTooManyHosts)
		}
	}
	return nil
}

// ReplaceAllChecked validates the whole candidate through ValidateEntries and
// installs it only when every category passes — the checked bulk installer
// runtime callers must use. On error NOTHING changes (whole-candidate
// reject; the store keeps serving its current taxonomy).
func (s *Store) ReplaceAllChecked(cats []Entry) error {
	if err := ValidateEntries(cats); err != nil {
		return err
	}
	s.ReplaceAll(cats)
	return nil
}

// ReplaceAllCheckedFromPeer is ReplaceAllChecked for a taxonomy received in a
// peer's configuration snapshot.
// A non-nil list in a peer's configuration snapshot (the cluster leader's,
// or an HA peer's) IS the leader's authority: the leader publishes only
// proven lists and sends an unproven one as absent. So this install asserts
// authority even when the contents equal this node's own unproven seed — an
// HA standby holding the same seed as a list the leader adopted must, once
// promoted, publish it. Only the snapshot-apply path calls it; a local
// rollback or import keeps the "only a change proves" rule (CLU-010 R1).
func (s *Store) ReplaceAllCheckedFromPeer(cats []Entry) error {
	if err := ValidateEntries(cats); err != nil {
		return err
	}
	s.replaceAll(cats, true)
	return nil
}

// ReplaceAll atomically replaces all categories. Holds mutMu so a bulk
// install orders against the v2 revision fence and the publication/commit
// boundary (2D-B §12); memory-only — the callers' separate Save() reacquires
// the domain and publishes the current committed state.
//
// UNCHECKED: it does not enforce MaxHostsPerCategory, for exactly one caller
// class — startup Load's legacy-compatibility installs (and tests). Every
// RUNTIME bulk path (cluster snapshot apply, config import, rollback) must go
// through ReplaceAllChecked / ValidateEntries instead (Blocker C).
func (s *Store) ReplaceAll(cats []Entry) { s.replaceAll(cats, false) }

// replaceAll is ReplaceAll's body; peer asserts authority whatever the
// contents (ReplaceAllCheckedFromPeer).
func (s *Store) replaceAll(cats []Entry, peer bool) {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	s.mu.Lock()
	// Only a change asserts authority (CLU-010 R1): a taxonomy installed over
	// an identical one (an empty one over an empty one, the seed over the
	// seed — a rollback or import of a version captured before any change)
	// keeps the authority it had. A peer's taxonomy is authority as sent.
	if peer || !sameEntries(s.entries, cats) {
		s.emptyAuth.Store(true)
	}
	s.entries = make([]*Entry, len(cats))
	for i := range cats {
		cp := cats[i]
		cp.Hosts = append([]string(nil), cats[i].Hosts...)
		s.entries[i] = &cp
	}
	s.rebuildIndex()
	s.mu.Unlock()
}

// sameEntries reports whether cur and next hold the same categories, in the
// same order, with the same hosts and built-in flags.
func sameEntries(cur []*Entry, next []Entry) bool {
	if len(cur) != len(next) {
		return false
	}
	for i, e := range cur {
		n := &next[i]
		if e.Name != n.Name || e.BuiltIn != n.BuiltIn || !slices.Equal(e.Hosts, n.Hosts) {
			return false
		}
	}
	return true
}

// SeedBuiltInNames adds an empty built-in category for each name the store
// does not hold (case-insensitive) and returns how many it added. It is a
// SEED (start-up's UT1 names, so the GUI lists them), not a change: the
// authority stays as it was (CLU-010), so a seed-only taxonomy stays unproven
// and is neither published nor persisted, and a restored one stays proven.
func (s *Store) SeedBuiltInNames(names []string) int {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	// A seed is not a change the file must catch up with: every start seeds
	// the same names again. A store that was not ahead stays not ahead.
	clean := !s.gens.IsAhead(s.path)
	have := make(map[string]bool, len(s.entries))
	for _, e := range s.entries {
		have[strings.ToLower(e.Name)] = true
	}
	added := 0
	for _, name := range names {
		if name == "" || have[strings.ToLower(name)] {
			continue
		}
		have[strings.ToLower(name)] = true
		s.entries = append(s.entries, &Entry{Name: name, Hosts: []string{}, BuiltIn: true})
		added++
	}
	if added > 0 {
		s.rebuildIndex()
		if clean {
			s.markLoadedLocked()
		}
	}
	return added
}

// Set creates or replaces the host list for a named category. LEGACY
// upsert wrapper (pre-2D-B contract preserved for old callers): mutation +
// best-effort persistence, errors discarded. The fenced v2 path uses
// CreateDurable (strict create) / ReplaceHostsDurable instead.
func (s *Store) Set(name string, hosts []string, builtIn bool) error {
	if name == "" {
		return fmt.Errorf("category name must not be empty")
	}
	return s.mutateLegacy(func() error { return s.setMem(name, hosts, builtIn) })
}

// setMem is the memory-only upsert core. Caller holds mutMu. Enforces the
// MaxHostsPerCategory bound at the store boundary (2D-B §11 — the legacy PUT
// had no cap).
func (s *Store) setMem(name string, hosts []string, builtIn bool) error {
	if len(hosts) > MaxHostsPerCategory {
		return ErrTooManyHosts
	}
	if hosts == nil {
		hosts = []string{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if !strings.EqualFold(e.Name, name) {
			continue
		}
		if !slices.Equal(e.Hosts, hosts) { // an identical list is no change
			e.Hosts = hosts
			s.rebuildIndex()
		}
		return nil
	}
	s.entries = append(s.entries, &Entry{Name: name, Hosts: hosts, BuiltIn: builtIn})
	s.rebuildIndex()
	return nil
}

// Delete removes a category by name. Returns an error if not found. LEGACY
// wrapper: mutation + best-effort persistence.
func (s *Store) Delete(name string) error {
	return s.mutateLegacy(func() error { return s.deleteMem(name) })
}

// deleteMem is the memory-only delete core. Caller holds mutMu.
func (s *Store) deleteMem(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, e := range s.entries {
		if !strings.EqualFold(e.Name, name) {
			continue
		}
		s.entries = append(s.entries[:i], s.entries[i+1:]...)
		s.rebuildIndex()
		return nil
	}
	return fmt.Errorf("category %q not found", name)
}

// AddHost appends a host to the named category (no-op if already present).
// LEGACY wrapper: mutation + best-effort persistence per call — the SaaS
// legacy feed merge calls it once per merged host, so the memory mutation
// must stay the incremental-index fold (addHostToIndexes), never a wholesale
// rebuild.
func (s *Store) AddHost(category, host string) error {
	return s.mutateLegacy(func() error { return s.addHostMem(category, host) })
}

// addHostMem is the memory-only single-host add core. Caller holds mutMu.
// Enforces the post-mutation MaxHostsPerCategory bound (2D-B §11 — a
// single-host add could previously grow a category past the cap).
func (s *Store) addHostMem(category, host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(category)
	for ei, e := range s.entries {
		if !strings.EqualFold(e.Name, category) {
			continue
		}
		host = hostutil.NormalizeHost(strings.TrimSpace(host))
		if s.index[key][host] {
			return nil // already present
		}
		if len(e.Hosts)+1 > MaxHostsPerCategory {
			return ErrTooManyHosts
		}
		e.Hosts = append(e.Hosts, host)
		s.addHostToIndexes(ei, e, key, host)
		// Incremental index patch above; the semantic identity still moves, so
		// invalidate the fingerprint memo. O(1) by contract — see
		// invalidateFingerprintLocked and addHostToIndexes.
		s.invalidateFingerprintLocked()
		return nil
	}
	return fmt.Errorf("category %q not found", category)
}

// cloneOuter copies one forward index's OUTER map, ALIASING every inner host
// set. Aliasing is correct — and is the whole point — because an inner set
// reachable from a published forwardView is never mutated in place: rebuildIndex
// builds each one fresh and addHostToIndexes replaces the one it touches.
func cloneOuter(src map[string]map[string]bool, hint int) map[string]map[string]bool {
	dst := make(map[string]map[string]bool, hint+1)
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// addHostToIndexes folds ONE host just APPENDED to s.entries[ei].Hosts into
// every derived index, instead of rebuilding the whole taxonomy.
//
// Rebuilding here would be correct but pathological: the legacy SaaS feed
// sync calls AddHost once per merged host (saas_feed.go), so a large feed
// update would rebuild the ENTIRE index once per added host while holding the
// write lock — stalling the request path's RLock for O(hosts × patterns)
// total (the exact stall flagged as P1 on PR #1171). An APPEND is uniquely
// well-behaved: it adds one candidate at the END of one entry's host list, so
// no existing (entry, host) position shifts and the only reverse-index key
// whose winner can change is this pattern's — and only if the new position
// precedes the current holder in scan order. Removal has no such property,
// which is why RemoveHost/Delete/Set still rebuild wholesale.
//
// Lock discipline mirrors rebuildIndex exactly: the forward indices are probed
// with NO lock at all by MatchesHost/MatchesHostAdmin, through the immutable
// forwardView, so BOTH levels are cloned-and-swapped here rather than mutated
// in place — the touched category's inner host set (as it always was) and now
// the outer map too, which the published view aliases. The reverse indices are
// still only ever probed under RLock (lookupIn), so an in-place insert under
// the write lock remains safe for them.
//
// Degenerate config note: with DUPLICATE category names (already-recorded
// review follow-up; first-wins vs last-wins was inconsistent before the
// index existed), a wholesale rebuild keys the forward set off the LAST
// duplicate while this fold extends the currently-published set. AddHost
// targets the FIRST duplicate either way, so the fold's result is the more
// self-consistent of the two; no supported configuration reaches this.
func (s *Store) addHostToIndexes(ei int, e *Entry, key, host string) {
	set := make(map[string]bool, len(s.index[key])+1)
	for h := range s.index[key] {
		set[h] = true
	}
	pk := patternKey(host)
	if pk == "" {
		return // names no host; rebuildIndex skips it too
	}
	set[pk] = true

	// CLONE-then-swap the OUTER map, never assign into it: the live outer map
	// is aliased by the currently published forwardView, so `s.index[key] = set`
	// would mutate a map concurrent readers are probing. The clone is
	// O(categories) with the inner sets ALIASED — see forwardView.
	//
	// adminIndex is cloned only when this entry is admin-created, because that
	// is the only case the statement below touches it. That asymmetry is the
	// bulk path: the legacy SaaS feed sync merges into BuiltIn=true categories,
	// so the per-host loop clones ONE outer map, not two.
	idx := cloneOuter(s.index, len(s.index))
	idx[key] = set
	s.index = idx
	if !e.BuiltIn {
		admin := cloneOuter(s.adminIndex, len(s.adminIndex))
		admin[key] = set
		s.adminIndex = admin
	}

	// The reverse key is the same patternKey as the forward set above (see
	// rebuildIndex).
	// #nosec G115 -- slice indices: non-negative and bounded by len
	ref := patternRef{entry: int32(ei), host: int32(len(e.Hosts) - 1)}
	if cur, dup := s.hostIndex[pk]; !dup || ref.less(cur) {
		s.hostIndex[pk] = ref
	}
	if !e.BuiltIn {
		if cur, dup := s.adminHostIndex[pk]; !dup || ref.less(cur) {
			s.adminHostIndex[pk] = ref
		}
	}

	// LAST, so the view is only ever published over a COMPLETED fold. The
	// reverse indices above are not in the view today and are reachable only
	// under s.mu, so publishing earlier would be correct too — but a publish
	// placed at the end stays correct if the view is ever widened to cover
	// them, and it costs nothing to put it where it cannot be wrong.
	s.publishForwardLocked()
}

// RemoveHost deletes a host from the named category. LEGACY wrapper:
// mutation + best-effort persistence.
func (s *Store) RemoveHost(category, host string) error {
	return s.mutateLegacy(func() error { return s.removeHostMem(category, host) })
}

// removeHostMem is the memory-only single-host remove core. Caller holds mutMu.
func (s *Store) removeHostMem(category, host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if strings.EqualFold(e.Name, category) {
			host = hostutil.NormalizeHost(strings.TrimSpace(host))
			for i, h := range e.Hosts {
				if patternKey(h) != host {
					continue
				}
				e.Hosts = append(e.Hosts[:i], e.Hosts[i+1:]...)
				s.rebuildIndex()
				return nil
			}
			return fmt.Errorf("host %q not in category %q", host, category)
		}
	}
	return fmt.Errorf("category %q not found", category)
}

// GetByName finds a category by name (case-insensitive). Returns the live
// entry pointer (callers treat it as read-only outside the store's lock —
// pre-extraction contract preserved).
func (s *Store) GetByName(name string) *Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.entries {
		if strings.EqualFold(e.Name, name) {
			return e
		}
	}
	return nil
}

// ─── Category index keys ──────────────────────────────────────────────────────

// maxInlineCategoryKey sizes the stack scratch the callers hand categoryKey to
// case-fold a category name into. The longest shipped name is 24 bytes
// ("Automation & Integration"); 64 covers every realistic admin-created name
// and anything longer simply takes the allocating fallback.
const maxInlineCategoryKey = 64

// categoryKey folds cat into the form rebuildIndex keys the host-set indexes by
// — strings.ToLower(name) — WITHOUT allocating, on either path.
//
// This is the per-RULE half of destination-category resolution: package main's
// hostCatScratch.matchesCategory calls MatchesHost/MatchesHostAdmin once per
// category-scoped access rule per proxied request, and deliberately does not
// memoize the result because — in its own words — they "are index lookups
// (O(labels)), not scans", so memoizing would trade a cheap map probe for a map
// allocation. That reasoning is right and the probe was not actually cheap:
// both entry points spelled the key strings.ToLower(string(cat)), which
// allocates whenever the name carries an uppercase letter — and ALL 21 shipped
// SaaS category names do. So a rulebase with N category rules charged N heap
// allocations to every proxied request in order to re-derive a value that is
// pure CONFIGURATION: the rule's category name is fixed when the admin writes
// the rule and is identical on every request that consults it.
//
// The fix keeps the key derivation where it is (the alternative — precomputing
// a folded key onto PolicyRule — would put a urlcat implementation detail into
// the policy struct and leave every other caller of these two methods paying
// the allocation) and makes it free instead: for a short ASCII name the folded
// bytes go into the CALLER's stack array and the probe is spelled
// idx[string(b)] on it, which the compiler resolves against the bytes directly
// — no copy, no allocation, and therefore no escape, so the array stays on the
// stack.
//
// TWO RETURN FORMS, BECAUSE ONE WOULD COST ONE OF THE TWO PATHS.
// The obvious shape is a single []byte, which forces the fallback to spell
// itself []byte(strings.ToLower(cat)). Strings are immutable, so that
// conversion COPIES, and measured against the pre-optimization code it is a
// REGRESSION rather than a smaller win: an already-lowercase name past the
// buffer goes 0 allocations → 1, and an uppercase or non-ASCII one goes 1 → 2.
// The admin API accepts category names up to 256 bytes (ui_policy.go), so a
// name past maxInlineCategoryKey is ordinary configuration, not a corner case,
// and a rule carrying one pays that on every proxied request (Codex review,
// PR #1410). So the fallback keeps the STRING strings.ToLower already produced
// and is probed as a string; only the inline path uses bytes.
//
// THE FOLD STAYS OUTSIDE s.mu, AND THAT IS MEASURED, NOT ASSUMED.
// Folding inside the read lock reads more simply — one helper taking (idx, cat),
// one call per entry point — and the hold it adds looks negligible: a bounded
// loop over at most maxInlineCategoryKey bytes, on a lock where readers do not
// block readers and the only writers are admin-rate category CRUD. It is not
// negligible. Interleaved same-run comparisons of the two shapes (n=11 each,
// identical except for where the fold runs) put the hoisted form ahead on the
// 4-way parallel path in both rounds with NON-OVERLAPPING distributions:
// 83.8 vs 91.4 ns/op on a quiet box and 125.8 vs 155.0 ns/op on a busier one.
// The serial path is unchanged either way. (Since forwardView the probe takes
// no lock at all, so the shared helper matchesHostIn now carries the fold with
// no critical section to lengthen; the measurement above is why it was not
// folded into one under the old RLock.)
//
// Quote the RATIO, never those absolutes: between the two rounds the box drifted
// by half again, which is precisely why both arms must be timed in ONE run. An
// earlier cross-run reading of this same question said "53%" and was wrong by an
// order of magnitude — the arms had simply been measured minutes apart.
//
// The returned inline slice ALIASES buf, so it is valid only inside the
// caller's frame — all a map probe needs. useInline discriminates explicitly
// rather than leaving the caller to test inline == nil. A nil test would in fact
// be correct — the fallback is the only path that returns nil, and an empty
// category name folds to buf[:0], which is non-nil — but it is correct only
// BECAUSE of that second clause, which a reader has to know to trust it. The
// bool says what is meant without resting on it.
//
// Semantics are unchanged, exactly: for a pure-ASCII name strings.ToLower is
// byte-wise 'A'-'Z' + 32, which is what lowerASCIIInto writes; anything
// non-ASCII falls back to strings.ToLower itself, so Unicode folding is still
// done by the standard library and never reimplemented here.
func categoryKey(buf []byte, cat string) (inline []byte, str string, useInline bool) {
	if n := len(cat); n <= len(buf) {
		if lowerASCIIInto(buf[:n], cat) {
			return buf[:n], "", true
		}
	}
	return nil, strings.ToLower(cat), false
}

// lowerASCIIInto writes the ASCII-lowercased form of s into dst (which the
// caller sizes to len(s)) and reports whether s was pure ASCII. It returns
// false at the FIRST non-ASCII byte, leaving dst partially written — the caller
// discards it and falls back to strings.ToLower, so a partial write is never
// observable.
func lowerASCIIInto(dst []byte, s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf {
			return false
		}
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst[i] = c
	}
	return true
}

// MatchesHost checks whether host belongs to the named URL category.
// Uses the pre-built index for O(labels) lookup instead of O(N×M) iteration.
//
// It is the NORMALIZING wrapper over MatchesHostNorm: host is canonicalized
// here and the membership decision is made there. Callers that already hold
// hostutil.NormalizeHost(host) — the per-request policy scan does, see
// MatchesHostNorm — should call that directly and skip this.
func (s *Store) MatchesHost(cat Category, host string) bool {
	return s.MatchesHostNorm(cat, hostutil.NormalizeHost(host))
}

// MatchesHostNorm is MatchesHost over a host the CALLER has already run through
// hostutil.NormalizeHost. It is the per-rule entry point for the policy hot
// path. LOCK-FREE: it probes the published forwardView, never s.mu.
//
// Why it exists: package main's hostCatScratch.matchesCategory
// (policy_hostcat.go) calls a membership matcher once per category-scoped
// access rule per proxied request, and MatchesHost re-canonicalized the SAME
// destination on every one of those calls. Normalization is a pure function of
// the host, so it is request-invariant — the same class of value as the
// normalized host, the parsed client IP and the one clock read that Evaluate
// already hoists out of its rule scan, and the most expensive of them:
// measured at 45.97 ns against MatchesHost's 105.8 ns total, i.e. 43% of the
// probe was re-deriving a value the scan already had (that measurement predates
// forwardView; the RLock it then included was ~10 ns of it).
//
// The hoist needs NO idempotence assumption about NormalizeHost, which is what
// makes it a pure cost change: the value matched against is
// hostutil.NormalizeHost(host) either way — the same function applied to the
// same input — so only WHERE it is computed moves. Equivalence is pinned
// against this file's own wrapper by urlcat_matcheshost_norm_test.go (named
// shapes + randomized sweep + FuzzMatchesHostNorm), so a future change to
// either body that breaks the identity fails the build.
func (s *Store) MatchesHostNorm(cat Category, normHost string) bool {
	v := s.forward()
	if v == nil {
		return false
	}
	return matchesHostIn(v.index, cat, normHost)
}

// MatchesHostAdmin is MatchesHost restricted to admin-created (BuiltIn=false)
// categories. The signed-feed F3b-4 policy path consults this so the built-in /
// embedded SaaS taxonomy is served exclusively by the atomic effective view and
// never double-served (or served stale) from this store after a signed
// activation supersedes it. Same normalization + exact-then-suffix semantics as
// MatchesHost, and LOCK-FREE on the same contract.
func (s *Store) MatchesHostAdmin(cat Category, host string) bool {
	return s.MatchesHostAdminNorm(cat, hostutil.NormalizeHost(host))
}

// MatchesHostAdminNorm is MatchesHostAdmin over an already-normalized host —
// the admin-tier twin of MatchesHostNorm, and the entry point the policy scan
// uses when the signed-feed effective view is armed. See MatchesHostNorm for
// why the normalization is hoisted to the caller. LOCK-FREE, as MatchesHostNorm.
func (s *Store) MatchesHostAdminNorm(cat Category, normHost string) bool {
	v := s.forward()
	if v == nil {
		return false
	}
	return matchesHostIn(v.adminIndex, cat, normHost)
}

// matchesHostIn is the SHARED probe body behind MatchesHostNorm and
// MatchesHostAdminNorm (and so, through them, MatchesHost and MatchesHostAdmin):
// fold the category key without allocating (categoryKey), then
// exact-then-every-suffix membership of the ALREADY-NORMALIZED normHost against
// ONE forward index taken from an already-loaded forwardView. Sharing it keeps
// the entry points from drifting apart; idx is immutable (see forwardView), so
// no lock is needed and none is taken. The walk deliberately does NOT stop at
// the first key that carries any category — see MatchesHostAdmin's callers and
// effectiveCategoryView.MatchesCategory, which reproduce the same grammar.
func matchesHostIn(idx map[string]map[string]bool, cat Category, normHost string) bool {
	var keyBuf [maxInlineCategoryKey]byte
	inlineKey, strKey, inlineOK := categoryKey(keyBuf[:], string(cat))

	var hostSet map[string]bool
	if inlineOK {
		hostSet = idx[string(inlineKey)]
	} else {
		hostSet = idx[strKey]
	}
	if hostSet == nil {
		return false
	}
	// Exact match.
	if hostSet[normHost] {
		return true
	}
	// Subdomain match: foo.example.com → check "example.com", "com", etc.
	for i, ch := range normHost {
		if ch == '.' && hostSet[normHost[i+1:]] {
			return true
		}
	}
	return false
}

// LookupHostAdmin is LookupHost restricted to admin-created (BuiltIn=false)
// categories (the admin layer of the F3b-4 source-aware resolution). Same
// exact-or-subdomain grammar as LookupHost.
func (s *Store) LookupHostAdmin(host string) (category, matchedBy string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lookupIn(s.adminHostIndex, host)
}

// BuiltInHostCategories returns a normalized host→category map over the
// BuiltIn=true entries (the embedded/seeded SaaS taxonomy + rule-vocabulary
// built-ins). It is the initial effective-view baseline for the signed feed:
// building it from the live store — not the compiled DefaultEntries — preserves
// any admin host-additions to built-in categories and any legacy-merged SaaS
// hosts already persisted. Empty-host entries (e.g. UT1 name-seeds) contribute
// nothing.
//
// A host that appears under SEVERAL built-in categories (the shipped taxonomy
// has such hosts — e.g. linkedin.com is both "Social Media" and
// "HR & Recruiting") collapses to ONE category here, because the map shape
// admits only one. FIRST entry wins, matching the entry-order precedence
// LookupHost applies when it scans s.entries top-down — so the collapsed value
// is the same category the pre-effective-view classification path returned.
// (It used to be LAST-wins, which silently changed which category a
// multi-category host classified as once the effective view went on the policy
// path.)
//
// This map is a CLASSIFICATION view ("what is this host?") and is lossy by
// construction. Never answer a MEMBERSHIP question ("is this host in category
// C?") from it — use BuiltInHostMemberships, which keeps every category.
func (s *Store) BuiltInHostCategories() map[string]string {
	out := make(map[string]string)
	for h, cats := range s.BuiltInHostMemberships() {
		out[h] = cats[0]
	}
	return out
}

// BuiltInHostMemberships returns a normalized host→categories map over the
// BuiltIn=true entries, keeping EVERY category a host belongs to rather than
// collapsing to one. Per-host category lists are in s.entries order (so index 0
// is the classification winner BuiltInHostCategories reports) and deduplicated.
//
// It is the membership source for the signed-feed effective view: MatchesHost
// answers "is host in category C?" across the full many-to-many taxonomy, and
// an effective view built from the collapsed single-category map cannot answer
// that question without losing a category — which drops a policy rule keyed on
// the losing category (a fail-open). Empty-host entries contribute nothing.
func (s *Store) BuiltInHostMemberships() map[string][]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][]string)
	for _, e := range s.entries {
		if !e.BuiltIn {
			continue
		}
		for _, h := range e.Hosts {
			nh := hostutil.NormalizeHost(strings.TrimSpace(h))
			if nh == "" {
				continue
			}
			if !containsFold(out[nh], e.Name) {
				out[nh] = append(out[nh], e.Name)
			}
		}
	}
	return out
}

// containsFold reports whether cats already holds name (case-insensitively —
// category comparison everywhere else in the taxonomy is case-insensitive, so
// two entries differing only in case must not both be recorded).
func containsFold(cats []string, name string) bool {
	for _, c := range cats {
		if strings.EqualFold(c, name) {
			return true
		}
	}
	return false
}

// LookupHost resolves a hostname to its category (exact + suffix match),
// returning the original-case category name and the pattern that matched.
// matchedBy is the admin's configured pattern verbatim, not a normalized form
// (admin URL-lookup API contract) — hence the index resolves back through
// s.entries rather than answering from a lowercase key.
func (s *Store) LookupHost(host string) (category, matchedBy string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lookupIn(s.hostIndex, host)
}

// lookupIn resolves host against one of the reverse pattern indices. Caller
// must hold s.mu.
//
// Why this is not the nested scan it replaced: LookupHost is not an
// admin-API-only call. package main's lookupHostCategory (policy.go) reaches
// it, and categoryGroupMatchesHostRule (categorygroup.go) reaches THAT once
// per proxied request for every enabled access rule carrying a
// DestCategoryGroup — so its cost was O(every pattern in the taxonomy) on the
// request path, and the clean-traffic MISS is the worst case because it walks
// all of them. Measured on the SHIPPED default taxonomy (657 patterns, 27
// categories) that was ~24 us per lookup per rule, growing linearly:
// ~69 us at 1657 patterns, ~252 us at 5657.
//
// The set of patterns that can match h is fixed and tiny — h itself, plus the
// remainder after each '.' — so the scan is replaced by probing exactly those
// keys. Cost becomes O(labels in h) and independent of taxonomy size.
//
// The RESULT is unchanged, which is the load-bearing part: the old loop
// returned the first (entry, host) position whose lowercased pattern matched,
// and hostIndex records, per pattern, the first position declaring it. Taking
// the minimum position over the matching keys is therefore the same winner —
// including the case where a LESS specific pattern in an EARLIER category
// beats a more specific one in a later category, which a plain
// most-specific-suffix walk would silently invert. matchedBy stays the
// admin's verbatim configured pattern.
func (s *Store) lookupIn(idx map[string]patternRef, host string) (category, matchedBy string, ok bool) {
	h := hostutil.NormalizeHost(host)
	var best patternRef
	found := false
	consider := func(key string) {
		if r, hit := idx[key]; hit && (!found || r.less(best)) {
			best, found = r, true
		}
	}
	consider(h)
	// Every suffix of h that starts just past a '.' — the exact set the old
	// strings.HasSuffix(h, "."+pattern) test accepted. Byte iteration is safe:
	// '.' is ASCII, and UTF-8 continuation bytes are all >= 0x80, so no
	// multi-byte rune can contain this byte.
	for i := 0; i < len(h); i++ {
		if h[i] == '.' {
			consider(h[i+1:])
		}
	}
	if !found {
		return "", "", false
	}
	e := s.entries[best.entry]
	return e.Name, e.Hosts[best.host], true
}

// Path reports the persistence path ("" = persistence disabled).
func (s *Store) Path() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.path
}

// SetPathForTest points persistence at path without loading (Load on a
// missing file would seed the defaults; tests often want an EMPTY store
// that saves to a temp location).
func (s *Store) SetPathForTest(path string) {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
}
