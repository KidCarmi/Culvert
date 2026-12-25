package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/admission"
	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/hostutil"
	"github.com/KidCarmi/Culvert/internal/sslbypass"
	"github.com/KidCarmi/Culvert/internal/storegen"
	"github.com/KidCarmi/Culvert/internal/urlcat"
)

// PolicyAction defines what happens when a rule matches.
type PolicyAction string

const (
	ActionAllow     PolicyAction = "Allow"
	ActionDrop      PolicyAction = "Drop"
	ActionBlockPage PolicyAction = "Block_Page"
	ActionRedirect  PolicyAction = "Redirect"
)

// SSLAction defines SSL inspection behavior for CONNECT tunnels.
type SSLAction string

const (
	SSLInspect SSLAction = "Inspect"
	SSLBypass  SSLAction = "Bypass"
)

// URLCategory defines known content categories for destination matching.
// The URL-category engine (CategoryStore + host index + defaults embed)
// moved to internal/urlcat (ADR-0002, policy.go decomposition Phase A).
// main keeps the two-tier category resolution below (matchCategory /
// lookupHostCategory compose the admin store with the community BadgerDB
// feed), the API handlers, cluster sync, and rollback — via these aliases.

// URLCategory names a URL category referenced by policy rules.
type URLCategory = urlcat.Category

// Built-in category names, re-exposed under their original identifiers.
const (
	CategorySocial    = urlcat.Social
	CategoryMalicious = urlcat.Malicious
	CategoryNews      = urlcat.News
	CategoryStreaming = urlcat.Streaming
	CategoryGambling  = urlcat.Gambling
	CategoryAdult     = urlcat.Adult
	CategoryAny       = urlcat.Any
)

// CategoryEntry is one named URL category with its list of host patterns.
type CategoryEntry = urlcat.Entry

// CategoryStore manages URL categories (engine type is urlcat.Store).
type CategoryStore = urlcat.Store

var catStore = urlcat.New(urlcat.DefaultEntries())

// Engine constructor re-exposed under its original name (tests).
var newCategoryStore = urlcat.New

// FileProfileName identifies a named file-extension block profile.
type FileProfileName string

const (
	FileProfileNone        FileProfileName = ""
	FileProfileExecutables FileProfileName = "Executables" // .exe .dll .bat .cmd .ps1 .scr .msi .pif .com .vbs
	FileProfileArchives    FileProfileName = "Archives"    // .zip .rar .7z .tar .gz .bz2 .xz .cab
	FileProfileDocuments   FileProfileName = "Documents"   // .doc .docm .xls .xlsm .ppt .pptm (macro-enabled)
	FileProfileMedia       FileProfileName = "Media"       // .mp3 .mp4 .avi .mkv .mov .flv .wmv
	FileProfileStrict      FileProfileName = "Strict"      // all of the above combined
)

// fileProfileExts maps profile names to their blocked extensions.
var fileProfileExts = map[FileProfileName][]string{
	FileProfileExecutables: {".exe", ".dll", ".bat", ".cmd", ".ps1", ".scr", ".msi", ".pif", ".com", ".vbs"},
	FileProfileArchives:    {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".cab", ".iso"},
	FileProfileDocuments:   {".docm", ".xlsm", ".pptm", ".xlam", ".dotm"},
	FileProfileMedia:       {".mp3", ".mp4", ".avi", ".mkv", ".mov", ".flv", ".wmv", ".webm"},
	FileProfileStrict:      {".exe", ".dll", ".bat", ".cmd", ".ps1", ".scr", ".msi", ".pif", ".com", ".vbs", ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".iso", ".docm", ".xlsm", ".pptm"},
}

// PolicyRule is a single PBAC rule evaluated in priority order.
type PolicyRule struct {
	Priority          int         `json:"priority"`
	Name              string      `json:"name"`
	SourceIP          string      `json:"sourceIP"`          // single IP or CIDR; empty = any
	SourceIdentity    string      `json:"sourceIdentity"`    // authenticated username; empty = any
	SourceGroup       string      `json:"sourceGroup"`       // IdP group/role membership; empty = any
	AuthSource        string      `json:"authSource"`        // IdP name ("okta","adfs","ldap","local") or "unauth"; empty = any
	DestFQDN          string      `json:"destFQDN"`          // exact or wildcard FQDN; empty = any
	DestCategory      URLCategory `json:"destCategory"`      // URL category; empty = any
	DestCategoryGroup string      `json:"destCategoryGroup"` // category group name; empty = any (denormalized display cache; DestCategoryGroupID is authoritative)
	// DestCategoryGroupID is the AUTHORITATIVE, rename-safe link to the category
	// group (references-by-id S2, OBJECT-REFERENCES-BY-ID.md). Resolution prefers
	// the ID and falls back to the name for un-migrated/dangling rules; the name
	// above is a denormalized display cache kept honest by the rename cascade.
	// Stamped name→id on write; omitempty so pre-migration rules are byte-unchanged.
	DestCategoryGroupID string          `json:"destCategoryGroupId,omitempty"`
	DestCountry         []string        `json:"destCountry"`        // ISO 3166-1 alpha-2 country codes; empty = any
	Schedule            *PolicySchedule `json:"schedule,omitempty"` // nil = always active
	SSLAction           SSLAction       `json:"sslAction"`          // Inspect | Bypass
	FileFiltering       bool            `json:"fileFiltering"`      // enable file-type scanning
	// lastHitUnix is the unix-seconds time of the last match (0 = never) as it
	// travels on a rule VALUE: out of List() to the metrics persister, and into
	// publication to seed the counters cell. It is a uint32 placed HERE, in the
	// 7 bytes of padding after FileFiltering, so that PolicyRule stays at 568
	// bytes — exactly its malloc size class, with no slack
	// (TestBenchGate_MatchSnapshotSizeClassHeadroom). It was an int64 of its
	// own; the 8 bytes it gave up hold the Annotations pointer. uint32 seconds
	// reach 2106-02-07; ruleLastHit32 saturates. The live, authoritative
	// timestamp is counters.lastHitUnix (int64). Unexported: never serialized.
	lastHitUnix uint32
	FileProfile FileProfileName `json:"fileProfile"` // named file-extension block profile (denormalized display cache once FileProfileID is stamped; legacy-fallback input for un-migrated rules)
	// FileProfileID is the AUTHORITATIVE, rename-safe link to the file profile
	// (references-by-id, 2D-C promotion — same doctrine as DecryptionProfileID).
	// Resolution is ID-FIRST; a rule with NO ID (legacy/un-migrated) resolves by
	// name through the store and then the compiled legacy fileProfileExts map,
	// byte-identical to the pre-promotion behavior. A NON-EMPTY ID that no longer
	// resolves FAILS CLOSED for the file-control dimension (every
	// extension-bearing transaction on the rule is blocked — 2D-C final §2)
	// and deliberately does NOT retarget by name — an authoritative identity must
	// never silently rebind to a different object that happens to carry the same
	// name (2D-C anti-rebinding doctrine, stricter here than the group shape
	// because the legacy built-in name space is compiled-in and collision-prone).
	// Stamped name→id server-side on every interactive/import write; omitempty so
	// pre-promotion rules are byte-unchanged.
	FileProfileID     string `json:"fileProfileId,omitempty"`
	LogFullURI        bool   `json:"logFullUri"`                  // log the full request URL (path, no query) for traffic matching this rule; HTTPS requires SSLAction=Inspect
	LogTraffic        *bool  `json:"logTraffic,omitempty"`        // log allowed traffic matching this rule (nil/true = log; false = count stats only, no feed entry). Blocks/threats are always logged.
	TLSSkipVerify     bool   `json:"tlsSkipVerify"`               // skip upstream cert verification (use with caution)
	StripALPN         *bool  `json:"stripAlpn,omitempty"`         // SSL-inspect only: nil (absent, pre-feature) or true => downgrade the inspected tunnel to HTTP/1.1 (today's behavior); false => native HTTP/2 inspection. Ignored when SSLAction==Bypass. Presence-aware so an upgrade never silently switches existing rules to H2 (resolveStripALPN). Superseded by DecryptionProfile.InspectHTTP2 when a profile is bound.
	DecryptionProfile string `json:"decryptionProfile,omitempty"` // SSL-inspect only: name of a DecryptionProfile that governs HOW this tunnel is decrypted (InspectHTTP2, cert-verification, TLS floor/cap, stall). Empty = none. A dangling ref falls back to the inline StripALPN/TLSSkipVerify (fail-safe at eval).
	// DecryptionProfileID is the AUTHORITATIVE, rename-safe link to the profile
	// (references-by-id, OBJECT-REFERENCES-BY-ID.md). Resolution prefers the ID
	// and falls back to the name for un-migrated/dangling rules; the name above is
	// a denormalized display cache kept honest by the rename cascade. Backfilled
	// name→id on load; omitempty so pre-migration rules are byte-unchanged.
	DecryptionProfileID string        `json:"decryptionProfileId,omitempty"`
	Action              PolicyAction  `json:"action"`
	RedirectURL         string        `json:"redirectURL"`            // used when Action == Redirect
	Enabled             *bool         `json:"enabled,omitempty"`      // nil or true = active; false = skipped during evaluation
	ID                  string        `json:"id,omitempty"`           // stable ULID; backfilled on load (Phase 0 seam)
	RuleType            string        `json:"ruleType,omitempty"`     // "" or "access" = Stage-2 access rule; "auth" = Stage-1 (reserved)
	SubjectMatch        *SubjectMatch `json:"subjectMatch,omitempty"` // typed subject selector (reserved; nil = unused)
	Auth                *AuthRuleSpec `json:"auth,omitempty"`         // Stage-1 auth-rule spec; non-nil only for ruleType="auth" (Phase 1 seam)
	HitCount            int64         `json:"hitCount"`               // match counter; persisted by rule NAME via ruleMet (metrics.go)
	LastHit             string        `json:"lastHit,omitempty"`      // computed in List() from the counters cell (RFC3339 UTC); never stored on the live rule
	// Annotations is the ONE container for information that carries no
	// enforcement meaning. This build and every later one carry its contents
	// in canonical form and never interpret them. COMPATIBILITY RULE:
	// any OTHER new key on a rule is by definition an enforcement condition, and
	// builds that do not know it refuse every ruleset that uses it; anything
	// informational or server-stamped added from now on MUST go in here. See
	// policy_unknown_field.go and TestRuleKeys_AreAPinnedSetAndNewOnesAreConditions.
	//
	// It is ONE POINTER to cold data (nil for an ordinary rule), not the bytes
	// themselves: PolicyRule is copied into PolicyMatch on every matched request
	// and has no spare byte in its size class. The pointee is immutable once
	// decoded, so rule copies share it. It also carries the decode fault (why
	// this rule, as decoded from JSON, cannot be honoured as written), which is
	// never serialized and is only set on a rule about to be refused.
	Annotations *ruleAnnotations `json:"annotations,omitzero"`
	// counters is the only mutable cell shared by immutable published revisions
	// of the same rule. Definition edits, reorders, and rename cascades preserve
	// this pointer, so an Evaluate on the prior revision cannot lose its hit when
	// a writer publishes the next revision.
	counters *policyRuleCounters

	// Tier-A rule metadata (policy-metadata P1; authority
	// docs/design/POLICY-ARCHITECTURE-FUTURE.md §2). CreatedAt/ModifiedAt/
	// ModifiedBy are stamped SERVER-SIDE ONLY in the write handlers
	// (stampRuleMetadataForWrite) — never trusted from the client, or they
	// become theater. ModifiedAt/By are a denormalized cache of audit truth
	// for list rendering; the audit log stays authoritative. Comment is the one
	// admin-authored field (free text, "why this rule exists"), included in the
	// audit diff. All omitempty so pre-feature rules and the many tests that
	// construct PolicyRule directly are byte-unchanged.
	CreatedAt  string `json:"createdAt,omitempty"`  // RFC3339 UTC; set once at create, preserved across edits
	ModifiedAt string `json:"modifiedAt,omitempty"` // RFC3339 UTC; restamped on every CONTENT edit (create/update)
	ModifiedBy string `json:"modifiedBy,omitempty"` // actor identity of the last content edit
	Comment    string `json:"comment,omitempty"`    // admin free-text note (client-authoritative, like Name/Action)

	// Metadata scope (policy-metadata P1): ModifiedAt/ModifiedBy track the last
	// edit to a rule's DEFINITION (its fields), stamped by
	// stampRuleMetadataForWrite in the create/update handlers. Position-only
	// changes — reorder (Reorder/PermutePriorities) and move (apiPolicyMove) —
	// are rulebase-level operations, NOT content edits: they deliberately do
	// NOT restamp, so a drag that repositions many rules never overwrites every
	// rule's "who last edited it" with the reorderer. Those operations are
	// tracked authoritatively by the config-version history and the
	// policy.reorder / policy.move audit events, which is where "who moved this"
	// belongs.

	// normFQDN is the IDNA-normalized form of DestFQDN, precomputed by
	// sortLocked() whenever rules are mutated. The proxy hot path (Evaluate)
	// reads it instead of re-normalizing DestFQDN on every request — normalizing
	// a host allocates (~1 alloc via idna.ToASCII), so doing it per-rule
	// per-request was the dominant policy-eval allocation. Unexported ⇒ never
	// serialized; a rule that reaches the store outside the mutators (empty
	// normFQDN) falls back to the allocating path, so correctness never depends
	// on it being populated.
	normFQDN string

	// srcIPNet is the parsed form of a CIDR SourceIP, precomputed by
	// sortLocked() under the same contract as normFQDN: the hot path uses it
	// (a single Contains on the once-parsed client IP) instead of re-running
	// net.ParseCIDR + net.ParseIP per rule per request (~4 allocs/rule). nil
	// for non-CIDR/empty/invalid SourceIP or for rules that bypassed the
	// mutators — those fall back to the allocating matchIPOrCIDR path.
	srcIPNet *net.IPNet

	// srcPrefix is srcIPNet expressed as a netip.Prefix, precomputed by
	// sortLocked() from the SAME *net.IPNet via prefixFromIPNet (admission.go, over internal/admission) —
	// the helper the IP filter already uses, so both matchers inherit one
	// pinned conversion (including the 4-in-6 subtlety its differential test
	// covers) instead of two hand-rolled ones.
	//
	// It exists purely to make the per-rule source check cheaper. net.IPNet
	// stores its address and mask as byte SLICES of unspecified length, so
	// Contains re-derives their shape on EVERY call: networkNumberAndMask runs
	// To4 on both, and To4 runs isZeros over the 16-byte form. That work is
	// identical for every request and every rule, yet it was paid per rule per
	// request — and it dominated. Profiling BenchmarkPolicyEvaluate_CIDRRules
	// (1000 source-scoped rules) attributed 34.4% of the ENTIRE evaluation to
	// net.(*IPNet).Contains: 13.8% Contains itself, 10.1% net.isZeros, 5.3%
	// net.IP.To4, 5.3% net.networkNumberAndMask.
	//
	// netip.Prefix is a fixed-size value with the family already decided, so
	// Contains is a masked comparison and nothing is re-derived. Both fields
	// are kept: an IPNet whose mask is non-contiguous has no Prefix form, and
	// prefixFromIPNet reports that rather than guessing, so srcIPNet remains
	// the authority whenever srcPrefix is invalid. Same fallback discipline as
	// normFQDN/srcIPNet — a rule that bypassed the mutators simply takes the
	// slower path, so correctness never depends on this being populated.
	//
	// A bare-IP SourceIP also gets one (the /32 or /128 of that address, see
	// sourceLiteralPrefix) with srcIPNet left nil, so the literal form matches
	// on the address rather than on its spelling.
	srcPrefix netip.Prefix

	// matchedConds is the buildMatchedConditions summary, precomputed by
	// sortLocked(): it depends only on the rule's configured fields, never on
	// the request, so rebuilding it on every match was pure per-request
	// allocation. Never empty after precompute (empty ⇒ "any"), so "" doubles
	// as the fallback signal for rules that bypassed the mutators.
	matchedConds string
}

type policyRuleCounters struct {
	hitCount         int64
	restoredHitCount int64
	lastHitUnix      int64
}

// ruleIsEnabled returns whether a rule is active. A nil Enabled pointer
// (the zero value for existing rules loaded from JSON without the field)
// is treated as true so that all pre-existing rules remain active.
func ruleIsEnabled(r *PolicyRule) bool {
	return r.Enabled == nil || *r.Enabled
}

// ruleLogsTraffic reports whether allowed traffic matching this rule should
// produce a request-log entry. A nil LogTraffic pointer (the zero value for
// rules loaded from JSON without the field) means "log" so existing rules are
// unchanged. Only the allow path consults this — blocks and threats are always
// logged as security events.
func ruleLogsTraffic(r *PolicyRule) bool {
	return r.LogTraffic == nil || *r.LogTraffic
}

// PolicySchedule restricts a rule to specific days/times.
// Empty/nil fields mean "any" (match all).
type PolicySchedule struct {
	Days      []string `json:"days"`      // e.g. ["Mon","Tue","Wed","Thu","Fri"]; empty = any
	TimeStart string   `json:"timeStart"` // "09:00" 24-h; empty = any
	TimeEnd   string   `json:"timeEnd"`   // "17:00" 24-h; empty = any
	Timezone  string   `json:"timezone"`  // IANA tz name; empty = UTC
}

// PolicyStore holds an ordered list of policy rules with thread-safe access.
// Every successful mutation publishes a fresh slice containing fresh rule
// definitions. Published revisions are immutable except for each rule's shared
// atomic hit-accounting cell.
type PolicyStore struct {
	// commitMu orders the running store's durable COMMITS against the
	// control plane's capture (CLU-010): every door that changes the running
	// rules and then persists them (and rolls the change back when the write
	// fails) holds it exclusively across apply → persist → rollback, and
	// SnapshotForPublish takes it shared. A publication therefore observes
	// only completed durable mutations, never the deletion of the last rule
	// or a phantom rule that a failed write is about to undo (nothing would
	// republish after the rollback). Lock order: policyDraft.mu → commitMu →
	// saveMu → mu. Never publish, capture or call SnapshotForPublish while
	// holding it; the regions it covers take no other store's lock.
	commitMu sync.RWMutex
	mu       sync.RWMutex
	saveMu   sync.Mutex // serializes snapshot-through-policy-and-meta publication
	rules    []*PolicyRule
	// verified is the rule slice for which evaluationSnapshot's publication
	// check has already passed. It is a memo of a property publication
	// establishes, never a second source of truth: `rules` alone decides what
	// the evaluator sees. See evaluationSnapshot for why it is compared by
	// slice identity and why a stale value is always safe.
	verified  []*PolicyRule
	path      string
	version   int64  // incremented on every mutation
	updatedAt string // RFC3339 timestamp of last mutation
	// gens tracks whether the rules changed after the file's last landed
	// write (internal/storegen; policy_store_generations.go). Injected for
	// the running store only; nil tracks nothing. Read and written under mu.
	gens *storegen.Tracker
	// adoptUnsaved is set when Load adopted a path whose file did not exist
	// and nothing has been written there yet: the immediate write of the
	// current in-memory rules failed, or the store held zero rules and Load
	// deliberately wrote nothing (CLU-010). The path is configured but nothing
	// is on disk, so Persisted() must keep reporting false (the GUI warning
	// stays up) until a later write succeeds. Only a successful SaveErr, or a
	// later Load, clears it.
	adoptUnsaved atomic.Bool
	// emptyAuth: the running rules, EMPTY included, came from a parsed policy
	// file or a mutation in this process (bumpVersion). A missing file adopted
	// as a fresh install restored nothing and leaves it false
	// (EmptyAuthoritative).
	emptyAuth atomic.Bool
	// rulesetRefused records the most recent ruleset refused whole for an
	// unrecognized ruleType (policy_ruletype_gate.go). Cleared when a later
	// Load or ReplaceAll accepts one. Diagnostic state; never feeds evaluation.
	rulesetRefused atomic.Pointer[policyRulesetRefusal]
	// staging marks a store that holds a CANDIDATE rulebase and enforces
	// nothing (the policy draft). Set once at construction, never mutated. It
	// only silences operator warnings that describe an effect on traffic, which
	// a staged rule does not have yet; it never feeds evaluation or validation.
	staging bool
	// silent marks a SCRATCH store: a throwaway copy used to compute what an
	// operation would do (the import preview). It writes no operator-facing
	// log line and records no Diagnostics refusal.
	silent bool
	// scanIndex is the packed Stage-2 destination prefilter for the revision
	// it names (see policy_scanindex.go). Published lock-free under mu by
	// publishScanIndexLocked, alongside every assignment to `verified`, and
	// read without a lock by the enforcement path. It is never a second source
	// of truth: a reader pairs it with `rules` by slice identity and discards
	// an index that names any other revision, and the prefilter it drives can
	// only reject rules the full per-rule predicate also rejects.
	scanIndex atomic.Pointer[policyScanIndex]
}

// DroppedOnLoad is always zero. Load used to drop the rules its gate refused and
// install the rest; it now refuses the WHOLE file instead (POL-005), so a
// successful load never drops anything. Kept for callers that assert exactly
// that.
func (ps *PolicyStore) DroppedOnLoad() int { return 0 }

// ConfiguredRuleCount reports the size of the rulebase the operator configured:
// the rules that are installed. It is the input for any decision that keys off
// "has a policy been configured at all?" — above all the startup default-action
// derivation in loadRewriteAndDefaultAction, which selects passthrough Allow
// for a zero count and zero-trust Deny otherwise.
//
// It used to add the rules Load had dropped (SEC-POLICYDROP-1), so that a file
// filtered down to nothing was not mistaken for an empty policy. Load no longer
// drops rules: a file holding a rule this build cannot enforce is refused whole
// and startup stops (POL-005), so that state cannot be reached.
func (ps *PolicyStore) ConfiguredRuleCount() int {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return len(ps.rules)
}

// policyVersion returns the current version number and last-updated time.
func (ps *PolicyStore) policyVersion() (int64, string) {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return ps.version, ps.updatedAt
}

// Path returns the store's current persistence path ("" when in-memory).
func (ps *PolicyStore) Path() string {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return ps.path
}

// Persisted reports whether rule changes are written to disk. False means the
// store is in-memory only (no -policy / policy_file configured) and every
// add/edit/delete/reorder is lost on restart — mirrors IdPRegistry.Persisted.
func (ps *PolicyStore) Persisted() bool {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return ps.path != "" && !ps.adoptUnsaved.Load()
}

// EmptyAuthoritative reports whether an EMPTY rulebase is a real state
// rather than a failed or missing restore: true once Load parsed an existing policy file, or once any
// mutation has changed the contents in this process. Writing an empty
// rulebase over an empty one is not a change and keeps the current value
// (CLU-010 R1). A cluster control plane
// publishes an empty list as an explicit clear only when this is true
// (CLU-010); otherwise it is sent as absent and data planes keep their copy.
// Every write of the bit happens under ps.mu (write lock) in the critical
// section that writes the rules it describes; a reader that pairs it with the
// rules must use SnapshotForPublish or listWithAuth, never this and List.
func (ps *PolicyStore) EmptyAuthoritative() bool { return ps.emptyAuth.Load() }

// SnapshotForPublish is SnapshotWithVersion plus the empty authority, all
// read under ONE read lock (CLU-010): the control plane's capture decides
// whether an empty rulebase is a clear from the authority of exactly the
// rules it publishes. Two reads would let a failed first create interleave
// (rules [] read before it, authority true read during it) and publish
// policy_rules: [] for a change that was rolled back.
//
// It takes commitMu shared first, so it also waits for an in-flight durable
// commit (apply → persist → rollback) to finish: what it returns is a state
// that committed, or the one before the commit began. Lock order commitMu →
// mu; never call it while holding commitMu.
func (ps *PolicyStore) SnapshotForPublish() (PolicyStoreSnapshot, bool) {
	ps.commitMu.RLock()
	defer ps.commitMu.RUnlock()
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return PolicyStoreSnapshot{
		Rules:     ps.listLocked(),
		Version:   ps.version,
		UpdatedAt: ps.updatedAt,
	}, ps.emptyAuth.Load()
}

// applyDurably runs apply, an in-memory change to the running rules that
// reports how many rules it changed, and persists the result when it changed
// any, all under commitMu (CLU-010), so a publication captures the state
// before the change or the state after its write returned, never the window
// in between. It does not roll back: the doors that use it (the object
// rename cascades, the startup name reconcile, a configuration-version
// rollback, a data-plane snapshot) keep the in-memory change when the write
// fails, by design. The returned error is SaveErr's, ErrReplacedNotSynced
// included; apply must not publish or take commitMu.
func (ps *PolicyStore) applyDurably(apply func() int) (int, error) {
	ps.commitMu.Lock()
	defer ps.commitMu.Unlock()
	n := apply()
	if n == 0 {
		return 0, nil
	}
	return n, ps.SaveErr()
}

// replaceAllDurably is ReplaceAll followed by SaveErr under commitMu: see
// applyDurably.
func (ps *PolicyStore) replaceAllDurably(rules []PolicyRule) error {
	_, err := ps.applyDurably(func() int {
		ps.ReplaceAll(rules)
		return 1
	})
	return err
}

// replaceAllFromPeerDurably is replaceAllDurably for a rule list received in
// a peer's configuration snapshot. A non-nil list in a peer snapshot IS the
// leader's authority: the leader publishes only a proven rulebase and sends an
// unproven one as absent. So this install asserts empty authority whatever the
// store held, an empty list over an empty, unproven rulebase included, and the
// SaveErr that follows writes it, so a restart restores the proof. Without
// that, an HA standby that first synced after the leader cleared its last
// rule would publish policy_rules as absent once promoted, and a data plane
// that missed the clear would keep its stale rules (CLU-010). A ruleset this
// build cannot enforce is still refused whole (replaceAll): nothing is
// installed and nothing is asserted. Only the snapshot-apply path calls it; a
// configuration rollback or import keeps "only a change proves" (R1).
func (ps *PolicyStore) replaceAllFromPeerDurably(rules []PolicyRule) error {
	proven := true
	_, err := ps.applyDurably(func() int {
		ps.replaceAll(rules, &proven)
		return 1
	})
	return err
}

// listWithAuth is List plus the empty authority from the same read lock: the
// pre-mutation pair a failed-persist rollback (restoreAfterFailedPersist)
// reinstates together.
func (ps *PolicyStore) listWithAuth() ([]PolicyRule, bool) {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return ps.listLocked(), ps.emptyAuth.Load()
}

// bumpVersion must be called under ps.mu.Lock(), after a mutation that
// changed a rule: the rulebase held that rule before or holds it now, so the
// change asserts empty authority. A bulk mutation that may install an empty
// rulebase over an empty one calls bumpVersionFrom instead.
func (ps *PolicyStore) bumpVersion() { ps.bumpVersionFrom(false) }

// bumpVersionFrom must be called under ps.mu.Lock(), after the mutation
// installed ps.rules. wasEmpty reports whether the rulebase was empty before
// it. Only a CHANGE to the rulebase asserts empty authority (CLU-010 R1): an
// empty rulebase replaced by an empty one (a config-version rollback or an
// import of a version captured over an unrestored empty rulebase) changed
// nothing, so it keeps the authority it had. Otherwise an unrestored empty
// rulebase would become authoritative and the next publication would send
// policy_rules: [] to every data plane.
func (ps *PolicyStore) bumpVersionFrom(wasEmpty bool) {
	if !wasEmpty || len(ps.rules) > 0 {
		ps.emptyAuth.Store(true)
	}
	ps.gens.Mutated(ps.path) // every rule mutation bumps the version
	ps.version++
	ps.updatedAt = time.Now().UTC().Format(time.RFC3339)
}

// seedVersion pins the version counter and timestamp — the draft-fork
// continuity seam (2B.0a): the candidate's generation stream CONTINUES the
// running stream it forked from, so a stale pre-fork running token can never
// numerically collide with a post-fork candidate generation (the first staged
// mutation lands at baseGen+1). Only the fork path may call this.
func (ps *PolicyStore) seedVersion(v int64, updatedAt string) {
	ps.mu.Lock()
	ps.version = v
	if updatedAt != "" {
		ps.updatedAt = updatedAt
	}
	ps.mu.Unlock()
}

// ensureVersionAbove advances the version counter strictly past floor — the
// candidate-RETIREMENT seam (2B.0a): when a draft is committed, reverted, or
// reconciled away, the running counter jumps past every generation the
// candidate ever exposed, so a stale candidate-era ?ifVersion= token can never
// numerically equal a later running generation and silently pass the fence.
// The only cost is a conservative false conflict for clients holding the
// pre-draft running token after a revert (they reload; content unchanged).
func (ps *PolicyStore) ensureVersionAbove(floor int64) {
	ps.mu.Lock()
	if ps.version <= floor {
		ps.version = floor + 1
		ps.updatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	ps.mu.Unlock()
}

var policyStore = &PolicyStore{}

// warnInertSourceIP logs an access rule whose SourceIP the matcher can never
// match (see validateRuleSourceIP). The rule is KEPT: refusing it on load would
// stop an existing policy file from loading, and an inert rule already behaves
// as it always has. The API refuses such a value on write; this makes the ones
// already on disk visible. Re-warned on each load until the operator fixes it.
func warnInertSourceIP(r *PolicyRule) {
	if ruleTypeOf(r) == ruleTypeAuth {
		return
	}
	if err := validateRuleSourceIP(r.SourceIP); err != nil {
		logWarnf("Policy: rule %q never matches any client — %s; fix or remove it", sanitizeLog(r.Name), sanitizeLog(err.Error()))
	}
}

// warnInertDestFQDN is the same notice for a destFQDN no destination host can
// match (see validateRuleDestFQDN), for every rule type. The rule is KEPT.
func warnInertDestFQDN(r *PolicyRule) {
	if err := validateRuleDestFQDN(r.DestFQDN); err != nil {
		logWarnf("Policy: rule %q never matches any destination — %s; fix or remove it", sanitizeLog(r.Name), sanitizeLog(err.Error()))
	}
}

// adoptMissingPath is Load's branch for a configured path with no file yet:
// a fresh install, or a hot
// reload (applyHotReload) that just turned persistence on for a
// store that may already hold in-memory-only rules from before
// the switch. Persisted() reports durability from ps.path alone,
// so without this write it would start claiming true the instant
// the path is set, even though the current rules exist nowhere
// on disk — silencing the GUI warning while a crash before the
// next mutation would still discard them. Best-effort and never
// fatal: SaveErr's own atomic-write failure (e.g. the parent
// directory doesn't exist) must not turn a graceful load into a
// boot failure at initPolicy — that failure surfaces the normal
// way, on the next rule mutation's own persist attempt.
// adoptUnsaved is set BEFORE the path is exposed, and only
// SaveErr's own successful write (via saveTo) clears it — never
// here. Clearing it here first and only re-setting it on a
// failed save left a window, between the unlock below and
// SaveErr returning, where a concurrent GET /api/policy read
// path != "" && !adoptUnsaved and reported persisted:true for
// rules that had not yet reached disk (Codex review, PR #1445).
//
// A store holding ZERO rules is adopted without a write (CLU-010).
// Writing it would create a parsed zero-rule file, so the NEXT
// restart would load that file as an authoritative empty rulebase
// and publish it to every data plane as a clear: the wipe the
// missing file was kept from causing on this boot. Without the
// write every restart sees the same unrestored (missing) store
// and data planes keep their rules. adoptUnsaved stays true, so
// Persisted() reports false until the first mutation's own save
// creates the file.
func (ps *PolicyStore) adoptMissingPath(path string) {
	ps.mu.Lock()
	ps.path = path
	ps.adoptUnsaved.Store(true)
	empty := len(ps.rules) == 0
	if !empty {
		ps.gens.Mutated(path) // the current rules are on no disk until the save below lands
	}
	ps.mu.Unlock()
	if empty {
		return // nothing to write, so memory is not ahead of the (missing) file
	}
	if saveErr := ps.SaveErr(); saveErr != nil {
		logWarnf("Policy: adopted %s but could not persist current rules yet: %v", sanitizeLog(path), saveErr)
	}
}

// Load reads rules from a JSON file. Missing file is treated as empty ruleset.
//
// ps.path is adopted ONLY on a definite outcome — a successful adopt-write
// below, or a successfully parsed existing file — never merely because Load
// was CALLED with a path. A read/parse failure leaves path and adoptUnsaved
// exactly as they were: applyHotReload survives a Load error and keeps
// running (only initPolicy's boot-time call treats one as fatal), so a
// malformed reload target must not make the store silently claim a path
// that was never actually adopted while the OLD rules stay live in memory.
// Every assignment to ps.path is under ps.mu — Persisted(), SaveErr(),
// loadMeta() and saveMeta() all read it from a different goroutine
// (concurrent HTTP handlers) than the one running a SIGHUP reload.
func (ps *PolicyStore) Load(path string) error {
	base := ps.loadBaseline(path) // before the read: a hot reload races saves
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			ps.adoptMissingPath(path)
			return nil
		}
		// A real read failure (permissions, I/O error): the OLD path/rules
		// stand untouched, exactly as if this call had never happened.
		return err
	}
	rules, err := ps.decodePolicyFile(data)
	if err != nil {
		// Malformed file, or one holding a rule type this build has no stage
		// for: same reasoning — do not adopt a path whose content was never
		// actually loaded. The old path and rules stand.
		return err
	}
	// decodePolicyFile has already refused the whole file if any rule in it is
	// one this build cannot enforce (POL-005), so every rule here is installed;
	// nothing is dropped.
	for _, r := range rules {
		warnLoadedRule(r)
	}
	// The install and the ID-migration save below are one durable commit
	// (CLU-010): a publication waits for both.
	ps.commitMu.Lock()
	defer ps.commitMu.Unlock()
	ps.mu.Lock()
	ps.path = path
	previousCounters := make(map[string]*policyRuleCounters, len(ps.rules))
	for _, current := range ps.rules {
		if validRuleID(current.ID) && current.counters != nil {
			previousCounters[current.ID] = current.counters
		}
	}
	ps.rules = rules
	migrated := ps.backfillIDsLocked()
	for _, loaded := range ps.rules {
		if counters := previousCounters[loaded.ID]; counters != nil {
			loaded.counters = counters
		}
	}
	ps.sortLocked()
	// A successfully parsed, existing file is durable by definition.
	ps.adoptUnsaved.Store(false)
	ps.emptyAuth.Store(true)
	ps.markLoadedLocked(base, migrated == 0)
	ps.mu.Unlock()
	// Restore persisted version from sidecar .meta file.
	ps.loadMeta()
	// One-time idempotent ID migration: persist newly-assigned stable IDs so
	// they survive restarts. This is a data migration, NOT a semantic policy
	// change — it deliberately does not bump the policy version. A second load
	// finds all IDs present and writes nothing.
	if migrated > 0 {
		ps.Save()
		logger.Printf("Policy: assigned stable ULID IDs to %d rule(s) with missing, malformed, or duplicate identity", migrated)
	}
	return nil
}

// backfillIDsLocked replaces every missing, malformed, or duplicate ID with a
// fresh stable ULID and returns the number assigned. Must be called with ps.mu held.
func (ps *PolicyStore) backfillIDsLocked() int {
	next := append([]*PolicyRule(nil), ps.rules...)
	seen := make(map[string]struct{}, len(ps.rules))
	n := 0
	for i, r := range ps.rules {
		_, duplicate := seen[r.ID]
		if !validRuleID(r.ID) || duplicate {
			nr := clonePolicyRuleForPublication(r)
			nr.ID = freshRuleID(seen)
			next[i] = nr
			n++
		}
		seen[next[i].ID] = struct{}{}
	}
	if n > 0 {
		ps.rules = next
	}
	return n
}

func freshRuleID(seen map[string]struct{}) string {
	for {
		id := newRuleID()
		if _, exists := seen[id]; !exists {
			return id
		}
	}
}

// policyMeta is persisted alongside the policy file so version survives restart.
type policyMeta struct {
	Version   int64  `json:"version"`
	UpdatedAt string `json:"updated_at"`
}

func (ps *PolicyStore) loadMeta() {
	ps.mu.RLock()
	path := ps.path
	ps.mu.RUnlock()
	if path == "" {
		return
	}
	metaPath := path + ".meta"
	data, err := os.ReadFile(metaPath)
	if err != nil {
		return
	}
	var m policyMeta
	if json.Unmarshal(data, &m) == nil {
		ps.mu.Lock()
		ps.version = m.Version
		if m.UpdatedAt != "" {
			ps.updatedAt = m.UpdatedAt
		}
		ps.mu.Unlock()
	}
}

func (ps *PolicyStore) saveMeta() {
	ps.mu.RLock()
	path := ps.path
	ps.mu.RUnlock()
	if path == "" {
		return
	}
	ps.saveMu.Lock()
	defer ps.saveMu.Unlock()
	ps.mu.RLock()
	m := policyMeta{Version: ps.version, UpdatedAt: ps.updatedAt}
	ps.mu.RUnlock()
	ps.saveMetaSnapshot(path, m)
}

func (ps *PolicyStore) saveMetaSnapshot(path string, m policyMeta) {
	data, _ := json.Marshal(m)
	_ = atomicWriteFile(path+".meta", data, 0o600)
}

// Per-rule hit counters + lastHit are persisted by the metrics-layer system
// (metrics.go). policyRuleCounters holds the live atomic values shared across
// immutable revisions; saveHitCounters snapshots them under each current rule
// name, and RestoreHitCounts restores them at startup. The store deliberately
// does not carry a second persistence path.

// Save persists the current rules to disk (skips HitCount — runtime only).
// Best-effort legacy wrapper; callers that must know whether the durable
// write landed (the draft-commit path) use SaveErr.
func (ps *PolicyStore) Save() { _ = ps.SaveErr() }

// SaveErr is the error-returning persistence core (Codex fix: the commit path
// must not clear the draft when the running-policy write failed — a swallowed
// error left the NEW policy in memory, the OLD policy on disk, and no draft,
// so a restart silently reverted the commit and stranded a learning
// acceptance with no durable target).
func (ps *PolicyStore) SaveErr() error {
	ps.mu.RLock()
	path := ps.path
	ps.mu.RUnlock()
	if path == "" {
		return nil
	}
	return ps.saveTo(path)
}

// saveTo persists the current rules to path, a value SaveErr snapshotted
// before waiting on saveMu. A concurrent Load may adopt a DIFFERENT path in
// that window, so a successful write clears adoptUnsaved only when path is
// still the store's current path — a save that landed on a superseded path
// says nothing about whether the current one is durable.
func (ps *PolicyStore) saveTo(path string) error {
	// Mutations may proceed while persistence runs, but saves themselves must be
	// ordered end-to-end. Otherwise an older snapshot can rename after a newer
	// save and regress durable policy state.
	ps.saveMu.Lock()
	defer ps.saveMu.Unlock()
	ps.mu.RLock()
	// An unproven empty rulebase is never written (CLU-010 R2): the file
	// would parse as an existing, empty policy and the next restart would
	// load it as authoritative and publish policy_rules: [] to every data
	// plane. Nothing on disk is the truth for a rulebase that restored
	// nothing; the first real change writes the file. adoptUnsaved is left as
	// it is, so Persisted() keeps reporting false until then.
	if len(ps.rules) == 0 && !ps.emptyAuth.Load() {
		ps.markSkippedLocked(path) // memory is what a restart rebuilds from the file as it stands
		ps.mu.RUnlock()
		return nil
	}
	// Snapshot without hit counts for persistence.
	snapshot := make([]PolicyRule, len(ps.rules))
	for i, r := range ps.rules {
		snapshot[i] = *r
		snapshot[i].HitCount = 0
		snapshot[i].LastHit = "" // computed display field — never persist it into the rules file
	}
	meta := policyMeta{Version: ps.version, UpdatedAt: ps.updatedAt}
	gens, gen := ps.gens, ps.gens.Capture(path)
	ps.mu.RUnlock()

	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal policy rules: %w", err)
	}
	// Atomic + durable write — temp file, fsync, rename, parent-dir fsync.
	// Skip saveMeta on failure so the .meta sidecar can't record a newer
	// version/timestamp than the rules actually on disk.
	if err := atomicWriteFile(path, data, 0o600); err != nil {
		if errors.Is(err, fileutil.ErrReplacedNotSynced) {
			gens.Saved(path, gen) // the content landed (an unsynced directory is the ledger's)
		}
		return fmt.Errorf("write policy rules: %w", err)
	}
	gens.Saved(path, gen)
	ps.mu.Lock()
	if ps.path == path {
		ps.adoptUnsaved.Store(false)
	}
	ps.mu.Unlock()
	ps.saveMetaSnapshot(path, meta)
	return nil
}

// List returns a copy of all rules (including live HitCount).
func (ps *PolicyStore) List() []PolicyRule {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return ps.listLocked()
}

// PolicyStoreSnapshot is one coherent read of a policy store: the published
// rule copies plus the version fence that identifies EXACTLY that rulebase.
// Captured under a single read lock so a concurrent staged/committed mutation
// can never tear rules from version (fenced-read correction §§6–8: List() then
// policyVersion() as two calls let an edit land in between, handing a client
// generation-P rules with a generation-P+1 token — a stale later edit would
// pass the optimistic fence).
type PolicyStoreSnapshot struct {
	Rules     []PolicyRule
	Version   int64
	UpdatedAt string
}

// SnapshotWithVersion captures rules + version + updatedAt under ONE
// PolicyStore read lock. This is the only sanctioned way to pair a rule list
// with its version fence; do not call List() and policyVersion() separately
// for any surface that returns both.
func (ps *PolicyStore) SnapshotWithVersion() PolicyStoreSnapshot {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return PolicyStoreSnapshot{
		Rules:     ps.listLocked(),
		Version:   ps.version,
		UpdatedAt: ps.updatedAt,
	}
}

// listLocked is List's body; the caller must hold ps.mu (read or write).
func (ps *PolicyStore) listLocked() []PolicyRule {
	out := make([]PolicyRule, len(ps.rules))
	for i, r := range ps.rules {
		out[i] = *clonePolicyRuleForPublication(r)
		if r.counters != nil {
			out[i].HitCount = atomic.LoadInt64(&r.counters.hitCount)
		} else {
			out[i].HitCount = atomic.LoadInt64(&r.HitCount)
		}
		// LastHit is a COMPUTED display field — always derive it from the atomic
		// timestamp, never from a copied string.
		u := int64(atomic.LoadUint32(&r.lastHitUnix))
		if r.counters != nil {
			u = atomic.LoadInt64(&r.counters.lastHitUnix)
		}
		out[i].lastHitUnix = ruleLastHit32(u)
		if u > 0 {
			out[i].LastHit = time.Unix(u, 0).UTC().Format(time.RFC3339)
		} else {
			out[i].LastHit = ""
		}
		out[i].counters = nil
	}
	return out
}

// ReplaceAll atomically replaces all rules (used by cluster config sync,
// config import in replace mode, and config-version rollback).
//
// Auth-aware fail-closed gate (Phase 1 Slice 3, shared with Load via
// policyRulePersistable): VALID auth (Stage-1) rules are KEPT — they round-trip
// through cluster sync / import-replace / rollback but stay inert at runtime
// (Evaluate skips non-access rules; resolveAuthOutcome returns Default). Invalid
// auth rules are DROPPED fail-closed, as are access rules carrying a non-nil
// SubjectMatch (Evaluate does not consult it, so persisting one would let a
// scoped rule match every request — fail-open). The ingress validation guards
// the doors where an operator submits rules (API, import in both modes;
// policy_ruleset_ingress.go); this store-level gate is the one the stored and
// wire doors rely on (cluster sync, rollback, and any other direct ReplaceAll
// caller). The phase that wires the matcher activates these rules.
func (ps *PolicyStore) ReplaceAll(rules []PolicyRule) { ps.replaceAll(rules, nil) }

// restoreAfterFailedPersist reinstates the rules AND the empty-authority bit
// captured before a mutation whose persist failed (CLU-010). The rollback is
// not a mutation: an unrestored empty rulebase must stay unproven, or the next
// unrelated publication would send policy_rules as [] and wipe data planes on
// the strength of a write that never happened. Both are set under ps.mu, so a
// concurrent capture never sees the restored empty list with the mutation's
// authority.
func (ps *PolicyStore) restoreAfterFailedPersist(rules []PolicyRule, emptyAuth bool) {
	ps.replaceAll(rules, &emptyAuth)
}

// replaceAll is ReplaceAll; a non-nil emptyAuth replaces the authority bit the
// replacement would otherwise assert (a failed-persist rollback restores the
// previous bit, a peer install asserts it). A refused ruleset returns before
// either, so it installs and asserts nothing.
func (ps *PolicyStore) replaceAll(rules []PolicyRule, emptyAuth *bool) {
	// A rule this build cannot enforce (unknown ruleType, or any shape
	// policyRulePersistable refuses): refuse the whole replacement and keep the
	// current rules (POL-005, policy_ruletype_gate.go). Every production caller
	// is gated before it gets here; this is the backstop.
	if err := policyRulesetError(rules); err != nil {
		ps.noteRulesetRefused("bulk replace", err)
		return
	}
	ps.mu.Lock()
	wasEmpty := len(ps.rules) == 0
	ps.rulesetRefused.Store(nil)
	announced := ps.retainedUnknownLocked()
	out := make([]*PolicyRule, 0, len(rules))
	seenIDs := make(map[string]struct{}, len(rules))
	for i := range rules {
		r := rules[i]
		r.HitCount = 0
		r.lastHitUnix = 0
		r.counters = nil
		r.LastHit = "" // strip any computed display string that rode in via a List-derived snapshot
		// Auto-enable FileFiltering when a profile is selected.
		if r.FileProfile != "" && r.FileProfile != FileProfileNone {
			r.FileFiltering = true
		}
		// Preserve only canonical, unique imported IDs. Invalid or duplicate IDs
		// cannot safely address a rule or correlate its audit history.
		_, duplicate := seenIDs[r.ID]
		if !validRuleID(r.ID) || duplicate {
			r.ID = freshRuleID(seenIDs)
		}
		seenIDs[r.ID] = struct{}{}
		ps.warnNewlyRetained(&r, announced)
		out = append(out, &r)
	}
	ps.rules = out
	ps.sortLocked()
	ps.bumpVersionFrom(wasEmpty)
	if emptyAuth != nil {
		ps.emptyAuth.Store(*emptyAuth)
	}
	ps.mu.Unlock()
}

// retainedUnknownLocked maps rule ID to action for every access rule this store
// currently holds whose action this build does not dispatch: the retained rules
// a previous Load or ReplaceAll has already announced. Caller holds ps.mu. The
// result is derived from the rules themselves, so there is no second record to
// keep in step: a rule that leaves the store is forgotten with it.
func (ps *PolicyStore) retainedUnknownLocked() map[string]PolicyAction {
	var out map[string]PolicyAction
	for _, r := range ps.rules {
		if ruleTypeOf(r) != ruleTypeAccess {
			continue
		}
		if _, known := canonicalPolicyAction(r.Action); known {
			continue
		}
		if out == nil {
			out = map[string]PolicyAction{}
		}
		out[r.ID] = r.Action
	}
	return out
}

// warnNewlyRetained announces a retained unknown-action rule on bulk replace
// only when the announcement is NEWS and TRUE:
//
//   - not for a staging store (the policy draft): its rules enforce nothing, so
//     "matching traffic will be blocked" would be false until a commit, and the
//     commit publishes to the running store, which announces for itself;
//   - not for a rule the store already held with the same ID and the same
//     action: an unchanged control-plane republish, a rollback to the same
//     rulebase and a draft commit that carries the rule through all replace the
//     whole slice without changing what the operator was already told.
//
// A rule that is new to the store, whose action changed, or that left and came
// back is announced again. A rule that arrives without a usable ID is given a
// fresh one by ReplaceAll and so always counts as new: it cannot be correlated
// with anything. Diagnostics (policy_rules_unknown_action) reads the live
// rulebase and is not affected by any of this.
func (ps *PolicyStore) warnNewlyRetained(r *PolicyRule, announced map[string]PolicyAction) {
	if ps.staging {
		return
	}
	if prev, held := announced[r.ID]; held && prev == r.Action {
		return
	}
	warnRetainedUnknownAction(r, "bulk replace")
}

// warnLoadedRule emits the per-rule operator warnings for a rule Load keeps:
// an inert source literal or destination pattern, and a retained unknown
// action. One call so that
// Load, already past the statement bound, does not grow by a line per warning.
func warnLoadedRule(r *PolicyRule) {
	warnRetainedUnknownAction(r, "load")
	warnInertSourceIP(r)
	warnInertDestFQDN(r)
}

// warnRetainedUnknownAction tells the operator that an access rule whose action
// this build does not dispatch was KEPT by a durable or bulk publication door
// (POL-004), and what that means for traffic: the rule still matches, and a
// match is a terminal block. Without the line, a rulebase written by a newer
// release starts blocking destinations with nothing to explain why.
//
// door is one of this file's own literals, never caller data. The rule name and
// the action come from a policy file or a peer and are sanitised.
func warnRetainedUnknownAction(r *PolicyRule, door string) {
	if ruleTypeOf(r) != ruleTypeAccess {
		return
	}
	if _, known := canonicalPolicyAction(r.Action); known {
		return
	}
	logWarnf("Policy: retaining rule %q with unrecognized action %q on %s; matching traffic will be blocked",
		sanitizeLog(r.Name), sanitizeLog(string(r.Action)), door)
}

// Add inserts a new rule and re-sorts by priority.
func (ps *PolicyStore) Add(r PolicyRule) PolicyRule {
	ps.mu.Lock()
	nr := r
	nr.HitCount = 0
	nr.lastHitUnix = 0 // a new rule has never matched
	nr.counters = nil
	nr.LastHit = "" // computed display field is never stored on the live rule
	// Auto-enable FileFiltering when a profile is selected (defense-in-depth).
	if nr.FileProfile != "" && nr.FileProfile != FileProfileNone {
		nr.FileFiltering = true
	}
	if nr.Enabled == nil {
		t := true
		nr.Enabled = &t
	}
	seenIDs := make(map[string]struct{}, len(ps.rules))
	for _, existing := range ps.rules {
		seenIDs[existing.ID] = struct{}{}
	}
	if !validRuleID(nr.ID) {
		nr.ID = freshRuleID(seenIDs)
	} else if _, duplicate := seenIDs[nr.ID]; duplicate {
		nr.ID = freshRuleID(seenIDs)
	}
	nr.Priority = ps.availablePriorityLocked(nr.Priority)
	next := make([]*PolicyRule, len(ps.rules), len(ps.rules)+1)
	copy(next, ps.rules)
	next = append(next, &nr)
	ps.rules = next
	ps.sortLocked()
	ps.bumpVersion()
	ps.mu.Unlock()

	// Detect policy conflicts after adding the new rule.
	ps.logConflicts()
	return nr
}

// logConflicts logs the store's rule conflicts after an Add. Not for a scratch
// store, whose rules nobody enforces or will see.
func (ps *PolicyStore) logConflicts() {
	if ps.silent {
		return
	}
	for _, w := range ps.DetectConflicts() {
		logWarnf("Policy: %s", sanitizeLog(w))
	}
}

// availablePriorityLocked preserves a unique requested priority and otherwise
// selects one above the current maximum. The caller holds ps.mu.
func (ps *PolicyStore) availablePriorityLocked(requested int) int {
	maxPriority := 0
	collision := requested <= 0
	for _, existing := range ps.rules {
		if existing.Priority > maxPriority {
			maxPriority = existing.Priority
		}
		if existing.Priority == requested {
			collision = true
		}
	}
	if !collision {
		return requested
	}
	if requested > 0 {
		logWarnf("Policy: Add: priority %d collision (concurrent request?) — reassigning to %d",
			requested, maxPriority+1)
	}
	return maxPriority + 1
}

// Update replaces the rule with the given priority (the first one in stored
// order if several share it). A body priority <= 0 keeps the stored priority.
// Returns false if not found.
func (ps *PolicyStore) Update(priority int, r PolicyRule) bool {
	// Auto-enable FileFiltering when a profile is selected (defense-in-depth).
	if r.FileProfile != "" && r.FileProfile != FileProfileNone {
		r.FileFiltering = true
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i, rule := range ps.rules {
		if rule.Priority != priority {
			continue
		}
		// Identity belongs to the stored rule, never to an update body. Older
		// clients omit it and newer/malicious callers must not rewrite it.
		r.ID = rule.ID
		// A body with no usable priority (absent, 0 or negative) keeps the
		// stored one, as UpdateByID always does. Storing it verbatim made a
		// second rule share that slot (POL-006): every rule without a
		// priority would collide at 0.
		if r.Priority <= 0 {
			r.Priority = rule.Priority
		}
		r.counters = rule.counters
		next := append([]*PolicyRule(nil), ps.rules...)
		next[i] = &r
		ps.rules = next
		ps.sortLocked()
		ps.bumpVersion()
		return true
	}
	return false
}

// Delete removes the rule with the given priority. Returns false if not found.
func (ps *PolicyStore) Delete(priority int) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i, rule := range ps.rules {
		if rule.Priority == priority {
			ps.rules = append(append(make([]*PolicyRule, 0, len(ps.rules)-1), ps.rules[:i]...), ps.rules[i+1:]...)
			ps.bumpVersion()
			return true
		}
	}
	return false
}

// UpdateByID replaces the rule with the given stable ULID. Unlike Update
// (which keys on mutable priority), addressing by ID is safe against a
// concurrent reorder shifting priorities between a client's load and save —
// the edit always lands on the rule the client loaded (§1 identity seam).
// Returns false if no rule carries the id.
func (ps *PolicyStore) UpdateByID(id string, r PolicyRule) bool {
	if !validRuleID(id) {
		return false
	}
	// Auto-enable FileFiltering when a profile is selected (parity with Update).
	if r.FileProfile != "" && r.FileProfile != FileProfileNone {
		r.FileFiltering = true
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i, rule := range ps.rules {
		if rule.ID != id {
			continue
		}
		r.ID = id // identity is immutable across an edit
		// Position is managed by reorder/move, NOT by content edits. Preserve
		// the matched rule's CURRENT priority so an id-addressed edit made against
		// a stale-priority body (a concurrent reorder moved the rule after the
		// client loaded it) can never write a duplicate priority slot.
		r.Priority = rule.Priority
		r.counters = rule.counters
		next := append([]*PolicyRule(nil), ps.rules...)
		next[i] = &r
		ps.rules = next
		ps.sortLocked()
		ps.bumpVersion()
		return true
	}
	return false
}

// CascadeDecryptionProfileRename refreshes the denormalized DecryptionProfile
// name on every rule that references the renamed profile — by its stable ID
// (migrated rules) or, for un-migrated name-only rules, by its OLD name (which
// also stamps the ID, migrating them so the reference is ID-stable henceforth).
// References-by-id: the match path already resolves by ID, so matching survives
// the rename regardless; this keeps the human-readable denormalized copy honest
// for display/export/DP-sync. Returns the number of rules touched; the caller
// persists via Save(). Race-safe by pointer swap (like UpdateByID) — never
// in-place field mutation, which would race Evaluate's lock-free field reads.
func (ps *PolicyStore) CascadeDecryptionProfileRename(id, oldName, newName string) int {
	if id == "" {
		return 0
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	next := append([]*PolicyRule(nil), ps.rules...)
	n := 0
	for i, rule := range next {
		byID := rule.DecryptionProfileID == id && rule.DecryptionProfile != newName
		byName := rule.DecryptionProfileID == "" && strings.EqualFold(rule.DecryptionProfile, oldName)
		if !byID && !byName {
			continue
		}
		nr := *rule
		nr.DecryptionProfile = newName
		nr.DecryptionProfileID = id // stamp/keep the authoritative link
		next[i] = &nr
		n++
	}
	if n > 0 {
		ps.rules = next
		ps.sortLocked()
		ps.bumpVersion()
	}
	return n
}

// CascadeDestCategoryGroupRename refreshes the denormalized DestCategoryGroup
// name on every rule that references the renamed group — by its stable ID
// (migrated rules) or, for un-migrated name-only rules, by its OLD name (which
// also stamps the ID, migrating them). References-by-id S2: the match path
// resolves by ID, so matching survives the rename regardless; this keeps the
// human-readable denormalized copy honest for display/export/DP-sync. Returns
// the number of rules touched; the caller persists via Save(). Race-safe by
// pointer swap (like CascadeDecryptionProfileRename) — never in-place field
// mutation, which would race Evaluate's lock-free field reads.
func (ps *PolicyStore) CascadeDestCategoryGroupRename(id, oldName, newName string) int {
	if id == "" {
		return 0
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	next := append([]*PolicyRule(nil), ps.rules...)
	n := 0
	for i, rule := range next {
		byID := rule.DestCategoryGroupID == id && rule.DestCategoryGroup != newName
		byName := rule.DestCategoryGroupID == "" && strings.EqualFold(rule.DestCategoryGroup, oldName)
		if !byID && !byName {
			continue
		}
		nr := *rule
		nr.DestCategoryGroup = newName
		nr.DestCategoryGroupID = id // stamp/keep the authoritative link
		next[i] = &nr
		n++
	}
	if n > 0 {
		ps.rules = next
		ps.sortLocked()
		ps.bumpVersion()
	}
	return n
}

// CascadeFileProfileRename refreshes the denormalized FileProfile name on
// every rule that references the renamed file profile — by its stable ID
// (migrated rules) or, for un-migrated name-only rules, by its OLD name
// (which also stamps the ID, migrating them so the reference is ID-stable
// henceforth). References-by-id (2D-C): the enforcement path resolves by ID,
// so file blocking survives the rename regardless; this keeps the
// human-readable denormalized copy honest for display/export/DP-sync.
// Returns the number of rules touched; the caller persists via SaveErr.
// Race-safe by pointer swap, like the other Cascade*Rename methods.
func (ps *PolicyStore) CascadeFileProfileRename(id, oldName, newName string) int {
	if id == "" {
		return 0
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	next := append([]*PolicyRule(nil), ps.rules...)
	n := 0
	for i, rule := range next {
		byID := rule.FileProfileID == id && string(rule.FileProfile) != newName
		byName := rule.FileProfileID == "" && strings.EqualFold(string(rule.FileProfile), oldName)
		if !byID && !byName {
			continue
		}
		nr := *rule
		nr.FileProfile = FileProfileName(newName)
		nr.FileProfileID = id // stamp/keep the authoritative link
		next[i] = &nr
		n++
	}
	if n > 0 {
		ps.rules = next
		ps.sortLocked()
		ps.bumpVersion()
	}
	return n
}

// RefreshObjectRefNames re-derives every rule's denormalized object display
// names from the ID-authoritative object stores (boot reconciliation — the
// deterministic recovery half of the 2D-A rename model; see
// reconcileObjectRefNames). Only rules whose object-link ID resolves to a live
// object AND whose cached name differs are touched; a dangling ID is left
// alone (its stale name is the documented legacy/name-fallback input, so
// rewriting it would change match semantics). Returns the number of rules
// touched; the caller persists via SaveErr. Race-safe by pointer swap, like
// the Cascade*Rename methods.
func (ps *PolicyStore) RefreshObjectRefNames(groupNames, profileNames, fileProfileNames map[string]string) int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	next := append([]*PolicyRule(nil), ps.rules...)
	n := 0
	for i, rule := range next {
		nr, changed := refreshedObjectRefNames(rule, groupNames, profileNames, fileProfileNames)
		if !changed {
			continue
		}
		next[i] = &nr
		n++
	}
	if n > 0 {
		ps.rules = next
		ps.sortLocked()
		ps.bumpVersion()
	}
	return n
}

// refreshedObjectRefNames returns a copy of rule with every cached object
// display name refreshed from the ID→name maps, and whether anything
// changed. A dangling ID (absent from its map) is left alone.
func refreshedObjectRefNames(rule *PolicyRule, groupNames, profileNames, fileProfileNames map[string]string) (PolicyRule, bool) {
	nr := *rule
	changed := false
	if rule.DestCategoryGroupID != "" {
		if cur, ok := groupNames[rule.DestCategoryGroupID]; ok && rule.DestCategoryGroup != cur {
			nr.DestCategoryGroup, changed = cur, true
		}
	}
	if rule.DecryptionProfileID != "" {
		if cur, ok := profileNames[rule.DecryptionProfileID]; ok && rule.DecryptionProfile != cur {
			nr.DecryptionProfile, changed = cur, true
		}
	}
	if rule.FileProfileID != "" {
		if cur, ok := fileProfileNames[rule.FileProfileID]; ok && string(rule.FileProfile) != cur {
			nr.FileProfile, changed = FileProfileName(cur), true
		}
	}
	return nr, changed
}

// DeleteByID removes the rule with the given stable ULID. Rename/reorder-safe
// counterpart to Delete. Returns false if not found.
func (ps *PolicyStore) DeleteByID(id string) bool {
	if !validRuleID(id) {
		return false
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i, rule := range ps.rules {
		if rule.ID == id {
			ps.rules = append(append(make([]*PolicyRule, 0, len(ps.rules)-1), ps.rules[:i]...), ps.rules[i+1:]...)
			ps.bumpVersion()
			return true
		}
	}
	return false
}

// findByIDCopy returns a copy of the rule with the given ULID, or nil. Used by
// the ID-addressed API handlers to resolve the before-state for audit/validation
// without holding the store lock across the handler. Goes through List() for a
// detached definition and an atomic snapshot of the shared accounting cell.
func (ps *PolicyStore) findByIDCopy(id string) *PolicyRule {
	if id == "" {
		return nil
	}
	rules := ps.List()
	for i := range rules {
		if rules[i].ID == id {
			r2 := rules[i]
			return &r2
		}
	}
	return nil
}

// matchForImport resolves an incoming (imported) rule to an existing rule for
// upsert-on-import (POLICY-ARCHITECTURE-FUTURE §1). Match order: (1) stable
// ULID when the incoming rule carries one — idempotent re-import, the true
// migration case; (2) a one-time name-match fallback for pre-ID or
// hand-authored backups that never carried an id. Returns nil when the rule is
// new (the caller Adds it, preserving its carried id or minting a fresh one).
// Returns a COPY; callers address the live rule via UpdateByID(match.ID, …).
// Names are unique across the whole store (validatePolicyRule enforces it over
// both rule types), so the name fallback can never be ambiguous.
func (ps *PolicyStore) matchForImport(r PolicyRule) *PolicyRule {
	if m := ps.findByIDCopy(r.ID); m != nil {
		return m
	}
	if r.Name == "" {
		return nil
	}
	rules := ps.List()
	for i := range rules {
		if strings.EqualFold(rules[i].Name, r.Name) {
			r2 := rules[i]
			return &r2
		}
	}
	return nil
}

// countImportUpserts reports how many of the incoming rules would UPDATE an
// existing rule (matched by matchForImport) versus be ADDED fresh, under
// merge-import upsert semantics. Read-only — used by the import preview to
// report the real split instead of a misleading "add N" when some incoming
// rules are re-imports. Computed against current store state: for a well-formed
// export (unique ids and names — a store invariant at export time) this equals
// the progressive apply exactly; only a hand-crafted backup with intra-file
// duplicates could diverge, and then only in the displayed split.
func (ps *PolicyStore) countImportUpserts(incoming []PolicyRule) (updates, adds int) {
	for i := range incoming {
		if ps.matchForImport(incoming[i]) != nil {
			updates++
		} else {
			adds++
		}
	}
	return updates, adds
}

// Reorder reassigns priorities according to the provided ordered list of old
// priorities. The caller provides priorities in the desired new order (index 0
// becomes priority 1, etc.). Returns false if lengths mismatch.
func (ps *PolicyStore) Reorder(orderedPriorities []int) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if len(orderedPriorities) != len(ps.rules) {
		return false
	}
	next := make([]*PolicyRule, len(ps.rules))
	byOldPri := make(map[int]*PolicyRule, len(ps.rules))
	for i, rule := range ps.rules {
		nr := *rule
		next[i] = &nr
		byOldPri[nr.Priority] = &nr
	}
	for newIdx, oldPri := range orderedPriorities {
		r, ok := byOldPri[oldPri]
		if !ok {
			return false
		}
		r.Priority = newIdx + 1
	}
	wasEmpty := len(ps.rules) == 0
	ps.rules = next
	ps.sortLocked()
	ps.bumpVersionFrom(wasEmpty) // reordering an empty rulebase changes nothing
	return true
}

// PermutePriorities reassigns the priorities of a SUBSET of rules among
// themselves. orderedPriorities lists existing priorities in the desired new
// order; the same priority VALUES are redistributed across those rules (the
// sorted slot values are assigned in the requested order), so the priority
// multiset — and therefore the ordering of every rule OUTSIDE the subset — is
// unchanged. Used by the auth-policy reorder endpoint (Slice 8), which must
// never disturb access-rule ordering. Returns false on an empty list, a
// duplicate, or a priority that matches no rule.
func (ps *PolicyStore) PermutePriorities(orderedPriorities []int) bool {
	if len(orderedPriorities) == 0 {
		return false
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	seen := make(map[int]bool, len(orderedPriorities))
	for _, p := range orderedPriorities {
		if seen[p] {
			return false
		}
		seen[p] = true
	}
	next := make([]*PolicyRule, len(ps.rules))
	byOldPri := make(map[int]*PolicyRule, len(orderedPriorities))
	for i, rule := range ps.rules {
		nr := *rule
		next[i] = &nr
		r := &nr
		if seen[r.Priority] {
			if _, already := byOldPri[r.Priority]; already {
				return false // ambiguous: two store rules share a listed priority
			}
			byOldPri[r.Priority] = r
		}
	}
	if len(byOldPri) != len(orderedPriorities) {
		return false // a listed priority matches no rule
	}
	slots := make([]int, len(orderedPriorities))
	copy(slots, orderedPriorities)
	sort.Ints(slots)
	for i, oldPri := range orderedPriorities {
		byOldPri[oldPri].Priority = slots[i]
	}
	ps.rules = next
	ps.sortLocked()
	ps.bumpVersion()
	return true
}

// DetectConflicts checks for rules at the same priority with overlapping
// conditions but different actions. Returns human-readable warnings.
func (ps *PolicyStore) DetectConflicts() []string {
	ps.mu.RLock()
	defer ps.mu.RUnlock()

	var warnings []string
	for i := 0; i < len(ps.rules); i++ {
		for j := i + 1; j < len(ps.rules); j++ {
			a, b := ps.rules[i], ps.rules[j]
			if a.Priority != b.Priority {
				continue
			}
			if a.Action == b.Action {
				continue // same action = not a conflict
			}
			// Same priority, different actions — check for overlap.
			if rulesOverlap(a, b) {
				warnings = append(warnings, fmt.Sprintf(
					"conflict: rules %q (pri %d, action %s) and %q (pri %d, action %s) overlap",
					a.Name, a.Priority, a.Action, b.Name, b.Priority, b.Action,
				))
			}
		}
	}
	return warnings
}

// rulesOverlap returns true if two rules could match the same request.
func rulesOverlap(a, b *PolicyRule) bool {
	// If either field is empty (wildcard), it overlaps with anything.
	// If both are set, they must match for overlap.
	if a.SourceIP != "" && b.SourceIP != "" && a.SourceIP != b.SourceIP {
		return false
	}
	if a.SourceIdentity != "" && b.SourceIdentity != "" && !strings.EqualFold(a.SourceIdentity, b.SourceIdentity) {
		return false
	}
	if a.DestFQDN != "" && b.DestFQDN != "" && a.DestFQDN != b.DestFQDN {
		return false
	}
	if a.DestCategory != "" && b.DestCategory != "" && a.DestCategory != b.DestCategory {
		return false
	}
	return true
}

func (ps *PolicyStore) sortLocked() {
	// Clone the slice and every definition before sorting/precomputing. A reader
	// that captured the prior slice can finish against exactly that revision while
	// this writer prepares and publishes the next one.
	//
	// The ORDER is decided first, on a private copy of the live pointers (read
	// only — Priority — under the writer lock), and the definitions are cloned
	// afterwards, in publication order, into ONE contiguous backing array. The
	// permutation is identical to cloning first and sorting the clones: same
	// comparator over the same input sequence, and the clone preserves Priority.
	//
	// What that buys is the ALLOCATION COUNT of a publication: one array per
	// revision instead of one 568-byte object per rule. Measured on
	// BenchmarkPolicyPublish_SortLocked (go1.27.3, 4-core amd64, benchstat over
	// 10 runs): allocations/op -25% at every size, wall time -16.9% at 1 000
	// rules (582µs → 484µs, p=0.000) and -18.2% at 10 000 (4.93ms → 4.03ms),
	// and no significant change at 100 (p=0.105). ReplaceAll inherits it
	// (-8.5% at 100 rules, -16.1% at 10 000).
	//
	// That is a control-plane cost with a DATA-PLANE consequence, which is why
	// it is worth the care: this function runs under ps.mu, the writer lock, and
	// evaluationSnapshot has to take the matching RLock before every scan, so a
	// publication stalls all policy evaluation for exactly as long as it takes.
	// Every policy edit, config-version restore and cluster config sync pays it.
	//
	// The layout is a deliberate SECOND-ORDER effect and was measured NOT to
	// move the per-request scan: BenchmarkPolicyEvaluate_NoMatch/MatchLast/
	// CIDRRules came out at -3.75% geomean with every size at p > 0.05. The
	// reason is that the replaced per-rule `new(PolicyRule)` loop already drew
	// from one size-class span, so the definitions were near-contiguous before
	// this change too. Do not re-derive a scan win from "contiguous is faster";
	// it was tried and it is not there. Relatedly, the engine's superlinear
	// scaling above ~1 000 rules (7.6 ns/rule at 1 000 → 29.3 ns/rule at
	// 10 000, BenchmarkPolicyEvaluate_NoMatch) is the touched working set
	// (~5.7 MB of definitions) leaving L2, NOT heap scatter — shrinking what the
	// scan streams per rule is the only thing that can address it, and this
	// change deliberately did not attempt that. The packed destination
	// prefilter published below does (policy_scanindex.go): the scan now streams
	// 16 bytes per rule it can reject and leaves the definition untouched, which
	// took that benchmark to 1.3 ns/rule at 10 000 rules.
	//
	// Retention is unchanged in practice: a reader holds the whole published
	// slice, so every definition in the revision was already reachable from it.
	// Nothing on the hot path WRITES through these pointers — accounting goes to
	// the separately allocated counters cell — so sharing cache lines between
	// adjacent definitions cannot introduce false sharing.
	//
	// Rules that share a priority keep their STORED order (POL-001 amended;
	// policy_tie_order.go): a stable sort, byte-for-byte the previous
	// sort.Slice result for every sorted input and for n <= 12.
	next := make([]*PolicyRule, len(ps.rules))
	copy(next, ps.rules)
	orderPolicyRulesForPublication(next)
	backing := make([]PolicyRule, len(next))
	for i, rule := range next {
		copyPolicyRuleForPublication(&backing[i], rule)
		next[i] = &backing[i]
	}
	// Precompute the request-independent per-rule state once per mutation so
	// Evaluate never re-derives it on the per-request hot path.
	for i := range next {
		r := next[i]
		if r.DestFQDN != "" {
			// An IP-literal pattern is compared by ADDRESS (canonicalDestLiteral).
			r.normFQDN = canonicalDestLiteral(normalizeHost(r.DestFQDN))
		} else {
			r.normFQDN = ""
		}
		r.srcIPNet, r.srcPrefix = nil, netip.Prefix{}
		if strings.Contains(r.SourceIP, "/") {
			if _, ipNet, err := net.ParseCIDR(r.SourceIP); err == nil {
				r.srcIPNet = ipNet
				// Derived from the SAME IPNet, so the two forms can never
				// describe different networks. An unconvertible mask leaves
				// srcPrefix invalid and the hot path falls back to srcIPNet.
				if p, ok := prefixFromIPNet(ipNet); ok {
					r.srcPrefix = p
				}
			}
		} else if p, ok := sourceLiteralPrefix(r.SourceIP); ok {
			// A single-IP SourceIP decides on the ADDRESS, like the CIDR form
			// above, not on how the operator spelled it.
			r.srcPrefix = p
		}
		r.matchedConds = buildMatchedConditions(r)
		// Stage-1 (auth-rule) subject CIDRs, same contract: parse once here so
		// the per-request resolver never runs net.ParseCIDR.
		precomputeSubjectNets(r.SubjectMatch)
	}
	ps.rules = next
	// Publication is what establishes "every rule carries a counters cell", so
	// it is also what records that this slice needs no further checking. Every
	// other assignment to ps.rules leaves the memo naming a different slice,
	// which is the fail-safe direction (one scan, never a stale verdict).
	ps.verified = next
	// The packed scan prefilter is derived from the per-rule state precomputed
	// just above (normFQDN), in the same critical section and from the same
	// values, so the two cannot describe different revisions.
	ps.publishScanIndexLocked()
}

// copyPolicyRuleForPublication detaches every mutable nested value that the
// evaluator can read. The counters cell is deliberately shared so accounting
// follows the stable rule across immutable definition revisions.
func copyPolicyRuleForPublication(nr, rule *PolicyRule) {
	*nr = *rule
	if rule.counters == nil {
		hits := atomic.LoadInt64(&rule.HitCount)
		nr.counters = &policyRuleCounters{
			hitCount:         hits,
			restoredHitCount: hits,
			lastHitUnix:      int64(atomic.LoadUint32(&rule.lastHitUnix)),
		}
	}
	nr.DestCountry = append([]string(nil), rule.DestCountry...)
	if rule.Schedule != nil {
		schedule := *rule.Schedule
		schedule.Days = append([]string(nil), rule.Schedule.Days...)
		nr.Schedule = &schedule
	}
	if rule.LogTraffic != nil {
		v := *rule.LogTraffic
		nr.LogTraffic = &v
	}
	if rule.StripALPN != nil {
		v := *rule.StripALPN
		nr.StripALPN = &v
	}
	if rule.Enabled != nil {
		v := *rule.Enabled
		nr.Enabled = &v
	}
	if rule.SubjectMatch != nil {
		sm := *rule.SubjectMatch
		sm.All = append([]SubjectPredicate(nil), rule.SubjectMatch.All...)
		for i := range sm.All {
			sm.All[i].Values = append([]string(nil), sm.All[i].Values...)
			// Drop the precompute with the same discipline as srcIPNet below: a
			// copy must never carry a net parsed from a since-edited Values.
			// sortLocked repopulates it on the published definition.
			sm.All[i].nets = nil
		}
		nr.SubjectMatch = &sm
	}
	if rule.Auth != nil {
		auth := *rule.Auth
		auth.ProviderRefs = append([]string(nil), rule.Auth.ProviderRefs...)
		nr.Auth = &auth
	}
	nr.srcIPNet = nil
	nr.srcPrefix = netip.Prefix{}
	nr.normFQDN = ""
	nr.matchedConds = ""
}

func clonePolicyRuleForPublication(rule *PolicyRule) *PolicyRule {
	if rule == nil {
		return nil
	}
	nr := new(PolicyRule)
	copyPolicyRuleForPublication(nr, rule)
	return nr
}

// copyPolicyRuleForMatch writes a detached decision snapshot. PolicyMatch is
// consumed outside the store lock, so it must not expose a published definition
// that a caller could mutate. Accounting is materialized after the current hit
// and the private shared cell is not exposed through the result.
func copyPolicyRuleForMatch(nr, rule *PolicyRule) {
	copyPolicyRuleForPublication(nr, rule)
	hits := atomic.LoadInt64(&rule.HitCount)
	lastHit := int64(atomic.LoadUint32(&rule.lastHitUnix))
	if rule.counters != nil {
		hits = atomic.LoadInt64(&rule.counters.hitCount)
		lastHit = atomic.LoadInt64(&rule.counters.lastHitUnix)
	}
	nr.HitCount = hits
	nr.lastHitUnix = ruleLastHit32(lastHit)
	nr.counters = nil
	// LastHit remains the computed List-only display field. The private atomic
	// timestamp is materialized for compatibility without formatting on the hot
	// path.
	nr.LastHit = ""
}

// PolicyMatch is returned when a rule is matched against a request.
type PolicyMatch struct {
	Rule          *PolicyRule
	Action        PolicyAction
	SSLAction     SSLAction
	TLSSkipVerify bool
	// MatchedConditions is a human-readable summary of which rule conditions
	// were satisfied (e.g. "srcIP=10.0.0.0/8 destFQDN=*.example.com").
	// Populated by Evaluate for policy audit trail logging.
	MatchedConditions string
	ruleSnapshot      PolicyRule
}

// sameRuleSlice reports whether a and b are the same slice — same backing
// array and same length — and therefore the same sequence of rule pointers.
//
// Identity, not equality: this is a memo key, and the only question it has to
// answer is "is this the exact slice a previous check already accepted?".
func sameRuleSlice(a, b []*PolicyRule) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// evaluationSnapshot returns the published rule slice for ONE evaluation.
//
// This runs on the per-request hot path (PolicyStore.Evaluate, i.e. every
// proxied request on every protocol), so its cost must not scale with the
// rulebase. It used to: the fast path scanned EVERY rule for a nil counters
// cell before returning, and since production rules always have one, the scan
// never short-circuited — it ran to completion on every request to prove a
// negative. Measured on a 4-core Xeon @2.10GHz: 14 ns at 10 rules, 52 ns at
// 100, 470 ns at 1 000 and 28 985 ns at 10 000 — superlinear, because the scan
// is a pointer chase that leaves cache once the rulebase is large. It was paid
// BEFORE evaluation, so it taxed even requests the engine decides in O(1): a
// request matching the highest-priority rule cost 465 ns at 10 rules and
// 30 900 ns at 10 000, i.e. at 10 000 rules ~98% of Evaluate was this scan and
// ~2% was the policy decision.
//
// What the scan was actually asking is "has this slice been through
// sortLocked?" — nil counters were only ever a PROXY for that, because
// sortLocked is what allocates the cells (copyPolicyRuleForPublication) along
// with normFQDN, srcIPNet, matchedConds and the Stage-1 subject nets. That is a
// property of the SLICE, established once when it is published, so it is
// checked once per publication instead of once per request: ps.verified
// records the slice the check last accepted and the hot path compares slice
// identity, which is O(1) at any rule count.
//
// Three properties make the memo safe, and they are why this is not the
// atomic.Pointer read-view pattern used elsewhere in the tree:
//
//   - It FAILS SAFE. Every assignment to ps.rules installs a different slice
//     (the mutators are copy-on-write), so the memo stops matching on its own
//     and the next evaluator falls back to the full scan below. There is no
//     "mutator forgot to republish" failure mode — the class of silent
//     security failure the read-view pattern has to be walled against —
//     because a stale memo costs one scan, never a wrong verdict.
//   - It cannot be fooled by address reuse. ps.verified keeps the accepted
//     backing array alive, so a later allocation can never land on it while
//     the memo still names it.
//   - It memoizes the EXISTING predicate rather than replacing it. The slow
//     path below runs the same nil-counters scan and the same conditional
//     sortLocked as before; the only change is that its verdict now sticks.
func (ps *PolicyStore) evaluationSnapshot() []*PolicyRule {
	ps.mu.RLock()
	rules := ps.rules
	verified := sameRuleSlice(ps.verified, rules)
	ps.mu.RUnlock()
	if verified {
		return rules
	}

	// Production mutators publish initialized cells. This compatibility path is
	// for internal callers/tests that install ps.rules directly: normalize them
	// under the writer lock before any evaluator can mutate accounting fields on
	// a published definition.
	ps.mu.Lock()
	for _, rule := range ps.rules {
		if rule.counters == nil {
			ps.sortLocked()
			break
		}
	}
	// The slice in hand has now passed exactly the check the pre-change fast
	// path ran per request, so record it and let later evaluations skip it.
	ps.verified = ps.rules
	// A revision installed WITHOUT passing through sortLocked (the in-place
	// delete paths, and tests that assign ps.rules directly) reaches publication
	// here and nowhere else, so index it here too — otherwise the prefilter
	// would stay off for the rest of that revision's life.
	ps.publishScanIndexLocked()
	rules = ps.rules
	ps.mu.Unlock()
	return rules
}

// accessEvalInput carries the per-request Stage-2 evaluation inputs. It is
// passed to evalAccessRules by POINTER so the non-inlinable core takes a narrow
// register-friendly argument list (the F4 Policy Tester and future replay/shadow
// callers pass the same struct). The client IP is carried as a STRING, not a
// pre-parsed net.IP: the core parses it once into a local, so the net.ParseIP
// result never escapes through the struct to the heap. Measured note: extracting
// the hot loop into this shared non-inlinable core costs ~10% on the policy
// evaluation micro-benchmark versus the pre-extraction inlined scan, independent
// of the argument-passing form (explicit params / this struct / forwarded
// params all measured a comparable regression); allocations are unchanged. This
// is the accepted cost of the single-evaluator mandate (ADR-0026) — see the F3
// evidence package.
type accessEvalInput struct {
	clientIP   string
	identity   string
	authSource string
	host       string // raw destination host
	normHost   string // normalizeHost(host)
	groups     []string
}

// Stage-2 per-rule skip reasons. Shared by the evaluator core's trace callback
// and the Policy Tester so both speak one vocabulary (ADR-0026).
const (
	accessSkipDisabled  = "disabled"
	accessSkipNonAccess = "non-access rule (auth)"
	accessSkipSource    = "source mismatch"
	accessSkipSchedule  = "schedule inactive"
	accessSkipDest      = "destination mismatch"
)

// evalAccessRules is the single canonical Stage-2 access-rule scan: priority
// order, first match wins, empty rule field = "any". It is the one definition
// of access-decision semantics (ADR-0026), shared by the enforcement path
// (PolicyStore.Evaluate, which wraps it with hit accounting + PolicyMatch
// construction), the Policy Tester, and future replay/shadow.
//
// It is PURE: no counter mutation, no logging, no store locks. Callers needing a
// pinned category/geo environment pin generations around it rather than forking
// the evaluator — the live singletons the destination matchers consult ARE the
// evaluation semantics.
//
// The inputs arrive via a pointer to accessEvalInput (see that type's doc).
// in.normHost MUST be normalizeHost(in.host); each rule reuses its precomputed
// srcIPNet / normFQDN.
//
// now is read at most once, lazily, on the first scheduled rule reached (a scan
// with no scheduled rules never calls it) — the one-instant-per-evaluation
// decision point. trace, when non-nil, is called once per rule with the skip
// reason ("" = this rule matched, scan stops). trace MUST be nil on the
// enforcement hot path: the nil branch allocates nothing (the skip strings are
// static literals), preserving the zero-per-rule-allocation contract.
func evalAccessRules(rules []*PolicyRule, rows []policyScanRow, in *accessEvalInput, now func() time.Time, trace func(rule *PolicyRule, skip string)) *PolicyRule { //nolint:gocognit // one explicit skip-reason branch per rule condition; the zero-alloc contract forbids extraction on this hot path
	// The client address is parsed at most ONCE for the whole scan, lazily on
	// the first rule that actually carries a SourceIP, and reused across every
	// rule's precomputed srcPrefix/srcIPNet. A scan with no source-scoped rule
	// never parses at all. The local stays on the stack — matchSourceAddr reads
	// and memoises through the pointer but never retains it.
	clientSrc := newClientSource(in.clientIP)
	// Resolve the destination's CATEGORY at most ONCE for the whole scan, lazily
	// on the first category-scoped rule reached (see policy_hostcat.go): the
	// host→category fusion depends only on the host, so running it per rule
	// multiplied an O(all host patterns) taxonomy scan — plus a BadgerDB read
	// per domain label on a feed-backed deployment — by the rule count.
	// Seeded, not lazy: in.normHost IS normalizeHost(in.host) (the field's own
	// contract, set that way at every construction site), so re-deriving it
	// here would normalize the destination twice per scan.
	catScratch := newHostCatScratchNorm(in.host, in.normHost)
	// The skip-reason string literals are referenced only inside the
	// `if trace != nil` guards, so they are never materialized on the hot path
	// (no per-rule string work), and the guards are predicted-not-taken when
	// trace is nil. Folding the two eligibility checks into one helper that
	// RETURNS the reason costs ~9 ns/rule (policy_scanindex.go).

	// Schedule state for the whole scan: the instant is read once on the first
	// scheduled rule reached (a rulebase with none never reads the clock), and
	// the timezone resolution plus the derived clock fields are memoised across
	// the remaining rules. See scheduleClock.
	var schedClock scheduleClock
	// The prefilter skips rules whose 16-byte packed row already PROVES a
	// destination mismatch, so their definitions are never streamed; it can
	// prove nothing else. See policy_scanindex.go.
	// It compares against the published patterns, so it takes the same
	// address-canonical host the FQDN check does (hostCatScratch.fqdnHost).
	pre := newDestPrefilter(rows, len(rules), catScratch.fqdnHost(in.normHost), trace != nil)
	for i := range rules {
		if pre.rejectsAt(i) {
			continue
		}
		rule := rules[i]
		if !ruleIsEnabled(rule) {
			if trace != nil {
				trace(rule, accessSkipDisabled)
			}
			continue
		}
		// Stage-2 evaluates access rules only. Authentication rules (Stage-1)
		// are inert here; an empty RuleType defaults to access for backward
		// compatibility, so pre-existing rules match exactly as before.
		if ruleTypeOf(rule) != ruleTypeAccess {
			if trace != nil {
				trace(rule, accessSkipNonAccess)
			}
			continue
		}
		if !matchSourceAddr(rule, &clientSrc, in.identity, in.authSource, in.groups) {
			if trace != nil {
				trace(rule, accessSkipSource)
			}
			continue
		}
		if rule.Schedule != nil {
			schedClock.armNow(now)
			if !matchScheduleMemo(rule.Schedule, &schedClock) {
				if trace != nil {
					trace(rule, accessSkipSchedule)
				}
				continue
			}
		}
		if !matchDestNorm(rule, in.host, in.normHost, &catScratch) {
			if trace != nil {
				trace(rule, accessSkipDest)
			}
			continue
		}
		if trace != nil {
			trace(rule, "")
		}
		return rule
	}
	return nil
}

// Evaluate iterates rules in priority order and returns the first match.
// authSource is the IdP name that authenticated the user (e.g. "okta", "ldap",
// "local") or "unauth" when no credentials were presented.
// groups is the list of IdP group/role memberships for the authenticated user.
// Returns nil when no rule matches (caller should default to Deny — Zero Trust).
func (ps *PolicyStore) Evaluate(clientIP, identity, authSource, host string, groups []string) *PolicyMatch {
	rule := ps.matchAccessRule(clientIP, identity, authSource, host, groups)
	if rule == nil {
		return nil
	}

	// Every published definition has a stable accounting cell. Revisions of the
	// same rule share it, so a reader finishing on an older definition cannot
	// lose its hit when a writer publishes the next revision.
	atomic.AddInt64(&rule.counters.hitCount, 1)
	atomicStoreMax(&rule.counters.lastHitUnix, time.Now().Unix())
	// Precomputed by sortLocked (never "" there — empty conditions render as
	// "any"); fall back for rules that bypassed the mutators.
	conds := rule.matchedConds
	if conds == "" {
		conds = buildMatchedConditions(rule)
	}
	match := &PolicyMatch{
		Action:            rule.Action,
		SSLAction:         rule.SSLAction,
		TLSSkipVerify:     rule.TLSSkipVerify,
		MatchedConditions: conds,
	}
	copyPolicyRuleForMatch(&match.ruleSnapshot, rule)
	match.Rule = &match.ruleSnapshot
	return match
}

// matchAccessRule is the NON-ACCOUNTING half of Evaluate: the published
// snapshot, its scan index and the canonical core, returning the first matching
// published rule (nil = no match) without touching any counter. Evaluate is
// this plus hit accounting and PolicyMatch construction, so a caller that must
// observe a verdict without charging it (ADR-0026 §4; it served the retired
// SOCKS5 shadow mode, and is the seam a candidate-policy simulation would use
// on a candidate PolicyStore) gets the SAME snapshot, index and matcher the
// CONNECT path does, not a second walk.
//
// The returned pointer is a PUBLISHED definition: callers read it and must not
// mutate it or its counters.
func (ps *PolicyStore) matchAccessRule(clientIP, identity, authSource, host string, groups []string) *PolicyRule {
	// Snapshot the slice header under RLock, then release BEFORE the scan: the
	// scan can block (category lookups hit the community DB, a BadgerDB read
	// txn per domain label), so the lock must NOT be held across it — otherwise
	// a config-plane List()/Save() (exclusive Lock) waiting on a blocked scan
	// would stall all policy evaluation. The geo half no longer blocks at all
	// (CHAOS-60: geo.LookupCached is cache-only and warms off-path), but the
	// release stays load-bearing for the category half.
	rules := ps.evaluationSnapshot()

	// Enforcement path: the canonical core with the wall clock and no trace (the
	// nil-trace branch is allocation-free). Normalize the destination host ONCE
	// for the whole scan (each rule reuses its precomputed normFQDN; the core
	// parses the client IP once for the precomputed srcIPNet), keeping the ~2
	// host + ~4 CIDR per-rule allocations the hot path previously incurred
	// eliminated. in stays on this frame — evalAccessRules never retains it.
	in := accessEvalInput{
		clientIP:   clientIP,
		identity:   identity,
		authSource: authSource,
		host:       host,
		normHost:   normalizeHost(host),
		groups:     groups,
	}
	return evalAccessRules(rules, scanIndexFor(&ps.scanIndex, rules), &in, time.Now, nil)
}

// matchedCondScratch is the stack scratch buildMatchedConditions renders into.
// It is sized so every realistic rule — including one carrying the maximum
// 253-byte DestFQDN plus a handful of short conditions — is rendered without the
// append ever reaching the heap; a rule that exceeds it pays ONE growth, still
// far below the per-condition cost this replaced. It is a frame-local array, so
// the size is stack space in a function that calls nothing deep, not heap.
const matchedCondScratch = 384

// ruleHasNoMatchedConditions reports whether rule configures NONE of the nine
// conditions buildMatchedConditions can render — the shape whose summary is the
// "any" constant. It is the exact negation of the nine tests in that function,
// and it exists so the no-condition shape can return before the render scratch
// is declared: a broad catch-all rule must not pay to zero a buffer it never
// writes to: zeroing a 384-byte array cost this shape 9.1 ns before the guard was
// hoisted ahead of it, versus 2.4 ns with it and 2.70 ns before the change.
//
// Drift between this predicate and the render below is not a correctness risk in
// the dangerous direction: if it under-reports, the render runs and the
// len(b) == 0 fallback still returns "any". If it OVER-reports — claims no
// conditions when one is configured — the summary would be wrong, which is
// exactly what the differential test and fuzz target compare against the
// pre-optimization implementation on all nine fields.
func ruleHasNoMatchedConditions(rule *PolicyRule) bool {
	return rule.SourceIP == "" &&
		rule.SourceIdentity == "" &&
		rule.SourceGroup == "" &&
		rule.AuthSource == "" &&
		rule.DestFQDN == "" &&
		(rule.DestCategory == "" || rule.DestCategory == CategoryAny) &&
		rule.DestCategoryGroup == "" &&
		len(rule.DestCountry) == 0 &&
		rule.Schedule == nil
}

// appendMatchedCond appends one "key=value" part to b, prefixed by the single
// space strings.Join used as the separator for every part after the first. The
// "first" test is len(b) == 0, which is exact: every key below is a non-empty
// literal, so b is empty if and only if no part has been written yet.
func appendMatchedCond(b []byte, key, value string) []byte {
	if len(b) > 0 {
		b = append(b, ' ')
	}
	b = append(b, key...)
	return append(b, value...)
}

// buildMatchedConditions produces a compact summary of which rule conditions
// contributed to the match. Only non-wildcard (configured) fields are listed.
//
// ── Why one append pass and not []string + strings.Join ─────────────────────
//
// This runs once per rule per PUBLICATION, inside sortLocked, which holds ps.mu
// — the writer lock that Evaluate's evaluationSnapshot must take the matching
// RLock behind. So its cost stalls ALL policy evaluation for as long as it runs,
// which makes its allocation count a data-plane latency figure and not merely a
// reload figure (the same reasoning sortLocked records for its own layout). It
// is also the per-request fallback in Evaluate for a rule that bypassed the
// mutators.
//
// The previous form built a []string and joined it. That is one allocation for
// the concatenated "key=" + value of EVERY configured condition, plus the
// doubling growth of the parts slice (1, 2, 4, 8), plus the join's result — so
// the cost scaled with how specific a rule is, and the most specific rules, the
// ones an enterprise rulebase is actually made of, paid the most. Rendering
// straight into one frame-local buffer and converting once at the end makes it
// ONE allocation — the returned string — for every shape.
//
// Measured on the development box (go1.27.3, 4-core Xeon @ 2.10GHz, medians of
// n=6, both forms timed in the same run against the same rule values — see
// policy_matchedconds_bench_test.go):
//
//	rule shape                       before             after          delta
//	no conditions ("any")       2.70 ns /  0 allocs  2.40 ns /  0    unchanged
//	destFQDN only               65.8 ns /  2 allocs  39.1 ns /  1    -41% / -1
//	typical (4 conditions)       211 ns /  5 allocs  54.6 ns /  1    -74% / -4
//	destFQDN + 6 country codes   248 ns /  6 allocs  61.1 ns /  1    -75% / -5
//	all 9 conditions             785 ns / 13 allocs   121 ns /  1    -85% / -12
//
// Rendering a mixed 10 000-rule rulebase's worth of summaries, the way
// sortLocked does (BenchmarkBuildMatchedConditionsRulebase): 2.49 ms / 52 000
// allocs → 0.63 ms / 8 000 allocs.
//
// In situ, on the existing publication benchmarks (benchstat, n=8, p ≤ 0.001
// unless noted):
//
//	BenchmarkPolicyPublish_SortLocked   allocs/op -43.9% @100, -44.7% @1 000,
//	                                    -44.8% @10 000 (29 006 → 16 007);
//	                                    sec/op -12.2% @1 000 (416 → 365 µs),
//	                                    -10.3% @10 000 (3.54 → 3.18 ms), and
//	                                    no significant change @100 (p=0.878)
//	BenchmarkPolicyPublish_ReplaceAll   allocs/op -18.8% (69 041 → 56 041
//	                                    @10 000); sec/op -4.8% @100, -6.6%
//	                                    @1 000, no significant change @10 000
//	                                    (p=0.065 — the ULID minting for
//	                                    ID-less imported rules dominates there)
//
// Those in-situ figures are a LOWER bound on what a real rulebase sees: the
// existing publication benchmarks install rules carrying one or two conditions,
// and the per-call table above shows the saving grows with how specific a rule
// is. The evaluation path is unaffected and was checked for that, not assumed:
// BenchmarkPolicyEvaluate_NoMatch stays allocation-free and
// BenchmarkPolicyEvaluate_FirstMatch stays at 1 alloc / 640 B, both within noise
// at every rule count.
//
// Read the DIRECTION, not the exact percentage: this form strictly does less
// work than the one it replaces, but what the removed mallocgc calls are worth
// depends on hardware and GC state. That is why the gate protecting it is
// structural — a per-shape allocation budget
// (TestBuildMatchedConditions_AllocBudget) — and not a timing threshold.
//
// Equivalence with the join form is exact, not approximate, and is pinned by a
// differential test against a verbatim copy of the old implementation plus a
// differential fuzz target. The rendered string is persisted on the rule
// (matchedConds), emitted on every POLICY_* log line and surfaced in the request
// feed, so it is a wire-visible value: keep it byte-identical.
func buildMatchedConditions(rule *PolicyRule) string {
	// Checked before the scratch is declared — see ruleHasNoMatchedConditions.
	if ruleHasNoMatchedConditions(rule) {
		return "any"
	}
	// Frame-local; nothing below lets it escape, so the common shapes never
	// touch the heap before the single string conversion at the end.
	var scratch [matchedCondScratch]byte
	b := scratch[:0]

	if rule.SourceIP != "" {
		b = appendMatchedCond(b, "srcIP=", rule.SourceIP)
	}
	if rule.SourceIdentity != "" {
		b = appendMatchedCond(b, "identity=", rule.SourceIdentity)
	}
	if rule.SourceGroup != "" {
		b = appendMatchedCond(b, "group=", rule.SourceGroup)
	}
	if rule.AuthSource != "" {
		b = appendMatchedCond(b, "authSrc=", rule.AuthSource)
	}
	if rule.DestFQDN != "" {
		b = appendMatchedCond(b, "destFQDN=", rule.DestFQDN)
	}
	if rule.DestCategory != "" && rule.DestCategory != CategoryAny {
		b = appendMatchedCond(b, "destCat=", string(rule.DestCategory))
	}
	if rule.DestCategoryGroup != "" {
		b = appendMatchedCond(b, "destCatGroup=", rule.DestCategoryGroup)
	}
	if len(rule.DestCountry) > 0 {
		// The comma-joined country list is written element by element rather
		// than via strings.Join, so the list costs no intermediate string.
		b = appendMatchedCond(b, "destCountry=", rule.DestCountry[0])
		for _, c := range rule.DestCountry[1:] {
			b = append(b, ',')
			b = append(b, c...)
		}
	}
	if rule.Schedule != nil {
		// No value: the part is the whole literal, exactly as before.
		b = appendMatchedCond(b, "schedule=active", "")
	}

	if len(b) == 0 {
		// Unreachable while ruleHasNoMatchedConditions is the exact negation of
		// the tests above; kept so a future condition added to one and not the
		// other cannot render an empty summary.
		return "any"
	}
	return string(b)
}

// ─── Schedule matching ────────────────────────────────────────────────────────

// scheduleLocCache memoises time.LoadLocation results for schedule timezones.
// LoadLocation reads and parses the tzdata file from disk on EVERY call (the
// stdlib does not cache it), so calling it per scheduled rule per request put
// a disk read on the proxy hot path (~12 µs and ~8.6 KB per rule per request
// measured). Keyed by the admin-configured timezone string — bounded, low
// cardinality (never client-controlled). An invalid timezone caches time.UTC
// (and warns once instead of once per request); a tzdata fix therefore needs a
// restart to be picked up, matching the read-once posture of other config.
// time.Location values are immutable and safe for concurrent use.
var scheduleLocCache sync.Map // timezone string → scheduleLoc

// scheduleLoc is one memoised timezone resolution. It carries the parse OUTCOME
// alongside the location so callers that need to distinguish "resolved to UTC"
// from "failed, fell back to UTC" — the Stage-1 auth gate, which must fail
// closed on a timezone it cannot evaluate — can share this cache instead of
// calling time.LoadLocation themselves.
type scheduleLoc struct {
	loc *time.Location
	ok  bool
}

// scheduleLocationResolved resolves an IANA timezone name through the
// process-wide cache, returning the location and whether the name actually
// parsed. On failure it returns (time.UTC, false).
func scheduleLocationResolved(name string) (*time.Location, bool) {
	if cached, ok := scheduleLocCache.Load(name); ok {
		e := cached.(scheduleLoc)
		return e.loc, e.ok
	}
	e := scheduleLoc{ok: true}
	loc, err := time.LoadLocation(name)
	if err != nil {
		logWarnf("Policy: invalid schedule timezone %q, falling back to UTC", sanitizeLog(name))
		e.loc, e.ok = time.UTC, false
	} else {
		e.loc = loc
	}
	scheduleLocCache.Store(name, e)
	return e.loc, e.ok
}

// scheduleLocation resolves an IANA timezone name to a *time.Location through
// the process-wide cache, falling back to UTC on failure. Shared by every
// matchSchedule caller (Stage-2 access rules, Stage-1 auth rules, CDR policy,
// and the policy simulator).
func scheduleLocation(name string) *time.Location {
	loc, _ := scheduleLocationResolved(name)
	return loc
}

func matchSchedule(s *PolicySchedule) bool {
	if s == nil {
		return true
	}
	return matchScheduleAt(s, time.Now())
}

// matchScheduleAt is matchSchedule against a caller-supplied instant. The
// Stage-2 Evaluate scan reads the clock once per request and passes the same
// instant to every scheduled rule — previously each rule paid its own
// time.Now() inside the scan (and one decision could straddle a minute
// boundary mid-scan).
//
// It is a ONE-SHOT use of the evaluation-scoped memo below, so this entry point
// and the Stage-2 scan share a single implementation: there is exactly one
// schedule-matching code path, and the memo cannot drift from it.
func matchScheduleAt(s *PolicySchedule, now time.Time) bool {
	c := scheduleClock{now: now}
	return matchScheduleMemo(s, &c)
}

// scheduleClock memoises, for ONE evaluation scan, the per-timezone work a
// scheduled rule needs: the *time.Location resolution and the derived clock
// fields (weekday, minutes since midnight).
//
// Both halves of that are load bearing, and both were previously redone per
// RULE even though they depend only on (instant, timezone) — never on the rule:
//
//   - The LOCATION lookup. scheduleLocationResolved already keeps tzdata off
//     the hot path, but its process-wide sync.Map is keyed by an interface, so
//     every probe pays runtime.nilinterhash → typehash → aeshashbody. Measured
//     on a 1 000-scheduled-rule scan that map probe alone was 38.7% of the
//     evaluation (scheduleLocationResolved 41.0% cumulative): one thousand
//     identical lookups of the one timezone the deployment configured.
//   - The CLOCK FIELDS. now.In(loc), Weekday(), Hour() and Minute() each
//     re-derive the absolute-seconds split from scratch; together they were a
//     further ~25% of the same scan.
//
// The memo is SINGLE-ENTRY and keyed on the timezone STRING, which is the shape
// real rulebases have: a posture configures one timezone (or leaves it empty
// for UTC), so the first scheduled rule resolves and every later one hits. A
// rulebase that alternates timezones rule-by-rule simply re-derives, i.e. falls
// back to exactly the pre-change cost — never worse.
//
// Passed by POINTER for the same reason clientSource is: a by-value copy would
// throw the memo away before the next rule could see it. It stays on the
// caller's stack and is never retained.
type scheduleClock struct {
	// now is the instant the whole scan decides against, captured once. The
	// zero value means "not read yet"; the Stage-2 scan fills it lazily so a
	// rulebase with no scheduled rule never reads the clock at all.
	now time.Time
	// nowSet records that armNow has captured `now`. It is separate from
	// now.IsZero() because an injected test clock may legitimately return the
	// zero instant. Callers that set `now` directly never consult it.
	nowSet bool

	set     bool         // true once tz/local/weekday/minutes below are valid
	tz      string       // timezone string the memo was derived for
	local   time.Time    // now.In(loc), kept for the legacy string comparison
	weekday time.Weekday // local.Weekday()
	minutes int          // local minutes since midnight
}

// armNow captures the scan's instant on the FIRST scheduled rule reached, and
// only then: a rulebase with no scheduled rule never reads the clock at all.
// Later calls within one scan are no-ops, so every scheduled rule in an
// evaluation decides against the same instant.
func (c *scheduleClock) armNow(now func() time.Time) {
	if !c.nowSet {
		c.now = now()
		c.nowSet = true
	}
}

// at returns the derived clock fields for tz, resolving and memoising on a
// miss. The returned local time is only needed by the malformed-bounds legacy
// path; the weekday and minutes carry the strict path.
func (c *scheduleClock) at(tz string) (local time.Time, weekday time.Weekday, minutes int) {
	if c.set && c.tz == tz {
		return c.local, c.weekday, c.minutes
	}
	loc := time.UTC
	if tz != "" {
		loc = scheduleLocation(tz)
	}
	l := c.now.In(loc)
	c.set, c.tz = true, tz
	c.local, c.weekday, c.minutes = l, l.Weekday(), l.Hour()*60+l.Minute()
	return c.local, c.weekday, c.minutes
}

// matchScheduleMemo is the single schedule-matching implementation, reading the
// instant and timezone through an evaluation-scoped memo. Decision order and
// every comparison are those of the pre-memo matchScheduleAt.
func matchScheduleMemo(s *PolicySchedule, c *scheduleClock) bool {
	local, weekday, minutes := c.at(s.Timezone)
	if !scheduleDayMatchWeekday(s.Days, weekday) {
		return false
	}
	if s.TimeStart == "" || s.TimeEnd == "" {
		return true
	}
	return scheduleTimeMatchMinutes(s.TimeStart, s.TimeEnd, minutes, local)
}

// scheduleDayMatchWeekday is the day-of-week check ("Mon", "Tue" …,
// case-insensitive); an empty Days list means every day. It takes an
// ALREADY-DERIVED weekday so a scan that memoises it does not re-split the
// instant per rule; comparison semantics are those of the pre-memo
// scheduleDayMatch, which took a time.Time and is gone because the memo left it
// without a caller.
func scheduleDayMatchWeekday(days []string, wd time.Weekday) bool {
	if len(days) == 0 {
		return true
	}
	day := wd.String()[:3] // "Mon", "Tue" …
	for _, d := range days {
		if strings.EqualFold(d, day) {
			return true
		}
	}
	return false
}

// scheduleTimeMatch is the time-of-day window check (start inclusive, end
// exclusive; start > end is an overnight range). Well-formed zero-padded
// "HH:MM" bounds compare on a minutes-of-day scale — the same total order as
// the previous lexicographic string comparison, minus the per-rule fmt.Sprintf
// allocation that put O(rules) heap garbage on the policy hot path. Malformed
// bounds fall back to the legacy string comparison unchanged.
func scheduleTimeMatch(startStr, endStr string, now time.Time) bool {
	return scheduleTimeMatchMinutes(startStr, endStr, now.Hour()*60+now.Minute(), now)
}

// scheduleTimeMatchMinutes is scheduleTimeMatch against an already-derived
// minutes-of-day, so a scan that memoises it does not re-split the instant per
// rule. now is still required: the malformed-bounds fallback below compares
// formatted strings and must stay byte-identical, and cur is ignored there.
func scheduleTimeMatchMinutes(startStr, endStr string, cur int, now time.Time) bool {
	start, okStart := parseClockMinutes(startStr)
	end, okEnd := parseClockMinutes(endStr)
	if !okStart || !okEnd {
		return scheduleTimeMatchLegacy(startStr, endStr, now)
	}
	if start <= end {
		// Normal range e.g. 09:00–17:00.
		return cur >= start && cur < end
	}
	// Overnight range e.g. 22:00–06:00.
	return cur >= start || cur < end
}

// scheduleTimeMatchLegacy preserves the pre-optimization lexicographic
// comparison for bounds parseClockMinutes rejects (e.g. unpadded "9:00"):
// whatever such a schedule matched before, it matches now.
func scheduleTimeMatchLegacy(startStr, endStr string, now time.Time) bool {
	cur := fmt.Sprintf("%02d:%02d", now.Hour(), now.Minute())
	if startStr <= endStr {
		return cur >= startStr && cur < endStr
	}
	return cur >= startStr || cur < endStr
}

// parseClockMinutes converts a strict zero-padded 24-h "HH:MM" clock string to
// minutes since midnight. "24:00" is accepted (1440) as the exclusive
// end-of-day bound existing schedules use to close a full-day window. On the
// strict format the minute scale is order-isomorphic to string comparison, so
// swapping the comparison cannot flip any schedule decision; anything else
// returns ok=false and stays on the legacy comparison.
func parseClockMinutes(s string) (int, bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}
	h1, h2 := s[0]-'0', s[1]-'0'
	m1, m2 := s[3]-'0', s[4]-'0'
	if h1 > 9 || h2 > 9 || m1 > 9 || m2 > 9 {
		return 0, false
	}
	hh := int(h1)*10 + int(h2)
	mm := int(m1)*10 + int(m2)
	if hh == 24 && mm == 0 {
		return 1440, true
	}
	if hh > 23 || mm > 59 {
		return 0, false
	}
	return hh*60 + mm, true
}

// ─── Source matching ──────────────────────────────────────────────────────────

func matchSource(rule *PolicyRule, clientIP, identity, authSource string, groups []string) bool {
	src := newClientSource(clientIP)
	return matchSourceAddr(rule, &src, identity, authSource, groups)
}

// clientSource carries the request's client address for the per-rule source
// check. One is built per EVALUATION and shared by every rule, replacing work
// that used to be redone per RULE.
//
// It is passed by POINTER and its parse is LAZY, and both of those are load
// bearing:
//
//   - Lazy, because the address is needed only by a rule that actually carries
//     a SourceIP. Parsing eagerly at the top of the scan — which is what the
//     pre-change code did, with net.ParseIP — charges every deployment for a
//     feature only some use. Measured on a 500-rule rulebase with NO source
//     CIDRs, an eager parse cost 2-8% depending on where the match landed; a
//     cost change should not be a trade.
//   - By pointer, so the memoised parse is visible to the NEXT rule rather
//     than being thrown away with a by-value copy. The pointer is read and
//     written only by matchSourceAddr, never retained, so it stays on
//     evalAccessRules' stack and the scan keeps its zero-allocation contract
//     (pinned by TestBenchGate_PolicySourceCIDRAllocFree).
//
// A clientSource belongs to ONE evaluation and must not be shared across
// goroutines; evalAccessRules keeps it as a local for exactly that reason.
type clientSource struct {
	// raw is the address verbatim, for a rule whose SourceIP is a literal
	// rather than a CIDR (a plain string compare).
	raw string
	// addr is raw parsed by admission.ParseClientAddr; invalid when raw is not
	// a client address that can match. Valid only once parsed is true.
	//
	// The Unmap mirrors net.IPNet.Contains, which folds a 4-in-6 address to
	// IPv4 via To4 before comparing — the same pairing prefixFromIPNet applies
	// to the network side.
	addr   netip.Addr
	parsed bool
}

func newClientSource(clientIP string) clientSource {
	return clientSource{raw: clientIP}
}

// address parses raw on first use and memoises the result — including the
// failure, so an unparseable address is not re-parsed once per rule.
//
// It uses netip.ParseAddr rather than the net.ParseIP this path used before:
// net.ParseIP builds a 16-byte slice (53 ns, 1 alloc on this machine) where
// netip.ParseAddr fills a value (26 ns, 0 allocs), and a slice field would
// also make the struct's contents escape.
//
// The one place the two parsers disagree is a ZONED address, which net.ParseIP
// rejects. admission.ParseClientAddr, shared with the IP filter, drops the zone
// of a link-local peer ("fe80::1%eth0") so a source rule matches it, and refuses
// any other zoned address. Every other verdict equals net.ParseIP's, pinned by
// TestSrcPrefix_DifferentialAgainstLegacyMatcher.
//
// The parse itself is OUTLINED into parseAddr so that address() — which runs
// once per source-scoped rule — stays inside the inliner's budget. Inlined,
// the warm case is a load and a predicted-not-taken branch; with the parse
// spliced in it costs 147 against a budget of 80 and every rule pays a call.
func (s *clientSource) address() netip.Addr {
	if !s.parsed {
		s.parseAddr()
	}
	return s.addr
}

func (s *clientSource) parseAddr() {
	s.parsed = true
	s.addr, _ = admission.ParseClientAddr(s.raw)
}

// matchSourceAddr is matchSource's core, taking the client address pre-parsed:
// the hot path (Evaluate) builds it ONCE per request and reuses it across every
// rule's precomputed srcPrefix/srcIPNet, eliminating the per-rule
// ParseCIDR+ParseIP allocations.
//
// The three source-IP arms are ordered cheapest-first and are equivalent, not
// alternative, policies — each is a strictly narrower encoding of the same
// network. srcPrefix is preferred because netip.Prefix.Contains re-derives
// nothing (see the srcPrefix field doc); srcIPNet covers the masks that have no
// Prefix form; matchIPOrCIDR covers rules that never reached the mutators.
func matchSourceAddr(rule *PolicyRule, src *clientSource, identity, authSource string, groups []string) bool {
	ipOK := true
	if rule.SourceIP != "" {
		switch {
		case rule.srcPrefix.IsValid():
			addr := src.address()
			ipOK = addr.IsValid() && rule.srcPrefix.Contains(addr)
		case rule.srcIPNet != nil:
			// Reached only for a mask prefixFromIPNet cannot express, which
			// net.ParseCIDR cannot produce — so this arm is a guard against a
			// future srcIPNet source, not a live path, and the AsSlice
			// allocation it costs is never paid in practice. AsSlice returns
			// the 4-byte form for an unmapped IPv4 address; Contains folds its
			// argument through To4 anyway, so the verdict is unchanged.
			addr := src.address()
			ipOK = addr.IsValid() && rule.srcIPNet.Contains(net.IP(addr.AsSlice()))
		default:
			ipOK = matchIPOrCIDR(rule.SourceIP, src.raw)
		}
	}
	idOK := rule.SourceIdentity == "" || strings.EqualFold(rule.SourceIdentity, identity)
	grpOK := rule.SourceGroup == "" || containsGroupCI(groups, rule.SourceGroup)
	srcOK := rule.AuthSource == "" || matchAuthSource(rule.AuthSource, authSource)
	return ipOK && idOK && grpOK && srcOK
}

func matchAuthSource(ruleAuthSource, actualAuthSource string) bool {
	if strings.EqualFold(ruleAuthSource, actualAuthSource) {
		return true
	}
	// Legacy/canonical alias: a bare profile ID ("okta") and its prefixed form
	// ("oidc:okta") refer to the same provider, so they match. BUT two DIFFERENT
	// explicit schemes MUST NOT alias — a rule scoped to "oidc:okta" must not
	// authorize a "saml:okta" source (cross-IdP/cross-scheme confusion). Match
	// iff the bare names are equal AND the schemes are compatible (either side
	// bare, or the same scheme).
	ruleScheme, ruleName := splitIdPSource(ruleAuthSource)
	actScheme, actName := splitIdPSource(actualAuthSource)
	if !strings.EqualFold(ruleName, actName) {
		return false
	}
	return ruleScheme == "" || actScheme == "" || strings.EqualFold(ruleScheme, actScheme)
}

// splitIdPSource separates an auth-source string into its IdP scheme
// ("oidc"/"saml", or "" when bare/non-IdP) and the profile name.
func splitIdPSource(source string) (scheme, name string) {
	for _, p := range []string{"oidc:", "saml:", "ldap:"} {
		if rest, ok := strings.CutPrefix(source, p); ok && rest != "" {
			return strings.TrimSuffix(p, ":"), rest
		}
	}
	return "", source
}

func stripIdPPrefix(source string) string {
	for _, prefix := range []string{"oidc:", "saml:", "ldap:"} {
		if rest, ok := strings.CutPrefix(source, prefix); ok && rest != "" {
			return rest
		}
	}
	return source
}

// containsGroupCI reports whether groups contains name (case-insensitive).
func containsGroupCI(groups []string, name string) bool {
	name = strings.TrimSpace(name)
	for _, g := range groups {
		if strings.EqualFold(strings.TrimSpace(g), name) {
			return true
		}
	}
	return false
}

func matchIPOrCIDR(cidrOrIP, clientIP string) bool {
	if strings.Contains(cidrOrIP, "/") {
		_, ipNet, err := net.ParseCIDR(cidrOrIP)
		if err != nil {
			return false
		}
		ip := parseClientNetIP(clientIP)
		return ip != nil && ipNet.Contains(ip)
	}
	if cidrOrIP == clientIP {
		return true
	}
	// Same address, different spelling (see sourceLiteralPrefix). This is the
	// path for a rule that never reached sortLocked; published rules carry the
	// prefix already and do not come here.
	p, ok := sourceLiteralPrefix(cidrOrIP)
	if !ok {
		return false
	}
	addr, ok := admission.ParseClientAddr(clientIP)
	return ok && p.Contains(addr)
}

// parseClientNetIP is admission.ParseClientAddr for the callers that hold the
// client address as a net.IP: nil when it can match nothing.
func parseClientNetIP(clientIP string) net.IP {
	if ip := net.ParseIP(clientIP); ip != nil {
		return ip
	}
	if addr, ok := admission.ParseClientAddr(clientIP); ok {
		return net.IP(addr.AsSlice())
	}
	return nil
}

// sourceLiteralPrefix returns the single-address prefix for a bare-IP SourceIP
// ("10.0.0.5" → 10.0.0.5/32, "2001:DB8::10" → 2001:db8::10/128).
//
// The literal form used to be compared as a STRING against the peer address,
// so a valid address the operator wrote in any spelling other than the one Go
// prints (upper case, expanded zeros, 4-in-6) never matched, while the same
// text with "/128" appended did. Nothing validates SourceIP on write, so such a
// rule was accepted and silently inert — fail-open for a Drop rule.
//
// The address is Unmapped, the pairing prefixFromIPNet and clientSource apply
// to the CIDR form. A ZONED literal and anything unparseable report false and
// keep the exact-string comparison they always had, so no rule that matched
// before stops matching: a parseable literal equal to the client string parses
// to the same address.
func sourceLiteralPrefix(sourceIP string) (netip.Prefix, bool) {
	addr, err := netip.ParseAddr(sourceIP)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

// matchIPOrCIDRAddr is matchIPOrCIDR with the client IP pre-parsed. clientAddr
// MUST be parseClientNetIP(clientIP) (nil = unparseable, fails closed on the CIDR
// branch); the Stage-1 auth resolver parses once per request instead of per
// predicate value.
func matchIPOrCIDRAddr(cidrOrIP, clientIP string, clientAddr net.IP) bool {
	if strings.Contains(cidrOrIP, "/") {
		_, ipNet, err := net.ParseCIDR(cidrOrIP)
		if err != nil {
			return false
		}
		return clientAddr != nil && ipNet.Contains(clientAddr)
	}
	if cidrOrIP == clientIP {
		return true
	}
	// Same address, different spelling — the Stage-1 subject predicate decides
	// on the ADDRESS, exactly like matchIPOrCIDR and like the CIDR branch
	// above. validateCIDROrIP accepts every spelling net.ParseIP accepts, so
	// without this a CredentialRequired/SSORequired rule written
	// "2001:DB8::10" or "::ffff:10.0.0.5" was accepted on write and then never
	// matched the client it names: resolveAuthOutcomeFrom fell through to the
	// global default and the client was never challenged. A zoned literal keeps
	// the exact-string comparison (see sourceLiteralPrefix): it names one
	// interface, where an unzoned one matches the peer on any of them.
	p, ok := sourceLiteralPrefix(cidrOrIP)
	if !ok {
		return false
	}
	addr, ok := admission.ParseClientAddr(clientIP)
	return ok && p.Contains(addr)
}

// ─── Destination matching ─────────────────────────────────────────────────────

func matchDest(rule *PolicyRule, host string) bool {
	sc := newHostCatScratch(host)
	return matchDestNorm(rule, host, normalizeHost(host), &sc)
}

// matchDestNorm is matchDest's core. normHost MUST be normalizeHost(host) and
// sc MUST be a scratch built for the same host; the hot path (Evaluate) builds
// both ONCE per request and reuses them across every rule, and uses each rule's
// precomputed normFQDN — eliminating the two per-rule host+pattern
// normalization allocations and the per-rule host→category resolution.
// Country checks keep using the raw host (they normalize internally and are far
// less common).
func matchDestNorm(rule *PolicyRule, host, normHost string, sc *hostCatScratch) bool {
	// Empty fields mean "match any" — all configured fields must satisfy.
	fqdnSet := rule.DestFQDN != ""
	catSet := rule.DestCategory != "" && rule.DestCategory != CategoryAny
	catGroupSet := rule.DestCategoryGroup != ""
	countrySet := len(rule.DestCountry) > 0

	// FQDN check — use the precomputed normalized pattern when available;
	// otherwise fall back to the allocating matchFQDN so correctness never
	// depends on normFQDN having been precomputed.
	if fqdnSet {
		if rule.normFQDN != "" {
			if !matchFQDNNorm(rule.normFQDN, sc.fqdnHost(normHost)) {
				return false
			}
		} else if !matchFQDN(rule.DestFQDN, host) {
			return false
		}
	}
	// URL category check (single category).
	if catSet && !sc.matchesCategory(rule.DestCategory) {
		return false
	}
	// Category group check — host must be in ANY category within the group
	// (MEMBERSHIP, the same semantics as the single-category check above; see
	// categoryGroupMatchesHostScratch). The host→category fusion is resolved
	// ONCE per scan (hostCatScratch) and each of its halves is itself indexed —
	// the urlcat reverse index answers host→category in O(labels) map probes
	// (urlcat.Store.LookupHost) — and the group resolution plus the
	// classification-winner probe are two map probes off catgroup's lock-free
	// published view (catgroup readView), with no per-rule lock on the group
	// store. Only when the winner is not in the group does the rule pay one
	// single-category membership probe per remaining group category.
	if catGroupSet && !categoryGroupMatchesHostScratch(rule, sc) {
		return false
	}
	// Geo-IP country check — cache-only, so it never blocks the request
	// goroutine: LookupCached answers from the host→IP and IP→country caches
	// and arms an off-path warm on a miss (CHAOS-60, geoip_resolve_health.go).
	// Fail-closed: on a cache miss the country is unknown and the rule does NOT
	// match, preventing unclassified traffic from matching geo-restricted rules.
	// The miss is COUNTED — for an allow-rule it is a user-visible block and for
	// a deny-rule it is traffic falling through to a lower-priority rule, and
	// either way the operator's only signal is culvert_geo_policy_unresolved_total.
	if countrySet {
		code, cached := geo.LookupCached(host)
		if !cached {
			noteGeoCountryUnresolved()
			return false
		}
		if !matchCountry(rule.DestCountry, code) {
			return false
		}
	}
	return true
}

func matchCountry(countries []string, code string) bool {
	if code == "" {
		return false
	}
	code = strings.ToUpper(code)
	for _, c := range countries {
		if strings.ToUpper(c) == code {
			return true
		}
	}
	return false
}

// FileProfileBlocked returns true if the file extension of urlPath is blocked
// by the rule's file profile, and FileFiltering is enabled.
//
// Resolution (2D-C references-by-id): the STABLE ID is authoritative when
// present — a stamped rule resolves via GetByID, so a profile rename never
// changes which extensions this rule enforces. A non-empty ID that no longer
// resolves FAILS CLOSED (2D-C final §2): the configured file control cannot
// silently disappear, and it deliberately does NOT fall back to the name —
// retargeting an authoritative identity to a same-named store or compiled
// legacy profile is the rebinding hazard the promotion closes. The
// fail-closed scope is exactly the set of transactions ANY profile could
// block: paths carrying a file extension (an extension set can never match an
// extension-less path, so blocking those would invent semantics, not restrict
// them). Each unresolved-ID block is counted
// (culvert_fileprofile_unresolved_block_total) and logged rate-limited so the
// degradation is operator-visible.
// Legacy rules with NO ID keep the exact pre-promotion resolution: dynamic
// store by name first, then the compiled fileProfileExts map.
func (r *PolicyRule) FileProfileBlocked(urlPath string) bool {
	if !r.FileFiltering || r.FileProfile == FileProfileNone {
		return false
	}
	if r.FileProfileID != "" {
		return r.fileProfileBlockedByID(urlPath)
	}
	var exts []string
	if p := globalProfileStore.GetByName(string(r.FileProfile)); p != nil {
		exts = p.Extensions
	} else if legacyExts, ok := fileProfileExts[r.FileProfile]; ok {
		exts = legacyExts
	} else {
		return false
	}
	return matchFileExt(urlPath, exts)
}

// fileProfileBlockedByID is the authoritative-ID arm of FileProfileBlocked:
// the profile is resolved by ID only (never by name — the anti-rebinding
// doctrine), and a dangling ID fails CLOSED for file transactions.
func (r *PolicyRule) fileProfileBlockedByID(urlPath string) bool {
	p := globalProfileStore.GetByID(r.FileProfileID)
	if p != nil {
		return matchFileExt(urlPath, p.Extensions)
	}
	if pathFileExt(urlPath) == "" {
		return false // no profile could ever block an extension-less path
	}
	noteFileProfileUnresolvedBlock(r.FileProfileID, string(r.FileProfile))
	return true
}

// statFileProfileUnresolvedBlocked counts file transactions blocked because a
// rule's authoritative FileProfileID no longer resolves (the fail-closed
// branch above). Exported on /metrics; a non-zero value means a policy rule
// references a file profile the store does not carry — restore the profile
// store or re-point the rule.
var (
	statFileProfileUnresolvedBlocked int64
	fileProfileUnresolvedLastLog     int64 // unix seconds, rate-limits the log line
)

// noteFileProfileUnresolvedBlock records the fail-closed degradation: always
// counted, logged at most once per 5 minutes (this sits on the request path
// of every transaction the broken rule matches).
func noteFileProfileUnresolvedBlock(id, name string) {
	atomic.AddInt64(&statFileProfileUnresolvedBlocked, 1)
	now := time.Now().Unix()
	last := atomic.LoadInt64(&fileProfileUnresolvedLastLog)
	// CHAOS-84: MAGNITUDE, not sign. These are Unix SECONDS (not nanos, so no
	// Duration conversion), and a backward clock step would otherwise suppress
	// this line for the whole step — the only notice that a rule is blocking
	// file-bearing transactions because its profile does not resolve.
	elapsed := now - last
	if elapsed < 0 {
		elapsed = -elapsed
	}
	if elapsed >= 300 && atomic.CompareAndSwapInt64(&fileProfileUnresolvedLastLog, last, now) {
		logger.Printf("WARN Policy: file profile id=%q (cached name %q) is referenced by a rule but does not resolve — file-bearing transactions on that rule are BLOCKED (fail-closed) until the profile store is restored or the rule is re-pointed (%d blocked since boot)",
			sanitizeLog(id), sanitizeLog(name), atomic.LoadInt64(&statFileProfileUnresolvedBlocked))
	}
}

// pathFileExt extracts the lowercase file extension of the last path segment
// ("" when the segment carries none) — the shared scope test for file-control
// decisions.
func pathFileExt(urlPath string) string {
	for i := len(urlPath) - 1; i >= 0 && urlPath[i] != '/'; i-- {
		if urlPath[i] == '.' {
			return strings.ToLower(urlPath[i:])
		}
	}
	return ""
}

// matchFileExt returns true if urlPath ends with one of the given extensions.
func matchFileExt(urlPath string, exts []string) bool {
	ext := pathFileExt(urlPath)
	if ext == "" {
		return false
	}
	for _, e := range exts {
		if e == ext {
			return true
		}
	}
	return false
}

// The canonical FQDN-glob matcher moved to internal/hostutil (ADR-0002,
// policy.go decomposition Phase B) — it is shared by rule matching here and
// the SSL-bypass matcher (internal/sslbypass); their agreement is pinned by
// policy_bypass_security_test.go. Wrapper FUNCTIONS (not func vars) so the
// per-rule call in Evaluate's hot path stays direct and inlinable.

// matchFQDN is the fallback for a rule that never reached sortLocked, so it
// applies the same IP-literal canonicalization publication and Evaluate do.
func matchFQDN(pattern, host string) bool {
	return hostutil.MatchFQDNNorm(canonicalDestLiteral(normalizeHost(pattern)), canonicalDestLiteral(normalizeHost(host)))
}

func matchFQDNNorm(pattern, host string) bool { return hostutil.MatchFQDNNorm(pattern, host) }

// matchCategory reports whether host belongs to the named URL category.
//
// F3b-4 source-aware resolution. When the signed-feed effective view is installed
// (offline at startup, atomically replaced on a committed activation / override
// recompose), the SaaS taxonomy is served EXCLUSIVELY from that view and catStore
// contributes ADMIN-created categories only — so a signed activation cannot be
// double-served or served stale from catStore, and policy readers observe a single
// complete view via one atomic pointer load. When the view is absent (lifecycle
// unarmed / disabled build / unit tests) the full catStore taxonomy serves, byte-for-
// byte as before.
//
// The resolution itself lives on hostCatScratch so a policy scan can share one
// host→category resolution across every rule (policy_hostcat.go); this is the
// single-shot entry point for callers outside a scan.
func matchCategory(cat URLCategory, host string) bool {
	sc := newHostCatScratch(host)
	return sc.matchesCategory(cat)
}

// lookupHostCategory resolves a hostname to its URL category across both tiers.
// Returns (category, tier, matchedBy) where tier is "admin", "saas",
// "community", or "none". Used by the admin URL-lookup API endpoint and policy
// test response enrichment.
//
// F3b-4 source-aware resolution — see matchCategory. With the signed-feed
// effective view installed: admin-created categories (catStore, BuiltIn=false)
// first, then the SaaS taxonomy from the atomic view (tier "saas"), then UT1.
// Without it, the full catStore taxonomy serves as before (tier "admin").
//
// The resolution lives on hostCatScratch (policy_hostcat.go) so a policy scan
// resolves it once and shares it across every rule; this is the single-shot
// entry point for callers outside a scan.
func lookupHostCategory(host string) (category, tier, matchedBy string) {
	sc := newHostCatScratch(host)
	return sc.fusion()
}

// ── SSL Bypass Matcher ────────────────────────────────────────────────────────
// The SSL-bypass engine (pattern compilation, glob/regex matching, JSON
// persistence) moved to internal/sslbypass (ADR-0002, policy.go
// decomposition Phase B). main keeps the /api/ssl-bypass handlers, the
// inspection-rules startup slice, cluster sync, and rollback — via this
// alias + singleton. Matches sits on the per-CONNECT hot path
// (resolveSSLAction).

// SSLBypassMatcher is re-exposed unqualified (engine type is sslbypass.Matcher).
type SSLBypassMatcher = sslbypass.Matcher

var sslBypass = &SSLBypassMatcher{}
