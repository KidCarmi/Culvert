package pac

// profiles.go — PAC traffic-steering profiles and proxy pools (initiative
// PR 2). A Profile selects an ordered proxy-failover Pool, carries ordered
// routing rules, and pins explicit availability + private-network semantics.
//
// The DEFAULT profile is deliberately NOT stored here: it is a virtual view
// over the legacy Config (pac_config.json), so /proxy.pac and
// /pac/default.pac stay byte-identical with the pre-profiles output, the
// legacy /api/pac-config surface keeps working unchanged, and the cluster
// pac_exclusions sync continues to govern default-profile exclusions.
// Custom profiles and pools persist in <dataDir>/pac_profiles.json.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/google/uuid"
)

// DefaultProfileID names the virtual legacy-backed profile.
const DefaultProfileID = "default"

// Availability modes: what the terminal directive chain may contain.
const (
	// ModeSecure: pool chain only — NO DIRECT anywhere (DIRECT rules and the
	// private-network bypass are rejected too). If every proxy is down,
	// traffic fails closed. NOTE: the legacy /proxy.pac output corresponds
	// to BALANCED + PrivateDirect (its exclusions are explicit DIRECT
	// carve-outs), not to secure.
	ModeSecure = "secure"
	// ModeBalanced: pool chain terminal (no DIRECT), but explicit DIRECT
	// rules are permitted where the admin authored them.
	ModeBalanced = "balanced"
	// ModeAvailability: pool chain then DIRECT — fail open when all proxies
	// are unreachable.
	ModeAvailability = "availability"
)

// Private-network behaviors (replaces the legacy hardcoded RFC1918 bypass).
const (
	// PrivateDirect: loopback + RFC-1918 destinations go DIRECT (legacy).
	PrivateDirect = "direct"
	// PrivateProxy: private ranges get no built-in bypass — they follow the
	// profile's rules and terminal chain like any other destination.
	PrivateProxy = "proxy"
)

// Rule kinds.
const (
	RuleKindDomain   = "domain"   // exact host + subdomains
	RuleKindSuffix   = "suffix"   // subdomains only (dnsDomainIs)
	RuleKindWildcard = "wildcard" // shExpMatch host glob
	RuleKindCIDR4    = "cidr4"    // IPv4 CIDR against resolved IP
)

// Rule actions.
const (
	ActionUsePool = "use_pool"
	ActionDirect  = "direct"
)

// Engine caps for profiles/pools (mirrored by the cluster snapshot caps).
const (
	MaxProfiles        = 64
	MaxPools           = 64
	MaxRulesPerProfile = 1000
	MaxPoolEndpoints   = 3
)

// PoolEndpoint is one ordered proxy target. Only PROXY directives are
// emitted (the WinHTTP portability floor).
type PoolEndpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// Pool is an ordered proxy-failover chain (primary → secondary → tertiary).
type Pool struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Endpoints []PoolEndpoint `json:"endpoints"`
}

// Rule is one ordered routing rule. Order is admin-authored and
// order-sensitive (first match wins); the compiler honors it verbatim.
type Rule struct {
	// Kind is one of RuleKind*.
	Kind string `json:"kind"`
	// Pattern is the kind-specific match target (domain, suffix, glob, CIDR).
	Pattern string `json:"pattern"`
	// Scheme optionally restricts the rule to "http" or "https" URLs.
	Scheme string `json:"scheme,omitempty"`
	// Port optionally restricts the rule to an explicit destination port as
	// it appears in the URL (default ports are omitted by clients and cannot
	// be matched — documented limitation).
	Port int `json:"port,omitempty"`
	// Action is ActionUsePool or ActionDirect.
	Action string `json:"action"`
	// PoolID optionally overrides the profile's pool for ActionUsePool.
	PoolID string `json:"poolId,omitempty"`
}

// Profile is one PAC steering profile, served at /pac/<id>.pac.
type Profile struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	// PoolID names the profile's default pool (required).
	PoolID string `json:"poolId"`
	// Rules are evaluated in order before the terminal chain.
	Rules []Rule `json:"rules,omitempty"`
	// PrivateNetworks is PrivateDirect or PrivateProxy.
	PrivateNetworks string `json:"privateNetworks"`
	// AvailabilityMode is ModeSecure, ModeBalanced, or ModeAvailability.
	AvailabilityMode string `json:"availabilityMode"`
	// Revision increments on every mutation of this profile.
	Revision int64 `json:"revision"`
}

// ProfilesConfig is the persisted shape of pac_profiles.json.
type ProfilesConfig struct {
	Profiles []Profile `json:"profiles"`
	Pools    []Pool    `json:"pools"`
}

// ProfileStore persists ProfilesConfig to a JSON file. Like the legacy
// Store, Set is TOLERANT (no validation) — replay callers (rollback, cluster
// apply, import apply) discard errors; strict validation lives at the admin
// API boundary (ValidateProfilesConfig).
type ProfileStore struct {
	mu      sync.RWMutex
	cfg     ProfilesConfig
	path    string
	modTime time.Time
	// gen is the store GENERATION (2F-E correction round 4): a monotonic
	// counter advanced by every successful replacement of the config (Set,
	// SetIfGeneration, Load, Restore). A writer that builds a candidate from
	// one generation and commits it later can prove, atomically, that no
	// other writer landed in between (SetIfGeneration) — the compare-and-swap
	// wall behind the shared pacProfilesAPIMu transaction boundary.
	gen uint64
	// provenance is the durable, PER-PROFILE identity of the writer that
	// last CHANGED each profile (2F-E correction round 5, corrected to
	// profile granularity in round 6), persisted beside the config in the
	// same atomic write of the profiles file. Content alone cannot say WHO
	// installed it — an intervening writer can install a candidate's exact
	// target — so a reconciliation that finds the active store at an
	// intent's target content attributes the commit to the intent ONLY when
	// the TARGET PROFILE's provenance is the intent's operationId. The
	// lifecycle commit (CommitIfGeneration) stamps its operationId on its
	// target profile; every other writer stamps a fresh random id on each
	// profile whose content it changes and PRESERVES the provenance of every
	// profile it leaves untouched (a pool-only or unrelated-profile write
	// never erases a commit's provenance — round 6); a profile that is
	// removed drops its entry. A single document-level identity (round 5's
	// `lastWriteId`) was not sufficient: any unrelated later write replaced
	// it and a genuine commit was then reconciled as refused.
	provenance map[string]string
	// profilesAuth / poolsAuth: the current profile (pool) list, an EMPTY
	// one included, came from an existing file that recorded it or a
	// committed write that changed it (ProfilesEmptyAuthoritative,
	// PoolsEmptyAuthoritative). Authority is PER LIST although both share one
	// file (CLU-010 R1): creating the first pool changes the pools only and
	// leaves a never-restored profile list unproven. Guarded by mu.
	profilesAuth bool
	poolsAuth    bool
}

// ProfilesEmptyAuthoritative reports whether an EMPTY profile list is proven
// (CLU-010): true once an existing file recorded the list or a write changed
// it in this process. A missing file (first run), a null list and a write
// that leaves an empty list empty prove nothing; a control plane publishes
// the empty list as absent then, so data planes keep their copy.
func (s *ProfileStore) ProfilesEmptyAuthoritative() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.profilesAuth
}

// PoolsEmptyAuthoritative is ProfilesEmptyAuthoritative for the pool list.
func (s *ProfileStore) PoolsEmptyAuthoritative() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.poolsAuth
}

// profilesFile is the on-disk shape of the store: the config plus the
// per-profile writer provenance. An older binary ignores the extra key; an
// older file (or a profile without an entry) loads with an empty identity
// (unknown writer — ambiguous, never guessed).
type profilesFile struct {
	ProfilesConfig
	Provenance map[string]string `json:"profileWriteIds,omitempty"`
}

// ErrProfilesChanged is returned by SetIfGeneration when the store's
// generation is no longer the one the candidate was built from: another
// writer landed between the candidate's construction and its commit, and
// nothing was written.
var ErrProfilesChanged = errors.New("pac profiles: the active store changed since the candidate was built")

// Path returns the persistence path set by Load ("" = in memory only).
func (s *ProfileStore) Path() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.path
}

// Load reads config from the JSON file; a missing file is a no-op.
func (s *ProfileStore) Load(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.path = path
	data, err := os.ReadFile(path) // #nosec G304 -- operator-configured store path
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("pac profiles: read %s: %w", path, err)
	}
	var f profilesFile
	if err := json.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("pac profiles: parse %s: %w", path, err)
	}
	s.cfg = f.ProfilesConfig
	s.provenance = f.Provenance
	normalizeProfileRevisions(&s.cfg)
	s.modTime = time.Now()
	s.gen++
	// An explicit list proves it, an empty one included; an absent or null
	// list restored nothing (CLU-010). Earlier builds wrote null only for a
	// list that was never set (deleting the last profile or pool leaves a
	// non-nil empty list, written as []), and this build writes an unproven
	// empty list as null and a proven one as [] (setLocked).
	s.profilesAuth = f.Profiles != nil
	s.poolsAuth = f.Pools != nil
	return nil
}

// normalizeProfileRevisions migrates a profile carrying revision 0 (written by
// a pre-2F-A binary, a tolerant import, or a hand-edited file) to revision 1,
// so every stored profile hands out a non-zero optimistic-concurrency token
// and the historical "revision 0 skips the fence" path can never be reached
// through a stored object. Idempotent; positive revisions are untouched.
func normalizeProfileRevisions(cfg *ProfilesConfig) {
	for i := range cfg.Profiles {
		if cfg.Profiles[i].Revision < 1 {
			cfg.Profiles[i].Revision = 1
		}
	}
}

// PoolETag is the pool's optimistic-concurrency token (2F-A): a digest of the
// pool's canonical JSON (id, name, endpoints in order). Pools carry no stored
// revision, and none is needed — any content change yields a new token, and
// the token is identical on every node for the same content.
func PoolETag(p Pool) string {
	b, _ := json.Marshal(p) //nolint:errcheck // Pool is plain data; Marshal cannot fail
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ConfigETag is the collection token for profile/pool CREATE operations
// (2F-A): a digest of the whole canonical ProfilesConfig. Profiles embed their
// revision, so every profile or pool mutation changes it, and it is computed
// (never stored), so it is identical on every node holding the same config.
func ConfigETag(cfg ProfilesConfig) string {
	b, _ := json.Marshal(cfg) //nolint:errcheck // ProfilesConfig is plain data; Marshal cannot fail
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Get returns a deep-enough snapshot of the current config (slices copied;
// nested slices copied per element).
func (s *ProfileStore) Get() ProfilesConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return copyProfilesConfig(s.cfg)
}

// GetForPublish returns Get and the profile and pool lists' empty authority,
// all read under ONE lock (CLU-010): the control plane's capture decides
// whether each empty list is a clear from the authority of exactly the
// contents it publishes. Three separate calls would let a write interleave
// (a failed one included) and pair a list read before it with an authority
// read during or after it.
func (s *ProfileStore) GetForPublish() (cfg ProfilesConfig, profilesAuth, poolsAuth bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return copyProfilesConfig(s.cfg), s.profilesAuth, s.poolsAuth
}

// ProfileSetHook is a TEST-ONLY observation seam invoked at the entry of
// every Set with the candidate about to be written (before the store lock is
// taken). It lets an interleaving proof observe WHICH writer reached the
// authoritative store and when, without adding any synchronization the
// production path lacks. Production leaves it nil.
var ProfileSetHook func(cfg ProfilesConfig)

// Set replaces the config and persists it (tolerant — see type comment).
func (s *ProfileStore) Set(cfg ProfilesConfig) error {
	if h := ProfileSetHook; h != nil {
		h(cfg)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setLocked(cfg, "", "", listProof{})
}

// SetFromPeer is Set for a configuration whose profile list (profiles true)
// and/or pool list (pools true) was received in a peer's configuration
// snapshot. A non-nil list in a peer snapshot IS the leader's authority: the
// leader publishes only proven lists and sends an unproven one as absent. So
// this commit asserts the authority of each list the snapshot carried
// whatever the store held, an empty list over an empty, unproven one
// included, and writes it as [] so a restart restores it; a promoted standby
// then publishes the leader's clear. A list the snapshot omitted keeps its own
// authority (the two lists share a file, not a flag). The persist-before-swap
// contract is unchanged: a failed write commits nothing, the authority
// included. Only the snapshot-apply path calls it; a local rollback, import or
// admin write keeps the "only a change proves" rule (CLU-010 R1).
func (s *ProfileStore) SetFromPeer(cfg ProfilesConfig, profiles, pools bool) error {
	if h := ProfileSetHook; h != nil {
		h(cfg)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setLocked(cfg, "", "", listProof{profiles: profiles, pools: pools})
}

// listProof names the lists a commit proves whatever their contents: those a
// peer's configuration snapshot carried (SetFromPeer). The zero value proves
// only by change (CLU-010 R1).
type listProof struct{ profiles, pools bool }

// ProfileWriteID returns the durable identity of the writer that last
// changed profile id: the operationId of the lifecycle commit that installed
// its current content, a random id for any other writer, "" when unknown
// (a store file that predates the provenance, or a profile without an
// entry).
func (s *ProfileStore) ProfileWriteID(id string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.provenance[id]
}

// GetWithGeneration returns a copy of the config together with the store
// generation it was read at — the pair a writer needs to build a candidate
// it can later commit with SetIfGeneration.
func (s *ProfileStore) GetWithGeneration() (cfg ProfilesConfig, gen uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return copyProfilesConfig(s.cfg), s.gen
}

// Generation returns the current store generation.
func (s *ProfileStore) Generation() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gen
}

// SetIfGeneration is Set guarded by a compare-and-swap on the store
// generation: the candidate is written ONLY if the store is still at
// expected (the generation GetWithGeneration reported when the candidate was
// built); otherwise ErrProfilesChanged is returned and NOTHING is written.
// The comparison and the write happen under one lock, so an intervening
// writer is detected atomically — it can never be overwritten by a candidate
// that predates it.
func (s *ProfileStore) SetIfGeneration(cfg ProfilesConfig, expected uint64) error {
	if h := ProfileSetHook; h != nil {
		h(cfg)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != expected {
		return fmt.Errorf("%w (generation %d, candidate built at %d)", ErrProfilesChanged, s.gen, expected)
	}
	return s.setLocked(cfg, "", "", listProof{})
}

// CommitIfGeneration is SetIfGeneration for a LIFECYCLE commit of profile
// profileID: the candidate is written under the same compare-and-swap and
// the store records writeID (the operationId) as the durable provenance of
// THAT profile — co-written atomically with the authoritative content — so a
// later reconciliation can tell this commit from another writer that
// installed identical content. Every other profile keeps the provenance
// rule of Set (changed ⇒ fresh id, untouched ⇒ preserved).
func (s *ProfileStore) CommitIfGeneration(cfg ProfilesConfig, expected uint64, profileID, writeID string) error {
	if h := ProfileSetHook; h != nil {
		h(cfg)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != expected {
		return fmt.Errorf("%w (generation %d, candidate built at %d)", ErrProfilesChanged, s.gen, expected)
	}
	return s.setLocked(cfg, profileID, writeID, listProof{})
}

// setLocked is the persist-before-swap commit (2F-B, C1): the durable write
// is the commit point. Memory is replaced only after the file is durably
// written, so a failed write leaves the in-memory (and therefore the
// cluster-synced) view exactly where it was — never a torn "memory says
// candidate, disk says previous" state. Caller holds s.mu. commitProfileID
// / commitWriteID name the lifecycle commit's target profile and its
// operationId ("" for any other writer); the per-profile provenance is
// derived by nextProvenance and written in the SAME atomic write.
func (s *ProfileStore) setLocked(cfg ProfilesConfig, commitProfileID, commitWriteID string, proof listProof) error {
	next := copyProfilesConfig(cfg)
	normalizeProfileRevisions(&next)
	prov := nextProvenance(s.cfg, s.provenance, next, commitProfileID, commitWriteID)
	// Only a change to a list asserts its empty authority (CLU-010 R1); a
	// list a peer's snapshot carried is authority as sent (proof).
	profilesAuth := proof.profiles || s.profilesAuth || len(s.cfg.Profiles) > 0 || len(next.Profiles) > 0
	poolsAuth := proof.pools || s.poolsAuth || len(s.cfg.Pools) > 0 || len(next.Pools) > 0
	if s.path != "" {
		onDisk := profilesFile{ProfilesConfig: onDiskProfiles(next, profilesAuth, poolsAuth), Provenance: prov}
		data, err := json.MarshalIndent(onDisk, "", "  ")
		if err != nil {
			return err
		}
		if err := fileutil.AtomicWrite(s.path, data, 0o600); err != nil {
			return err
		}
	}
	s.cfg = next
	s.provenance = prov
	s.modTime = time.Now()
	s.gen++
	s.profilesAuth, s.poolsAuth = profilesAuth, poolsAuth
	return nil
}

// onDiskProfiles is cfg as the file records it (CLU-010 R2): a proven empty
// list is written explicitly as [], an unproven one as null, so the next
// restart's Load restores exactly the authority each list has now. Older
// binaries read either as an empty list.
func onDiskProfiles(cfg ProfilesConfig, profilesAuth, poolsAuth bool) ProfilesConfig {
	if len(cfg.Profiles) == 0 {
		cfg.Profiles = nil
		if profilesAuth {
			cfg.Profiles = []Profile{}
		}
	}
	if len(cfg.Pools) == 0 {
		cfg.Pools = nil
		if poolsAuth {
			cfg.Pools = []Pool{}
		}
	}
	return cfg
}

// nextProvenance derives the per-profile writer provenance of next from the
// previous content + provenance: the commit's target profile is stamped with
// the commit's identity; a profile whose content is byte-identical to its
// previous content keeps its previous provenance (unknown stays unknown — an
// identity is never invented for content nobody changed); a profile whose
// content changed, or that is new, is stamped with a fresh random identity;
// a profile absent from next drops its entry.
func nextProvenance(prev ProfilesConfig, prevProv map[string]string, next ProfilesConfig, commitProfileID, commitWriteID string) map[string]string {
	before := make(map[string]Profile, len(prev.Profiles))
	for i := range prev.Profiles {
		before[prev.Profiles[i].ID] = prev.Profiles[i]
	}
	out := make(map[string]string, len(next.Profiles))
	for i := range next.Profiles {
		id := next.Profiles[i].ID
		switch old, existed := before[id]; {
		case commitWriteID != "" && id == commitProfileID:
			out[id] = commitWriteID
		case existed && ProfileContentEqual(old, next.Profiles[i]):
			if w := prevProv[id]; w != "" {
				out[id] = w
			}
		default:
			out[id] = uuid.NewString()
		}
	}
	return out
}

// ProfileContentEqual compares two profiles by their canonical JSON (so a
// nil and an empty rule list are the same content). It is the store's own
// "did this writer change this profile" test, shared with the writer
// boundary's pre-write settlement (round 7).
func ProfileContentEqual(a, b Profile) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ja, jb)
}

// ModTime reports when the config last changed (zero before any load/set).
func (s *ProfileStore) ModTime() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.modTime
}

// ProfileByID returns the profile and true when present (custom profiles
// only — the virtual default profile lives outside this store).
func (s *ProfileStore) ProfileByID(id string) (Profile, bool) {
	cfg := s.Get()
	for i := range cfg.Profiles {
		if cfg.Profiles[i].ID == id {
			return cfg.Profiles[i], true
		}
	}
	return Profile{}, false
}

// PoolByID returns the pool and true when present.
func (s *ProfileStore) PoolByID(id string) (Pool, bool) {
	cfg := s.Get()
	for i := range cfg.Pools {
		if cfg.Pools[i].ID == id {
			return cfg.Pools[i], true
		}
	}
	return Pool{}, false
}

// PoolMap returns pools keyed by ID (for the compiler/simulator).
func (s *ProfileStore) PoolMap() map[string]Pool {
	cfg := s.Get()
	m := make(map[string]Pool, len(cfg.Pools))
	for i := range cfg.Pools {
		m[cfg.Pools[i].ID] = cfg.Pools[i]
	}
	return m
}

// ProfileState is a full ProfileStore snapshot for test isolation.
type ProfileState struct {
	Cfg        ProfilesConfig
	Path       string
	ModTime    time.Time
	Provenance map[string]string
	// ProfilesEmptyAuth / PoolsEmptyAuth: the per-list empty authority.
	ProfilesEmptyAuth bool
	PoolsEmptyAuth    bool
}

// Snapshot returns the store's full state (test support, -shuffle hermetic).
func (s *ProfileStore) Snapshot() ProfileState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ProfileState{Cfg: copyProfilesConfig(s.cfg), Path: s.path, ModTime: s.modTime, Provenance: copyProvenance(s.provenance),
		ProfilesEmptyAuth: s.profilesAuth, PoolsEmptyAuth: s.poolsAuth}
}

// Restore resets the store to a previously captured state (test support).
func (s *ProfileStore) Restore(st ProfileState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = copyProfilesConfig(st.Cfg)
	s.path = st.Path
	s.modTime = st.ModTime
	s.provenance = copyProvenance(st.Provenance)
	s.profilesAuth, s.poolsAuth = st.ProfilesEmptyAuth, st.PoolsEmptyAuth
	s.gen++
}

func copyProvenance(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func copyProfilesConfig(cfg ProfilesConfig) ProfilesConfig {
	out := ProfilesConfig{}
	if cfg.Profiles != nil {
		out.Profiles = make([]Profile, len(cfg.Profiles))
		copy(out.Profiles, cfg.Profiles)
		for i := range out.Profiles {
			out.Profiles[i].Rules = append([]Rule(nil), out.Profiles[i].Rules...)
		}
	}
	if cfg.Pools != nil {
		out.Pools = make([]Pool, len(cfg.Pools))
		copy(out.Pools, cfg.Pools)
		for i := range out.Pools {
			out.Pools[i].Endpoints = append([]PoolEndpoint(nil), out.Pools[i].Endpoints...)
		}
	}
	return out
}

// profileIDRe pins URL-safe profile/pool IDs: lowercase alphanumeric with
// inner hyphens, 1-64 chars, must start with [a-z0-9].
var profileIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// ValidIdentifier reports whether id is a valid URL-safe profile/pool ID.
func ValidIdentifier(id string) bool { return profileIDRe.MatchString(id) }
