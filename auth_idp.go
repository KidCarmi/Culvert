package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"sync"

	"github.com/KidCarmi/Culvert/internal/idpmeta"
	"github.com/KidCarmi/Culvert/internal/ssrf"
)

// ---------------------------------------------------------------------------
// IdP profile types
// ---------------------------------------------------------------------------

// IdPType identifies the protocol used by an identity provider.
type IdPType string

const (
	IdPTypeOIDC IdPType = "oidc"
	IdPTypeSAML IdPType = "saml"
	IdPTypeLDAP IdPType = "ldap"
)

// ─── Provider capability model (ADR-0027) ────────────────────────────────────
//
// Capabilities are a pure function of the IdP type, declared ONCE here and
// consumed by every SSO/credential predicate. Before LDAP joined the registry,
// "enabled registry profile" and "interactive SSO provider" were the same set,
// and several per-request predicates leaned on that coincidence
// (ssoCapable := HasEnabledProviders(), credCapable via HasEnabledOIDC()).
// With a non-interactive, credential-capable type in the registry those
// equations are wrong in both directions, so security decisions must go
// through these capability predicates — never through raw type switches
// scattered across the proxy.

// Interactive reports whether providers of this type can drive a browser SSO
// flow (captive portal / IdP selector / SSORequired). LDAP is deliberately
// NEVER interactive: it must not appear on the SSO selector, mint captive
// login URLs, count toward ssoCapable, or satisfy an SSORequired providerRef.
func (t IdPType) Interactive() bool {
	return t == IdPTypeOIDC || t == IdPTypeSAML
}

// CredentialCapable reports whether providers of this type can validate a
// PRESENTED Basic credential (proxy username/password or token). SAML is
// browser-only and excluded — counting it would re-open the identity-spoofing
// hazard documented at resolveRequestAuth's credCapable predicate.
func (t IdPType) CredentialCapable() bool {
	return t == IdPTypeOIDC || t == IdPTypeLDAP
}

// PasswordVerifying reports whether providers of this type verify a username
// AND a password directly, with no interactive step — the only kind an RFC 1929
// SOCKS5 USER/PASS exchange can use (SWG-901). LDAP bind only. OIDC is
// credential-capable for HTTP Basic, but there the "password" is a bearer
// token for introspection (the username is ignored) and its login is an
// interactive browser flow; SAML is browser-only.
func (t IdPType) PasswordVerifying() bool {
	return t == IdPTypeLDAP
}

// IdPProfile is the persistent configuration for one identity provider.
// Profiles are stored in a JSON file (idp_profiles.json) and managed
// at runtime via the admin UI without requiring a proxy restart.
type IdPProfile struct {
	ID           string   `json:"id"`           // generated UUID slug
	Name         string   `json:"name"`         // human-readable label
	Type         IdPType  `json:"type"`         // "oidc" | "saml"
	EmailDomains []string `json:"emailDomains"` // routing hints, e.g. ["corp.com"]
	Enabled      bool     `json:"enabled"`
	Priority     int      `json:"priority"` // lower = higher priority; 0 = default

	// KnownGroups is the admin-maintained list of group names available in
	// this IdP.  Used by the policy UI to populate the group dropdown.
	// Not used for authentication decisions — the live token/assertion is
	// the authoritative source.
	KnownGroups []string `json:"knownGroups,omitempty"`

	// SessionsNotBefore is the Unix second before which a session cookie
	// naming this profile is not an identity (AU-65, §50.6f). Zero means no
	// cutoff, which is what every profile stored before the field existed
	// carries, so the deploy that adds it logs nobody out.
	//
	// SERVER-OWNED. Upsert derives it from the stored profile and ignores
	// whatever the request body carried (stampSessionsNotBefore): it moves to
	// "now" when a profile is CREATED (including re-created under an id that
	// was deleted) and when a stored profile goes from disabled to enabled,
	// and it is kept unchanged by every other write. It is durable because the
	// registry file is, and it reaches every node through
	// ConfigSnapshot.IdPProfiles, which ReplaceAll stores verbatim — a Data
	// Plane never stamps its own clock. It is never moved by reachability: a
	// compile failure or a CHAOS-87 staleness retirement does not run Upsert,
	// so an unreachable IdP stays degraded availability, not revocation
	// (§50.6c).
	SessionsNotBefore int64 `json:"sessionsNotBefore,omitempty"`

	// Only one of OIDC/SAML/LDAP is populated depending on Type.
	OIDC *OIDCProfileConfig `json:"oidc,omitempty"`
	SAML *SAMLProfileConfig `json:"saml,omitempty"`
	LDAP *LDAPProfileConfig `json:"ldap,omitempty"`
}

// OIDCProfileConfig holds OIDC-specific settings for an IdP profile.
type OIDCProfileConfig struct {
	// Issuer is the only field required from the operator.
	// The proxy will fetch /.well-known/openid-configuration automatically.
	Issuer string `json:"issuer"`

	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"` // never logged

	// Scopes to request. Defaults to ["openid","email","profile"].
	// Add "groups" for Okta / Azure AD group support.
	Scopes []string `json:"scopes"`

	// GroupsClaim is the ID-token / userinfo claim that contains the user's
	// groups or roles.  Defaults to "groups".
	GroupsClaim string `json:"groupsClaim"`

	// Optional enforcement filters (empty = no check).
	RequiredScope    string `json:"requiredScope"`
	RequiredAudience string `json:"requiredAudience"`

	// TLSSkipVerify disables upstream TLS verification (dev/test only).
	TLSSkipVerify bool `json:"tlsSkipVerify"`

	// ─── Auto-discovered fields (read-only, populated by the proxy) ───────
	AuthorizationEndpoint string `json:"authorizationEndpoint,omitempty"`
	TokenEndpoint         string `json:"tokenEndpoint,omitempty"`
	IntrospectionEndpoint string `json:"introspectionEndpoint,omitempty"`
	UserinfoEndpoint      string `json:"userinfoEndpoint,omitempty"`
	JWKsURI               string `json:"jwksUri,omitempty"`
}

// SAMLProfileConfig holds SAML 2.0 SP settings for an IdP profile.
type SAMLProfileConfig struct {
	// Exactly one of MetadataURL or MetadataXML must be provided.
	MetadataURL string `json:"metadataUrl,omitempty"`
	MetadataXML string `json:"metadataXml,omitempty"` // raw XML (admin upload)

	// NameIDFormat requested in AuthnRequest.
	// Common values: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	//                "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	// Defaults to emailAddress if empty.
	NameIDFormat string `json:"nameIdFormat"`

	// GroupsAttribute is the SAML assertion attribute that carries group
	// memberships.  Common values: "groups", "memberOf", "Role".
	GroupsAttribute string `json:"groupsAttribute"`

	// EmailAttribute is the assertion attribute for the user's email
	// (when NameID is not an email address).  Usually "email" or
	// "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress".
	EmailAttribute string `json:"emailAttribute"`

	// NameAttribute is the assertion attribute for the display name.
	// Usually "displayName" or "cn".
	NameAttribute string `json:"nameAttribute"`
}

// ---------------------------------------------------------------------------
// IdP registry
// ---------------------------------------------------------------------------

// IdPRegistry stores and manages IdP profiles.  It is the authoritative
// source of truth for all configured identity providers.
type IdPRegistry struct {
	mu       sync.RWMutex
	profiles []*IdPProfile
	path     string // JSON file path (empty = in-memory only)

	// live holds compiled/initialised provider instances keyed by profile ID.
	live map[string]IdentityProvider
}

var idpRegistry = &IdPRegistry{live: make(map[string]IdentityProvider)}

// Load reads IdP profiles from the JSON file.  Silent no-op when path is empty.
func (r *IdPRegistry) Load(path string) error {
	if path == "" {
		return nil
	}
	r.mu.Lock()
	r.path = path
	r.mu.Unlock()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil // first run — empty registry
	}
	if err != nil {
		return fmt.Errorf("idp registry: read %s: %w", path, err)
	}
	var profiles []*IdPProfile
	if err := json.Unmarshal(data, &profiles); err != nil {
		return fmt.Errorf("idp registry: parse %s: %w", path, err)
	}
	// Drop profiles whose ID/name collides with the reserved authSource
	// namespace, fail-closed (hand-edited or pre-guard files only — Upsert and
	// ReplaceAll reject them on write). Keeping one would let an IdP authenticate
	// under a reserved authSource and make Stage-2 rules ambiguous. Mirrors the
	// policy store's drop-invalid-on-load behavior; the file is not rewritten here.
	kept := profiles[:0]
	for _, p := range profiles {
		if err := validateReservedIdPNaming(p); err != nil {
			logWarnf("IdP: dropping profile on load — %v", err)
			continue
		}
		kept = append(kept, p)
	}
	if len(kept) < len(profiles) {
		// The dropped profiles are still in the file (storage_ledger_load.go).
		noteConfigStoreLoadDiverged(path)
	}
	profiles = kept
	r.mu.Lock()
	r.profiles = profiles
	r.mu.Unlock()

	// Initialise live providers for enabled profiles.
	var activated *IdPProfile
	for _, p := range profiles {
		if p.Enabled {
			if err := r.compile(p); err != nil {
				logger.Printf("IdP %q compile error: %v", p.ID, err)
			} else if activated == nil {
				activated = p
			}
		}
	}
	// Durable Authentication Posture (ADR-0063): a provider live at startup
	// establishes the posture. Fail-closed rather than write-ahead: the
	// profile is already durable configuration, so the activation cannot be
	// refused; a failed marker write leaves the posture raised for this
	// process and reported as not durable.
	if activated != nil {
		establishProxyAuthPostureFailClosed(proxyAuthProfileActivation("startup", activated))
	}
	return nil
}

// errIdPPersistFailed marks a registry mutation that failed at the PERSIST
// step. The transactional mutation model (P1-3) guarantees nothing published
// changed when this is returned; API handlers map it to 500 (the request was
// valid — the appliance could not store it) rather than 400.
var errIdPPersistFailed = errors.New("idp: persisting the profile registry failed; no change was applied")

// persist writes the CANDIDATE profile set to the JSON file (called under
// lock, BEFORE the candidate is published — see the mutation model below).
// The write is atomic (temp file + fsync + rename) so a crash mid-write can
// never truncate or corrupt the on-disk registry — Load fails startup on
// corrupt JSON, so a torn write would brick the proxy at next boot.
//
// TRANSACTIONAL MUTATION MODEL (P1-3, shared by Upsert/Delete/ReplaceAll):
//
//	build next candidate profiles → validate → compile next live set
//	    → persist(next) atomically
//	    → ONLY on persist success: publish profiles+live under the lock
//
// A persistence failure therefore leaves the old profiles, old live
// providers, and old credentials fully authoritative — the API reports
// failure and nothing (audit success, cluster snapshot) is emitted for a
// state that does not exist. In deliberate in-memory mode (path == "") the
// warning is kept and the publish proceeds — explicit pre-existing behavior.
func (r *IdPRegistry) persist(profiles []*IdPProfile) error {
	if r.path == "" {
		logger.Printf("IdP: WARNING — profile change is in-memory only and will be LOST on restart; set -idp-profiles-file (or proxy.idp_profiles_file) to persist")
		return nil
	}
	data, err := json.MarshalIndent(profiles, "", "  ")
	if err != nil {
		return fmt.Errorf("%w: %v", errIdPPersistFailed, err)
	}
	if err := atomicWriteFile(r.path, data, 0o600); err != nil {
		return fmt.Errorf("%w: %v", errIdPPersistFailed, err)
	}
	return nil
}

// persistActivation is the commit step of Upsert and ReplaceAll (called under
// r.mu, before anything is published). When the candidate set makes one of
// candidates a live provider it first establishes the durable
// proxy-authentication posture (ADR-0063, proxy_auth_posture.go) and only then
// persists next: the marker is durable no later than the registry write that
// makes the activation real, and a marker that cannot be written refuses the
// activation with errIdPPersistFailed and nothing changed. A crash between the
// two writes leaves "established, provider not saved": fail closed.
func (r *IdPRegistry) persistActivation(origin string, candidates, next []*IdPProfile, nextLive map[string]IdentityProvider) error {
	if err := establishForLiveSet(origin, candidates, nextLive); err != nil {
		return fmt.Errorf("%w: %v", errIdPPersistFailed, err)
	}
	return r.persist(next)
}

// Persisted reports whether profile changes are written to disk. False means
// the registry is in-memory only (no -idp-profiles-file / idp_profiles_file
// configured) and all profiles are lost on restart.
func (r *IdPRegistry) Persisted() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.path != ""
}

// Path returns the profile file path ("" = in-memory only). Read-only; used
// by the state_file_outside_backup diagnostics row.
func (r *IdPRegistry) Path() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.path
}

// compile initialises a live IdentityProvider from a profile.
// Calling under r.mu.Lock is the caller's responsibility.
func (r *IdPRegistry) compile(p *IdPProfile) error {
	prov, err := compileIdPProfile(p)
	if err != nil {
		return err
	}
	r.live[p.ID] = prov
	idpNotePublishedGeneration(p.ID, effectiveRemoteSource(p), prov)
	return nil
}

// Upsert adds or replaces a profile and saves to disk.
// validateUpsertProfile validates an admin-supplied profile on the Upsert path.
// Kept separate from validateIdPProfile (the ReplaceAll/Load path) to preserve
// Upsert's exact, slightly-looser semantics (it does not require an OIDC config
// block to be present), while sharing the reserved-name guard so no IdP entry
// point can bypass it.
func validateUpsertProfile(p *IdPProfile) error {
	if p.Name == "" {
		return fmt.Errorf("idp: name is required")
	}
	// Reserved authSource namespace (shared with validateIdPProfile / Load): the
	// admin create/update path runs through Upsert, not validateIdPProfile, so
	// the reserved-name guard must be enforced here too.
	if err := validateReservedIdPNaming(p); err != nil {
		return err
	}
	if p.Type != IdPTypeOIDC && p.Type != IdPTypeSAML && p.Type != IdPTypeLDAP {
		return fmt.Errorf("idp: type must be 'oidc', 'saml', or 'ldap'")
	}
	// Security: validate issuer/metadata URLs before compiling.
	//
	// STRUCTURAL, deliberately (CHAOS-87 round 3). The resolving form gated
	// this admission path, so a resolver outage rejected the admin write and —
	// via ReplaceAll — aborted the WHOLE CP->DP snapshot, which is this
	// sweep's headline defect surviving on the one path it was about: the
	// last-known-good cache sits behind compileIdPProfile and is never reached
	// when admission has already refused. The DNS-backed check stays inline in
	// fetchOIDCDiscoveryOverNetwork, where its failure is a failed FETCH and
	// falls back to the cache. A configuration error still fails fast here.
	if p.Type == IdPTypeOIDC && p.OIDC != nil {
		if err := validateExternalURLStructure(p.OIDC.Issuer); err != nil {
			return fmt.Errorf("idp oidc issuer: %w", err)
		}
	}
	if p.Type == IdPTypeSAML {
		if err := validateSAMLProfileConfig(p.SAML); err != nil {
			return fmt.Errorf("idp saml: %w", err)
		}
	}
	if p.Type == IdPTypeLDAP {
		if err := validateLDAPProfileConfig(p.LDAP); err != nil {
			return fmt.Errorf("idp ldap: %w", err)
		}
	}
	return nil
}

// normalizeIdPProfileWriteInput strips response-only metadata a client may
// echo back on write (the GET projection is round-trippable by design). The
// stored profile must never carry the derived BindCredentialConfigured bit —
// publicIdPProfile recomputes it from the stored credential on every read.
func normalizeIdPProfileWriteInput(p *IdPProfile) {
	if p != nil && p.LDAP != nil {
		p.LDAP.BindCredentialConfigured = false
	}
}

func (r *IdPRegistry) Upsert(p *IdPProfile) error {
	if p.ID == "" {
		b := make([]byte, 6)
		rand.Read(b) //nolint:errcheck // crypto/rand.Read never returns an error on supported platforms
		p.ID = hex.EncodeToString(b)
	}
	normalizeIdPProfileWriteInput(p)
	if err := validateUpsertProfile(p); err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// Whether this id is ALREADY registered decides who owns any failure
	// episode recorded below. A refused candidate that is not in the registry
	// never existed, so its episode must not outlive the refusal; a refused
	// EDIT of a profile that IS registered leaves the existing provider (and
	// its legitimate episode) in place, so forgetting there would delete a real
	// outage signal. Read under the lock, before anything can change it.
	// It is NOT enough for the id to be registered: the episode describes a
	// fetch against a SOURCE, so an edit that reuses an id and repoints it at a
	// different (unreachable) issuer leaves an episode that belongs to the
	// CANDIDATE, not to the profile that stays live — hence the source
	// comparison below rather than an id check.
	var liveProfile *IdPProfile
	for _, existing := range r.profiles {
		if existing.ID == p.ID {
			liveProfile = existing
			break
		}
	}
	// A refused edit must leave behind no episode of its OWN, and must never
	// touch the live profile's. Since CHAOS-87 round 6 those are DISTINCT KEYS
	// unless the candidate points at the source already in service, so this is
	// one comparison rather than a predicate over two profiles — and the
	// persist path needs it too, not just the compile path: a candidate that
	// stale-compiles and then fails to persist would otherwise leave an outage
	// reported against a configuration that was rejected.
	liveRef := idpRemoteDocumentRef(liveProfile)
	candidateRef := idpRemoteDocumentRef(p)
	discardCandidateEpisode := func() {
		if candidateRef != liveRef {
			forgetIdPMetadataEpisodeForSource(p.ID, candidateRef)
		}
	}

	// AU-65: the session cutoff is derived from the STORED profile, under the
	// same lock that decides create-vs-edit, never taken from the request.
	stampSessionsNotBefore(liveProfile, p)

	var compiled IdentityProvider
	if p.Enabled {
		prov, err := compileIdPProfile(p)
		if err != nil {
			discardCandidateEpisode()
			return fmt.Errorf("idp compile error: %w", err)
		}
		compiled = prov
	}

	// Build the CANDIDATE state on copies — the published slice/map must not
	// be touched until persistence succeeds (P1-3 transactional model).
	nextProfiles := make([]*IdPProfile, len(r.profiles))
	copy(nextProfiles, r.profiles)
	found := false
	for i, existing := range nextProfiles {
		if existing.ID == p.ID {
			nextProfiles[i] = p
			found = true
			break
		}
	}
	if !found {
		nextProfiles = append(nextProfiles, p)
	}
	nextLive := make(map[string]IdentityProvider, len(r.live)+1)
	for id, prov := range r.live {
		nextLive[id] = prov
	}
	if p.Enabled {
		nextLive[p.ID] = compiled
	} else {
		delete(nextLive, p.ID)
	}

	// Durable Authentication Posture (ADR-0063): persistActivation records the
	// posture WRITE-AHEAD of the registry write when this candidate activates
	// a provider.
	if err := r.persistActivation("identity provider activation", []*IdPProfile{p}, nextProfiles, nextLive); err != nil {
		discardCandidateEpisode()
		return err // old profiles + old live providers stay authoritative
	}
	r.profiles, r.live = nextProfiles, nextLive
	// The generation is PUBLISHED only here, after the save landed — so only
	// here may its served-document evidence change (Codex round 14): a refused
	// compile or a failed persist returned above and left the old generation's
	// evidence, and therefore its staleness ceiling, untouched.
	idpNotePublishedGeneration(p.ID, effectiveRemoteSource(p), compiled)

	// A profile with NO REMOTE SOURCE LEFT — stored disabled, or switched to
	// inline SAML metadata — has no remote fetch left, so any episode it
	// carries can never be cleared by evidence again. This runs only AFTER
	// persistence lands: on a failed write the OLD enabled profile and its live
	// provider stay authoritative, so clearing here would erase a genuine
	// outage signal and suppress its alert (Codex review round 3).
	//
	// The inline half used to be cleared inside compileIdPProfile instead,
	// which is BEFORE the parse and before this persist, so a rejected inline
	// edit cleared a live profile's real episode (Codex review round 5). One
	// condition now covers both, because it is one rule.
	// Only on COMMIT: on a refused compile or a failed persist the OLD profile
	// stays authoritative, so the old source is still what this profile fetches
	// and its episode is a live outage signal — those paths take
	// discardCandidateEpisode instead, which touches only the candidate's own
	// key. See retireEpisodeAfterCommit for the rule itself.
	committedRef := effectiveRemoteDocRef(p)
	retireEpisodeAfterCommit(p.ID, liveRef, committedRef)
	// The cache half of the same rule, at the same commit site — see
	// retireSupersededDocuments for why it may not run on the compile path.
	retireSupersededDocuments(p.ID, committedRef)
	return nil
}

// effectiveRemoteSource is the remote document source a profile fetches from
// ONCE PUBLISHED: "" for a DISABLED profile, which fetches nothing, as well as
// for one that names no remote URL at all.
func effectiveRemoteSource(p *IdPProfile) string {
	return effectiveRemoteDocRef(p).Source
}

// effectiveRemoteDocRef is effectiveRemoteSource's identity-complete form.
func effectiveRemoteDocRef(p *IdPProfile) idpDocRef {
	if p == nil || !p.Enabled {
		return idpDocRef{}
	}
	return idpRemoteDocumentRef(p)
}

// retireEpisodeAfterCommit applies the ONE episode-retirement rule every
// COMMITTED profile write shares, and is called only after persistence lands.
//
// An episode describes a failed fetch against a SOURCE, so it is retired when
// that source stops being something this appliance fetches — which is evidence
// the dependency is GONE, not a clear on elapsed time (the observed-evidence
// rule forbids the latter, never the former).
//
//   - newSource == "": the profile was disabled, deleted, or switched to inline
//     metadata, so NO remote fetch is left and every episode it holds is
//     unclearable by evidence. Sweep them all.
//   - a different newSource: a remote-to-remote REPOINT. Nothing fetches the
//     old source any more, so its episode would age past
//     idpMetadataDegradedAfter and page indefinitely for a configuration no
//     longer in service (Codex review round 7). Retire exactly that one, and
//     keep any episode belonging to the newly published source — the fresh
//     fetch owns that.
//
// THE `prevSource != newSource` GUARD IS THE LOAD-BEARING HALF, and not only for
// the repoint case it was written for: the commonest state of all is a profile
// recompiling against the SAME still-broken source, where prevSource ==
// newSource. Without the guard that write retires the very episode the stale
// compile just opened, so the degradation signal for an ongoing outage is erased
// by each recompile and `culvert_idp_metadata_degraded` can never reach its
// threshold — strictly worse than the leak this function exists to fix.
// Mutation-verified: removing it fails every subtest of
// TestChaos87_CommittedRepointRetiresThePreviousSourcesEpisode, including at the
// fixture that establishes an ongoing outage.
//
// prevSource is deliberately the profile's raw source rather than its
// effectiveRemoteSource: a profile stored DISABLED with a URL may still carry a
// stale episode for it, and a snapshot that enables it against a NEW URL must
// retire that one — reading the previous state as source-less would leak it.
//
// Extracted from Upsert/ReplaceAll rather than inlined twice: both were over
// the cyclop threshold with it inline, and one rule in one place is also how
// the two paths are kept from drifting.
func retireEpisodeAfterCommit(profileID string, prev, next idpDocRef) {
	if next.Source == "" {
		forgetIdPMetadataEpisode(profileID)
		return
	}
	// The whole REF is compared, not the source alone: a type flip that keeps
	// the same URL is a different document and must retire the old episode
	// rather than inherit it (Codex review round 19).
	if prev.Source != "" && prev != next {
		forgetIdPMetadataEpisodeForSource(profileID, prev)
	}
}

// retireSupersededDocuments drops the cached documents a committed profile can
// no longer reach, keeping the one for the source it now fetches.
//
// It is the CACHE half of the same question retireEpisodeAfterCommit asks of
// the episode store — "what is this profile's source now that the write has
// landed?" — so it is called from the SAME two commit sites, immediately after
// persistence, and never from the compile path.
//
// That placement is the whole finding. Round 19 retired superseded documents
// inside idpmeta.Store.Put, which is reached from compileIdPProfile, i.e.
// before either registry writer has decided to publish: a repoint from S1 to
// S2 whose persist then failed, or whose snapshot a later profile aborted,
// left S1 authoritative with its last-known-good already deleted, so the next
// S1 outage took a healthy profile dark — the pre-CHAOS-87 failure the cache
// exists to prevent, reintroduced by the round that bounded the cache
// (CodeRabbit + Codex, independently). COMPILING IS NOT COMMITTING: this
// section's own rule from rounds 4 and 6, which had been applied to episode
// state and not to durable cache state.
//
// A profile with no remote source left is skipped rather than swept, because
// sweeping it is the Forget(profileID) case of register row IDP-11.
func retireSupersededDocuments(profileID string, next idpDocRef) {
	if next.Source == "" {
		return
	}
	if err := idpMetadataStore().RetireSuperseded(profileID, next.Kind, next.Source); err != nil {
		// Advisory: the authoritative document is already stored and the
		// profile is published. A failure here leaves an unreachable entry
		// that evictLocked still bounds, so it must not fail the write that
		// has already landed.
		logger.Printf("IdP[%s]: could not retire superseded cached metadata: %v",
			sanitizeLog(profileID), sanitizeLog(fmt.Sprint(err)))
	}
}

// idpRemoteDocumentSource reports the REMOTE document source a profile depends
// on — the OIDC discovery URL or the SAML metadata URL — and "" for a profile that
// fetches nothing (inline SAML metadata, LDAP, a disabled/unset config).
//
// It exists because what a metadata failure episode describes is a failed fetch
// against a SOURCE, so that is what episodes are keyed by (profile, source)
// since round 6. Deciding who owns an episode by ID alone is wrong whenever an
// edit REUSES an id and changes the source: the episode was opened by compiling
// the candidate, so it belongs to the candidate's source, not to the still-live
// profile's (Codex review rounds 3 and 6).
func idpRemoteDocumentSource(p *IdPProfile) string {
	return idpRemoteDocumentRef(p).Source
}

// idpDocRef identifies the ONE remote document a profile depends on: its KIND
// and its SOURCE together.
//
// The pair travels as a value because the two halves are one identity and must
// never be passed separately. `internal/idpmeta` has said so since it was
// written — its cache key is kind|profileID|source, and Kind's own comment
// records why ("so one profile that somehow carries both cannot have them
// collide") — but the failure-episode key re-derived a NARROWER identity of
// (profile, source) alone, so the two layers disagreed about what a document
// IS. A profile whose id is reused across a SAML/OIDC type flip, where the SAML
// metadata_url happens to equal the OIDC well-known URL, then shared one
// episode between two genuinely different documents: the candidate's
// successful fetch cleared the live profile's real outage episode, and a
// failed persist left that profile authoritative and stale with its
// degradation clock and fire-once alert latch erased (Codex review round 19).
//
// The trigger is contrived — /.well-known/openid-configuration is an
// OIDC-specific path that no real SAML metadata URL ends in — so this is a
// defect of IDENTITY CONSISTENCY rather than a reachable outage, and it is
// fixed for the reason this sweep keeps re-learning: when one layer decides
// what a value MEANS, every other layer asks that layer instead of re-deriving
// a rule of its own (SEC-TOTP-1; rounds 6 and 7 here).
//
// Note the ARITY change is the point. Rounds 6 and 7 changed this key's VALUE
// and a writer that did not consult it drifted silently; carrying a new field
// in the signature makes the COMPILER enumerate every call site instead.
type idpDocRef struct {
	Kind   idpmeta.Kind
	Source string
}

// idpRemoteDocumentRef is THE derivation of a profile's remote document
// identity. idpRemoteDocumentSource is a thin accessor over it and never
// re-derives the rule, so the kind and the source cannot disagree.
func idpRemoteDocumentRef(p *IdPProfile) idpDocRef {
	if p == nil {
		return idpDocRef{}
	}
	switch p.Type {
	case IdPTypeOIDC:
		if p.OIDC != nil {
			// The DOCUMENT URL, not the raw issuer: this string must be the
			// exact one resolveIdPDocument is given, because it is both the
			// cache key and the failure-episode key. Returning the issuer here
			// made the episode-cleanup path compute a key the recorder never
			// used (Codex review round 6).
			return idpDocRef{Kind: idpmeta.KindOIDCDiscovery, Source: oidcWellKnownURL(p.OIDC.Issuer)}
		}
	case IdPTypeSAML:
		if p.SAML != nil {
			return idpDocRef{Kind: idpmeta.KindSAMLMetadata, Source: p.SAML.MetadataURL}
		}
	}
	return idpDocRef{}
}

func validateSAMLProfileConfig(cfg *SAMLProfileConfig) error {
	if cfg == nil {
		return fmt.Errorf("config is required")
	}
	if (cfg.MetadataURL == "") == (cfg.MetadataXML == "") {
		return fmt.Errorf("exactly one of metadata_url or metadata_xml is required")
	}
	if err := validateSAMLNameIDFormat(cfg.NameIDFormat); err != nil {
		return fmt.Errorf("name_id_format: %w", err)
	}
	if cfg.MetadataURL != "" {
		// STRUCTURAL, deliberately, and for exactly the reason the OIDC issuer
		// gate is (CHAOS-87 rounds 2/3). Admission runs BEFORE compilation and
		// the last-known-good cache lives BEHIND it, so a resolving check here
		// refuses the admin write — and aborts the whole CP->DP snapshot via
		// ReplaceAll — during a resolver outage this node could have ridden out
		// from cache. The DNS-backed check stays INLINE in
		// fetchSAMLMetadataOverNetwork, where its failure is a failed FETCH and
		// therefore routes to resolveIdPDocument.
		if err := validateExternalURLStructure(cfg.MetadataURL); err != nil {
			return fmt.Errorf("metadata_url: %w", err)
		}
	}
	return nil
}

func compileIdPProfile(p *IdPProfile) (IdentityProvider, error) {
	return compileIdPProfileAt(p, nil)
}

// compileIdPProfileAt is compileIdPProfile for a compile that does NOT run
// under r.mu and whose profile was selected earlier under it — the recovery
// and revalidation loops. gen is the cache retirement epoch captured at that
// selection, so a deletion committed between selecting the profile and its
// document fetch still fences the fetch's cache write (IDP-19, Codex round 22).
// nil captures the epoch immediately before the fetch, which is exact for a
// caller that compiles under r.mu (Upsert, boot). Every caller that compiles a
// QUEUE of candidates outside r.mu — the recovery and revalidation loops, and
// ReplaceAll (IDP-20) — must capture each candidate's epoch before the queue
// starts and pass it in.
func compileIdPProfileAt(p *IdPProfile, gen *idpmeta.Generation) (IdentityProvider, error) {
	switch p.Type {
	case IdPTypeOIDC:
		if p.OIDC == nil {
			return nil, fmt.Errorf("oidc profile missing oidc config")
		}
		return newOIDCFlowProviderAt(p, gen)
	case IdPTypeSAML:
		if p.SAML == nil {
			return nil, fmt.Errorf("saml profile missing saml config")
		}
		return newSAMLProviderAt(p, gen)
	case IdPTypeLDAP:
		if p.LDAP == nil {
			return nil, fmt.Errorf("ldap profile missing ldap config")
		}
		return NewLDAPIdPProvider(p)
	default:
		return nil, fmt.Errorf("unknown IdP type %q", p.Type)
	}
}

// Delete removes a profile by ID (transactional: persisted before published,
// so a persist failure leaves the profile and its live provider active).
func (r *IdPRegistry) Delete(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, p := range r.profiles {
		if p.ID != id {
			continue
		}
		nextProfiles := make([]*IdPProfile, 0, len(r.profiles)-1)
		nextProfiles = append(nextProfiles, r.profiles[:i]...)
		nextProfiles = append(nextProfiles, r.profiles[i+1:]...)
		nextLive := make(map[string]IdentityProvider, len(r.live))
		for lid, prov := range r.live {
			if lid != id {
				nextLive[lid] = prov
			}
		}
		if err := r.persist(nextProfiles); err != nil {
			return err // the profile stays stored AND live
		}
		r.profiles, r.live = nextProfiles, nextLive
		idpNotePublishedGeneration(id, "", nil)
		// The profile is gone, so nothing will ever fetch for it again and no
		// evidence can clear an episode it left behind.
		forgetIdPMetadataEpisode(id)
		forgetDeletedProfileDocuments(id)
		return nil
	}
	return fmt.Errorf("idp %q not found", id)
}

// forgetDeletedProfileDocuments retires every cached document of a profile
// whose DELETION has been persisted. Nothing can serve those documents to it
// again — and left behind they would feed the liveness-blind eviction on
// behalf of a profile that no longer exists, and would be served to a profile
// RECREATED under the same id and source during an outage, since Get keys on
// exactly that triple. Post-commit only, like every other retirement here
// (IDP-11). Shared by Delete and by ReplaceAll's snapshot commit, which removes
// profiles too (a CP->DP snapshot that drops an id is a deletion on that DP).
//
// A DISABLED profile is not deleted and must not reach this: its documents are
// retained deliberately so re-enabling it during an outage still compiles.
func forgetDeletedProfileDocuments(id string) {
	if err := idpMetadataStore().Forget(id); err != nil {
		// Advisory: the deletion itself has landed. A failure here leaves
		// unreachable entries that evictLocked still bounds, so it must not
		// fail a write that is already durable.
		logger.Printf("IdP[%s]: could not retire cached metadata after delete: %v",
			sanitizeLog(id), sanitizeLog(fmt.Sprint(err)))
	}
}

// Get returns the profile with the given ID (nil if not found).
func (r *IdPRegistry) Get(id string) *IdPProfile {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.profiles {
		if p.ID == id {
			return p
		}
	}
	return nil
}

// All returns a copy of all profiles.
func (r *IdPRegistry) All() []*IdPProfile {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return cloneIdPProfiles(r.profiles)
}

// ReplaceAll atomically swaps the registry to match profiles. Enabled
// providers are compiled before the swap so callers never observe a
// half-applied IdP snapshot, and the candidate is PERSISTED before it is
// published (P1-3): a persistence failure rejects the whole replacement and
// the previous set — including on a DP applying a CP snapshot — stays live.
func (r *IdPRegistry) ReplaceAll(profiles []*IdPProfile) error {
	nextProfiles := cloneIdPProfiles(profiles)
	nextLive := make(map[string]IdentityProvider)

	// WHO OWNS AN EPISODE IS A QUESTION ABOUT THE AUTHORITATIVE REGISTRY, AND IT
	// IS ASKED UNDER THE LOCK (Codex round 16). This used to snapshot the
	// registered set HERE, before the compile loop — which reaches the network,
	// so the snapshot was stale by however long a metadata fetch took, up to
	// samlMetadataFetchBudget per profile. Upsert holds r.mu across its whole
	// body and so cannot drift; ReplaceAll compiles OUTSIDE the lock (the
	// deliberate asymmetry, because HasEnabledInteractiveProvider is on the
	// proxy request path), which is exactly what opens the window: an admin
	// Upsert can publish a different source for the same id while this snapshot
	// is still compiling. Against a stale reading both directions were wrong —
	// an abort DELETED the episode the newly-published live provider owns
	// (suppressing a real degradation page), and a commit compared against a
	// source that had already been superseded, LEAVING the intervening source's
	// episode behind to age into a page for a configuration out of service.
	//
	// So there is no pre-lock snapshot to go stale any more. Both shapes below
	// read r.profiles, and each says which lock state it needs.
	discardCandidateEpisodeLocked := func(candidate *IdPProfile) {
		// A nil entry in the snapshot is rejected by validateIdPProfile, which
		// handles nil correctly — but it reaches here on that error path, and a
		// nil candidate has no id and therefore owns no episode. Dereferencing
		// it panicked the DATA PLANE on a malformed CP->DP snapshot (Codex
		// review round 4): ReplaceAll is the snapshot-apply path, so one `null`
		// in idp_profiles took the node down instead of refusing the snapshot.
		if candidate == nil {
			return
		}
		// Same source-awareness as Upsert: an id being registered is not enough.
		// A snapshot that reuses an id and repoints it at a different unreachable
		// source leaves an episode belonging to the CANDIDATE, so the still-live
		// profile must not inherit it (Codex review round 3).
		ref := idpRemoteDocumentRef(candidate)
		if ref != r.liveRemoteDocRefLocked(candidate.ID) {
			forgetIdPMetadataEpisodeForSource(candidate.ID, ref)
		}
	}
	discardAllCandidateEpisodesLocked := func() {
		for _, cand := range nextProfiles {
			discardCandidateEpisodeLocked(cand)
		}
	}

	// EVERY abort discards EVERY candidate's speculative episode, not just the
	// one that failed (Codex review round 8). ReplaceAll is all-or-nothing, so a
	// snapshot that compiles profile A from stale cache — opening an episode for
	// A's new source — and then fails on profile B publishes NOTHING: A's source
	// never entered service, yet its episode would age past
	// idpMetadataDegradedAfter and page for a configuration nobody ever ran.
	//
	// The rule was already written on the persist branch below ("the WHOLE
	// snapshot is rejected, so every candidate's speculative episode describes a
	// configuration that is not in service") and applied to one of three abort
	// paths. The partial-progress case needs it precisely because the loop makes
	// progress before it fails.
	// Called from the two aborts that run BEFORE r.mu is taken, so it acquires
	// the read lock itself. The persist-failure abort already holds the write
	// lock and calls discardAllCandidateEpisodesLocked directly — sync.RWMutex
	// is not reentrant, and re-acquiring there is the deadlock CHAOS-50 records
	// for the cluster CA. The order taken is r.mu -> idpMetadata.mu, the one
	// this file already takes at retireEpisodeAfterCommit below.
	discardAllCandidateEpisodes := func() {
		r.mu.RLock()
		defer r.mu.RUnlock()
		discardAllCandidateEpisodesLocked()
	}

	// The snapshot's candidates compile ONE AFTER ANOTHER outside r.mu, so a
	// candidate can wait behind another's slow fetch, and an admin Delete can
	// commit during that wait. Capturing the cache retirement epoch only when
	// the waiting candidate's own fetch began accepted its write after the
	// Delete's Forget. An abort later in the loop (a candidate failing
	// validation or compile, or persistence failing) then left the DELETED
	// profile's document in the cache, and recreating it during an outage
	// compiled from that document (IDP-20, Codex round 23: the same rule as
	// IDP-19, at the third serial compile queue). Every candidate's epoch is
	// therefore taken here, before the queue starts, under the read lock that
	// orders it against Delete's Forget, exactly as the recovery loops take
	// theirs at selection.
	cacheGens := make(map[string]idpmeta.Generation, len(nextProfiles))
	r.mu.RLock()
	for _, p := range nextProfiles {
		if p != nil {
			cacheGens[p.ID] = idpMetadataStore().Generation(p.ID)
		}
	}
	r.mu.RUnlock()

	for _, p := range nextProfiles {
		normalizeIdPProfileWriteInput(p)
		if err := validateIdPProfile(p); err != nil {
			discardAllCandidateEpisodes()
			return err
		}
		if !p.Enabled {
			continue
		}
		gen := cacheGens[p.ID]
		prov, err := compileIdPProfileAt(p, &gen)
		if err != nil {
			discardAllCandidateEpisodes()
			return fmt.Errorf("idp %q compile error: %w", p.ID, err)
		}
		nextLive[p.ID] = prov
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	// The AUTHORITATIVE previous sources, read under the lock immediately before
	// anything is published — not from a snapshot taken before the compile loop
	// (round 16). After the swap below the old set is gone, so this is the last
	// point at which "what was in service" can still be answered correctly.
	prevSources := make(map[string]idpDocRef, len(r.profiles))
	for _, prev := range r.profiles {
		if prev == nil || prev.ID == "" {
			continue
		}
		prevSources[prev.ID] = idpRemoteDocumentRef(prev)
	}
	// Durable Authentication Posture (ADR-0063): a snapshot that activates a
	// provider records the posture WRITE-AHEAD of the registry write; one that
	// cannot is rejected like any other (the DP keeps its previous registry
	// and the next snapshot retries). A snapshot with no live provider
	// establishes nothing and clears nothing.
	if err := r.persistActivation("control-plane snapshot", nextProfiles, nextProfiles, nextLive); err != nil {
		// The WHOLE snapshot is rejected, so every candidate's speculative
		// episode describes a configuration that is not in service — the same
		// rule the two abort paths above now share.
		discardAllCandidateEpisodesLocked()
		return err // the previous profile set + live providers stay authoritative
	}
	r.profiles = nextProfiles
	r.live = nextLive
	// Published: only now may the served-generation evidence change (round 14).
	idpReplacePublishedGenerations(nextProfiles, nextLive)

	retireAfterSnapshotCommit(nextProfiles, prevSources)
	return nil
}

// retireAfterSnapshotCommit is ReplaceAll's post-persist retirement, both
// halves of it, extracted so the two stores are swept from one place and so
// ReplaceAll stays under the complexity gate.
//
// EPISODES: whatever this snapshot dropped, disabled, or switched to inline
// metadata has no remote fetch left, so its episode can never be cleared by
// evidence again. The inline arm mirrors Upsert's — a profile keeps its episode
// only while it still names a remote source to fetch from. A profile absent
// from `kept` has no remote source in the published set, which
// retireEpisodeAfterCommit reads as the sweep-everything case: an absent key
// yields the zero idpDocRef, whose Source is "", so the two cases need no
// branch here.
//
// CACHED DOCUMENTS: swept over the COMMITTED set rather than over prevSources,
// because a profile whose id is new to this snapshot — including an id reused
// after a delete — can still carry cached documents for a source it no longer
// fetches, and it has no prevSources entry to be found under. Retiring nothing
// rewrites nothing, so the extra ids are free.
//
// DELETED PROFILES: an id in prevSources that is absent from the committed set
// was removed by this snapshot, and is forgotten exactly as Delete forgets it
// (forgetDeletedProfileDocuments). Without this, a CP->DP snapshot that drops a
// profile left its documents on the DP, and a later snapshot reintroducing the
// same id and source during an outage compiled from the pre-deletion metadata,
// signing material included. A profile still present but disabled keeps its
// documents (it has no `kept` entry, but it is not deleted).
//
// CALLED ONLY AFTER persist, so a rejected snapshot never reaches it.
func retireAfterSnapshotCommit(nextProfiles []*IdPProfile, prevSources map[string]idpDocRef) {
	kept := make(map[string]idpDocRef, len(nextProfiles))
	present := make(map[string]bool, len(nextProfiles))
	for _, p := range nextProfiles {
		if p == nil {
			continue
		}
		present[p.ID] = true
		if ref := effectiveRemoteDocRef(p); ref.Source != "" {
			kept[p.ID] = ref
		}
	}
	for id, prev := range prevSources {
		retireEpisodeAfterCommit(id, prev, kept[id])
		if !present[id] {
			forgetDeletedProfileDocuments(id)
		}
	}
	for id, ref := range kept {
		retireSupersededDocuments(id, ref)
	}
}

// liveRemoteSourceLocked returns the remote document source of the profile
// CURRENTLY registered under id, or "" when no such profile is registered or it
// fetches nothing. It answers the episode-ownership question — "is this episode
// the candidate's, or the still-live provider's?" — and it answers it against
// the authoritative registry rather than a snapshot, which is what round 16
// fixed: the caller must hold r.mu (read or write), and the comparison is only
// sound while that lock is held across BOTH the read and the forget.
//
// It replaced registeredProfiles(), a pre-lock map snapshot whose only two
// consumers both drifted; there is deliberately no snapshot helper here any
// more, so the stale reading cannot be reintroduced by a new caller.
func (r *IdPRegistry) liveRemoteSourceLocked(id string) string {
	return r.liveRemoteDocRefLocked(id).Source
}

// liveRemoteDocRefLocked is liveRemoteSourceLocked's identity-complete form.
func (r *IdPRegistry) liveRemoteDocRefLocked(id string) idpDocRef {
	for _, p := range r.profiles {
		if p != nil && p.ID == id {
			return idpRemoteDocumentRef(p)
		}
	}
	return idpDocRef{}
}

// validateReservedIdPNaming rejects IdP profile IDs and names that collide with
// the reserved authSource namespace {exempt, unauth, local, system}. Profile IDs
// feed the authSource value seen by Stage-2 policy ("oidc:<ID>"/"saml:<ID>" with
// the prefix stripped during matching, and the bare ID via session identities),
// so a colliding ID/name would make authSource-scoped access rules ambiguous.
// Generated hex IDs never collide; supplied IDs (admin Upsert, cluster ReplaceAll,
// startup Load, import) are the vectors. Shared by every IdP entry point so the
// guard cannot be bypassed (pre-Phase-2 correction).
func validateReservedIdPNaming(p *IdPProfile) error {
	if p == nil {
		return nil
	}
	if isReservedAuthSourceName(p.ID) {
		return fmt.Errorf("idp: id %q collides with the reserved authSource namespace (exempt, unauth, local, system)", p.ID)
	}
	if isReservedAuthSourceName(p.Name) {
		return fmt.Errorf("idp: name %q collides with the reserved authSource namespace (exempt, unauth, local, system)", p.Name)
	}
	return nil
}

func validateIdPProfile(p *IdPProfile) error {
	if p == nil {
		return fmt.Errorf("idp: profile is required")
	}
	if p.ID == "" {
		return fmt.Errorf("idp: id is required")
	}
	if p.Name == "" {
		return fmt.Errorf("idp: name is required")
	}
	if err := validateReservedIdPNaming(p); err != nil {
		return err
	}
	if p.Type != IdPTypeOIDC && p.Type != IdPTypeSAML && p.Type != IdPTypeLDAP {
		return fmt.Errorf("idp: type must be 'oidc', 'saml', or 'ldap'")
	}
	if p.Type == IdPTypeOIDC {
		if p.OIDC == nil {
			return fmt.Errorf("idp: oidc config is required")
		}
		// STRUCTURAL — see the note in validateUpsertProfile. This gate is
		// reached by ReplaceAll (CP->DP config sync), so a resolving check
		// here lets one unreachable IdP veto the operator's whole config push.
		if err := validateExternalURLStructure(p.OIDC.Issuer); err != nil {
			return fmt.Errorf("idp oidc issuer: %w", err)
		}
	}
	if p.Type == IdPTypeSAML {
		if err := validateSAMLProfileConfig(p.SAML); err != nil {
			return fmt.Errorf("idp saml: %w", err)
		}
	}
	if p.Type == IdPTypeLDAP {
		if err := validateLDAPProfileConfig(p.LDAP); err != nil {
			return fmt.Errorf("idp ldap: %w", err)
		}
	}
	return nil
}

func cloneIdPProfiles(profiles []*IdPProfile) []*IdPProfile {
	out := make([]*IdPProfile, 0, len(profiles))
	for _, p := range profiles {
		if p == nil {
			out = append(out, nil)
			continue
		}
		cp := *p
		cp.EmailDomains = append([]string(nil), p.EmailDomains...)
		cp.KnownGroups = append([]string(nil), p.KnownGroups...)
		if p.OIDC != nil {
			oidc := *p.OIDC
			oidc.Scopes = append([]string(nil), p.OIDC.Scopes...)
			cp.OIDC = &oidc
		}
		if p.SAML != nil {
			saml := *p.SAML
			cp.SAML = &saml
		}
		if p.LDAP != nil {
			ldap := *p.LDAP
			cp.LDAP = &ldap
		}
		out = append(out, &cp)
	}
	return out
}

// publicIdPProfile returns a response-safe copy. Client secrets, uploaded
// SAML metadata XML, and the LDAP bind credential are write-only API inputs
// and must not be exposed through viewer/admin read responses.
//
// This is an explicit ALLOWLIST projection, deliberately not a struct copy
// with the secret fields blanked afterwards: a copy still aliases (or is
// derived from) secret-bearing memory, which both taint analysis (CodeQL
// clear-text-logging, which does not strong-update pointer fields) and a
// future refactor can trip over. Rebuilding every sub-config from named
// non-secret fields makes the projection provably secret-free by
// construction. Field-completeness is pinned by
// TestPublicIdPProfile_ProjectionParity — adding a profile field means
// adding it here (or to the declared redaction set) or that test fails.
func publicIdPProfile(p *IdPProfile) *IdPProfile {
	if p == nil {
		return nil
	}
	cp := &IdPProfile{
		ID:           p.ID,
		Name:         p.Name,
		Type:         p.Type,
		EmailDomains: append([]string(nil), p.EmailDomains...),
		Enabled:      p.Enabled,
		Priority:     p.Priority,
		KnownGroups:  append([]string(nil), p.KnownGroups...),
		// Not a secret: read-only evidence of the last cut (AU-65), and the
		// only way an operator or the audit diff can see that one happened.
		SessionsNotBefore: p.SessionsNotBefore,
	}
	if p.OIDC != nil {
		cp.OIDC = &OIDCProfileConfig{
			Issuer:   p.OIDC.Issuer,
			ClientID: p.OIDC.ClientID,
			// ClientSecret: write-only input, redacted.
			Scopes:                append([]string(nil), p.OIDC.Scopes...),
			GroupsClaim:           p.OIDC.GroupsClaim,
			RequiredScope:         p.OIDC.RequiredScope,
			RequiredAudience:      p.OIDC.RequiredAudience,
			TLSSkipVerify:         p.OIDC.TLSSkipVerify,
			AuthorizationEndpoint: p.OIDC.AuthorizationEndpoint,
			TokenEndpoint:         p.OIDC.TokenEndpoint,
			IntrospectionEndpoint: p.OIDC.IntrospectionEndpoint,
			UserinfoEndpoint:      p.OIDC.UserinfoEndpoint,
			JWKsURI:               p.OIDC.JWKsURI,
		}
	}
	if p.SAML != nil {
		cp.SAML = &SAMLProfileConfig{
			MetadataURL: p.SAML.MetadataURL,
			// MetadataXML: write-only admin upload, redacted.
			NameIDFormat:    p.SAML.NameIDFormat,
			GroupsAttribute: p.SAML.GroupsAttribute,
			EmailAttribute:  p.SAML.EmailAttribute,
			NameAttribute:   p.SAML.NameAttribute,
		}
	}
	if p.LDAP != nil {
		cp.LDAP = &LDAPProfileConfig{
			URL:           p.LDAP.URL,
			StartTLS:      p.LDAP.StartTLS,
			TLSSkipVerify: p.LDAP.TLSSkipVerify,
			BindDN:        p.LDAP.BindDN,
			// BindPassword: write-only input, redacted. Read surfaces expose
			// only the derived BindCredentialConfigured metadata bit.
			BindCredentialConfigured: p.LDAP.BindPassword != "",
			BaseDN:                   p.LDAP.BaseDN,
			UserFilter:               p.LDAP.UserFilter,
			EmailAttribute:           p.LDAP.EmailAttribute,
			NameAttribute:            p.LDAP.NameAttribute,
			GroupAttribute:           p.LDAP.GroupAttribute,
			RequiredGroup:            p.LDAP.RequiredGroup,
			CacheTTLSeconds:          p.LDAP.CacheTTLSeconds,
		}
	}
	return cp
}

func publicIdPProfiles(profiles []*IdPProfile) []*IdPProfile {
	out := make([]*IdPProfile, len(profiles))
	for i := range profiles {
		out[i] = publicIdPProfile(profiles[i])
	}
	return out
}

// RouteByDomain returns the first enabled live provider whose EmailDomains
// list contains domain (case-insensitive).  Returns nil if none match.
// RouteByDomain returns the enabled provider whose email domain matches.
// When multiple providers match the same domain, the one with the lowest
// Priority value wins (0 is treated as default = max int for sorting).
// Only INTERACTIVE providers are eligible: RouteByDomain exists to pick the
// browser-SSO destination for a captive redirect, and a non-interactive type
// (LDAP) can never fulfil one — matching it would swallow the redirect.
func (r *IdPRegistry) RouteByDomain(domain string) IdentityProvider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var bestProfile *IdPProfile
	var bestProv IdentityProvider
	for _, p := range r.profiles {
		if !p.Enabled || !p.Type.Interactive() {
			continue
		}
		for _, d := range p.EmailDomains {
			if !stringsEqualFold(d, domain) {
				continue
			}
			prov, ok := r.live[p.ID]
			if !ok {
				continue
			}
			pri := p.effectivePriority()
			if bestProfile == nil || pri < bestProfile.effectivePriority() {
				bestProfile = p
				bestProv = prov
			}
		}
	}
	return bestProv
}

// effectivePriority returns the priority for sorting (0 → max int).
func (p *IdPProfile) effectivePriority() int {
	if p == nil || p.Priority == 0 {
		return 1<<31 - 1
	}
	return p.Priority
}

// LiveProvider returns the compiled provider for a given profile ID.
func (r *IdPRegistry) LiveProvider(id string) (IdentityProvider, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.live[id]
	return p, ok
}

// ProfileEnabled reports whether a profile with this id is STORED and ENABLED,
// whether or not it currently has a live compiled provider. Allocation-free:
// it runs on the proxy request path (sessionProviderLive).
//
// It deliberately differs from LiveProvider. A profile drops out of r.live when
// its metadata/discovery fetch fails at compile time or when its cached
// document is retired at the staleness ceiling, and neither is the operator
// revoking the IdP: an unreachable IdP is degraded AVAILABILITY. Only an
// explicit delete, disable or removal by ReplaceAll changes this answer.
func (r *IdPRegistry) ProfileEnabled(id string) bool {
	if id == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.profiles {
		if p != nil && p.ID == id {
			return p.Enabled
		}
	}
	return false
}

// ProfileAdmitsSession reports whether a VERIFIED session cookie that names
// profile id and was minted at issuedAt (Unix seconds; 0 for a cookie minted
// before the field existed) is still an identity: the profile is stored and
// enabled exactly as ProfileEnabled asks, AND the cookie was not minted before
// the profile's SessionsNotBefore cutoff (AU-65). Allocation-free, one pass
// under the read lock: it runs on the proxy request path (sessionProviderLive).
//
// EVALUATED, NOT LATCHED: both halves are read from the stored profile on every
// call, so the answer changes the moment the registry does, from any writer.
// A zero cutoff admits every cookie, including a legacy one with no iat; a
// non-zero cutoff refuses a legacy cookie, because a cookie that cannot say
// when it was minted cannot prove it postdates the cut (fail-closed, and only
// for a profile an operator has created or re-enabled since the upgrade).
// Granularity is one second, the cookie's own: a cookie minted in the same
// second as the cutoff is admitted.
func (r *IdPRegistry) ProfileAdmitsSession(id string, issuedAt int64) bool {
	if id == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.profiles {
		if p != nil && p.ID == id {
			return p.Enabled && (p.SessionsNotBefore == 0 || issuedAt >= p.SessionsNotBefore)
		}
	}
	return false
}

// EnabledProviders returns all live (enabled+compiled) providers in profile order.
func (r *IdPRegistry) EnabledProviders() []IdentityProvider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []IdentityProvider
	for _, p := range r.profiles {
		if p.Enabled {
			if prov, ok := r.live[p.ID]; ok {
				out = append(out, prov)
			}
		}
	}
	return out
}

// HasEnabledProviders reports whether at least one enabled profile has a live
// (compiled) provider instance — the exact predicate EnabledProviders applies,
// without building the slice. It exists for the per-request ssoCapable probe
// in resolveRequestAuth (proxy.go), which runs on EVERY proxied request and
// needs only the boolean: going through EnabledProviders allocates a fresh
// slice per call whenever any provider is enabled, which at proxy request
// rates is pure per-request garbage. Callers that use the providers keep
// calling EnabledProviders. Allocation-free (pinned by the benchgate).
func (r *IdPRegistry) HasEnabledProviders() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.profiles {
		if p != nil && p.Enabled {
			if _, ok := r.live[p.ID]; ok {
				return true
			}
		}
	}
	return false
}

// EnabledInteractiveProviders returns the live providers that can drive a
// browser SSO flow (OIDC/SAML), in profile order. This is the ONLY accessor
// interactive surfaces (captive portal, /auth/select) may iterate — a
// non-interactive provider (LDAP) must never be offered a browser flow.
func (r *IdPRegistry) EnabledInteractiveProviders() []IdentityProvider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []IdentityProvider
	for _, p := range r.profiles {
		if p != nil && p.Enabled && p.Type.Interactive() {
			if prov, ok := r.live[p.ID]; ok {
				out = append(out, prov)
			}
		}
	}
	return out
}

// EnabledCredentialProviders returns the live providers that can validate a
// PRESENTED Basic credential (OIDC introspection, LDAP bind), in profile
// order. The proxy's Basic-auth arm iterates this — not EnabledProviders — so
// browser-only providers are structurally excluded from credential
// validation rather than relying on their ResolveIdentity returning false.
func (r *IdPRegistry) EnabledCredentialProviders() []IdentityProvider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []IdentityProvider
	for _, p := range r.profiles {
		if p != nil && p.Enabled && p.Type.CredentialCapable() {
			if prov, ok := r.live[p.ID]; ok {
				out = append(out, prov)
			}
		}
	}
	return out
}

// EnabledPasswordProviders is EnabledCredentialProviders narrowed to the
// PasswordVerifying types (LDAP bind), in profile order: the providers a
// non-interactive username/password exchange (SOCKS5 RFC 1929) may consult.
func (r *IdPRegistry) EnabledPasswordProviders() []IdentityProvider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []IdentityProvider
	for _, p := range r.profiles {
		if p != nil && p.Enabled && p.Type.PasswordVerifying() {
			if prov, ok := r.live[p.ID]; ok {
				out = append(out, prov)
			}
		}
	}
	return out
}

// HasEnabledPasswordProvider reports whether any profile of a PasswordVerifying
// type is enabled. Profile-level, like HasEnabledCredentialProvider, so a
// compile failure reads as "configured but failing", not "absent".
func (r *IdPRegistry) HasEnabledPasswordProvider() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.profiles {
		if p != nil && p.Enabled && p.Type.PasswordVerifying() {
			return true
		}
	}
	return false
}

// HasEnabledInteractiveProvider is the allocation-free boolean probe behind
// resolveRequestAuth's per-request ssoCapable predicate: at least one enabled
// profile of an INTERACTIVE type (OIDC/SAML) with a live compiled provider.
// Before ADR-0027 this was HasEnabledProviders — correct only while every
// registry type was interactive; an enabled LDAP profile must NOT make the
// proxy advertise an SSO/captive flow it can never fulfil.
// Allocation-free (pinned by the benchgate).
func (r *IdPRegistry) HasEnabledInteractiveProvider() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.profiles {
		if p != nil && p.Enabled && p.Type.Interactive() {
			if _, ok := r.live[p.ID]; ok {
				return true
			}
		}
	}
	return false
}

// HasEnabledInteractiveProfile reports whether any STORED, ENABLED profile is
// of an interactive type — deliberately NOT gated on a live compiled instance,
// which is the one and only difference from HasEnabledInteractiveProvider.
//
// The two are not interchangeable and the split is the point. "Can this
// deployment start an SSO flow right now?" must be live-gated: redirecting a
// browser at a provider that failed to compile sends the user to a login that
// cannot answer. "Does this deployment federate identity at all?" must not be:
// a profile whose provider is dark still MINTED the cookies in flight, and
// sessionProviderLive honours those cookies on ProfileEnabled — enabled, not
// live — so a predicate that decides whether to READ a cookie has to ask the
// same question the predicate that decides whether to HONOUR it asks.
//
// resolveRequestAuth's `authRequired` is that reader. Keeping it on the
// live-gated probe meant a staleness-ceiling retirement in a SAML-only
// deployment (no local account, no legacy provider, no credential-capable
// profile) closed the Stage-1 gate entirely, so arm 1 never ran and a session
// this appliance had decided to KEEP silently stopped being an identity —
// no revocation counter, no log line, and identity/group-scoped policy
// quietly stopped matching. See
// TestChaos88_DefectSAMLOnlyDarkProfileStillReadsItsSessions.
//
// Allocation-free, like its siblings: this runs on every proxied request.
func (r *IdPRegistry) HasEnabledInteractiveProfile() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.profiles {
		if p != nil && p.Enabled && p.Type.Interactive() {
			return true
		}
	}
	return false
}

// HasEnabledCredentialProvider is the allocation-free boolean probe behind
// hasCredentialCapableProvider's registry term (resolveRequestAuth's
// credCapable, per request): at least one enabled profile of a
// CREDENTIAL-CAPABLE type (OIDC/LDAP). Like HasEnabledOIDC before it, this is
// deliberately profile-level and NOT gated on a live compiled instance — a
// compile failure must not silently flip the deployment into the no-backend
// inert path. Allocation-free (pinned by the benchgate).
func (r *IdPRegistry) HasEnabledCredentialProvider() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.profiles {
		if p != nil && p.Enabled && p.Type.CredentialCapable() {
			return true
		}
	}
	return false
}

// HasEnabledLDAP reports whether any profile is enabled with Type LDAP —
// consulted by the legacy-YAML shadowing rule (ADR-0027 §authority): when an
// enabled registry LDAP profile exists, the registry is the sole operational
// LDAP authority and the legacy FileConfig.LDAP provider is not wired /
// deactivated. Profile-level (not live-gated), matching HasEnabledOIDC.
func (r *IdPRegistry) HasEnabledLDAP() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.profiles {
		if p != nil && p.Enabled && p.Type == IdPTypeLDAP {
			return true
		}
	}
	return false
}

// HasEnabledOIDC reports whether any profile is enabled with Type OIDC — the
// credential-capable predicate hasCredentialCapableProvider (diagnostics.go)
// evaluates on EVERY proxied request. It reads the profiles in place: the
// previous implementation went through All(), which deep-clones every profile
// (struct + EmailDomains/KnownGroups/Scopes slices + OIDC/SAML sub-structs)
// per call just to answer a boolean. Same predicate as before — profile-level
// only, deliberately NOT gated on a live compiled instance (a compile failure
// must not silently flip the deployment into the no-backend inert path).
// Allocation-free (pinned by the benchgate).
func (r *IdPRegistry) HasEnabledOIDC() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.profiles {
		if p != nil && p.Enabled && p.Type == IdPTypeOIDC {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// URL validation helper
// ---------------------------------------------------------------------------

// validateExternalURL rejects URLs that target private/internal addresses or
// use non-HTTPS schemes.  This prevents SSRF via admin-configured IdP URLs.
// validateExternalURLStructure is validateExternalURL WITHOUT the DNS-backed
// private-address check: it decides everything that can be decided from the
// string alone (absolute, http/https, and — when the host is an IP LITERAL —
// not a private address).
//
// CHAOS-87: validateExternalURL resolves the host, and a resolver that cannot
// answer makes it fail. Used as an admission gate it therefore turns "DNS is
// down" into "this IdP does not exist", which is precisely the outage the
// last-known-good cache exists to survive — the gate ran before the cache
// could be consulted, so an OIDC profile still went dark on a reboot during a
// DNS outage and a config snapshot could still be aborted by one.
//
// So the two halves are separated by WHAT THEY DECIDE, not by how strict they
// are: a CONFIGURATION error (not a URL, wrong scheme, private literal) is
// permanent and must fail fast from the string; a RESOLUTION failure is
// transient and must be reported as a failed fetch so the cache can answer.
// The authoritative anti-SSRF guard for anything this appliance then dials is
// ssrf.SafeDialContext at connect time, which is rebinding-proof and which a
// pre-flight lookup never was.
func validateExternalURLStructure(raw string) error {
	if raw == "" {
		return fmt.Errorf("URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("URL must be an absolute http:// or https:// URL")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("URL must name a host")
	}
	// Only an IP LITERAL can be classified without a resolver. A name is left
	// to the dial-time guard.
	if ip := net.ParseIP(host); ip != nil && ssrf.PrivateIP(ip) {
		return fmt.Errorf("URL must not point to a private address")
	}
	return nil
}

func validateExternalURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("URL is required")
	}
	// isSafeRedirectURL already validates HTTPS + non-private.
	if !isSafeRedirectURL(raw) {
		return fmt.Errorf("URL must be https:// and must not point to a private address")
	}
	return nil
}

// stringsEqualFold is a nil-safe case-insensitive string comparison.
func stringsEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 32
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 32
		}
		if ca != cb {
			return false
		}
	}
	return true
}
