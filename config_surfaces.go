package main

// config_surfaces.go — the declarative config-surface registry (DEBT-004/006/009).
//
// Culvert's configuration crosses FIVE hand-maintained lists that historically
// drifted only prose could prevent:
//
//  1. configBackup (ui_policy.go)      — export/import AND version-rollback DTO
//  2. captureConfigBackup / applyConfigBackup / diffConfigs (configversion.go)
//     — the rollback trio, per-field lockstep + nil-vs-[] semantics
//  3. AdminSettings (admin_settings.go) — restart durability (+ sentinel booleans)
//  4. ConfigSnapshot (controlplane.go)  — CP→DP sync DTO
//  5. validateConfigSnapshot caps       — per-slice DoS bounds (H5)
//
// This file is the single source of truth for WHICH logical setting lives on
// WHICH surface with WHAT semantics. It is data only — no behavior. The parity
// tests in config_surfaces_test.go enforce it both ways (every struct field is
// claimed by exactly one row; every binding resolves to a real field), so the
// table cannot go stale the same way the uiRoutes/C1 layer keeps route
// metadata honest.
//
// Adding a config field now means: add the struct field, add (or extend) a
// registry row, and the tests tell you every place you still need to wire.
// Forgetting the registry is a compile-adjacent test failure, not a code
// review hope.

// fieldKind classifies what a bound struct field IS, so meta/sentinel fields
// are registered (parity must see every field) without pretending they are
// operator-facing configuration.
type fieldKind int

const (
	kindConfig          fieldKind = iota // an operator-facing setting
	kindMeta                             // format versions, timestamps, epochs, informational mirrors
	kindSentinel                         // AdminSettings *Saved booleans gating their value fields
	kindLegacyMigration                  // read-only migration inputs; never written back
)

// emptySemantics records what the APPLY path on a given surface does with an
// empty/zero value for the field. This is the axis that actually drifts —
// diffConfigs must mirror applyConfigBackup's nil-guards or dry-run rollback
// lies to the operator (the ContentScanBypassHosts bug fixed alongside this
// registry).
type emptySemantics int

const (
	semNA               emptySemantics = iota // not applied on this surface (export-only, meta, informational)
	semAlwaysReplace                          // zero/empty value is applied and wipes/overwrites live state
	semNilSkipEmptyWipe                       // nil → leave live state untouched; non-nil [] → explicit wipe
	semSkipIfZero                             // zero value keeps live state (cannot roll back TO zero)
	semValidatedSkip                          // applied only if it passes validation; invalid input skipped
)

// surfaceBinding ties a logical setting to one concrete struct field.
// Apply records the empty-value semantics of THAT struct's apply path:
// configBackup → applyConfigBackup (rollback), ConfigSnapshot → the
// applySnapshot* family (DP), AdminSettings → semNA (its load path is
// sentinel-structured, recorded via kindSentinel rows).
type surfaceBinding struct {
	Struct   string // "configBackup" | "AdminSettings" | "ConfigSnapshot"
	Field    string // exact Go field name; reflection-verified by the parity test
	Apply    emptySemantics
	Redacted bool // true when the capture/export accessor strips secret material
	// AppliesOnDP marks a ConfigSnapshot binding that the Data Plane consumes
	// but whose consumption is NOT an empty-value config apply (so Apply stays
	// semNA). Today the sole case is Epoch — read by dpObserveEpoch as the
	// ADR-0005 fence ratchet, not applied as configuration. SnapshotApplyParity
	// keys "must be consumed on the DP" on (Apply != semNA || AppliesOnDP), so a
	// fence/rotation field mislabeled kindMeta is still apply-verified.
	AppliesOnDP bool
}

// configSurfaceRow is one logical setting spanning up to three structs.
type configSurfaceRow struct {
	ID             string    // stable snake_case identifier
	Kind           fieldKind // config / meta / sentinel / legacy-migration
	Owner          string    // owning store/global ("bl", "policyStore", "rl", …)
	Export         bool      // serialized by apiConfigExport (all-branch)
	Import         bool      // applied by apiConfigImport (note: import skips empty lists, unlike rollback)
	Rollback       bool      // captured + applied + diffed by the configversion.go trio
	Diffed         bool      // reported by diffConfigs
	DiffKey        string    // Field name diffConfigs emits (when Diffed)
	DiffNilGuarded bool      // diffConfigs nil-skips, mirroring apply's semNilSkipEmptyWipe
	AdminDurable   bool      // restart-durable via /data/admin_settings.json
	ClusterSynced  bool      // pushed CP→DP in ConfigSnapshot
	Sensitive      bool      // may carry secret material (never Rollback; Export only via Redacted accessor)
	SnapshotCap    int       // validateConfigSnapshot cap for the ConfigSnapshot slice/map binding (0 = scalar / not synced)
	// WireWipeCapable marks a semNilSkipEmptyWipe ConfigSnapshot slice whose
	// EMPTY state must actually propagate CP→DP (clearing the last entry wipes
	// the DP's copy). That requires the JSON tag to OMIT `omitempty` — else Go
	// drops a non-nil empty slice on the wire and the DP reads it as nil→skip,
	// keeping stale state. The capture (wireList) sends the empty state as a
	// non-nil slice only when the owner's authority is true (loaded from an
	// existing file or changed in this process), read together with the
	// contents through one ...ForPublish accessor; an unproven empty
	// store serializes as null (absent) and never wipes the fleet. A
	// semNilSkipEmptyWipe field that keeps `omitempty` has a wire-dead
	// []-wipe: clearing it never reaches data planes (CLU-010 forbids a door
	// onto one). SnapshotWireWipe pins tag and flag together.
	WireWipeCapable bool
	Note            string // constraint the flags can't express (ordering, validation, known gaps)
	// RollbackExclusion is the operator-facing reason a kindConfig row is
	// deliberately NOT on the version-rollback surface, surfaced verbatim by
	// GET /api/config/rollback-scope. It is DEDICATED to that answer: Note is
	// a general-purpose engineering remark and is never reused as a rollback
	// reason. Only meaningful when Rollback is false; rows without one are
	// reported with rollbackExclusionGenericReason (or the Sensitive variant).
	RollbackExclusion string
	// Authority is who may change the value on a managed data plane
	// (config_authority.go) — distinct from Owner, the runtime store. Every
	// cluster-synced kindConfig row declares it explicitly, from its DP apply
	// semantics and its local doors, never from the sync flag alone.
	Authority configAuthority
	Bindings  []surfaceBinding
}

// configSurfaces is the registry. Ordering: meta rows, then the
// configBackup-anchored rows in struct order, then AdminSettings-only rows in
// struct order, then ConfigSnapshot-only rows in struct order.
var configSurfaces = []configSurfaceRow{
	// ── Meta fields ──────────────────────────────────────────────────────
	{ID: "backup_format_version", Kind: kindMeta,
		Note:     "always 1; apiConfigImport rejects other values",
		Bindings: []surfaceBinding{{Struct: "configBackup", Field: "Version"}}},
	{ID: "exported_at", Kind: kindMeta,
		Bindings: []surfaceBinding{{Struct: "configBackup", Field: "ExportedAt"}}},
	{ID: "snapshot_version", Kind: kindMeta,
		Note:     "monotonic publish counter stamped by ConfigStore.Update — unrelated to backup_format_version",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "Version"}}},
	{ID: "snapshot_epoch", Kind: kindMeta,
		Note:     "ADR-0005 fencing epoch; DPs CAS-ratchet and reject stale-epoch snapshots",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "Epoch", AppliesOnDP: true}}},
	// ADR-0064 part D provenance: metadata about the commit, not operator
	// values. Lineage is in the committed bytes; digest and tag are set on a
	// served copy only. Not Sensitive: a digest and an HMAC tag reveal no
	// key material, so an enrolling node receives them too.
	{ID: "snapshot_lineage", Kind: kindMeta,
		Note:     "ADR-0064 activation lineage that committed the snapshot (hex); part of the committed bytes",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "Lineage"}}},
	{ID: "snapshot_digest", Kind: kindMeta,
		Note:     "ADR-0064 SHA-256 of the committed bytes (hex); served copies only, never in the committed bytes",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "Digest"}}},
	{ID: "snapshot_provenance_tag", Kind: kindMeta,
		Note:     "ADR-0064 kid||HMAC(K, lineage, version, digest) (hex); served copies only; absent when untagged",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "ProvenanceTag"}}},
	// PR-10 signed MCP CP→DP snapshots — derived, independently-signed integrity
	// artifacts (RC-5 snapshot-meta): consumed on the DP (applySnapshotMCP) but not
	// applied as an operator config value, so kindMeta + AppliesOnDP like Epoch. NOT
	// sensitive: the envelope carries only a public content hash + ed25519 signature
	// and a secret-free reviewed payload — the signing private key and any credential
	// value NEVER enter it (guaranteed by construction in internal/mcp/cpdp). Absent
	// (nil) on a disabled node ⇒ omitempty ⇒ byte-compatible SWG snapshot.
	{ID: "mcp_gateway_snapshot", Kind: kindMeta, ClusterSynced: true,
		Note:     "PR-10 signed MCP Gateway snapshot; DP verifies signature/epoch/version and applies whole or rejects whole (SWG unaffected)",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "MCPGatewaySnapshot", AppliesOnDP: true}}},
	{ID: "mcp_management_snapshot", Kind: kindMeta, ClusterSynced: true,
		Note:     "PR-10 signed MCP Management snapshot; capability-isolated from Gateway; DP applies whole or rejects whole",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "MCPManagementSnapshot", AppliesOnDP: true}}},
	{ID: "snapshot_updated_at", Kind: kindMeta,
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "UpdatedAt"}}},
	{ID: "policy_version", Kind: kindMeta,
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "PolicyVersion"}}},
	{ID: "cp_addresses", Kind: kindMeta, ClusterSynced: true, SnapshotCap: maxSnapCPAddresses,
		Note:     "HA failover discovery, populated by the leader; len>0-guarded apply",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "CPAddresses", Apply: semSkipIfZero}}},
	{ID: "ca_fingerprint", Kind: kindMeta,
		Note:     "cluster-CA rotation detection trigger; \"\"-skip",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "CAFingerprint", Apply: semSkipIfZero}}},
	{ID: "auth_enabled", Kind: kindMeta,
		Note:     "informational mirror — no DP apply function consumes it",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "AuthEnabled"}}},
	// ADR-0063 / AUTH-006: the CP's durable proxy-authentication posture. A
	// monotonic ratchet, not an operator value — kindMeta + AppliesOnDP like
	// Epoch: true establishes the DP's own marker (write-ahead; failure rejects
	// the snapshot), false/absent is a no-op. Not Sensitive (one boolean), so
	// an enrolling DP receives it too.
	{ID: "proxy_auth_established", Kind: kindMeta, ClusterSynced: true,
		Note:     "merge-only posture ratchet: true establishes the DP posture write-ahead, false/absent never lowers it (omitempty)",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "ProxyAuthEstablished", AppliesOnDP: true}}},
	{ID: "default_auth_outcome", Kind: kindMeta,
		Note:     "informational mirror (defaultAuthOutcome spec) — DP does not apply it",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "DefaultAuthOutcome"}}},
	// CLU-010 presence amendment: a capability marker, not an operator value —
	// kindMeta + AppliesOnDP like Epoch. It selects the DP's reading of the
	// presence fields (proxy_base_url, trust_forwarded_headers, otlp_endpoint,
	// the threat-feed maps): set ⇒ absent keeps the DP's last-known state;
	// unset (an older CP) ⇒ the legacy apply, whose omission meant disabled.
	{ID: "presence_explicit", Kind: kindMeta, ClusterSynced: true,
		Note:     "presence capability marker: a current CP always sets it; selects absent-keeps (set) vs legacy omitted-means-disabled (unset) on the DP",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "PresenceExplicit", AppliesOnDP: true}}},

	// ── configBackup-anchored settings (export/import/rollback core) ─────
	{ID: "blocklist_mode", Kind: kindConfig, Owner: "bl",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "blocklist_mode",
		Authority:     rowAuthorityControlPlane,
		ClusterSynced: true, Note: "gives the synced blocklist its meaning (F13; control-plane owned on a managed DP, CFG-001 owner decision 1 of 2026-12-19): DP installs it with the list in one critical section and persists it to the .mode sidecar; absent (older CP, or a CP whose blocklist is unproven: CHAOS-147) or unrecognized keeps the DP's mode; a delta reply that changes it falls back to the full path; a managed DP refuses the local door (409)",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "BlocklistMode", Apply: semValidatedSkip},
			{Struct: "ConfigSnapshot", Field: "BlocklistMode", Apply: semValidatedSkip}}},
	{ID: "blocklist_exceptions", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "bl",
		ClusterSynced: true, SnapshotCap: maxSnapBlocklistExceptions, WireWipeCapable: true,
		Note: "the hosts never blocked, in either mode (CFG-001 owner decision 2026-12-19: control-plane owned on a managed DP). Captured with its authority (wireList, CLU-010): sent ([] = none) once the CP's blocklist was restored or changed in this process, absent while unproven; the DP replaces its exceptions in the same critical section as the list and mode and persists the .exceptions sidecar; absent (older or unproven CP) keeps the DP's last-known set and its local door stays closed (409); a delta reply that changes it falls back to the full path. Not on configBackup: exceptions are not versioned, exported or rolled back (unchanged)",
		Bindings: []surfaceBinding{
			{Struct: "ConfigSnapshot", Field: "BlocklistAlwaysAllowed", Apply: semNilSkipEmptyWipe}}},
	{ID: "blocklist", Kind: kindConfig, Authority: rowAuthoritySplit, Owner: "bl",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "blocklist",
		ClusterSynced: true, SnapshotCap: maxSnapBlockedHosts, WireWipeCapable: true,
		Note: "DP apply replaces the CP entries, preserving DP-local manual blocks (enforced in block mode only: in allow mode a local entry would be a grant); the mode and the exceptions ride beside it (blocklist_mode, blocklist_exceptions). ConfigSnapshot NO omitempty and nil-skip since CHAOS-147: [] clears the CP entries, absent (the CP restored no blocklist and nothing changed it) keeps the DP's list and mode, and that commit records a resync marker, not a remove-everything delta",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "Blocklist", Apply: semAlwaysReplace},
			{Struct: "ConfigSnapshot", Field: "BlockedHosts", Apply: semNilSkipEmptyWipe}}},
	{ID: "policy_rules", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "policyStore",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "policy_rules",
		ClusterSynced: true, SnapshotCap: maxSnapPolicyRules, WireWipeCapable: true,
		Note: "rollback validates per-rule (invalid rules silently dropped); apply ordered AFTER url_categories → category_groups; diff keys on Priority and compares Name only; ConfigSnapshot NO omitempty (W-RC2b): deleting the last running rule wipes DP rules, which then enforce the synced default action as the CP does",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "PolicyRules", Apply: semAlwaysReplace},
			{Struct: "ConfigSnapshot", Field: "PolicyRules", Apply: semNilSkipEmptyWipe}}},
	{ID: "default_action", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "policyStore",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "default_action",
		AdminDurable: true, ClusterSynced: true,
		Note: "rollback applies unconditionally; import validates; DP \"\"-skips",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "DefaultAction", Apply: semAlwaysReplace},
			{Struct: "AdminSettings", Field: "DefaultAction"},
			{Struct: "ConfigSnapshot", Field: "DefaultAction", Apply: semSkipIfZero}}},
	{ID: "rewrite_rules", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "rewriter",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "rewrite_rules",
		AdminDurable: true, ClusterSynced: true, SnapshotCap: maxSnapRewriteRules, WireWipeCapable: true,
		Note: "diff keys on Host only (in-place op edits on the same host are invisible); Rule.ID is a runtime handle reassigned by SetRules — not config identity; ConfigSnapshot NO omitempty (W-RC2b): deleting the last rule wipes DP rules, including rules a DP loaded from its own admin_settings (follower semantics, 2D-C §39)",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "RewriteRules", Apply: semAlwaysReplace},
			{Struct: "AdminSettings", Field: "RewriteRules"},
			{Struct: "ConfigSnapshot", Field: "RewriteRules", Apply: semNilSkipEmptyWipe}}},
	{ID: "ssl_bypass", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "sslBypass",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "ssl_bypass",
		ClusterSynced: true, SnapshotCap: maxSnapSSLBypassPatterns, WireWipeCapable: true,
		Note: "ConfigSnapshot NO omitempty (W-RC2b): deleting the last pattern wipes DP patterns, including a DP's own ssl_bypass_patterns YAML seed (more inspection, not less)",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "SSLBypass", Apply: semAlwaysReplace},
			{Struct: "ConfigSnapshot", Field: "SSLBypassPatterns", Apply: semNilSkipEmptyWipe}}},
	{ID: "content_scan_patterns", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "dpiScanner",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "content_scan_patterns",
		ClusterSynced: true, SnapshotCap: maxSnapDPIPatterns, WireWipeCapable: true,
		Note: "invalid regex aborts patterns AND bypass hosts AND the shared envelope Save; ConfigSnapshot NO omitempty (W-RC2b): deleting the last pattern wipes DP patterns, including a DP's own content_scan_patterns YAML seed (a managed DP already refuses local edits: the CP is the single writer)",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "ContentScanPatterns", Apply: semValidatedSkip},
			{Struct: "ConfigSnapshot", Field: "DPIPatterns", Apply: semNilSkipEmptyWipe}}},
	{ID: "file_block_extensions", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "fileBlocker",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "file_block_extensions",
		ClusterSynced: true, SnapshotCap: maxSnapFileBlockExtensions, WireWipeCapable: true,
		Note: "ConfigSnapshot NO omitempty (W-RC2b): removing the last extension wipes DP extensions, including a DP's own YAML/built-in default seed",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "FileBlockExtensions", Apply: semAlwaysReplace},
			{Struct: "ConfigSnapshot", Field: "FileBlockExtensions", Apply: semNilSkipEmptyWipe}}},
	{ID: "ip_filter_mode", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "ipf",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "ip_filter_mode",
		AdminDurable: true, ClusterSynced: true,
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "IPFilterMode", Apply: semAlwaysReplace},
			{Struct: "AdminSettings", Field: "IPFilterMode"},
			{Struct: "ConfigSnapshot", Field: "IPFilterMode", Apply: semAlwaysReplace}}},
	{ID: "ip_list", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "ipf",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "ip_list",
		AdminDurable: true, ClusterSynced: true, SnapshotCap: maxSnapIPList,
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "IPList", Apply: semAlwaysReplace},
			{Struct: "AdminSettings", Field: "IPFilterList"},
			{Struct: "ConfigSnapshot", Field: "IPList", Apply: semAlwaysReplace}}},
	{ID: "rate_limit_rpm", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "rl",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "rate_limit_rpm",
		AdminDurable: true, ClusterSynced: true,
		Note: "rollback skips ≤0 (cannot roll back to unlimited)",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "RateLimitRPM", Apply: semSkipIfZero},
			{Struct: "AdminSettings", Field: "RateLimitRPM"},
			{Struct: "ConfigSnapshot", Field: "RateLimitRPM", Apply: semAlwaysReplace}}},
	{ID: "rate_limit_exempt", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "rl",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "rate_limit_exempt", DiffNilGuarded: true,
		AdminDurable: true, ClusterSynced: true, SnapshotCap: maxSnapRateLimitExempt, WireWipeCapable: true,
		Note: "wire-wipe-capable synced slice (joined by pac_exclusions/pac_profiles/pac_pools in the PAC initiative): NO omitempty so an empty list clears DP exemptions; CurrentConfigSnapshot sends non-nil",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "RateLimitExempt", Apply: semNilSkipEmptyWipe},
			{Struct: "AdminSettings", Field: "RateLimitExemptions"},
			{Struct: "ConfigSnapshot", Field: "RateLimitExempt", Apply: semNilSkipEmptyWipe}}},
	{ID: "pac_proxy_host", Kind: kindConfig, Owner: "pacStore",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "pac_proxy_host",
		Note:     "rollback replaces the whole PACConfig unconditionally (snapshot with no PAC opinion wipes live PAC)",
		Bindings: []surfaceBinding{{Struct: "configBackup", Field: "PACProxyHost", Apply: semAlwaysReplace}}},
	{ID: "pac_proxy_port", Kind: kindConfig, Owner: "pacStore",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "pac_proxy_port",
		Bindings: []surfaceBinding{{Struct: "configBackup", Field: "PACProxyPort", Apply: semAlwaysReplace}}},
	{ID: "pac_exclusions", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "pacStore",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "pac_exclusions",
		ClusterSynced: true, SnapshotCap: maxSnapPACExclusions, WireWipeCapable: true,
		Note: "wire-wipe fix (PAC initiative PR 2): NO omitempty + non-nil capture so clearing all exclusions on the CP propagates to DPs instead of leaving stale entries",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "PACExclusions", Apply: semAlwaysReplace},
			{Struct: "ConfigSnapshot", Field: "PACExclusions", Apply: semNilSkipEmptyWipe}}},
	{ID: "pac_profiles", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "pacProfiles",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "pac_profiles", DiffNilGuarded: true,
		ClusterSynced: true, SnapshotCap: maxSnapPACProfiles, WireWipeCapable: true,
		Note: "PAC steering profiles (initiative PR 2): import never wipes (merge = upsert-by-ID); rollback/wire nil-skip + []-wipe; NO omitempty on either surface; the virtual 'default' profile is legacy-backed and never stored here",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "PACProfiles", Apply: semNilSkipEmptyWipe},
			{Struct: "ConfigSnapshot", Field: "PACProfiles", Apply: semNilSkipEmptyWipe}}},
	{ID: "pac_pools", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "pacProfiles",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "pac_pools", DiffNilGuarded: true,
		ClusterSynced: true, SnapshotCap: maxSnapPACPools, WireWipeCapable: true,
		Note: "PAC proxy pools (initiative PR 2): same semantics as pac_profiles",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "PACPools", Apply: semNilSkipEmptyWipe},
			{Struct: "ConfigSnapshot", Field: "PACPools", Apply: semNilSkipEmptyWipe}}},
	{ID: "alert_webhooks", Kind: kindConfig, RollbackExclusion: "a faithful snapshot would have to store the webhook HMAC signing secrets in plaintext config-version files, and restoring would drop those secrets and renumber webhooks (Finding 10.3)", Owner: "alertStore",
		Export: true, Import: true, Sensitive: true,
		Note:     "export via List() which strips HMAC secrets; off the rollback surface by design (Finding 10.3)",
		Bindings: []surfaceBinding{{Struct: "configBackup", Field: "AlertWebhooks", Redacted: true}}},
	{ID: "block_page_html", Kind: kindConfig, RollbackExclusion: "operational setting, not versioned policy — its handler never snapshots it (Finding 10.3)", Owner: "blockPage",
		Export: true, Import: true, AdminDurable: true,
		Note: "operational setting, not versioned policy — off the rollback surface by design",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "BlockPageHTML"},
			{Struct: "AdminSettings", Field: "BlockPageHTML"}}},
	{ID: "upstream_proxies", Kind: kindConfig, RollbackExclusion: "upstream proxy URLs may carry credentials, which must never be persisted across config-version files or silently swapped by a rollback (Finding 10.3)", Owner: "upstreamPool",
		Import: true, Sensitive: true, AdminDurable: true,
		Note: "2F-D: the legacy credential-free list is IMPORT-ONLY compatibility (authority-keyed, versioned xxxxx rule) — no export writes it since schema version 2; admin_settings persists it CREDENTIAL-FREE beside upstream_proxies_v2 (UpstreamProxiesSaved sentinel; a sentinel-less legacy file with userinfo URLs is migrated once at boot; prepare-downgrade rewrites it WITH credentials for the frozen predecessor) — off the rollback surface by design",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "UpstreamProxies", Redacted: true},
			{Struct: "AdminSettings", Field: "UpstreamProxies"}}},
	{ID: "admin_settings_schema", Kind: kindMeta, Owner: "adminSettings",
		AdminDurable: true,
		Note:         "2F-D: the schema number the file was written under (2 = sealed upstream v2 + credential-free legacy list; absent = 1, the frozen 2F-B predecessor); removed by prepare-downgrade; node-local, off every other surface",
		Bindings:     []surfaceBinding{{Struct: "AdminSettings", Field: "AdminSettingsSchema"}}},
	{ID: "upstream_prepared_downgrade", Kind: kindMeta, Owner: "upstreamPool",
		AdminDurable: true,
		Note:         "2F-D: counts-only marker prepare-downgrade leaves beside the credential-bearing legacy list; consumed by the next boot's re-migration (re-migrated_after_prepare); node-local, off every other surface",
		Bindings:     []surfaceBinding{{Struct: "AdminSettings", Field: "UpstreamPreparedDowngrade"}}},
	{ID: "upstream_proxies_v2", Kind: kindConfig, RollbackExclusion: "the managed upstream pool holds node-local sealed credentials, which are never written into a config-version snapshot or silently swapped by a rollback (Finding 10.3)", Owner: "upstreamPool",
		Export: true, Import: true, Sensitive: true, AdminDurable: true,
		Note: "2F-C/2F-D: the managed Upstream v2 document (ULID identities, canonical authorities, SEALED credentials under the node-local .upstream_cred_key). Exported ONLY as the credential-free C5 representation {id, scheme, host, port, username, credentialState} + upstream_credentials:\"omitted\" (upstream_portability.go); imported via the identity-keyed whole-file plan (C9); the SEALED document itself is node-local — never exported, rolled back or CP→DP synced; backups archive it credential-STRIPPED (requiresReplacement markers)",
		Bindings: []surfaceBinding{
			{Struct: "AdminSettings", Field: "UpstreamProxiesV2"},
			{Struct: "configBackup", Field: "UpstreamProxiesV2", Redacted: true},
			{Struct: "configBackup", Field: "UpstreamCredentials", Redacted: true}}},
	{ID: "conn_limit_enabled", Kind: kindConfig, RollbackExclusion: "operational setting, not versioned policy — its handler never snapshots it (Finding 10.3)", Owner: "connLimiter",
		Export: true, Import: true, AdminDurable: true,
		Note: "operational setting — off the rollback surface by design",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "ConnLimitEnabled"},
			{Struct: "AdminSettings", Field: "ConnLimitEnabled"}}},
	{ID: "conn_limit_max_per_ip", Kind: kindConfig, Authority: rowAuthorityControlPlane, RollbackExclusion: "operational setting, not versioned policy — its handler never snapshots it (Finding 10.3)", Owner: "connLimiter",
		Export: true, Import: true, AdminDurable: true, ClusterSynced: true,
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "ConnLimitMaxPerIP"},
			{Struct: "AdminSettings", Field: "ConnLimitMaxPerIP"},
			{Struct: "ConfigSnapshot", Field: "MaxConnsPerIP", Apply: semSkipIfZero}}},
	{ID: "category_groups", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "globalCategoryGroups",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "category_groups", DiffNilGuarded: true,
		ClusterSynced: true, SnapshotCap: maxSnapCategoryGroups, WireWipeCapable: true,
		Note: "apply ordered after url_categories, before policy_rules (import and rollback both); import never wipes (merge = upsert-by-name); ConfigSnapshot NO omitempty (W-RC2b): deleting the last group wipes DP groups",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "CategoryGroups", Apply: semNilSkipEmptyWipe},
			{Struct: "ConfigSnapshot", Field: "CategoryGroups", Apply: semNilSkipEmptyWipe}}},
	{ID: "decryption_profiles", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "globalDecryptionProfiles",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "decryption_profiles", DiffNilGuarded: true,
		ClusterSynced: true, SnapshotCap: maxSnapDecryptionProfiles, WireWipeCapable: true,
		Note: "named 'how to decrypt' object referenced per rule; apply ordered before policy_rules (import and rollback); import never wipes (merge = upsert-by-name); configBackup field has NO omitempty; ConfigSnapshot field ALSO has NO omitempty (WireWipeCapable) — an empty set propagates CP→DP so a last-profile delete clears stale profiles on DP nodes (these govern security-relevant cert/H2/TLS settings)",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "DecryptionProfiles", Apply: semNilSkipEmptyWipe},
			{Struct: "ConfigSnapshot", Field: "DecryptionProfiles", Apply: semNilSkipEmptyWipe}}},
	{ID: "url_categories", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "catStore",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "url_categories", DiffNilGuarded: true,
		ClusterSynced: true, SnapshotCap: maxSnapURLCategories, WireWipeCapable: true,
		Note: "admin-managed Layer 1 only (communityDB untouched); import never wipes; ConfigSnapshot NO omitempty (W-RC2b): deleting the last admin category wipes DP admin categories",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "URLCategories", Apply: semNilSkipEmptyWipe},
			{Struct: "ConfigSnapshot", Field: "URLCategories", Apply: semNilSkipEmptyWipe}}},
	{ID: "content_scan_bypass_hosts", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "dpiScanner",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "content_scan_bypass_hosts", DiffNilGuarded: true,
		ClusterSynced: true, SnapshotCap: maxSnapDPIBypassHosts, WireWipeCapable: true,
		Note: "shares the content_scan.json envelope with content_scan_patterns (single Save on import and rollback); import never wipes. Cluster-synced as dpi_bypass_hosts (CFG-001 owner decision 2026-12-19: control-plane owned on a managed DP, a local bypass host must not exempt a host from the fleet's DPI). Captured with its authority (wireList, CLU-010): sent ([] = none) once the CP's DPI file restored it (a legacy array, or an envelope carrying bypass_hosts) or an operator changed the bypass hosts or the patterns in this process, absent while unproven; the DP installs it with the patterns in one critical section (both or neither) and persists the envelope; absent (older or unproven CP) keeps the DP's last-known list; a delta reply that changes it falls back to the full path. On a managed DP the store refuses every local addition (door 409, import and rollback unchanged) and every local change once a CP install carried the list; before that a removal is accepted",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "ContentScanBypassHosts", Apply: semNilSkipEmptyWipe},
			{Struct: "ConfigSnapshot", Field: "DPIBypassHosts", Apply: semNilSkipEmptyWipe}}},

	// ── AdminSettings-only settings ──────────────────────────────────────
	{ID: "require_commit", Kind: kindConfig, RollbackExclusion: "policy-draft governance posture, not rulebase content — a rules rollback must not silently flip the commit mode", Owner: "policyDraft", AdminDurable: true,
		Note:     "policy-draft opt-in governance mode; admin-durable only (governance posture, NOT rulebase content), NOT cluster-synced, NOT on the rollback surface — a rules rollback must not silently flip the commit mode",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "RequireCommit"}}},
	{ID: "syslog_addr", Kind: kindConfig, Owner: "syslog", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "SyslogAddr"}}},
	{ID: "syslog_format", Kind: kindConfig, Owner: "syslog", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "SyslogFormat"}}},
	{ID: "otlp_endpoint", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "globalOTLP", AdminDurable: true, ClusterSynced: true,
		Note: "ConfigSnapshot binding is a *string presence field: under presence_explicit nil ⇒ keep the DP's exporters, \"\" ⇒ ACTIVE disable (stops both exporters); without the marker (older CP) omitted ⇒ \"\" ⇒ stop, as before",
		Bindings: []surfaceBinding{
			{Struct: "AdminSettings", Field: "OTLPEndpoint"},
			{Struct: "ConfigSnapshot", Field: "OTLPEndpoint", Apply: semNilSkipEmptyWipe}}},
	{ID: "otlp_headers", Kind: kindConfig, Owner: "globalOTLP", AdminDurable: true, Sensitive: true,
		Note:     "headers commonly carry API keys; persisted raw in the 0600 admin_settings file",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "OTLPHeaders"}}},
	{ID: "metrics_token", Kind: kindConfig, Owner: "metricsAuth", AdminDurable: true, Sensitive: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "MetricsToken"}}},
	{ID: "log_level", Kind: kindConfig, Owner: "logger", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "LogLevel"}}},
	{ID: "log_retention_days", Kind: kindConfig, Owner: "logStore", AdminDurable: true,
		Note:     "gated by log_retention_saved sentinel",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "LogRetentionDays"}}},
	{ID: "log_retention_max_gb", Kind: kindConfig, Owner: "logStore", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "LogRetentionMaxGB"}}},
	{ID: "log_store_enabled", Kind: kindConfig, Owner: "logStore", AdminDurable: true,
		Note:     "gated by log_store_enabled_saved sentinel",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "LogStoreEnabled"}}},
	{ID: "log_critical_disk_pct", Kind: kindConfig, Owner: "logStore", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "LogCriticalDiskPct"}}},
	{ID: "session_timeout_hours", Kind: kindConfig, Owner: "session", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "SessionTimeoutHours"}}},
	{ID: "ui_allow_ips", Kind: kindConfig, Owner: "uiIPGuard", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "UIAllowIPs"}}},
	{ID: "trusted_proxy_cidrs", Kind: kindConfig, Owner: "clientIPResolver", AdminDurable: true,
		Note:     "RISK-019 reverse-proxy trust set for admin-UI client-IP; admin-durable only (per-node topology), NOT cluster-synced; empty len-guarded apply",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "TrustedProxyCIDRs"}}},
	{ID: "base_url", Kind: kindConfig, Authority: rowAuthorityControlPlane, RollbackExclusion: "rolling back the external base URL would break OIDC redirect URIs registered on the IdP; re-set it directly instead", Owner: "proxyBaseURL", AdminDurable: true, ClusterSynced: true,
		Bindings: []surfaceBinding{
			{Struct: "AdminSettings", Field: "BaseURL"},
			// *string presence field: under presence_explicit nil ⇒ keep, "" ⇒
			// clear; without the marker (older CP) omitted ⇒ "" (legacy).
			{Struct: "ConfigSnapshot", Field: "ProxyBaseURL", Apply: semNilSkipEmptyWipe}}},
	{ID: "ui_sans", Kind: kindConfig, RollbackExclusion: "rolling back UI certificate SANs forces certificate regeneration and breaks browser certificate pins; re-set it directly instead", Owner: "uitls", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "UISANs"}}},
	{ID: "trust_forwarded_headers", Kind: kindConfig, Authority: rowAuthorityControlPlane, RollbackExclusion: "rolling back could silently re-enable forwarded-header trust the admin turned off (header-spoofing risk); re-set it directly instead", Owner: "identity", AdminDurable: true, ClusterSynced: true,
		Bindings: []surfaceBinding{
			{Struct: "AdminSettings", Field: "TrustForwardedHeaders"},
			// *bool presence field: under presence_explicit nil ⇒ keep, false ⇒
			// disable; without the marker (older CP) omitted ⇒ false (legacy),
			// so an older CP's disable still reaches every DP.
			{Struct: "ConfigSnapshot", Field: "TrustForwardedHeaders", Apply: semNilSkipEmptyWipe}}},
	{ID: "blocklist_feeds", Kind: kindConfig, Owner: "blocklistfeed", AdminDurable: true,
		Note:     "gated by blocklist_feeds_saved sentinel (authoritative incl. empty list)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "BlocklistFeeds"}}},
	// SaaS signed category feed (F3a-2). Dual AdminDurable + ClusterSynced (the
	// default_action shape): CP-authoritative fleet policy, exported/imported,
	// rollback-able, and pushed CP→DP. Each scalar row carries an AdminSettings
	// binding (restart durability), a configBackup binding (export/import/rollback),
	// and a ConfigSnapshot binding (CP→DP). managed/enabled are *bool PRESENCE
	// fields with a NIL-SKIP snapshot apply — nil ⇒ DP keeps local, non-nil ⇒
	// authoritative even when false — so a rolled-back CP that omits them can never
	// re-enable a durably-disabled DP (§A.2.2, Codex P1). configBackup rollback
	// applies unconditionally (like default_action); import gates on protocol
	// presence (never-wipe). Not secrets ⇒ not redacted; scalars ⇒ no SnapshotCap.
	{ID: "saas_feed_url", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "saasFeed",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "saas_feed_url",
		AdminDurable: true, ClusterSynced: true,
		Note: "official-origin URL contract (resolveFeedURL/validateOfficialManifestURL); decoupled from the legacy syncer (F3a-2); DP \"\"-skips",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "SaaSFeedURL", Apply: semAlwaysReplace},
			{Struct: "AdminSettings", Field: "SaaSFeedURL"},
			{Struct: "ConfigSnapshot", Field: "SaaSFeedURL", Apply: semSkipIfZero}}},
	{ID: "saas_feed_managed", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "saasFeed",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "saas_feed_managed",
		AdminDurable: true, ClusterSynced: true,
		Note: "on-by-default sentinel: false ⇒ never-touched ⇒ enabled; true ⇒ SaaSFeedEnabled authoritative. ConfigSnapshot binding is a *bool presence field: nil ⇒ keep DP-local (never re-enable a durable disable), non-nil ⇒ apply even false",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "SaaSFeedManaged", Apply: semAlwaysReplace},
			{Struct: "AdminSettings", Field: "SaaSFeedManaged"},
			{Struct: "ConfigSnapshot", Field: "SaaSFeedManaged", Apply: semNilSkipEmptyWipe}}},
	{ID: "saas_feed_enabled", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "saasFeed",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "saas_feed_enabled",
		AdminDurable: true, ClusterSynced: true,
		Note: "authoritative only when managed=true. ConfigSnapshot binding is a *bool presence field (nil-skip apply)",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "SaaSFeedEnabled", Apply: semAlwaysReplace},
			{Struct: "AdminSettings", Field: "SaaSFeedEnabled"},
			{Struct: "ConfigSnapshot", Field: "SaaSFeedEnabled", Apply: semNilSkipEmptyWipe}}},
	{ID: "saas_feed_protocol", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "saasFeed",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "saas_feed_protocol",
		AdminDurable: true, ClusterSynced: true,
		Note: "signed_manifest_v1 only (no unsigned/raw fallback); DP \"\"-skips",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "SaaSFeedProtocol", Apply: semAlwaysReplace},
			{Struct: "AdminSettings", Field: "SaaSFeedProtocol"},
			{Struct: "ConfigSnapshot", Field: "SaaSFeedProtocol", Apply: semSkipIfZero}}},
	{ID: "saas_feed_refresh_seconds", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "saasFeed",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "saas_feed_refresh_seconds",
		AdminDurable: true, ClusterSynced: true,
		Note: "poll cadence (≥1h); DP 0-skips",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "SaaSFeedRefreshSeconds", Apply: semAlwaysReplace},
			{Struct: "AdminSettings", Field: "SaaSFeedRefreshSeconds"},
			{Struct: "ConfigSnapshot", Field: "SaaSFeedRefreshSeconds", Apply: semSkipIfZero}}},
	{ID: "category_overrides", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "globalCategoryOverrides",
		Export: true, Import: true, Rollback: true, Diffed: true, DiffKey: "category_overrides",
		DiffNilGuarded: true, ClusterSynced: true, WireWipeCapable: true,
		SnapshotCap: maxSnapCategoryOverrides,
		Note:        "admin overrides layered on the feed snapshot (added/recategorized/tombstones). Pointer-to-struct on BOTH configBackup and ConfigSnapshot for presence: nil ⇒ keep-local (never wipe), non-nil (even empty) ⇒ authoritative replacement. WireWipeCapable + NO omitempty on ConfigSnapshot: unlike category_groups, clearing the last override MUST reach every DP (a stale tombstone would keep a host suppressed — the DecryptionProfiles delete-propagation posture). Import never wipes (skips nil/empty); apply ordered before policy_rules. Host-aggregate cap enforced in validateConfigSnapshot (pointer-to-struct is not a configSnapshotSliceCaps row, so the capped-count literal is unchanged)",
		Bindings: []surfaceBinding{
			{Struct: "configBackup", Field: "CategoryOverrides", Apply: semNilSkipEmptyWipe},
			{Struct: "ConfigSnapshot", Field: "CategoryOverrides", Apply: semNilSkipEmptyWipe}}},
	{ID: "saas_store_schema_version", Kind: kindMeta, Owner: "saasFeed", AdminDurable: true,
		Note:     "F3a-1 durable migration marker; absence triggers one-time schema init, a newer value is refused (fail-closed downgrade guard)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "SaaSStoreSchemaVersion"}}},
	{ID: "yara_enabled", Kind: kindConfig, RollbackExclusion: "rolling back could silently relax a YARA scanner posture the admin chose to tighten", Owner: "yara", AdminDurable: true,
		Note:     "gated by yara_settings_saved sentinel (as are all yara_* rows)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "YARAEnabled"}}},
	{ID: "yara_timeout_secs", Kind: kindConfig, RollbackExclusion: "rolling back could silently relax a YARA scanner posture the admin chose to tighten", Owner: "yara", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "YARATimeoutSecs"}}},
	{ID: "yara_max_inflight", Kind: kindConfig, RollbackExclusion: "rolling back could silently relax a YARA scanner posture the admin chose to tighten", Owner: "yara", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "YARAMaxInflight"}}},
	{ID: "yara_on_timeout", Kind: kindConfig, RollbackExclusion: "rolling back could silently relax a YARA scanner posture the admin chose to tighten", Owner: "yara", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "YARAOnTimeout"}}},
	{ID: "yara_on_saturation", Kind: kindConfig, RollbackExclusion: "rolling back could silently relax a YARA scanner posture the admin chose to tighten", Owner: "yara", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "YARAOnSaturation"}}},
	{ID: "yara_alert_degraded", Kind: kindConfig, RollbackExclusion: "rolling back could silently relax a YARA scanner posture the admin chose to tighten", Owner: "yara", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "YARAAlertDegraded"}}},
	// CHAOS-106 scan-path decompression ratio. Same class as yara_*: a node-local
	// scanner posture knob that can relax a fail-closed default, so AdminDurable
	// ONLY — OFF export/import, version-rollback, and CP→DP. No sentinel: the
	// default is recorded as 0 (absent), which is also the only invalid value.
	{ID: "scan_decompress_ratio_limit", Kind: kindConfig, RollbackExclusion: "rolling back could silently re-raise the decompression-bomb ratio the admin chose to tighten", Owner: "secscan", AdminDurable: true,
		Note:     "0/absent ⇒ shipped default 64; validated [16,256] by secscan on PUT and on load (out-of-range refused, default installed)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "ScanDecompressRatioLimit"}}},

	// Adaptive decryption-exclusion tunables (F10). AdminDurable-only — mirroring
	// metrics_token / syslog_addr / yara_*: OFF export/import, OFF version-rollback,
	// OFF CP→DP (ClusterSynced), not Sensitive. These are node-local OPERATIONAL
	// tuning, not policy; the learned cache they govern is itself volatile and off
	// every surface. Gated by the autoexclude_tunables_saved sentinel on load.
	{ID: "autoexclude_confirm_n", Kind: kindConfig, RollbackExclusion: "node-local engine tunable for the adaptive decryption-exclusion cache, not versioned policy", Owner: "autoExclude", AdminDurable: true,
		Note:     "gated by autoexclude_tunables_saved sentinel (as are all autoexclude_* tunable rows)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "AutoExcludeConfirmN"}}},
	{ID: "autoexclude_ttl_secs", Kind: kindConfig, RollbackExclusion: "node-local engine tunable for the adaptive decryption-exclusion cache, not versioned policy", Owner: "autoExclude", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "AutoExcludeTTLSecs"}}},
	{ID: "autoexclude_pinned_ttl_secs", Kind: kindConfig, RollbackExclusion: "node-local engine tunable for the adaptive decryption-exclusion cache, not versioned policy", Owner: "autoExclude", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "AutoExcludePinnedTTLSecs"}}},
	{ID: "autoexclude_window_secs", Kind: kindConfig, RollbackExclusion: "node-local engine tunable for the adaptive decryption-exclusion cache, not versioned policy", Owner: "autoExclude", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "AutoExcludeWindowSecs"}}},
	{ID: "autoexclude_max_entries", Kind: kindConfig, RollbackExclusion: "node-local engine tunable for the adaptive decryption-exclusion cache, not versioned policy", Owner: "autoExclude", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "AutoExcludeMaxEntries"}}},

	// Policy Learning Mode governance (ADR-0025 M5A) — deliberately AdminDurable-ONLY:
	// OFF export/import, version-rollback, and CP→DP. Learning is node-local advisory
	// observation; a config rollback or cross-node import that silently re-enabled
	// observation or swapped the recommendable-category guardrail would be a governance
	// hazard (the learned/tunable-state-is-node-local precedent). The node-local
	// learning STATE (sessions/aggregates/recommendations + subject key) is off every
	// config surface entirely — it is engine-owned files, not configuration.
	{ID: "policy_learning_enabled", Kind: kindConfig, Owner: "policyLearn", AdminDurable: true,
		Note:     "gated by policy_learning_saved sentinel; enable ≠ start learning (observation arms only via an explicit session start)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "PolicyLearningEnabled"}}},
	{ID: "policy_learning_recommendable_categories", Kind: kindConfig, Owner: "policyLearn", AdminDurable: true,
		Note:     "fail-closed allowlist (M4 guardrail); no omitempty — a governed EMPTY list must survive the round trip; identity = GuardrailsHash",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "PolicyLearningRecommendableCategories"}}},

	// ADR-0011 §4 host/SNI redaction posture — a node-local privacy choice, durable in
	// admin_settings.json but OFF export/import, version-rollback, and CP→DP (like the
	// autoexclude tunables). Plain bool: default false is both "off" and "unset", so no
	// sentinel row is needed.
	{ID: "decryption_redact_hosts", Kind: kindConfig, Owner: "decRedact", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "DecryptionRedactHosts"}}},
	// Threat-feed sources (threatfeed_sources.go): which third-party lists this
	// node fetches. Node-local and AdminDurable-only: each node's operator
	// decides what that node requests from a supplier, and the Auth-Key is that
	// operator's own credential (OFF export/import, version-rollback, CP→DP).
	{ID: "threat_feed_urlhaus_off", Kind: kindConfig, Owner: "threatFeed", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "ThreatFeedURLhausOff"}}},
	{ID: "threat_feed_openphish_off", Kind: kindConfig, Owner: "threatFeed", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "ThreatFeedOpenPhishOff"}}},
	{ID: "threat_feed_urlhaus_auth_key", Kind: kindConfig, Owner: "threatFeed", AdminDurable: true, Sensitive: true,
		Note:     "the operator's abuse.ch Auth-Key; persisted raw in the 0600 admin_settings file, never returned by the API",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "ThreatFeedURLhausAuthKey"}}},
	{ID: "threat_feed_choice_unknown", Kind: kindConfig, Owner: "threatFeed", AdminDurable: true,
		Note:     "the saved choice was lost with an unreadable settings file; no list is requested until an admin chooses again (CHAOS-152)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "ThreatFeedChoiceUnknown"}}},
	// PR3 Option B node-local pseudonym key. Sensitive + AdminDurable-only (0600 file,
	// like metrics_token): OFF export/import, version-rollback, and CP→DP — a
	// per-appliance privacy secret; fleet-wide key sync is the deferred B3 follow-up.
	{ID: "traffic_pseudonym_key", Kind: kindConfig, Owner: "trafficRedact", AdminDurable: true, Sensitive: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "TrafficPseudonymKey"}}},
	// 2E-B §B: the NON-SECRET pseudonym-generation id persisted beside the key
	// (random, never derived from key material) — what the admin API exposes as
	// key_id so a lost rotation response is resolvable without a blind retry.
	// AdminDurable-only like the key itself; deliberately NOT Sensitive (it is
	// designed to be shown), but it travels nowhere the key doesn't.
	{ID: "traffic_pseudonym_key_id", Kind: kindConfig, Owner: "trafficRedact", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "TrafficPseudonymKeyID"}}},

	// Rotation operation-identity record (2E-B correction, Blocker A): the
	// durable monotonic key-generation sequence + the bounded NON-SECRET
	// rotation receipts ({op_id, key_id, seq, ts} — never key material, pinned
	// by TestDec2EB2_RotationSurfacesCarryNoKeyMaterial). AdminDurable-only,
	// node-local like the key they describe; deliberately NOT Sensitive.
	{ID: "traffic_key_rotation_seq", Kind: kindConfig, Owner: "trafficRedact", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "TrafficKeyRotationSeq"}}},
	{ID: "traffic_key_rotation_receipts", Kind: kindConfig, Owner: "trafficRedact", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "TrafficKeyRotationReceipts"}}},

	// Support-bundle retention caps (Slice B). AdminDurable-only — node-local
	// OPERATIONAL tuning over DURABLE forensic evidence: OFF export/import,
	// version-rollback (a rollback must never mass-evict bundles), and CP→DP.
	// Gated by the support_retention_saved sentinel on load.
	{ID: "support_retention_keep", Kind: kindConfig, Owner: "supportRetention", AdminDurable: true,
		Note:     "gated by support_retention_saved sentinel (as is support_retention_max_age_days)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "SupportRetentionKeep"}}},
	{ID: "support_retention_max_age_days", Kind: kindConfig, Owner: "supportRetention", AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "SupportRetentionMaxAgeDays"}}},

	// ── AdminSettings sentinels + legacy migration inputs ────────────────
	{ID: "log_retention_saved", Kind: kindSentinel, AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "LogRetentionSaved"}}},
	{ID: "log_store_enabled_saved", Kind: kindSentinel, AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "LogStoreEnabledSaved"}}},
	{ID: "blocklist_feeds_saved", Kind: kindSentinel, AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "BlocklistFeedsSaved"}}},
	{ID: "upstream_proxies_saved", Kind: kindSentinel, AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "UpstreamProxiesSaved"}}},
	{ID: "trusted_proxy_cidrs_saved", Kind: kindSentinel, AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "TrustedProxyCIDRsSaved"}}},
	// ADR-0066 RC3: the TrustedProxyCIDRsSaved pattern generalised. Stamped
	// per setting, only when that setting is saved by its own door (or
	// installed whole by a rollback, import or HA adoption), never by an
	// unrelated save, and kept once set (admin_settings_saved_claims.go); once
	// set, the gated values (an off, zero or empty value included) are
	// authoritative on load over the YAML/flag seed. A file without the
	// sentinel keeps the historical truthy-only restore. Node-local persistence
	// detail like every sentinel: never exported, rolled back or sent CP→DP.
	{ID: "rate_limit_saved", Kind: kindSentinel, AdminDurable: true,
		Note:     "RC3: gates rate_limit_rpm (a saved 0 turns the limiter off over a YAML/flag limit)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "RateLimitSaved"}}},
	{ID: "ip_filter_saved", Kind: kindSentinel, AdminDurable: true,
		Note:     "RC3: gates ip_filter_mode + ip_list — the saved mode and list replace the YAML seed in one publish (a saved \"\" mode is off)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "IPFilterSaved"}}},
	{ID: "conn_limit_saved", Kind: kindSentinel, AdminDurable: true,
		Note:     "RC3: gates conn_limit_enabled + conn_limit_max_per_ip (a saved disable wins over YAML max_conns_per_ip)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "ConnLimitSaved"}}},
	{ID: "network_settings_saved", Kind: kindSentinel, AdminDurable: true,
		Note:     "RC3: gates base_url + trust_forwarded_headers (an empty URL and trust off win over YAML/flags); HA promotion stamps it",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "NetworkSettingsSaved"}}},
	{ID: "ui_sans_saved", Kind: kindSentinel, AdminDurable: true,
		Note:     "RC3: gates ui_sans (a saved empty list wins over YAML/flag SANs); stamped by the network-settings door only, never by HA promotion — ui_sans is node-local and not in the HA bundle",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "UISANsSaved"}}},
	{ID: "ui_allow_ips_saved", Kind: kindSentinel, AdminDurable: true,
		Note:     "RC3: gates ui_allow_ips (a saved empty list removes a YAML/flag restriction)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "UIAllowIPsSaved"}}},
	{ID: "otlp_saved", Kind: kindSentinel, AdminDurable: true,
		Note:     "RC3: gates otlp_endpoint + otlp_headers (a saved empty endpoint stops YAML/flag-configured export)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "OTLPSaved"}}},
	{ID: "metrics_token_saved", Kind: kindSentinel, AdminDurable: true,
		Note:     "RC3: gates metrics_token (a token the admin cleared stays cleared over a YAML/flag token)",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "MetricsTokenSaved"}}},
	{ID: "rewrite_rules_saved", Kind: kindSentinel, AdminDurable: true,
		Note:     "2D-C: saved-authoritative rewrite list (incl. explicit empty — deleting the last rule survives restart); sentinel-less legacy files keep the len>0 YAML-seed gate. CLU-010 R2: stamped only for a proven rule set, whose list is written explicitly ([] when empty); a sentinel with an absent/null list (an earlier build's every-save stamp) restores without proving the empty set",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "RewriteRulesSaved"}}},
	{ID: "rewrite_seed_identities", Kind: kindSentinel, AdminDurable: true,
		Note:     "2D-C final §7: durable identity LEDGER for YAML-seeded rewrite rules on nodes where AdminSettings does not own the rewrite surface — stable IDs re-attach per position+content each boot, written only by the targeted migration writer (never the omnibus snapshot, which drops it once the surface is admin-owned); node-local, OFF export/import/rollback/CP→DP",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "RewriteSeedIdentities"}}},
	{ID: "legacy_ldap_retired", Kind: kindSentinel, AdminDurable: true,
		Note:     "ADR-0027 P1-2 durable LDAP-authority cutover: node-local, OFF export/import/rollback/CP→DP — a restore must never resurrect the retired YAML authenticator",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "LegacyLDAPRetired"}}},
	{ID: "yara_settings_saved", Kind: kindSentinel, AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "YARASettingsSaved"}}},
	{ID: "autoexclude_tunables_saved", Kind: kindSentinel, AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "AutoExcludeTunablesSaved"}}},
	{ID: "policy_learning_saved", Kind: kindSentinel, AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "PolicyLearningSaved"}}},
	{ID: "support_retention_saved", Kind: kindSentinel, AdminDurable: true,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "SupportRetentionSaved"}}},
	{ID: "blocklist_feed_url_legacy", Kind: kindLegacyMigration,
		Note:     "read iff blocklist_feeds_saved is false; never written back",
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "BlocklistFeedURL"}}},
	{ID: "blocklist_feed_interval_legacy", Kind: kindLegacyMigration,
		Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "BlocklistFeedInterval"}}},

	// ── ConfigSnapshot-only settings (cluster sync) ──────────────────────
	{ID: "file_profiles", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "globalProfileStore",
		ClusterSynced: true, SnapshotCap: maxSnapFileProfiles, WireWipeCapable: true,
		Note:     "ConfigSnapshot NO omitempty (W-RC2b): deleting the last profile wipes DP profiles (built-ins a DP seeded at first run included); the capture is always non-nil",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "FileProfiles", Apply: semNilSkipEmptyWipe}}},
	{ID: "threat_feed_urls", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "globalThreatFeed",
		ClusterSynced: true, SnapshotCap: maxSnapThreatFeedURLs, WireWipeCapable: true,
		Note:     "no omitempty (presence amendment): under presence_explicit null ⇒ keep this map, {} ⇒ clear it (ApplyControlPlaneFeed); without the marker (older CP) the pair is imported only when either is non-empty. Feed DATA, not an owner-authority list (cucWireWipeExceptions): the capture sends {} only beside a non-empty partner, and an empty feed as absent",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "ThreatFeedURLs", Apply: semNilSkipEmptyWipe}}},
	{ID: "threat_feed_domains", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "globalThreatFeed",
		ClusterSynced: true, SnapshotCap: maxSnapThreatFeedDomains, WireWipeCapable: true,
		Note:     "as threat_feed_urls; applied on its own under presence_explicit",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "ThreatFeedDomains", Apply: semNilSkipEmptyWipe}}},
	{ID: "threat_domain_allowlist", Kind: kindConfig, Authority: rowAuthorityControlPlane, RollbackExclusion: "distributed to data-plane nodes via the cluster snapshot; putting it on rollback would create a control-plane/data-plane dual-authority hazard", Owner: "globalThreatFeed",
		ClusterSynced: true, SnapshotCap: maxSnapDomainAllowlist, WireWipeCapable: true,
		Note:     "no omitempty: the allowlist gates lookup verdicts, so an admin's full clear must reach DPs (stale allowlist = fail-open mask); a seed-only (unproven) allowlist is sent as null (CLU-010)",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "ThreatDomainAllowlist", Apply: semNilSkipEmptyWipe}}},
	{ID: "session_hmac", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "session", Sensitive: true, ClusterSynced: true,
		Note:     "deliberate secret sync (cross-node sessions); redacted for unenrolled GetConfig callers; hex ≥32B validated on apply",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "SessionHMAC", Apply: semValidatedSkip}}},
	{ID: "idp_profiles", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "idpRegistry", Sensitive: true,
		ClusterSynced: true, SnapshotCap: maxSnapIdPProfiles, WireWipeCapable: true,
		Note:     "carries OIDC client secrets and LDAP bind credentials by design (DP-local auth); redacted for unenrolled callers (nil ⇒ absent ⇒ skip, so an enrolling DP is never wiped); compile-validated ReplaceAll, rejection aborts extended state; no omitempty — the stored+enabled set IS the CHAOS-88 revocation lever, so deleting the LAST profile must wipe DP copies",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "IdPProfiles", Apply: semNilSkipEmptyWipe}}},
	{ID: "bandwidth_policies", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "globalBandwidth",
		ClusterSynced: true, SnapshotCap: maxSnapBandwidthPolicies, WireWipeCapable: true,
		Note:     "ConfigSnapshot NO omitempty (W-RC2b): deleting the last policy wipes DP policies; a CP whose store is not constructed sends nil (absent)",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "BandwidthPolicies", Apply: semNilSkipEmptyWipe}}},
	{ID: "node_groups", Kind: kindConfig, Authority: rowAuthorityControlPlane, Owner: "globalNodeGroups",
		ClusterSynced: true, SnapshotCap: maxSnapNodeGroups, WireWipeCapable: true,
		Note:     "ConfigSnapshot NO omitempty (W-RC2b): deleting the last group wipes DP groups; a CP whose store is not constructed sends nil (absent)",
		Bindings: []surfaceBinding{{Struct: "ConfigSnapshot", Field: "NodeGroups", Apply: semNilSkipEmptyWipe}}},
}

// rollbackExcludedSetting names one operator-facing setting that the config
// version rollback surface deliberately never captures, applies or diffs,
// plus WHY (its registry RollbackExclusion, or a generic explanation).
type rollbackExcludedSetting struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
	// sources names the "file:func" sites whose "not on the rollback
	// surface" source comments this entry answers for. Never serialized;
	// TestRollbackScope_EveryOffSurfaceMarkerIsClaimed pins it.
	sources []string
}

// rollbackExclusionGenericReason is reported for a non-rollback row that
// records no dedicated RollbackExclusion. It states only what is known: the
// setting is not captured, so a rollback leaves its live value unchanged.
const rollbackExclusionGenericReason = "not captured in config-version snapshots, so a rollback leaves its current value unchanged; change it directly in its own settings panel"

// rollbackExclusionSensitiveReason is reported for a Sensitive row without a
// dedicated reason: the registry invariant (config_surfaces_test.go) forbids
// secret-bearing rows from the rollback surface.
const rollbackExclusionSensitiveReason = "may carry secret material, which is never written into config-version snapshots; change it directly in its own settings panel"

// rollbackExclusionReason is the ONLY place the rollback-scope answer for a
// registry row is derived. It never falls back to row.Note.
func rollbackExclusionReason(row *configSurfaceRow) string {
	switch {
	case row.RollbackExclusion != "":
		return row.RollbackExclusion
	case row.Sensitive:
		return rollbackExclusionSensitiveReason
	default:
		return rollbackExclusionGenericReason
	}
}

// rollbackExcludedConfigSurfaces derives, from the registry above, EVERY
// operator-facing setting (any kindConfig row) that is NOT on the
// version-rollback surface — not just the Finding-10.3 export/import rows,
// but also the AdminSettings-only operational settings (log level, syslog,
// OTLP, session timeout, IP allowlists, etc.) that configBackup never even
// binds. Both groups are equally invisible to a rollback: an operator about
// to click "Rollback" has no way to tell them apart from the ones that DO
// move, so both belong in one accurate answer to "what will this not
// change?" Deriving rather than hand-listing means a future registry row
// can never drift out of sync with what the UI tells the operator. It then
// appends the known off-registry state (offRegistryRollbackExclusions). The
// result is the KNOWN exclusion set, not a proof of completeness, and callers
// must present it that way.
func rollbackExcludedConfigSurfaces() []rollbackExcludedSetting {
	out := make([]rollbackExcludedSetting, 0, len(configSurfaces)+len(offRegistryRollbackExclusions))
	for i := range configSurfaces {
		row := &configSurfaces[i]
		if row.Kind != kindConfig || row.Rollback {
			continue
		}
		out = append(out, rollbackExcludedSetting{ID: row.ID, Reason: rollbackExclusionReason(row)})
	}
	return append(out, offRegistryRollbackExclusions...)
}

// offRegistryRollbackExclusions lists operator-managed state that lives
// OUTSIDE the configSurfaces registry and is therefore invisible to the
// derivation above, yet is equally untouched by a version rollback
// (captureConfigBackup neither reads nor restores it). It is best-effort, not
// a proof of completeness — the UI therefore presents the list as "including",
// never as the whole set — but it is WALLED: every handler whose source says it
// is off the rollback surface must be claimed here, by a registry row, or as
// runtime-only (TestRollbackScope_EveryOffSurfaceMarkerIsClaimed).
var offRegistryRollbackExclusions = []rollbackExcludedSetting{
	{ID: "cdr_enabled", Reason: "CDR enablement is per-CP local state outside the config registry; rollback never captures or restores it",
		sources: []string{"cdr_ui.go:<file>"}},
	{ID: "cdr_instances", Reason: "CDR instances (cdr_instances.json) are per-CP local state; rollback never captures or restores them, and must never silently un-revoke a credential",
		sources: []string{"cdr_ui.go:apiCDRRevokeRPC"}},
	{ID: "cdr_policies", Reason: "CDR policies (cdr_policies.json) are per-CP local state; rollback never captures or restores them"},
	{ID: "admin_users", Reason: "admin accounts, roles, password hashes and 2FA (ui_users.json); restoring an old password hash would be a security regression",
		sources: []string{"ui_auth.go:apiAuthChangePassword"}},
	{ID: "scan_exclusions", Reason: "scan-exclusion hashes/hosts are trust-elevation lists; a rollback could re-trust a binary or host the operator chose to scan",
		sources: []string{"ui_security.go:apiSecScanExclusions"}},
	{ID: "yara_rules", Reason: "YARA rule files are filesystem artifacts compiled at engine load, typically managed in external version control",
		sources: []string{"ui_security.go:apiSecYARARules"}},
	{ID: "inspection_root_ca", Reason: "the SSL-inspection root CA and its rotation are forward-only trust decisions; rollback would restore a superseded CA",
		sources: []string{"ui_security.go:apiCARotate"}},
	{ID: "custom_tls_certificates", Reason: "uploaded admin-UI and MITM certificates are forward-only trust mutations; rollback would restore superseded certificates",
		sources: []string{"ui_security.go:apiCertsUpload"}},
	{ID: "ocsp_revocation_checking", Reason: "relaxing revocation checking via rollback would silently re-permit certificates the admin tightened against",
		sources: []string{"ui_security.go:apiOCSPConfig"}},
	{ID: "cluster_mode", Reason: "control-plane / data-plane role (cluster.json); rolling back a role flip is meaningless once the control plane is active",
		sources: []string{"ui_cluster.go:apiClusterMode"}},
	{ID: "cluster_enrollment_tokens", Reason: "enrollment tokens are membership artifacts; rollback could resurrect a consumed token",
		sources: []string{"ui_cluster.go:apiClusterTokenCreate"}},
	{ID: "cluster_node_revocations", Reason: "un-revoking a banned node via rollback is a security regression",
		sources: []string{"ui_cluster.go:apiClusterRevoke"}},
	{ID: "cluster_ca", Reason: "cluster CA material is a forward-only trust artifact; its private key must never enter a version snapshot",
		sources: []string{"ui_cluster.go:apiClusterCA"}},
	{ID: "cluster_node_labels", Reason: "node labels are operational topology, not versioned policy",
		sources: []string{"ui_cluster.go:apiClusterLabels"}},
	{ID: "cluster_node_drain", Reason: "drain/maintenance state is operational topology; reverting it after traffic has shifted is wrong",
		sources: []string{"ui_cluster.go:apiClusterDrain"}},
	{ID: "pac_exceptions", Reason: "PAC exception governance metadata (pac_exceptions.json) is node-local and not on the capture/apply surface",
		sources: []string{"pac_exceptions_api.go:pacExceptionPut"}},
	{ID: "bootstrap_registry_settings", Reason: "the custom container-registry settings for node bootstrap (registry_settings.json) are not captured by a version snapshot"},
	{ID: "mcp_gateway_state", Reason: "MCP Agent Security Gateway policies, approvals, tool trust and rollout mode have their own durable stores and are not captured by a version snapshot"},
	{ID: "policy_learning_state", Reason: "Policy Learning sessions and recommendations (policy_learning.json) are node-local advisory state, not versioned policy"},
	{ID: "maint_agent_recovery_policy", Reason: "the maintenance agent's recovery policy overlay is agent host state in the agent's own state_dir (applied at the agent's next start), not Culvert configuration; a rollback can neither capture nor rewrite another process's file",
		sources: []string{"maint_agent_policy_write.go:<file>"}},
}

// rollbackMarkersCoveredByRegistry maps off-rollback source markers whose
// state IS a configSurfaces row (so it is already reported by the derivation)
// to that row's ID.
var rollbackMarkersCoveredByRegistry = map[string]string{
	"ui_config.go:apiNetworkSettings":                "base_url",
	"ui_policy.go:apiDecryptionExclusionTunables":    "autoexclude_confirm_n",
	"ui_policy.go:<file>":                            "alert_webhooks",
	"ui_security.go:putYARASettings":                 "yara_enabled",
	"ui_security_decompress.go:putScanDecompression": "scan_decompress_ratio_limit",
	"ui_security.go:apiDomainAllowlist":              "threat_domain_allowlist",
}

// rollbackMarkersRuntimeOnly are off-rollback markers on handlers that change
// no durable setting at all, so there is nothing a rollback could restore.
var rollbackMarkersRuntimeOnly = map[string]string{
	"ui_security.go:apiCACacheClear": "flushes the in-memory leaf-certificate cache",
	"ha.go:apiClusterHAEnable":       "HA leader-election state is ephemeral",
}
