package adminsettings

import (
	"encoding/json"
	"os"

	"github.com/KidCarmi/Culvert/internal/rewrite"
	"github.com/KidCarmi/Culvert/internal/upstream"
)

// Settings holds every admin-configurable value that needs to survive
// a restart but isn't already persisted by its own dedicated file.
type Settings struct {
	// Policy
	DefaultAction string `json:"default_action,omitempty"` // "allow" or "deny"
	RequireCommit bool   `json:"require_commit"`           // policy-draft opt-in: stage rulebase edits + require an explicit commit (default false ⇒ live-write)

	// Security
	IPFilterMode        string   `json:"ip_filter_mode,omitempty"`
	IPFilterList        []string `json:"ip_filter_list,omitempty"`
	RateLimitRPM        int      `json:"rate_limit_rpm"`
	RateLimitExemptions []string `json:"rate_limit_exemptions,omitempty"`
	ConnLimitMaxPerIP   int      `json:"conn_limit_max_per_ip"`
	ConnLimitEnabled    bool     `json:"conn_limit_enabled"`

	// Saved-sentinels for the security limiters (ADR-0066 RC3, the
	// TrustedProxyCIDRsSaved pattern). Each is stamped only once THAT setting
	// was saved by its own admin door (or installed whole by a rollback,
	// import or HA adoption that carries it), never by an unrelated save, and
	// stays stamped from then on (admin_settings_saved_claims.go). Once set,
	// the persisted value is AUTHORITATIVE on load — INCLUDING an off, zero or
	// empty value, which replaces whatever config.yaml or a flag seeded.
	// Without them a rate limit the admin set to 0, an IP-filter entry the
	// admin removed, a filter turned off by rollback, or a connection limit
	// the admin disabled came back from the YAML seed at the next restart. A
	// sentinel that is false (a setting never saved by its door, or a file
	// written before these existed) keeps the historical truthy-only restore.
	RateLimitSaved bool `json:"rate_limit_saved"` // rate_limit_rpm (0 = off)
	IPFilterSaved  bool `json:"ip_filter_saved"`  // ip_filter_mode ("" = off) + ip_filter_list, replaced as a whole
	ConnLimitSaved bool `json:"conn_limit_saved"` // conn_limit_enabled + conn_limit_max_per_ip

	// Rewrite. RewriteRulesSaved is a sentinel (mirroring UpstreamProxiesSaved /
	// BlocklistFeedsSaved): when true the persisted list is authoritative —
	// INCLUDING an explicit empty list, so an admin who deleted the last rewrite
	// rule does not have YAML-seeded rules resurrect on restart. Sentinel-less
	// legacy files keep the historical len>0 restore gate. The persisted rules
	// carry their durable StableIDs (2D-C §21), making AdminSettings the
	// persistence owner of rewrite identity.
	//
	// CLU-010 R2: a save records the slice as saved only when the rule set is
	// proven (non-empty, changed, or restored from a saved list), and then
	// writes the list explicitly — an empty one as [] (hence no omitempty). A
	// never-restored empty set is not recorded (recordRewriteSlice). Earlier
	// builds stamped the sentinel on EVERY full save and omitted an empty list,
	// so a sentinel with an absent or null list cannot tell a deliberate clear
	// from an unrelated save over a never-restored set: the load installs it
	// without proving it (restoreSettingsRewriteRules). Older binaries read
	// [] and null as an empty list, as before.
	RewriteRules      []rewrite.Rule `json:"rewrite_rules"`
	RewriteRulesSaved bool           `json:"rewrite_rules_saved"`

	// RewriteSeedIdentities is the IDENTITY LEDGER for YAML-seeded rewrite
	// rules on an appliance where AdminSettings does NOT (yet) own the rewrite
	// set (2D-C final §7–§9): the YAML file stays the source of the RULES, but
	// the stable identities minted for them must survive a restart with no
	// admin write — a read-only management session must never observe objects
	// re-identified across boots. finalizeRewriteSeedIdentities re-attaches
	// these IDs to the seeded rules per position+content each boot and updates
	// the ledger through the targeted migration writer (which preserves every
	// unrelated field and ownership sentinel). Once any ordinary admin save
	// claims the rewrite surface (RewriteRulesSaved), the ledger is obsolete
	// and the next omnibus snapshot drops it.
	RewriteSeedIdentities []rewrite.Rule `json:"rewrite_seed_identities,omitempty"`

	// Block page
	BlockPageHTML string `json:"block_page_html,omitempty"`

	// Logging / monitoring
	SyslogAddr   string            `json:"syslog_addr,omitempty"`
	SyslogFormat string            `json:"syslog_format,omitempty"`
	OTLPEndpoint string            `json:"otlp_endpoint,omitempty"`
	OTLPHeaders  map[string]string `json:"otlp_headers,omitempty"`
	MetricsToken string            `json:"metrics_token,omitempty"`
	LogLevel     string            `json:"log_level,omitempty"`

	// Saved-sentinels for OTLP export and the /metrics token (ADR-0066 RC3,
	// stamped per setting as RateLimitSaved): once set, an empty endpoint
	// (export off) or an empty token (the admin cleared it) is restored
	// instead of the YAML/flag value.
	// The syslog target has none: the save records only a CONNECTED target
	// (snapshotAdminEndpoints), so an empty address cannot tell an admin's
	// disable from a collector that was down at save time.
	OTLPSaved         bool `json:"otlp_saved"`          // otlp_endpoint + otlp_headers
	MetricsTokenSaved bool `json:"metrics_token_saved"` // metrics_token ("" = /metrics open)

	// TrafficPseudonymKey is the node-local 32-byte HMAC key for the PR3 Option B
	// destination-privacy posture (traffic_redaction.go). Sensitive + AdminDurable-only
	// (0600 file, like MetricsToken): OFF export/import, version-rollback, and CP→DP —
	// destination pseudonymization is a per-appliance privacy choice, and a synced key
	// (fleet correlation) is the deferred B3 follow-up. Generated on first enable.
	TrafficPseudonymKey []byte `json:"traffic_pseudonym_key,omitempty"`

	// TrafficPseudonymKeyID is the NON-SECRET pseudonym-generation identifier
	// (2E-B §B): a random id minted with each key, never derived from it. It is
	// what the admin API exposes as key_id so a client can resolve an
	// unknown-outcome rotation (the id changes iff a rotation landed) without
	// any key material leaving the node. Persisted beside the key so the
	// observable generation is restart-stable; a legacy file carrying a key but
	// no id gets one minted on load (persists on the next save).
	TrafficPseudonymKeyID string `json:"traffic_pseudonym_key_id,omitempty"`

	// TrafficKeyRotationSeq / TrafficKeyRotationReceipts are the durable
	// rotation operation-identity record (2E-B correction, Blocker A): the
	// monotonic key-generation sequence (advanced by every new-key install)
	// and the bounded NON-SECRET receipts of client-identified rotations
	// ({op_id, key_id, seq, ts} — nothing derivable from key material).
	// Persisted atomically WITH the key they describe, so "durable before
	// success" covers the operation identity too; restored on load so a
	// caller can resolve a lost-response rotation across a restart.
	// AdminDurable-only, node-local like the key itself.
	TrafficKeyRotationSeq      int64                    `json:"traffic_key_rotation_seq,omitempty"`
	TrafficKeyRotationReceipts []TrafficRotationReceipt `json:"traffic_key_rotation_receipts,omitempty"`

	// History-store retention. LogRetentionSaved is a sentinel (like
	// YARASettingsSaved): when false the values below are not applied on load,
	// so a zero value can't override the YAML/CLI-seeded retention on settings
	// files that predate this feature.
	LogRetentionSaved bool    `json:"log_retention_saved"`
	LogRetentionDays  int     `json:"log_retention_days,omitempty"`
	LogRetentionMaxGB float64 `json:"log_retention_max_gb,omitempty"`

	// LogStoreEnabledSaved is a separate sentinel: when true the admin has set
	// the enable state from the GUI and it is authoritative (so a saved "off"
	// disables even a YAML-seeded store). When false (settings files predating
	// the GUI toggle) the YAML seed + retention path is honored unchanged.
	LogStoreEnabledSaved bool `json:"log_store_enabled_saved"`
	LogStoreEnabled      bool `json:"log_store_enabled"`

	// LogCriticalDiskPct is the disk-protection threshold (%). 0 = use default.
	LogCriticalDiskPct int `json:"log_critical_disk_pct,omitempty"`

	// LegacyLDAPRetired is the durable LDAP-authority cutover sentinel
	// (ADR-0027 / P1-2): once an enabled registry LDAP identity provider is
	// observed on a node that carries a legacy YAML ldap block, the block is
	// permanently retired as an operational authenticator — across registry
	// disable/delete and every restart. Node-local + AdminDurable-only (never
	// exported/imported, never rolled back, never CP→DP synced): authority
	// ownership is per-node state, and a config restore must not resurrect a
	// retired authenticator. Break-glass revert is an explicit offline edit
	// (documented in docs/operator/ldap-identity-provider.md).
	LegacyLDAPRetired bool `json:"legacy_ldap_retired"`

	// Session
	SessionTimeoutHours int `json:"session_timeout_hours,omitempty"`

	// Network
	UIAllowIPs            []string `json:"ui_allow_ips,omitempty"`
	BaseURL               string   `json:"base_url,omitempty"`
	UISANs                []string `json:"ui_sans,omitempty"`
	TrustForwardedHeaders bool     `json:"trust_forwarded_headers"`
	TrustedProxyCIDRs     []string `json:"trusted_proxy_cidrs,omitempty"` // RISK-019: reverse-proxy IPs/CIDRs whose XFF is trusted for admin-UI client-IP
	// TrustedProxyCIDRsSaved is a sentinel (mirroring UpstreamProxiesSaved):
	// once the admin has saved network settings the persisted list is
	// AUTHORITATIVE — including an empty list, which CLEARS any YAML seed.
	// Without it, clearing the trust set in the GUI would silently be undone by
	// the YAML seed on restart (a security control failing toward MORE trust).
	TrustedProxyCIDRsSaved bool `json:"trusted_proxy_cidrs_saved"`
	//
	// It is stamped only when the trusted-proxy CIDRs are saved (POST
	// /api/settings/network, whose full-replace body always carries them),
	// not by every save (ADR-0066 RC3, owner decision "align trust"): before,
	// an unrelated save made the list live at that moment authoritative and a
	// later config.yaml change to trusted_proxy_cidrs was ignored. A file that
	// already carries it (possibly from an unrelated save by an earlier build,
	// which cannot be told apart from a deliberate one) keeps it.
	//
	// NetworkSettingsSaved, UISANsSaved and UIAllowIPsSaved generalise that
	// sentinel to the rest of the network surface (ADR-0066 RC3, stamped per
	// setting the same way): base_url and trust_forwarded_headers, and
	// separately ui_sans (all three saved by POST /api/settings/network), and
	// the admin-UI IP allow-list (POST /api/ui-allow-ips). Once set, an empty
	// URL, forwarded-header trust OFF, an empty SAN list and an empty
	// allow-list are restored instead of the YAML/flag seed — a GUI "off" or
	// "remove restriction" no longer comes back at the next restart.
	// ui_sans has its own sentinel because an HA promotion adopts the
	// leader's base URL and trust (NetworkSettingsSaved) but not its SANs,
	// which are node-local and stay this node's own.
	NetworkSettingsSaved bool `json:"network_settings_saved"`
	UISANsSaved          bool `json:"ui_sans_saved"`
	UIAllowIPsSaved      bool `json:"ui_allow_ips_saved"`

	// Blocklist feeds (multi-feed). BlocklistFeedsSaved is a sentinel
	// (mirroring YARASettingsSaved): when true the persisted feed list is
	// authoritative and REPLACES the YAML/CLI-seeded feed — including the
	// empty list, so deleting every feed in the GUI survives a restart.
	// When false (pre-multi-feed settings files), the legacy single-feed
	// fields below are read for migration; they are no longer written.
	BlocklistFeedsSaved   bool                   `json:"blocklist_feeds_saved"`
	BlocklistFeeds        []BlocklistFeedSetting `json:"blocklist_feeds,omitempty"`
	BlocklistFeedURL      string                 `json:"blocklist_feed_url,omitempty"`
	BlocklistFeedInterval string                 `json:"blocklist_feed_interval,omitempty"` // e.g. "24h"

	// SaaS signed category feed (F3a-1). SaaSFeedManaged is the sentinel that
	// distinguishes "operator never touched it" (false ⇒ on-by-default) from
	// "explicitly configured"; SaaSFeedEnabled is authoritative only when managed.
	// Empty URL ⇒ the built-in official endpoint. Protocol has one legal value
	// today (signed_manifest_v1). SaaSStoreSchemaVersion is the durable migration
	// marker (§A.5) — its absence triggers the one-time schema init; a value newer
	// than this binary supports is refused. These fields are node-local and durable
	// in F3a-1 (the CP→DP wire + *bool presence lands in F3a-2).
	SaaSFeedURL            string `json:"saas_feed_url,omitempty"`
	SaaSFeedManaged        bool   `json:"saas_feed_managed"`
	SaaSFeedEnabled        bool   `json:"saas_feed_enabled"`
	SaaSFeedProtocol       string `json:"saas_feed_protocol,omitempty"`
	SaaSFeedRefreshSeconds int64  `json:"saas_feed_refresh_seconds,omitempty"`
	SaaSStoreSchemaVersion int    `json:"saas_store_schema_version,omitempty"`

	// Upstream proxy chaining. UpstreamProxiesSaved is a sentinel (mirroring
	// BlocklistFeedsSaved): when true the persisted list is authoritative and
	// REPLACES the YAML/CLI-seeded pool — including the empty list, so
	// deleting every parent proxy in the GUI survives a restart. When false
	// (settings files predating this feature) the YAML seed is kept.
	// Entries are stored raw because a proxy URL may embed inline
	// credentials; the file is mode 0600 and already carries secrets
	// (metrics_token). Circuit-breaker parameters are NOT persisted here —
	// they stay YAML-owned and are re-applied by the upstream-pool startup
	// slice before this file loads.
	UpstreamProxiesSaved bool             `json:"upstream_proxies_saved"`
	UpstreamProxies      []upstream.Entry `json:"upstream_proxies,omitempty"`
	// UpstreamProxiesV2 is the authoritative MANAGED parent-proxy document
	// (2F-C, contract C4/C10): server-generated ULID identities, per-entry
	// revisions and SEALED credentials (ciphertext under the node-local
	// .upstream_cred_key — never plaintext). When present it wins and the
	// legacy upstream_proxies key above is rewritten CREDENTIAL-FREE as the
	// downgrade-compatible representation. When absent and the legacy
	// sentinel is set, the boot migration (upstream_v2.go) builds it
	// durable-or-nothing from the legacy URLs.
	UpstreamProxiesV2 *upstream.Document `json:"upstream_proxies_v2,omitempty"`
	// AdminSettingsSchema (2F-D) records the schema this binary writes
	// (adminSettingsSchemaCurrent); absent ⇒ 1 (pre-2F-D files and every
	// file the frozen predecessor writes). prepare-downgrade removes it
	// together with upstream_proxies_v2.
	AdminSettingsSchema int `json:"admin_settings_schema,omitempty"`
	// UpstreamPreparedDowngrade (2F-D) is the marker prepare-downgrade
	// leaves beside the credential-bearing legacy list so the next boot of
	// THIS binary reports re-migrated_after_prepare; consumed (removed) by
	// that migration; ignored and dropped by the predecessor.
	UpstreamPreparedDowngrade *UpstreamDowngradeMarker `json:"upstream_prepared_downgrade,omitempty"`

	// YARA engine runtime configuration.
	// YARASettingsSaved is a sentinel: when false the YARA fields below are not
	// applied on load, preventing zero-value bools from overriding init() defaults
	// on installations that pre-date this feature.
	YARASettingsSaved bool   `json:"yara_settings_saved"`
	YARAEnabled       bool   `json:"yara_enabled"`
	YARATimeoutSecs   int64  `json:"yara_timeout_secs,omitempty"`
	YARAMaxInflight   int64  `json:"yara_max_inflight,omitempty"`
	YARAOnTimeout     string `json:"yara_on_timeout,omitempty"`
	YARAOnSaturation  string `json:"yara_on_saturation,omitempty"`
	YARAAlertDegraded bool   `json:"yara_alert_degraded"`

	// ScanDecompressRatioLimit is the operator override for the CHAOS-106
	// scan-path expansion ratio (internal/secscan). 0/absent means "use the
	// shipped default" — the default is deliberately recorded as 0, so no
	// sentinel is needed and an untouched node keeps following the default
	// across upgrades. Node-local like the YARA engine settings: OFF
	// export/import, version-rollback, and CP→DP.
	ScanDecompressRatioLimit int64 `json:"scan_decompress_ratio_limit,omitempty"`

	// Adaptive decryption-exclusion tunables (F10). AutoExcludeTunablesSaved is a
	// sentinel (like YARASettingsSaved): when false the values below are not applied
	// on load, so a zero-value field can't override the engine defaults on settings
	// files predating this feature. Durations persist as integer SECONDS to match the
	// autoexclude.Stats() contract. The learned cache itself stays VOLATILE and
	// node-local — only these five PARAMETERS are durable, and they are deliberately
	// OFF export/import, version-rollback, and CP→DP propagation.
	AutoExcludeTunablesSaved bool `json:"autoexclude_tunables_saved"`
	AutoExcludeConfirmN      int  `json:"autoexclude_confirm_n,omitempty"`
	AutoExcludeTTLSecs       int  `json:"autoexclude_ttl_secs,omitempty"`
	AutoExcludePinnedTTLSecs int  `json:"autoexclude_pinned_ttl_secs,omitempty"`
	AutoExcludeWindowSecs    int  `json:"autoexclude_window_secs,omitempty"`
	AutoExcludeMaxEntries    int  `json:"autoexclude_max_entries,omitempty"`

	// ADR-0011 §4 host/SNI redaction posture. When true, the projected decryption
	// blocks hash host/SNI instead of recording plaintext. Default false (record
	// plaintext); a plain bool needs no sentinel (false is both "off" and "unset").
	// Node-local like the auto-exclusion tunables — OFF export/import, rollback, CP→DP.
	DecryptionRedactHosts bool `json:"decryption_redact_hosts,omitempty"`

	// Support-bundle retention caps (Slice B). SupportRetentionSaved is a sentinel
	// (like AutoExcludeTunablesSaved): when false the values below are not applied on
	// load, so a zero-value field can't override the compiled defaults on files
	// predating this feature. These caps govern DURABLE forensic evidence, so they
	// are node-local OPERATIONAL tuning — OFF export/import, version-rollback, and
	// CP→DP propagation (the learned/tunable-state-is-node-local precedent; a synced
	// surface would carry a config-rollback mass-eviction hazard).
	SupportRetentionSaved      bool `json:"support_retention_saved"`
	SupportRetentionKeep       int  `json:"support_retention_keep,omitempty"`
	SupportRetentionMaxAgeDays int  `json:"support_retention_max_age_days,omitempty"`

	// Policy Learning Mode (ADR-0025 M5A). PolicyLearningSaved is a sentinel
	// (AutoExcludeTunablesSaved pattern): when false the fields below are not
	// applied on load, so a settings file predating this feature keeps the
	// shipped default (disabled). Governance state ONLY — the node-local
	// learning state itself (sessions/aggregates/recommendations + subject key)
	// lives in its own files and is deliberately OFF every config surface.
	// These fields too are node-local: OFF export/import, version-rollback, and
	// CP→DP (learning is per-node advisory observation, and a rollback that
	// silently re-enabled observation or swapped the recommendable guardrail
	// would be a governance hazard). NO omitempty on the category list: once
	// governed, an explicitly EMPTY allowlist (nothing recommendable — the
	// fail-closed choice) must survive the round trip.
	PolicyLearningSaved                   bool     `json:"policy_learning_saved"`
	PolicyLearningEnabled                 bool     `json:"policy_learning_enabled"`
	PolicyLearningRecommendableCategories []string `json:"policy_learning_recommendable_categories"`

	// Threat-feed sources (root threatfeed_sources.go). "Off" flags: the zero
	// value keeps both lists on, which is what every existing data directory
	// means. The auth key is a supplier credential: it is stored here, in the
	// 0600 settings file, and is never part of a configuration version.
	ThreatFeedURLhausOff     bool   `json:"threat_feed_urlhaus_off,omitempty"`
	ThreatFeedOpenPhishOff   bool   `json:"threat_feed_openphish_off,omitempty"`
	ThreatFeedURLhausAuthKey string `json:"threat_feed_urlhaus_auth_key,omitempty"`
	// The three fields above are defaults, not a choice: an earlier settings
	// file could not be read and nobody has chosen again since (CHAOS-152).
	ThreatFeedChoiceUnknown bool `json:"threat_feed_choice_unknown,omitempty"`
}

// BlocklistFeedSetting is the persisted form of one blocklist feed.
type BlocklistFeedSetting struct {
	URL      string `json:"url"`
	Interval string `json:"interval,omitempty"` // Go duration; "0s" = auto-sync disabled
}

// UpstreamDowngradeMarker is persisted beside the rewritten legacy list so
// the next boot of the CURRENT binary knows the credential-bearing file was
// produced by prepare-downgrade (re-migrated_after_prepare), not by a
// pristine legacy install. The predecessor ignores it (lenient decoder) and
// drops it on its first save.
type UpstreamDowngradeMarker struct {
	At           string `json:"at"`
	TargetSchema int    `json:"target_schema"`
	FromSchema   int    `json:"from_schema"`
	Credentials  int    `json:"credentials"` // count only
}

// TrafficRotationReceipt is the durable, bounded, NON-SECRET record of ONE
// landed pseudonym-key rotation (2E-B correction, Blocker A): the caller's
// opaque operation id, the generation that rotation produced, the rotation
// sequence it advanced to, and an informational timestamp. NOTHING derivable
// from key material may ever enter a receipt — the allowlist is pinned by
// TestDec2EB2_RotationSurfacesCarryNoKeyMaterial.
type TrafficRotationReceipt struct {
	OpID  string `json:"op_id"`
	KeyID string `json:"key_id"`
	Seq   int64  `json:"seq"`
	TS    string `json:"ts,omitempty"`
}

// Decode decodes admin_settings.json's bytes exactly as the application
// always has (encoding/json into a zero Settings: unknown fields ignored, no
// further validation). The error is encoding/json's own, unwrapped, so the
// caller's cause classification (a *json.SyntaxError or
// *json.UnmarshalTypeError) is unchanged. On error the result is the zero
// Settings, never a partial decode.
func Decode(data []byte) (Settings, error) {
	var s Settings
	if err := json.Unmarshal(data, &s); err != nil {
		return Settings{}, err
	}
	return s, nil
}

// Load reads the file at path and decodes it. It does nothing else: no
// quarantine of a corrupt file, no migration, no logging and no package
// state, which all stay with the application. A read error is os.ReadFile's
// own, unwrapped (errors.Is(err, fs.ErrNotExist) holds for a missing file).
func Load(path string) (Settings, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the caller's settings path (the data dir's admin_settings.json)
	if err != nil {
		return Settings{}, err
	}
	return Decode(data)
}
