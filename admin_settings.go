package main

// admin_settings.go — Unified persistence for admin GUI settings.
//
// Problem: 14 admin-configurable components stored state in-memory only.
// Changes made via the GUI were silently lost on container restart/update.
//
// Solution: A single /data/admin_settings.json file that snapshots all
// runtime-configurable values. Loaded once at startup (after all components
// init), saved atomically after every API mutation.

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/adminsettings"
	"github.com/KidCarmi/Culvert/internal/admission"
	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/upstream"
)

// AdminSettings holds every admin-configurable value that needs to survive
// a restart but isn't already persisted by its own dedicated file. Its
// definition and decode live in internal/adminsettings (decode only; every
// load side effect stays here, in LoadAdminSettings).
type AdminSettings = adminsettings.Settings

var (
	adminSettingsMu   sync.Mutex
	adminSettingsPath string
)

// adminSettingsOverriddenSurfaces holds the operator-facing names of the
// sentinel-gated surfaces that are CURRENTLY durably overridden by
// admin_settings.json — snapshotted whenever the file is loaded at startup or
// durably saved (SaveAdminSettings). Per-sentinel, not a single any-set flag:
// an admin_settings.json written by an OLDER build carries only the sentinels
// that existed then (e.g. no autoexclude_tunables_saved / support_retention_
// saved), and those un-sentineled surfaces still follow config.yaml/CLI — a
// blanket "everything is overridden" claim would be wrong for exactly the
// upgraded installs that most need this diagnostic. Diagnostics-only; never
// consulted by load/apply/save logic itself.
var adminSettingsOverriddenSurfaces atomic.Pointer[[]string]

// AdminSettingsOverriddenSurfaces returns the operator-facing names of the
// surfaces currently pinned by a saved sentinel (empty = everything still
// follows config.yaml/CLI). Race-free, no I/O; safe for the read-only
// diagnostics handler.
func AdminSettingsOverriddenSurfaces() []string {
	if p := adminSettingsOverriddenSurfaces.Load(); p != nil {
		return *p
	}
	return nil
}

// snapshotOverriddenSurfaces derives the per-sentinel surface list from s and
// publishes it. The field list lives in exactly one place — here — shared by
// the load and save paths.
func snapshotOverriddenSurfaces(s AdminSettings) {
	var out []string
	add := func(saved bool, name string) {
		if saved {
			out = append(out, name)
		}
	}
	add(s.LogRetentionSaved, "log retention")
	add(s.LogStoreEnabledSaved, "log-store enable")
	add(s.TrustedProxyCIDRsSaved, "trusted-proxy CIDRs")
	add(s.RateLimitSaved, "rate limit")
	add(s.IPFilterSaved, "IP filter")
	add(s.ConnLimitSaved, "connection limit")
	add(s.NetworkSettingsSaved, "network settings (base URL, forwarded-header trust)")
	add(s.UISANsSaved, "UI SANs")
	add(s.UIAllowIPsSaved, "admin-UI IP allow-list")
	add(s.OTLPSaved, "OTLP export")
	add(s.MetricsTokenSaved, "metrics token")
	add(s.BlocklistFeedsSaved, "blocklist feeds")
	add(s.UpstreamProxiesSaved, "upstream proxy pool")
	add(s.YARASettingsSaved, "YARA engine settings")
	add(s.AutoExcludeTunablesSaved, "decryption auto-exclusion tunables")
	add(s.SupportRetentionSaved, "support-bundle retention")
	adminSettingsOverriddenSurfaces.Store(&out)
}

// LoadAdminSettings reads the settings file and applies each field to its
// respective component. Called once in main() after all components init.
// Missing file = first run; each component keeps its config/default value.
func LoadAdminSettings(path string) {
	adminSettingsMu.Lock()
	adminSettingsPath = path
	adminSettingsMu.Unlock()

	// Rewrite management-identity durability is re-evaluated by THIS load
	// (2D-C recovery correction §5): the latch reflects the current boot's
	// outcome, set again below on any refused slice / failed migration.
	clearRewriteIdentityDegraded()

	// Re-surface an unreconciled quarantine from a prior boot (CHAOS-05 pattern): after
	// a corrupt load we default and the next save writes a clean file, so the /readyz
	// row + alert would otherwise vanish while every GUI-saved admin setting stays lost.
	noteResidualQuarantine("admin_settings", path)

	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		// No file: no gated setting is owned by the admin settings yet
		// (ADR-0066 RC3 claims; reset for a repeated load).
		adminSettingClaims.Store(0)
		// Nothing was saved, so the compiled defaults are the operator's
		// position, not a guess at it (CHAOS-152) — unless an earlier boot
		// set a corrupt file aside: then a choice existed and is still lost.
		adminSettingsChoiceUnavailable.Store(hasQuarantinedSibling(path))
		// First run — no settings file yet; components keep their config
		// defaults. YAML-seeded rewrite rules still need their minted stable
		// identities made durable BEFORE the admin listeners expose them
		// (2D-C final §7–§8): the finalize pass writes the minimal identity
		// ledger, claiming ownership of nothing else.
		finalizeRewriteSeedIdentities()
		return
	}
	if err != nil {
		// Read error on an EXISTING file (EACCES/EIO): the content may be intact, so do
		// NOT quarantine (a rename could move a healthy file aside on a transient
		// permission blip — the documented state-corruption posture). Surface it
		// loudly — every durable admin setting silently reverts to its default until
		// this is fixed — but keep booting.
		adminSettingClaims.Store(0) // nothing was read, so nothing is owned (ADR-0066 RC3)
		adminSettingsChoiceUnavailable.Store(true)
		logger.Printf("AdminSettings: cannot read %q (%v) — every GUI-saved admin setting is using its default until the file is readable and the node is restarted", sanitizeLog(path), err)
		noteStateFileUnreadable("admin_settings", path) // diagnostics row + alert; the log line was the only trace
		// The YAML-seeded rewrite identities still need durability judgment:
		// the finalize pass will attempt the ledger write (its targeted
		// writer re-reads the file, fails the same way, and refuses to
		// overwrite) and latch the management-identity degradation.
		finalizeRewriteSeedIdentities()
		return
	}
	s, err := adminsettings.Decode(data)
	if err != nil {
		adminSettingClaims.Store(0)
		adminSettingsChoiceUnavailable.Store(true)
		// Present-but-corrupt settings. Previously this logged and returned — and the
		// NEXT SaveAdminSettings (any admin mutation) then atomically OVERWROTE the
		// corrupt file with a defaults-only snapshot, destroying the only copy of the
		// operator's durable GUI config with one log line as the trace. Route it
		// through the CHAOS-05/07 quarantine-don't-overwrite mechanism (shared with
		// ui_users.json / cluster.json): rename the corrupt file aside so no save can
		// clobber it, fire the state_file_corrupt alert, and record a /readyz fail row.
		quarantineCorruptStateFile("admin_settings", path, err)
		// The corrupt file was moved aside, so the targeted ledger writer can
		// safely create a fresh minimal file for the YAML-seeded identities.
		finalizeRewriteSeedIdentities()
		return
	}

	// The file decoded, so applyAdmin* below installs the operator's saved
	// choices — except a list choice that this file itself records as lost on
	// an earlier boot (CHAOS-152).
	adminSettingsChoiceUnavailable.Store(s.ThreatFeedChoiceUnknown)
	// F3a-1: initialize the SaaS feed-config schema boundary before applying admin
	// services. Idempotent (marker-guarded), backed up before mutation, atomic, and
	// fail-safe — a failure logs and this boot proceeds with the pre-migration
	// (safe-default) resolution, retrying next boot. It does NOT change the persisted
	// URL the legacy syncer reads, so there is no live behavior change here.
	if rep, mErr := migrateSaaSFeedStore(&s, path, data, time.Now); mErr != nil {
		if errors.Is(mErr, ErrSaaSSchemaTooNew) {
			// A feed-store schema newer than this binary supports: fail CLOSED.
			// The five feed values this binary knows are kept unchanged in the
			// holder (the file is left untouched — the migration refused to
			// write — and an unrelated save writes them back for a later
			// re-upgrade; fields only the newer schema defines are not kept), and
			// resolveSaaSFeedConfigFrom refuses the newer schema, so every
			// consumer sees an invalid configuration and the feed stays off.
			// Blanking the URL here did neither: it enabled the built-in URL and
			// the next save erased the operator's value.
			logger.Printf("AdminSettings: SaaS feed store schema newer than supported (%v) — failing closed to the baseline feed config", mErr)
		} else {
			logger.Printf("AdminSettings: SaaS feed store migration not applied (%v); outcome=%s", mErr, rep.Outcome)
		}
	} else if rep.Outcome == "migrated" {
		logger.Printf("AdminSettings: migrated SaaS feed store to schema %d (url_class=%s protocol_reset=%t backup=%q)",
			rep.ToSchema, rep.URLClass, rep.ProtocolReset, sanitizeLog(rep.BackupPath))
	}

	// The settings this file owns (ADR-0066 RC3): every later save keeps
	// their sentinels, including the legacy-LDAP save just below.
	adminSettingClaims.Store(uint32(claimsFromAdminSettings(&s)))

	applyAdminSecurity(&s)
	applyAdminServices(&s)
	applyAdminNetwork(&s)
	applyAdminYARA(&s)
	applyAdminScanDecompressRatio(&s) // CHAOS-106 ratio override; out-of-range refused, default kept
	applyAdminAutoExcludeTunables(&s)
	applyAdminSupportRetention(&s)             // Slice B: configurable support-bundle retention caps
	applyAdminPolicyLearning(&s)               // ADR-0025 M5A: record governed desired state (materialized by loadPolicyLearning)
	setDecRedactHosts(s.DecryptionRedactHosts) // ADR-0011 §4 host/SNI redaction posture

	snapshotOverriddenSurfaces(s)

	// Rewrite stable-identity durability (2D-C final §7–§9): one pass that
	// (a) persists the one-time in-file legacy backfill for a settings-owned
	// rewrite surface, or (b) re-attaches + persists the YAML-seed identity
	// ledger — both through the TARGETED migration writer, which preserves
	// every unrelated field and ownership sentinel (the earlier omnibus
	// SaveAdminSettings here stamped unrelated surfaces saved-authoritative).
	finalizeRewriteSeedIdentities()
	// LAST, after every applier and the rewrite-identity pass: the cutover
	// may persist through an omnibus save, which snapshots the LIVE globals.
	// Run any earlier and that snapshot records init() defaults for every
	// setting not yet applied (YARA, decompression ratio, upstream pool, …),
	// so the next restart silently reverts them.
	applyLegacyLDAPRetirement(&s)

	logger.Printf("AdminSettings: loaded from %s", path)
}

// applyAdminSecurity applies policy, IP filter, rate limiter, and connection
// limit settings. Extracted to keep LoadAdminSettings under the cyclop cap.
func applyAdminSecurity(s *AdminSettings) {
	// Exact "allow"/"deny" only; anything else is enforced as deny and
	// reported (default_action_noncanonical.go, owner decision D).
	applyAdminDefaultAction(s.DefaultAction)
	// policy-draft opt-in. Plain bool (no sentinel): the default is false and
	// there is no YAML seed to protect, so a pre-feature settings file (field
	// absent ⇒ false) correctly lands on live-write mode.
	setRequireCommit(s.RequireCommit)
	applyAdminIPFilter(s)
	applyAdminRateLimit(s)
	applyAdminConnLimit(s)
	if s.BlockPageHTML != "" {
		_ = setBlockPageHTML(s.BlockPageHTML)
	}
	// Rewrite rules. Sentinel-aware (2D-C): once saved-authoritative, the
	// persisted list — INCLUDING an explicit empty one — replaces whatever the
	// YAML seed installed, so deleting the last rule survives a restart.
	// Sentinel-less legacy files keep the historical len>0 gate. SetRules
	// backfills durable StableIDs onto legacy persisted rules exactly once;
	// the count is recorded so LoadAdminSettings can persist the migrated
	// identities immediately (a restart before the next save must not
	// re-identify them — 2D-C §21).
	if ownsRewriteRules(s) {
		rewriteSettingsOwnedAtLoad = true
		// The settings restore is a TRUST BOUNDARY like every other door
		// (2D-C recovery correction §1–§2): a hand-edited/corrupt file must
		// not publish identity the import/rollback/snapshot validators
		// reject. The same seam draws the same line — EMPTY StableIDs are
		// the one legacy migration input (backfilled just below), a
		// MALFORMED non-empty or DUPLICATE identity refuses the whole
		// rewrite slice: nothing from it is published (the previously
		// seeded runtime source stays live per startup ownership), and
		// finalizeRewriteSeedIdentities latches the named management-
		// identity degradation. Silently minting a replacement for a
		// malformed NON-EMPTY identity would not be identity preservation.
		if err := validateRewriteStableIDs(s.RewriteRules); err != nil {
			rewriteSettingsSliceRefusedAtLoad = err
		} else {
			rewriteIDsBackfilledAtLoad = restoreSettingsRewriteRules(s.RewriteRules)
		}
	}
	// Identity ledger for YAML-seeded rules (2D-C final §7): captured here,
	// consumed by finalizeRewriteSeedIdentities at the end of the load.
	rewriteSeedLedgerAtLoad = s.RewriteSeedIdentities
}

// ownsRewriteRules reports whether this settings file owns the rewrite rule
// set: the saved-authoritative sentinel, or a legacy sentinel-less file with a
// non-empty list (the historical len>0 gate). Start-up restores an owned set
// over the YAML seed (applyAdminSecurity), and a SIGHUP reload leaves an owned
// set in place (publishReloadedRewriteRules), so reload and restart agree.
func ownsRewriteRules(s *AdminSettings) bool {
	return s.RewriteRulesSaved || len(s.RewriteRules) > 0
}

// applyAdminIPFilter restores the IP filter. The decision (saved-authoritative
// replace, or the legacy append) is the admission owner's, IPFilter.ApplySaved,
// so the MGT-001 harness reloads this file through the same decision instead of
// restating it. Invalid entries stay silently skipped.
func applyAdminIPFilter(s *AdminSettings) {
	_ = ipf.ApplySaved(admission.SavedIPFilter{Saved: s.IPFilterSaved, Mode: s.IPFilterMode, Entries: s.IPFilterList})
}

// applyAdminRateLimit restores the per-IP rate limit and its exemptions. The
// decision is the admission owner's, RateLimiter.ApplySaved; this wrapper only
// logs a stored limit the owner refuses. Invalid exemptions stay silently
// skipped.
func applyAdminRateLimit(s *AdminSettings) {
	saved := admission.SavedRateLimit{Saved: s.RateLimitSaved, RPM: s.RateLimitRPM, Exemptions: s.RateLimitExemptions}
	if saved.Refused() {
		logger.Printf("AdminSettings: ignoring invalid persisted rate_limit_rpm %d — keeping the start-up rate limit", s.RateLimitRPM)
	}
	_ = rl.ApplySaved(saved)
}

// applyAdminConnLimit restores the per-IP connection limit. Saved-
// authoritative (RC3): the persisted cap is restored and the persisted
// enablement wins, so a limit the admin disabled stays off even when
// config.yaml seeded max_conns_per_ip. An enabled limit with no positive cap
// can only come from a hand-edited file; it is refused and the start-up
// state is kept. A sentinel-less legacy file keeps the historical gate
// (enable only, never disable).
func applyAdminConnLimit(s *AdminSettings) {
	if !s.ConnLimitSaved {
		if s.ConnLimitEnabled && s.ConnLimitMaxPerIP > 0 {
			connLimiter.Enable(s.ConnLimitMaxPerIP)
		}
		return
	}
	switch {
	case !s.ConnLimitEnabled:
		connLimiter.SetMaxPerIP(s.ConnLimitMaxPerIP) // no-op for a non-positive cap
		connLimiter.Disable()
	case s.ConnLimitMaxPerIP > 0:
		connLimiter.Enable(s.ConnLimitMaxPerIP)
	default:
		logger.Printf("AdminSettings: ignoring invalid persisted connection limit (enabled with max %d) — keeping the start-up connection limit", s.ConnLimitMaxPerIP)
	}
}

// restoreSettingsRewriteRules installs a settings-owned rewrite slice read
// from admin_settings.json (CLU-010). An explicit list, [] included, is a
// saved rule set and proves it: a build that applies R2 writes the list only
// for a proven set, and an empty one explicitly. An ABSENT or null list under
// the sentinel was written by an earlier build on every full save, for a
// deliberate clear and for an unrelated save over a never-restored empty set
// alike, and the two cannot be told apart; it is installed without proving
// it (SetRules: authority follows CLU-010 R1). The empty saved list still
// replaces whatever the YAML seed installed (the 2D-C contract), and that
// replacement is a change when the seed held rules. Failing toward unproven
// keeps data planes' rewrite rules until the next deliberate change, instead
// of wiping them on the strength of an ambiguous file.
func restoreSettingsRewriteRules(rules []RewriteRule) (backfilled int) {
	if rules == nil {
		return rewriter.SetRules(nil)
	}
	return rewriter.RestoreRules(rules)
}

// rewriteIDsBackfilledAtLoad counts the stable rewrite identities minted while
// restoring admin_settings.json this boot (legacy file without stableIds).
// rewriteSettingsOwnedAtLoad records whether the settings file claimed the
// rewrite surface this boot (sentinel or legacy len>0 gate), and
// rewriteSeedLedgerAtLoad carries the persisted YAML-seed identity ledger.
// All three are consumed once by finalizeRewriteSeedIdentities at the end of
// LoadAdminSettings; boot-time only (single-threaded startup).
var (
	rewriteIDsBackfilledAtLoad        int
	rewriteSettingsOwnedAtLoad        bool
	rewriteSettingsSliceRefusedAtLoad error
	rewriteSeedLedgerAtLoad           []RewriteRule
)

// adminSettingsChoiceUnavailable latches when LoadAdminSettings found an
// EXISTING settings file it could not read or could not decode, so every
// durable GUI-saved choice in it reverted to a compiled default. It is not a
// diagnostics surface — noteStateFileUnreadable and quarantineCorruptStateFile
// already own that — it is the input a startup step needs to tell "there was
// no saved choice" (the defaults ARE the operator's position) from "the saved
// choice could not be read" (this node does not know it). CHAOS-152: the
// threat-list source gate released on both and contacted a supplier the
// operator had turned off. Written by LoadAdminSettings, saved with every
// settings write (threat_feed_choice_unknown) so a restart does not forget it,
// and cleared when an admin chooses the lists again.
var adminSettingsChoiceUnavailable atomic.Bool

// applySessionTimeoutHours applies a persisted session lifetime. Clamp BEFORE
// converting: a persisted/restored file is not range-checked by the API, and
// hours*time.Hour wraps int64 past ~2.5M hours, which would land on the
// 15-minute floor instead of the 168h ceiling.
func applySessionTimeoutHours(hours int) {
	if hours > 0 {
		SetSessionTTL(time.Duration(min(hours, 168)) * time.Hour)
	}
}

// applyAdminSyslog applies the persisted syslog/SIEM target. Split out of
// applyAdminServices unchanged so the boot-dial retry gates can drive this
// exact path without applying every other admin service to process globals.
func applyAdminSyslog(s *AdminSettings) {
	if s.SyslogAddr == "" {
		return
	}
	// Record intent even if the connect fails so checkSyslogFeed surfaces a
	// silently-down SIEM feed (see syslogConfiguredAddr).
	noteSyslogConfiguredIntent(s.SyslogAddr)
	// See loadObservability: the health plane needs the intent under its
	// own mutex so a persisted target that will not connect is still
	// exported as down (CHAOS-81 P1-F).
	noteSyslogIntent(s.SyslogAddr)
	// syslogConfigured is published by InitSyslog with the writer itself
	// (one critical section); the intent above survives a failed dial.
	//
	// The error is not discarded any more: noteSyslogIntent opened a
	// PENDING-DIAL grace so a watchdog tick landing inside this dial
	// cannot page an outage for a collector that is about to connect, and
	// the failure branch is what closes that grace early. The log line
	// stays with loadObservability, which owns the YAML/flag path; here
	// the health plane is the reporter (see dialVerdictBy).
	if err := InitSyslog(s.SyslogAddr, s.SyslogFormat); err != nil {
		noteSyslogDialResolved()
		// Same as loadObservability: the persisted target is still what
		// the operator asked for, so the failed boot dial is retried in
		// the background instead of staying down until a re-save.
		armSyslogIntentRetry(s.SyslogAddr, s.SyslogFormat)
	}
}

// applyAdminServices applies logging, monitoring, and session settings.
func applyAdminServices(s *AdminSettings) {
	applyAdminSyslog(s)
	applyAdminOTLP(s)
	if s.MetricsTokenSaved || s.MetricsToken != "" {
		// Saved-authoritative (RC3): a token the admin cleared stays cleared
		// (/metrics open, the admin's explicit choice). Legacy files without
		// the sentinel restore only a non-empty token, as before.
		metricsToken = s.MetricsToken
	}
	applyAdminTrafficPseudonym(s)
	applyAdminThreatFeedSources(s)
	if s.LogLevel != "" {
		SetLogLevel(ParseLogLevel(s.LogLevel))
	}
	applySessionTimeoutHours(s.SessionTimeoutHours)
	applyAdminLogStore(s)
	applyBlocklistFeeds(s)
	// F3a-2: the signed-feed URL is NO LONGER routed into the legacy additive
	// syncer (globalSaaSFeed). The legacy syncer keeps whatever URL it was
	// configured with at startup; the new signed-feed URL lives only in the
	// durable holder below. This is the "critical separation" contract — a
	// persisted signed URL (feeds.culvertlabs.com/…/manifest.sigstore.json) must
	// never be handed to the raw-category syncer, which would misinterpret it and
	// fetch it as a plain feed. No downloader consumes the holder in F3a-2; it is
	// inert configuration until the F3b signed-feed client lands.
	setSaaSFeedDurable(saasFeedDurable{
		Managed:        s.SaaSFeedManaged,
		Enabled:        s.SaaSFeedEnabled,
		URL:            s.SaaSFeedURL,
		Protocol:       s.SaaSFeedProtocol,
		RefreshSeconds: s.SaaSFeedRefreshSeconds,
		SchemaVersion:  s.SaaSStoreSchemaVersion,
	})
}

// applyAdminOTLP restores OTLP export. Saved-authoritative (RC3): a persisted
// empty endpoint stops the exporters even when config.yaml or a flag set one,
// so export the admin disabled stays disabled. A sentinel-less legacy file
// restores only a non-empty endpoint, as before.
func applyAdminOTLP(s *AdminSettings) {
	switch {
	case s.OTLPEndpoint != "":
		configureOTLPPair(s.OTLPEndpoint, s.OTLPHeaders) // one transition for the pair (CHAOS-130)
	case s.OTLPSaved:
		stopOTLPPair()
	}
}

// BlocklistFeedSetting is the persisted form of one blocklist feed.
type BlocklistFeedSetting = adminsettings.BlocklistFeedSetting

// applyBlocklistFeeds restores blocklist feeds into blFeedSyncer. Settings
// files written before the multi-feed rework carry a single
// blocklist_feed_url/interval pair — migrate it when no feed list exists.
// The persisted list is authoritative: it replaces any YAML/CLI-seeded
// feed, so feeds deleted or edited in the GUI stay that way across
// restarts. Files with no feed opinion at all (sentinel unset, no legacy
// URL) leave the startup seed untouched.
func applyBlocklistFeeds(s *AdminSettings) {
	feeds := s.BlocklistFeeds
	if len(feeds) == 0 && s.BlocklistFeedURL != "" {
		feeds = []BlocklistFeedSetting{{URL: s.BlocklistFeedURL, Interval: s.BlocklistFeedInterval}}
	}
	if !s.BlocklistFeedsSaved && len(feeds) == 0 {
		return // pre-feature settings file with no feed config — keep startup seed
	}
	blFeedSyncer.ClearFeeds()
	// Every monitored feed was just removed; end any stale-alert episode
	// latched on them so a feed in the restored list can page (CHAOS-123).
	noteBlocklistFeedsRemoved()
	for i := range feeds {
		if feeds[i].URL == "" {
			continue
		}
		interval := blFeedDefaultInterval
		if feeds[i].Interval != "" {
			if d, err := time.ParseDuration(feeds[i].Interval); err == nil {
				if d < 0 {
					d = 0
				}
				interval = d
			}
		}
		blFeedSyncer.SetFeed(feeds[i].URL, interval)
	}
}

// applyLegacyLDAPRetirement applies the durable LDAP-authority cutover
// sentinel (ADR-0027 / P1-2). LoadAdminSettings runs AFTER the legacy auth
// providers wire (main.go init order), so a retired-but-still-wired legacy
// provider from THIS boot is deactivated here via the shared enforcement
// path. The reverse reconciliation also lives here: a cutover observed
// earlier in boot (registry profile present before the settings path was
// known) persists now. Both persists (the synchronous one inside
// markLegacyLDAPRetired and the omnibus adminSettingsSave below) snapshot the
// live globals, so LoadAdminSettings calls this only after every applier.
func applyLegacyLDAPRetirement(s *AdminSettings) {
	if s.LegacyLDAPRetired {
		legacyLDAPRetiredFlag.Store(true)
	}
	enforceLegacyLDAPShadowing()
	if legacyLDAPRetired() && !s.LegacyLDAPRetired {
		// In-memory cutover predates the settings load — make it durable.
		adminSettingsSave()
	}
}

// applyAdminTrafficPseudonym restores the node-local destination-privacy
// pseudonym key, its persisted generation id and the durable rotation
// operation-identity record, minting a key when the loaded posture is on
// and none was stored (extracted from applyAdminServices, behaviour
// unchanged).
func applyAdminTrafficPseudonym(s *AdminSettings) {
	// PR3 Option B node-local pseudonym key. Accept ONLY a full-length (32-byte) key —
	// a truncated/corrupt/hand-edited value is ignored so the posture fails closed to a
	// sentinel rather than HMACing with a weak key.
	if len(s.TrafficPseudonymKey) == trafficKeyLen {
		// Restore the PERSISTED generation id so a restart never changes the
		// observable pseudonym generation (2E-B §B exact-once truth). A legacy
		// file carrying a key but no id gets one minted here; it persists on
		// the next settings save (same precedent as the key mint below).
		id := s.TrafficPseudonymKeyID
		if id == "" {
			id = mintTrafficKeyID()
		}
		setTrafficPseudonymKeyPair(s.TrafficPseudonymKey, id)
	}
	// Restore the durable rotation operation-identity record (2E-B correction,
	// Blocker A) — unconditionally, so the FILE's truth replaces any live
	// residue: a legacy file without the fields restores seq 0 / no receipts.
	// The guarded vars live under adminSettingsMu; load runs outside it.
	adminSettingsMu.Lock()
	trafficRotationSeq = s.TrafficKeyRotationSeq
	trafficRotationReceipts = append([]trafficRotationReceipt(nil), s.TrafficKeyRotationReceipts...)
	adminSettingsMu.Unlock()
	// If the destination-privacy posture is ON but no valid key was restored (a node
	// upgrading from the legacy/B0 host/SNI toggle, which had no key), mint one now so
	// redaction produces real tokens instead of the fail-closed sentinel. Generated
	// in-memory here; it persists on the next SaveAdminSettings. Logged so the operator
	// knows a key was minted (pseudonym correlation for this node begins here).
	//
	// Gate on the LOADED posture (s.DecryptionRedactHosts), NOT the live decRedactHosts()
	// flag: applyAdminServices runs BEFORE setDecRedactHosts restores the flag at the end
	// of LoadAdminSettings, so the live flag still holds the pre-load default here. Reading
	// it would make a legacy `decryption_redact_hosts:true` file with no key skip minting,
	// leaving the node emitting the fail-closed sentinel until the next settings save.
	if s.DecryptionRedactHosts && len(getTrafficPseudonymKey()) != trafficKeyLen {
		if err := ensureTrafficPseudonymKey(); err != nil {
			logger.Printf("TrafficRedaction: pseudonym key generation failed; destination redaction fails closed to a sentinel: %v", err)
		} else {
			logger.Printf("TrafficRedaction: destination-privacy posture is on but no key was stored; minted a node-local pseudonym key (persists on next settings save)")
		}
	}
}

// applyAdminLogStore applies the GUI-controlled history-store enable state
// and retention, or the legacy retention-only shape (extracted from
// applyAdminServices, behaviour unchanged).
func applyAdminLogStore(s *AdminSettings) {
	switch {
	case s.LogStoreEnabledSaved:
		// GUI-controlled enable state is authoritative.
		setLogStoreDesired(s.LogRetentionDays, s.LogRetentionMaxGB)
		if s.LogStoreEnabled {
			if err := enableLogStore(resolveLifecycleCtx(), logStoreDir, s.LogRetentionDays, s.LogRetentionMaxGB); err != nil {
				logger.Printf("WARN AdminSettings: cannot enable history store: %v", err)
			}
		} else {
			disableLogStore()
		}
	case s.LogRetentionSaved && globalLogStore.Load() != nil:
		// Legacy settings (pre-GUI-toggle): store enabled via YAML, apply saved
		// retention only — never force-disable.
		globalLogStore.Load().SetRetention(s.LogRetentionDays, s.LogRetentionMaxGB)
		setLogStoreDesired(s.LogRetentionDays, s.LogRetentionMaxGB)
	}
	if s.LogCriticalDiskPct > 0 {
		setCriticalDiskPct(s.LogCriticalDiskPct)
	}
}

// applyAdminNetwork applies UI access, TLS, and network settings.
func applyAdminNetwork(s *AdminSettings) {
	// Saved-authoritative (RC3): once the network settings were saved, the
	// persisted allow-list, base URL, SANs and forwarded-header trust REPLACE
	// the YAML/flag seed — an empty allow-list, URL or SAN list and trust OFF
	// included. Sentinel-less legacy files keep the truthy-only restore. An
	// invalid persisted allow-list is refused by SetUIAllowedCIDRs, which then
	// changes nothing (the start-up list stays), as before.
	if s.UIAllowIPsSaved || len(s.UIAllowIPs) > 0 {
		noteAccessCIDRResult(accessCIDRUIAllow, SetUIAllowedCIDRs(s.UIAllowIPs))
	}
	if s.NetworkSettingsSaved || s.BaseURL != "" {
		SetProxyBaseURL(s.BaseURL)
	}
	if s.UISANsSaved || len(s.UISANs) > 0 {
		uiExtraSANs = s.UISANs
	}
	if s.NetworkSettingsSaved || s.TrustForwardedHeaders {
		trustForwardedHeaders = s.TrustForwardedHeaders
	}
	if s.TrustedProxyCIDRsSaved {
		// Authoritative replace (empty list wipes the YAML seed), mirroring the
		// UpstreamProxiesSaved sentinel. Sentinel-less legacy files keep the
		// YAML/CLI seed applied by the startup slice.
		err := SetTrustedProxyCIDRs(s.TrustedProxyCIDRs)
		noteAccessCIDRResult(accessCIDRTrustedProxy, err)
		if err != nil {
			logger.Printf("AdminSettings: invalid trusted_proxy_cidrs (%v) — X-Forwarded-For will NOT be trusted", err)
		}
	}
	// 2F-C: the managed parent-proxy set is loaded from the v2 document
	// (sealed credentials, node-local key) or migrated durable-or-nothing
	// from the legacy credential-bearing key. YAML-owned entries seeded by
	// the startup slice stay in place (read-only, C10).
	applyUpstreamV2(s)
}

// yaraRefusedPersisted names (comma-separated) the persisted YARA engine
// settings the last load REFUSED as outside the admin API's accepted range;
// nil when none. checkYARAEnginePosture surfaces it, and a successful settings
// PUT clears it (the admin's saved posture is then the live one).
var yaraRefusedPersisted atomic.Pointer[string]

// applyAdminYARA restores YARA engine settings saved via the Admin GUI.
// Only applied when YARASettingsSaved is true, preventing zero-value bools
// from disabling YARA on installations that pre-date this feature.
//
// Each persisted value is held to the SAME bounds the admin PUT enforces
// (validateYARASettings): a restored backup or a hand edit must not install a
// value the API would refuse (an in-flight cap past the fail-closed bound, or
// a posture string GET would echo while enforcement silently treats it as
// fail_closed). An out-of-range or unknown value is refused individually and
// the field keeps its current (default) value. A zero / empty field is
// absent (omitempty) and keeps the current value silently, as before.
func applyAdminYARA(s *AdminSettings) {
	yaraRefusedPersisted.Store(nil)
	if !s.YARASettingsSaved {
		return
	}
	yaraSetEnabled(s.YARAEnabled)
	refused := make([]string, 0, 4)
	refused = applyPersistedYARAInt(refused, "timeout_secs", s.YARATimeoutSecs, validateYARATimeoutSecs, yaraGetTimeoutSecs, yaraSetTimeoutSecs)
	refused = applyPersistedYARAInt(refused, "max_inflight", s.YARAMaxInflight, validateYARAMaxInflight, yaraGetMaxInflight, yaraSetMaxInflight)
	refused = applyPersistedYARAPosture(refused, "on_timeout", s.YARAOnTimeout, yaraGetOnTimeout, yaraSetOnTimeout)
	refused = applyPersistedYARAPosture(refused, "on_saturation", s.YARAOnSaturation, yaraGetOnSaturation, yaraSetOnSaturation)
	yaraSetAlertDegraded(s.YARAAlertDegraded)
	if len(refused) > 0 {
		names := strings.Join(refused, ", ")
		yaraRefusedPersisted.Store(&names)
	}
}

// applyPersistedYARAInt installs one persisted integer YARA setting when it is
// in range; an out-of-range value is logged, recorded in refused, and the
// current value is kept.
func applyPersistedYARAInt(refused []string, field string, v int64, validate func(int64) error, get func() int64, set func(int64)) []string {
	if v == 0 {
		return refused
	}
	if err := validate(v); err != nil {
		logger.Printf("AdminSettings: ignoring out-of-range persisted YARA %s %d (%v) — keeping %d", field, v, err, get())
		return append(refused, field)
	}
	set(v)
	return refused
}

// applyPersistedYARAPosture installs one persisted YARA posture string when it
// is a known posture; an unknown value is logged (sanitized: it is file
// content), recorded in refused, and the current posture is kept.
func applyPersistedYARAPosture(refused []string, field, v string, get func() string, set func(string)) []string {
	if v == "" {
		return refused
	}
	if err := validateYARAPosture(field, v); err != nil {
		logger.Printf("AdminSettings: ignoring unknown persisted YARA %s %q (%v) — keeping %q", field, sanitizeLog(v), err, get())
		return append(refused, field)
	}
	set(v)
	return refused
}

// applyAdminAutoExcludeTunables restores the adaptive decryption-exclusion tunables
// saved via the admin GUI (F10). Only applied when the sentinel is set, so a
// settings file predating this feature (fields absent ⇒ zero, sentinel false) leaves
// the engine defaults intact — feature-off is byte-identical. The persisted set is
// resolved (zero ⇒ default) and VALIDATED; an out-of-range value (e.g. a hand-edited
// file) is refused and the engine keeps its defaults (fail-closed), rather than
// letting an out-of-bounds value through the engine's weaker last-resort clamp.
func applyAdminAutoExcludeTunables(s *AdminSettings) {
	autoExcludeTunablesRefusedAtLoad.Store(false)
	if !s.AutoExcludeTunablesSaved {
		return
	}
	resolved := resolveAutoExcludeTunables(autoExcludeTunables{
		ConfirmN:      s.AutoExcludeConfirmN,
		TTLSecs:       s.AutoExcludeTTLSecs,
		PinnedTTLSecs: s.AutoExcludePinnedTTLSecs,
		WindowSecs:    s.AutoExcludeWindowSecs,
		MaxEntries:    s.AutoExcludeMaxEntries,
	})
	if err := validateAutoExcludeTunables(resolved); err != nil {
		logger.Printf("AdminSettings: ignoring invalid persisted auto-exclusion tunables (%v) — keeping engine defaults", err)
		autoExcludeTunablesRefusedAtLoad.Store(true) // diagnostics row admin_settings_refused
		return
	}
	autoExclude().Reconfigure(resolved.engineConfig())
}

// applyAdminPolicyLearning RECORDS the governed Policy Learning desired state
// (ADR-0025 M5A). Sentinel-gated; intent only — LoadAdminSettings runs before
// the policy-learning startup slice resolves its paths, so the engine is
// materialized later by loadPolicyLearning (startup) or the config PUT
// (runtime). A nil persisted category list can only mean a hand-edited file
// (the snapshot always writes the materialized list once saved) and resolves
// to the embedded business seed — fail-safe, never fail-open.
func applyAdminPolicyLearning(s *AdminSettings) {
	if !s.PolicyLearningSaved {
		return
	}
	policyLearnSetState(policyLearnSettings{
		Enabled:    s.PolicyLearningEnabled,
		Categories: s.PolicyLearningRecommendableCategories,
	}, true)
}

// snapshotPolicyLearning copies the governed desired state into s (omnibus
// save — any admin mutation). Never-governed (sentinel false) writes nothing,
// keeping feature-off byte-compatible with pre-M5A settings files.
func snapshotPolicyLearning(s *AdminSettings, override *policyLearnSettings) {
	st, saved := policyLearnSnapshotState()
	if override != nil {
		st = *override
		saved = true
	}
	if !saved {
		return
	}
	s.PolicyLearningSaved = true
	s.PolicyLearningEnabled = st.Enabled
	s.PolicyLearningRecommendableCategories = policyLearnEffectiveCategories(st) // materialized: nil never persists once governed
}

// snapshotAdminEndpoints copies the external-URL / SANs, syslog, and OTLP endpoint
// settings into s. Extracted to keep SaveAdminSettings under the funlen cap (mirrors
// snapshotBlocklistFeeds / snapshotAutoExcludeTunables); no behavior change.
func snapshotAdminEndpoints(s *AdminSettings) {
	if proxyExternalBaseURL != "" {
		s.BaseURL = proxyExternalBaseURL
	}
	if len(uiExtraSANs) > 0 {
		s.UISANs = uiExtraSANs
	}
	// Target, intent and writer in ONE read: this snapshot is PERSISTED, so a
	// mixed pair is durable — an address the operator just disabled, or a
	// target paired with the previous collector's wire format (Codex P2,
	// PR #1494).
	if connected, _, sw := syslogConfiguredSnapshot(); connected != "" {
		s.SyslogAddr = connected
		if sw != nil {
			s.SyslogFormat = sw.Format()
		}
	}
	s.OTLPEndpoint = globalOTLP.Endpoint()
	if h := globalOTLP.Headers(); len(h) > 0 {
		s.OTLPHeaders = h
	}
}

// snapshotAutoExcludeTunables copies the effective tunables into s, so the durable
// file always reflects what is (or is about to be) applied; on load they resolve to
// themselves and Reconfigure is a no-op when unchanged. The learned cache contents
// are NOT persisted (volatile). Extracted to keep SaveAdminSettings under the funlen
// cap (mirrors snapshotBlocklistFeeds).
//
// override lets the F10 tunables PUT persist the TARGET values BEFORE they are applied
// to the live cache (persist-before-apply): a persist failure then never touches the
// cache, so learned entries an operator lowered max_entries below are not evicted-then-
// stranded. nil ⇒ snapshot the current live values (every other caller).
func snapshotAutoExcludeTunables(s *AdminSettings, override *autoExcludeTunables) {
	t := currentAutoExcludeTunables()
	if override != nil {
		t = *override
	}
	s.AutoExcludeTunablesSaved = true
	s.AutoExcludeConfirmN = t.ConfirmN
	s.AutoExcludeTTLSecs = t.TTLSecs
	s.AutoExcludePinnedTTLSecs = t.PinnedTTLSecs
	s.AutoExcludeWindowSecs = t.WindowSecs
	s.AutoExcludeMaxEntries = t.MaxEntries
}

// snapshotBlocklistFeeds copies the live feed set into s. blFeedSyncer is
// nil until main() runs loadBlocklist, and SaveAdminSettings can run from a
// detached goroutine (adminSettingsSave) that outlives the caller — so guard
// against nil rather than deref it, mirroring the globalSyslogHandle guard. The
// legacy single-feed fields are intentionally not written anymore (read-only
// migration path). BlocklistFeedsSaved stays false on a nil syncer so the
// snapshot's (necessarily empty) list is not treated as authoritative on load.
func snapshotBlocklistFeeds(s *AdminSettings) {
	if blFeedSyncer == nil {
		return
	}
	s.BlocklistFeedsSaved = true
	for _, f := range blFeedSyncer.Feeds() {
		s.BlocklistFeeds = append(s.BlocklistFeeds, BlocklistFeedSetting{
			URL:      f.URL,
			Interval: f.Interval.String(),
		})
	}
}

// adminSaveOverrides carries per-feature TARGET values a persist-before-apply PUT
// wants written to disk instead of the current live values. Every field is nil for
// an ordinary omnibus save; a PUT sets exactly the one it owns so a persist failure
// never leaves that feature's live state changed vs disk. The omnibus save rebuilds
// AdminSettings from scratch on EVERY admin mutation, so a new durable field MUST be
// snapshotted in saveAdminSettingsWithOverrides or it is silently dropped on the next
// unrelated mutation.
type adminSaveOverrides struct {
	autoExclude      *autoExcludeTunables
	supportRetention *supportRetentionConfig
	policyLearning   *policyLearnSettings
	// yaraSettings carries the TARGET YARA engine posture for the 2E-A
	// persist-before-apply settings PUT: the durable file records these
	// target values while the live engine still runs the old ones;
	// applyOnSuccess applies them only after the write landed, so a persist
	// failure leaves the running posture untouched (never a 200 over a
	// change that silently reverts on restart).
	yaraSettings *yaraSettingsTarget
	// scanDecompressRatio carries the TARGET scan-path decompression ratio
	// for its persist-before-apply PUT (ui_security_decompress.go), on the
	// same durable-before-live contract as yaraSettings.
	scanDecompressRatio *int64
	// decRedaction carries the TARGET destination-privacy state (posture + key
	// + non-secret generation id) for the persist-before-apply redaction PUT
	// (2E-B §A/§B/§C): the durable file records the target while the live
	// posture/key still run the old values; applyOnSuccess publishes them only
	// after the write landed, so a persist failure leaves the running privacy
	// posture untouched and a rotation is durable BEFORE its success response.
	decRedaction *decRedactionTarget
	// saasFeed carries the TARGET signed-feed configuration for the 2D-B.0c
	// persist-before-apply settings PUT: the durable file records these target
	// values while the live holder still carries the old ones; applyOnSuccess
	// then publishes them to the holder only after the write landed.
	saasFeed *saasFeedDurable
	// upstreamMutate, when set, builds the TARGET managed parent-proxy
	// document INSIDE adminSettingsMu from the CURRENT document (2F-C, C4):
	// the revision fence, authority binding and effective-pool validation
	// run in the same critical section as the durable write, the file
	// records the target (sealed credentials + credential-free legacy key)
	// while the live pool still runs the old one, and applyOnSuccess
	// publishes it only after the write landed — durable-before-respond.
	upstreamMutate func(cur upstream.Document) (upstream.Document, error)
	// rewriteMutate, when set, builds the TARGET rewrite rule set INSIDE
	// adminSettingsMu from the CURRENT committed set (2D-C §24/§27): the
	// optimistic-revision comparison, the target construction, the durable
	// write, and the runtime publication all share this one serialized save
	// domain. A returned error aborts the save untouched (fence conflict /
	// validation). On a successful write the target is published to the live
	// Rewriter; on a persist failure it is never published — durable-or-nothing,
	// so an unacknowledged rewrite rule can never stay active in memory.
	rewriteMutate func(current []RewriteRule) ([]RewriteRule, error)
	// precondition, when set, runs INSIDE adminSettingsMu before anything is
	// snapshotted or written; a non-nil error aborts the save untouched and is
	// returned to the caller. This is what makes an optimistic-revision fence
	// real (2D-B §25): the comparison and the durable target write share ONE
	// serialized AdminSettings save domain — never a handler check followed by
	// an unlocked SaveAdminSettings later.
	precondition func() error
	// applyOnSuccess, when set, is the runtime apply for a persist-before-apply PUT.
	// It runs INSIDE the save's adminSettingsMu critical section, immediately after a
	// successful write — so no concurrent omnibus save can snapshot the pre-apply
	// runtime value and then land its own AtomicWrite after this one, reverting the
	// just-persisted setting on disk. It runs only on a successful write (persist
	// failure ⇒ never applied ⇒ runtime and disk stay in agreement).
	applyOnSuccess func()
}

// SaveAdminSettings snapshots all current runtime values and writes them
// atomically to the settings file. Called after every API mutation. Returns the
// write error so a caller that needs durable-vs-runtime consistency can detect a
// persist failure; the fire-and-forget adminSettingsSave wrapper ignores it.
func SaveAdminSettings() error { return saveAdminSettingsWithOverrides(adminSaveOverrides{}) }

// currentAdminSettingsPath returns the bound admin_settings.json path ("" when
// persistence is not configured).
func currentAdminSettingsPath() string {
	adminSettingsMu.Lock()
	defer adminSettingsMu.Unlock()
	return adminSettingsPath
}

// saveAdminSettingsWithOverrides is SaveAdminSettings with optional per-feature
// TARGET overrides. When a field is non-nil the durable file records those TARGET
// values instead of the live ones — the owning PUT persists the target FIRST, then
// (only on success) applies it to the live runtime. Because those applies are
// infallible, a persist failure leaves the live state — and any data it governs —
// untouched.
func saveAdminSettingsWithOverrides(ov adminSaveOverrides) error {
	// Hold adminSettingsMu across the ENTIRE snapshot → write → apply sequence, not
	// just the path read. Every save (omnibus or override-carrying) is thereby
	// serialized: a concurrent adminSettingsSave() goroutine can neither snapshot a
	// half-applied runtime nor land its AtomicWrite between this save's write and its
	// applyOnSuccess. Saves are per-mutation and infrequent, so full serialization is
	// free; adminSettingsSave already runs this off the request goroutine.
	//
	// The ticket is held from before the lock until after it is released, so a
	// save queued behind another counts as outstanding (durability PR5b).
	defer completeAdminSaveTicket(issueAdminSaveTicket())
	adminSettingsMu.Lock()
	defer adminSettingsMu.Unlock()
	// ADR-0066 RC3: the claims are read before any runtime value (see
	// loadAdminSettingClaims for why this order is the safe one).
	claims := loadAdminSettingClaims()
	if ov.precondition != nil {
		if err := ov.precondition(); err != nil {
			return err
		}
	}
	// Rewrite target construction (2D-C §24/§27): read-current + fence + build
	// INSIDE the lock, so no other save (or bulk publish, which also enters
	// adminSettingsMu) can land between the read and this save's publication.
	var rewriteTarget []RewriteRule
	rewriteApply := false
	if ov.rewriteMutate != nil {
		target, err := ov.rewriteMutate(rewriter.List())
		if err != nil {
			return err
		}
		rewriteTarget, rewriteApply = target, true
	}
	// Upstream target construction (2F-C): fence + build + validate INSIDE
	// the lock against the CURRENT managed document; the pool is untouched
	// until the durable write lands.
	upstreamDoc := upstreamPool.Document()
	upstreamApply := false
	// Review blocker 3: while the STORED document is rejected the save
	// carries the rejected sections forward verbatim (never the empty live
	// pool) and no managed mutation is accepted.
	retainedDoc, retainedLegacy, upstreamRetained := upstreamRetainedSections()
	if upstreamRetained {
		if ov.upstreamMutate != nil {
			return errUpstreamDocumentRejected
		}
		upstreamDoc = retainedDoc
	}
	if ov.upstreamMutate != nil {
		target, err := ov.upstreamMutate(upstreamDoc)
		if err != nil {
			return err
		}
		if err := upstream.ValidateEffective(upstreamPool.YAMLEntries(), target.Entries); err != nil {
			return err
		}
		upstreamDoc, upstreamApply = target, true
	}
	path := adminSettingsPath
	if path == "" {
		// No persistence configured: the (empty) write trivially succeeds, so a
		// persist-before-apply target still applies — the caller was promised
		// "returns nil ⇒ the target is live".
		return applyAdminSettingsOverridesUnpersisted(ov, rewriteApply, rewriteTarget, upstreamApply, upstreamDoc)
	}

	s := AdminSettings{
		DefaultAction:         persistedAdminDefaultAction(), // raw non-canonical value kept until an explicit set
		RequireCommit:         requireCommitEnabled(),
		IPFilterMode:          ipf.Mode(),
		IPFilterList:          ipf.List(),
		RateLimitRPM:          rl.Limit(),
		RateLimitExemptions:   rl.ListExemptions(),
		ConnLimitEnabled:      connLimiter.Enabled(),
		ConnLimitMaxPerIP:     connLimiter.MaxPerIP(),
		BlockPageHTML:         getBlockPageHTML(),
		MetricsToken:          metricsToken,
		LogLevel:              effectiveAdminLogLevel().String(),
		SessionTimeoutHours:   int(getSessionTTL().Hours()),
		UIAllowIPs:            ListUIAllowedCIDRs(),
		TrustForwardedHeaders: trustForwardedHeaders,
		TrustedProxyCIDRs:     ListTrustedProxyCIDRs(),
		LegacyLDAPRetired:     legacyLDAPRetired(),
	}
	snapshotThreatFeedSources(&s)
	// ADR-0066 RC3: the trusted-proxy and RC3 sentinels are stamped per
	// setting — only those a door has claimed (this request's or an earlier
	// one, or the loaded file's), never all of them because this save ran.
	stampAdminSettingClaims(&s, claims)

	snapshotAdminEndpoints(&s)

	// Rewrite rules: the TARGET set for a rewrite-mutating save (persist-before-
	// apply), else the live set. Stamped saved-authoritative so an explicit
	// empty set survives restart (see RewriteRulesSaved) when the set is
	// proven; a never-restored empty set is not stamped (recordRewriteSlice,
	// CLU-010 R2) — and never while the
	// management-identity degradation is latched: the live StableIDs are
	// KNOWN-ephemeral, so an unrelated omnibus save must neither record them
	// as authoritative settings identity nor destroy the refused-but-
	// recoverable slice the load deliberately preserved on disk. It carries
	// the existing file's rewrite fields verbatim instead (or makes no rewrite
	// claim when no file exists), and refuses the whole save rather than
	// overwrite a slice it cannot read back. A rewrite-mutating save stays
	// exempt: its target carries durable-artifact identities (rollback/import
	// via installRewriteRulesDurable), and the interactive mutations are
	// already refused upstream while degraded.
	switch {
	case rewriteApply:
		recordRewriteSlice(&s, path, rewriteTarget)
	case rewriteIdentityDegraded() != nil:
		if err := carryFileRewriteFields(&s, path); err != nil {
			logger.Printf("AdminSettings: %v", err)
			return err
		}
	default:
		recordRewriteSlice(&s, path, rewriter.List())
	}

	snapshotBlocklistFeeds(&s)

	// SaaS feed (F3a-2). ALL durable feed-config fields — including the URL —
	// are snapshotted from the holder (snapshotSaaSFeedDurable is the sole writer
	// of s.SaaSFeedURL). The legacy syncer no longer owns the URL, so an unrelated
	// admin mutation preserves the signed-feed config + schema marker without
	// re-reading (and thereby coupling to) the legacy additive syncer.
	if ov.saasFeed != nil {
		// 2D-B.0c persist-before-apply: the durable file records the TARGET feed
		// configuration while the live holder still carries the old one;
		// applyOnSuccess publishes the target only after the write landed.
		snapshotSaaSFeedDurableFrom(&s, *ov.saasFeed)
	} else {
		snapshotSaaSFeedDurable(&s)
	}

	// Upstream proxy pool (2F-C): the managed v2 document (sealed
	// credentials only) plus the credential-FREE legacy representation.
	// 2F-D: the file records the schema it is written under.
	s.AdminSettingsSchema = adminSettingsSchemaCurrent
	s.UpstreamProxiesSaved = true
	docCopy := upstreamDoc.Clone()
	s.UpstreamProxiesV2 = &docCopy
	if upstreamRetained {
		s.UpstreamProxies = retainedLegacy
	} else {
		s.UpstreamProxies = upstreamLegacyFromDocument(upstreamDoc)
	}

	// History-store enable state + retention (retention remembered even when off)
	s.LogStoreEnabledSaved = true
	s.LogStoreEnabled = globalLogStore.Load() != nil
	s.LogRetentionSaved = true
	s.LogRetentionDays, s.LogRetentionMaxGB = getLogStoreDesired()
	s.LogCriticalDiskPct = getCriticalDiskPct()

	// YARA engine settings — the TARGET posture for a persist-before-apply
	// settings PUT (2E-A), else the live values.
	s.YARASettingsSaved = true
	if ov.yaraSettings != nil {
		s.YARAEnabled = ov.yaraSettings.Enabled
		s.YARATimeoutSecs = ov.yaraSettings.TimeoutSecs
		s.YARAMaxInflight = ov.yaraSettings.MaxInflight
		s.YARAOnTimeout = ov.yaraSettings.OnTimeout
		s.YARAOnSaturation = ov.yaraSettings.OnSaturation
		s.YARAAlertDegraded = ov.yaraSettings.AlertDegraded
	} else {
		s.YARAEnabled = yaraGetEnabled()
		s.YARATimeoutSecs = yaraGetTimeoutSecs()
		s.YARAMaxInflight = yaraGetMaxInflight()
		s.YARAOnTimeout = yaraGetOnTimeout()
		s.YARAOnSaturation = yaraGetOnSaturation()
		s.YARAAlertDegraded = yaraGetAlertDegraded()
	}

	snapshotScanDecompressRatio(&s, ov.scanDecompressRatio) // CHAOS-106 ratio override (0 = default)
	snapshotAutoExcludeTunables(&s, ov.autoExclude)
	snapshotSupportRetention(&s, ov.supportRetention) // Slice B: configurable retention caps
	snapshotPolicyLearning(&s, ov.policyLearning)     // ADR-0025 M5A: governed enablement + recommendable guardrail
	// Destination privacy (ADR-0011 §4 / PR3 Option B / 2E-B): the TARGET
	// posture+key+id for a persist-before-apply redaction PUT, else the live
	// values. The target path is what makes the redaction write durable-
	// before-live and serialized under this save's adminSettingsMu.
	if ov.decRedaction != nil {
		s.DecryptionRedactHosts = ov.decRedaction.RedactHosts
		s.TrafficPseudonymKey = ov.decRedaction.Key
		s.TrafficPseudonymKeyID = ov.decRedaction.KeyID
		s.TrafficKeyRotationSeq = ov.decRedaction.Seq
		s.TrafficKeyRotationReceipts = ov.decRedaction.Receipts
	} else {
		s.DecryptionRedactHosts = decRedactHosts()
		s.TrafficPseudonymKey = getTrafficPseudonymKey() // node-local pseudonym key (nil when unset)
		s.TrafficPseudonymKeyID = getTrafficPseudonymKeyID()
		s.TrafficKeyRotationSeq = trafficRotationSeq // guarded by this save's adminSettingsMu
		s.TrafficKeyRotationReceipts = trafficRotationReceipts
	}

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		logger.Printf("AdminSettings: marshal error: %v", err)
		return err
	}
	// AtomicWrite (unique temp + fsync): adminSettingsSave spawns this in a
	// goroutine per API mutation, so a fixed ".tmp" name lets concurrent
	// saves interleave into the same temp file and publish a torn result.
	if err := fileutil.AtomicWrite(path, data, 0o600); err != nil {
		logger.Printf("AdminSettings: write error: %v", err)
		return err
	}
	snapshotOverriddenSurfaces(s)
	// Persist-before-apply: the durable write succeeded, so apply the target to the
	// live runtime now — still under adminSettingsMu, so the (disk, runtime) pair
	// moves atomically w.r.t. every other save.
	if rewriteApply {
		rewriter.SetRules(rewriteTarget)
	}
	if upstreamApply {
		if err := upstreamPool.SetDocument(upstreamDoc); err != nil {
			// Validated above under the same lock; unreachable in practice.
			logger.Printf("AdminSettings: upstream document publication refused after a durable write: %v", err)
			return err
		}
		applyUpstreamProxy()
	}
	if ov.applyOnSuccess != nil {
		ov.applyOnSuccess()
	}
	return nil
}

// recordRewriteSlice stamps the rewrite slice of a full settings save: target
// is the live rule set, or a rewrite-mutating save's target. A non-empty
// target, or an empty one that is a change (the live set held rules) or
// already proven, is recorded saved-authoritative with an explicit list ([]
// when empty). An empty target over a never-restored empty rule set (any
// unrelated save, including the automatic legacy LDAP retirement save, or a
// rollback or import of such a set) is NOT a proven state (CLU-010 R2):
// stamping it saved would make the next restart restore an authoritative
// empty set and publish rewrite_rules: [] to every data plane. The save then
// carries the existing file's rewrite fields as they are (nothing when there
// is no readable file), keeping the sentinel-less semantics for a surface the
// settings never owned. Caller holds adminSettingsMu.
func recordRewriteSlice(s *AdminSettings, path string, target []RewriteRule) {
	// The live rules and their authority from ONE read (ListForPublish): two
	// calls could pair a list read before a concurrent change with the
	// authority that change set.
	if live, liveAuth := rewriter.ListForPublish(); len(target) == 0 && len(live) == 0 && !liveAuth {
		if err := carryFileRewriteFields(s, path); err != nil {
			// Unreadable or undecodable: make no rewrite claim at all.
			s.RewriteRules, s.RewriteRulesSaved, s.RewriteSeedIdentities = nil, false, nil
		}
		return
	}
	if target == nil {
		target = []RewriteRule{}
	}
	s.RewriteRules = target
	s.RewriteRulesSaved = true
}

// applyAdminSettingsOverridesUnpersisted is the no-persistence-path half of
// saveAdminSettingsWithOverrides: with no settings file configured the
// (empty) write trivially succeeds, so every persist-before-apply target is
// applied in the same order the persisted path applies it.
func applyAdminSettingsOverridesUnpersisted(ov adminSaveOverrides, rewriteApply bool, rewriteTarget []RewriteRule, upstreamApply bool, upstreamDoc upstream.Document) error {
	if rewriteApply {
		rewriter.SetRules(rewriteTarget)
	}
	if upstreamApply {
		if err := upstreamPool.SetDocument(upstreamDoc); err != nil {
			return err
		}
		applyUpstreamProxy()
	}
	if ov.applyOnSuccess != nil {
		ov.applyOnSuccess()
	}
	return nil
}

// adminSettingsSave is a convenience alias for use in API handlers.
// Runs SaveAdminSettings in a goroutine to avoid blocking the HTTP response.
// The write error is intentionally ignored here (best-effort, logged inside
// SaveAdminSettings); callers that need durable-vs-runtime consistency call
// SaveAdminSettings directly and handle the returned error (the F10 tunables PUT).
//
// adminSettingsSaveWG tracks every detached save so a caller that must not
// outrun one (a test whose cleanup restores package globals SaveAdminSettings
// reads) can Wait for the drain deterministically instead of polling the file.
var adminSettingsSaveWG sync.WaitGroup

// The ticket is issued here, on the request goroutine, so the save counts as
// outstanding from the moment it is requested, not from when its goroutine
// runs (admin_settings_save_ticket.go).
func adminSettingsSave() {
	ticket := issueAdminSaveTicket()
	adminSettingsSaveWG.Add(1)
	save := func() {
		defer adminSettingsSaveWG.Done()
		defer completeAdminSaveTicket(ticket)
		_ = SaveAdminSettings()
	}
	if start := adminSettingsSaveStartHook.Load(); start != nil {
		(*start)(save)
		return
	}
	go save()
}

// adminSettingsSaveStartHook, when set, launches the detached save body in
// place of the goroutine. Test-only seam (nil in production): running the
// save inline at the moment it is requested pins the worst scheduling of
// the detached save, so an ordering hazard reproduces deterministically.
// Atomic because detached saves from other callers may read it concurrently.
var adminSettingsSaveStartHook atomic.Pointer[func(save func())]

// syslogConfigured is declared in ui.go (line 2404).
// SetProxyBaseURL is declared in store.go (line 1502).
