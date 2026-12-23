package main

import "sync/atomic"

// admin_settings_saved_claims.go — per-setting stamping of the saved-
// sentinels that make an admin's off, zero or empty value authoritative over
// config.yaml and flags on restart (ADR-0066 RC3, owner decision "per-setting,
// align trust").
//
// The omnibus save (saveAdminSettingsWithOverrides) rebuilds AdminSettings
// from the live runtime on EVERY admin mutation, so it cannot tell which
// setting a request was about. A sentinel stamped by every save therefore
// pinned every gated setting on the first unrelated save: on a default
// install a session-timeout change persisted rate limit 0, the IP filter off
// and an empty admin-UI allow-list as authoritative, and a later tightening
// of those settings in config.yaml was silently ignored.
//
// Instead, the door that applies a setting CLAIMS it here, in memory, before
// it saves, and the save stamps exactly the claimed sentinels. A claim is
// made when the door applies a value the request SUBMITTED, whether or not
// it differs from the live one: the doors already express intent per field
// (a pointer for rateLimitRPM, "" for an unchanged IP-filter mode, a
// full-replace body for the network settings and the allow-list), and an
// admin who explicitly confirms "off" has made the same choice as one who
// turns it off. A claim is never withdrawn: LoadAdminSettings seeds the set
// from the file's sentinels, so once a sentinel is on disk every later save,
// related or not, keeps it.
//
// Claims are also made by the paths that install a setting as a whole from
// another authority: a configuration rollback or import that carries it, and
// an HA promotion that persists the configuration the standby adopted from
// the leader. The standby's adoption itself only records PENDING claims
// (haPendingSettingClaims): a standby accepts admin writes, and an unrelated
// save there must not stamp the leader's values as this node's choice. Only
// the promotion handover merges them (persistPromotionHandover). A data plane
// applying a control-plane snapshot claims nothing: its admin_settings.json
// is not the source of truth for CP-pushed configuration.
//
// A configuration reload (SIGHUP) skips a claimed setting
// (adminSettingsOwn), so reload and restart agree: the saved value is what
// the next start restores, so a reload must not install config.yaml's value
// over it in memory only.
type adminSettingClaim uint32

const (
	claimRateLimit         adminSettingClaim = 1 << iota // RateLimitSaved
	claimIPFilter                                        // IPFilterSaved
	claimConnLimit                                       // ConnLimitSaved
	claimNetworkSettings                                 // NetworkSettingsSaved
	claimUIAllowIPs                                      // UIAllowIPsSaved
	claimOTLP                                            // OTLPSaved
	claimMetricsToken                                    // MetricsTokenSaved
	claimTrustedProxyCIDRs                               // TrustedProxyCIDRsSaved
	claimUISANs                                          // UISANsSaved
)

// haAdoptedSettingClaims are the gated settings an HA standby takes whole
// from the leader's configuration snapshot: the IP filter (mode and list,
// replaced), the rate limit, the OTLP endpoint, and the base URL and
// forwarded-header trust (NetworkSettingsSaved). The node's UI SANs are not
// in the snapshot and have their own sentinel (UISANsSaved), so a promotion
// does not pin them. The per-IP connection limit is not claimed: the
// snapshot carries the cap only and enablement stays node-local (CHAOS-112).
const haAdoptedSettingClaims = claimIPFilter | claimRateLimit | claimOTLP | claimNetworkSettings

// adminSettingClaims is the set of gated settings this node's admin
// settings own. Read by every save under adminSettingsMu; written lock-free
// by the doors (an OR never loses a concurrent claim).
var adminSettingClaims atomic.Uint32

// haPendingSettingClaims are the settings this node adopted from an HA
// leader's snapshot while standing by. They are not this node's claims until
// a promotion makes the adopted configuration its own.
var haPendingSettingClaims atomic.Uint32

// adminClaimRows names, for each claim, the config-surface rows whose value
// the sentinel would make this node's own choice. A claim is recorded only
// when a local operation may change every one of them (CFG-001).
//
// Two sentinels also cover a row of the other owner, by design:
//   - conn_limit_saved is decided by the enablement, which is this node's;
//     the cap it also covers is the control plane's, and is re-applied with
//     the next snapshot.
//   - otlp_saved is decided by the endpoint, which is the control plane's.
//     The export headers are this node's, and need no sentinel: they are
//     restored with any non-empty endpoint (applyAdminOTLP).
var adminClaimRows = map[adminSettingClaim][]string{
	claimRateLimit:         {"rate_limit_rpm"},
	claimIPFilter:          {"ip_filter_mode", "ip_list"},
	claimConnLimit:         {"conn_limit_enabled"},
	claimNetworkSettings:   {"base_url", "trust_forwarded_headers"},
	claimUIAllowIPs:        {"ui_allow_ips"},
	claimOTLP:              {"otlp_endpoint"},
	claimMetricsToken:      {"metrics_token"},
	claimTrustedProxyCIDRs: {"trusted_proxy_cidrs"},
	claimUISANs:            {"ui_sans"},
}

// claimable returns the part of c this node may claim under la. On a managed
// data plane a value the control plane owns is never claimed: not when a
// rollback left it alone, and not when a door accepted it resubmitted
// unchanged. A claim would make it this node's choice for good, an implicit
// transfer of authority.
func (la localAuthority) claimable(c adminSettingClaim) adminSettingClaim {
	for claim, rows := range adminClaimRows {
		for _, id := range rows {
			if !la.mayChange(id) {
				c &^= claim
			}
		}
	}
	return c
}

// claimAdminSettings records that the caller applied the given settings as
// an explicit choice; settings the control plane owns on a managed data plane
// are left out (claimable). Call it after the value is live and before the
// save that persists it, so the save (this one or any later one) stamps it.
func claimAdminSettings(c adminSettingClaim) {
	adminSettingClaims.Or(uint32(currentLocalAuthority().claimable(c)))
}

// noteHAAdoptedSettings records that a standby applied the leader's
// configuration: pending claims, merged only by a promotion handover.
func noteHAAdoptedSettings() { haPendingSettingClaims.Or(uint32(haAdoptedSettingClaims)) }

// claimHAAdoptedSettings makes the pending HA claims this node's own. Called
// by the promotion handover just before its save. Not filtered by claimable:
// a promotion is the explicit transfer of authority.
func claimHAAdoptedSettings() { adminSettingClaims.Or(haPendingSettingClaims.Load()) }

// adminSettingsOwn reports whether the admin settings own c: claimed and
// persisted to a settings file. Without a settings file nothing survives a
// restart, so config.yaml stays authoritative for a reload too.
func adminSettingsOwn(c adminSettingClaim) bool {
	return adminSettingClaim(adminSettingClaims.Load())&c != 0 && currentAdminSettingsPath() != ""
}

// claimsFromAdminSettings reads the sentinels a settings file carries.
func claimsFromAdminSettings(s *AdminSettings) adminSettingClaim {
	var c adminSettingClaim
	for _, f := range []struct {
		saved bool
		claim adminSettingClaim
	}{
		{s.RateLimitSaved, claimRateLimit},
		{s.IPFilterSaved, claimIPFilter},
		{s.ConnLimitSaved, claimConnLimit},
		{s.NetworkSettingsSaved, claimNetworkSettings},
		{s.UIAllowIPsSaved, claimUIAllowIPs},
		{s.OTLPSaved, claimOTLP},
		{s.MetricsTokenSaved, claimMetricsToken},
		{s.TrustedProxyCIDRsSaved, claimTrustedProxyCIDRs},
		{s.UISANsSaved, claimUISANs},
	} {
		if f.saved {
			c |= f.claim
		}
	}
	return c
}

// loadAdminSettingClaims reads the claims for one save. The save reads them
// at the top of its locked section, BEFORE it reads any runtime value: a door
// applies its value and only then claims it, so a claim this read sees has
// its value already live, and every value the save then reads is that value
// or a newer one. A sentinel can therefore never be stamped next to the value
// it replaced. A claim made after this read is stamped by the door's own
// save, which follows.
func loadAdminSettingClaims() adminSettingClaim { return adminSettingClaim(adminSettingClaims.Load()) }

// stampAdminSettingClaims sets exactly the claimed sentinels c on a settings
// value the omnibus save is about to write. Caller holds adminSettingsMu.
func stampAdminSettingClaims(s *AdminSettings, c adminSettingClaim) {
	s.RateLimitSaved = c&claimRateLimit != 0
	s.IPFilterSaved = c&claimIPFilter != 0
	s.ConnLimitSaved = c&claimConnLimit != 0
	s.NetworkSettingsSaved = c&claimNetworkSettings != 0
	s.UIAllowIPsSaved = c&claimUIAllowIPs != 0
	s.OTLPSaved = c&claimOTLP != 0
	s.MetricsTokenSaved = c&claimMetricsToken != 0
	s.TrustedProxyCIDRsSaved = c&claimTrustedProxyCIDRs != 0
	s.UISANsSaved = c&claimUISANs != 0
}

// claims is what a POST /api/security body submitted: the rate limit when it
// carried rateLimitRPM (nil means unchanged), and the IP filter when it set a
// mode ("" = off included), added or removed an entry, or replaced the list
// ([] included). The exemption list has no sentinel of its own (CLU-010's
// recorded exception), so an exemption edit claims nothing.
func (b *securityUpdate) claims() adminSettingClaim {
	var c adminSettingClaim
	if b.RateLimitRPM != nil {
		c |= claimRateLimit
	}
	if b.IPFilterMode != nil || b.IPAdd != "" || b.IPRemove != "" || b.IPList != nil {
		c |= claimIPFilter
	}
	return c
}

// importAdminSettingClaims is what a configuration import applied of the
// gated settings, mirroring its apply conditions: the IP filter when the
// backup carries a mode or entries, the rate limit when it carries a
// positive limit, and the connection limit when it carries a cap.
func importAdminSettingClaims(b *configBackup) adminSettingClaim {
	var c adminSettingClaim
	if b.IPFilterMode != "" || len(b.IPList) > 0 {
		c |= claimIPFilter
	}
	if b.RateLimitRPM > 0 {
		c |= claimRateLimit
	}
	if b.ConnLimitMaxPerIP > 0 {
		c |= claimConnLimit
	}
	return c
}
