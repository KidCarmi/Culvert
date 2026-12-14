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
// an HA standby adopting the leader's configuration (which its promotion
// handover then persists). A data plane applying a control-plane snapshot
// claims nothing: its admin_settings.json is not the source of truth for
// CP-pushed configuration, and it never writes the file on that path.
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
)

// haAdoptedSettingClaims are the gated settings an HA standby takes whole
// from the leader's configuration snapshot: the IP filter (mode and list,
// replaced), the rate limit, the OTLP endpoint, and the base URL and
// forwarded-header trust (NetworkSettingsSaved also gates ui_sans, which the
// snapshot does not carry, so a promoted node keeps its own SANs pinned at
// their value then). The per-IP connection limit is not claimed: the
// snapshot carries the cap only and enablement stays node-local (CHAOS-112).
const haAdoptedSettingClaims = claimIPFilter | claimRateLimit | claimOTLP | claimNetworkSettings

// adminSettingClaims is the set of gated settings this node's admin
// settings own. Read by every save under adminSettingsMu; written lock-free
// by the doors (an OR never loses a concurrent claim).
var adminSettingClaims atomic.Uint32

// claimAdminSettings records that the caller applied the given settings as
// an explicit choice. Call it after the value is live and before the save
// that persists it, so the save (this one or any later one) stamps it.
func claimAdminSettings(c adminSettingClaim) { adminSettingClaims.Or(uint32(c)) }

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
	} {
		if f.saved {
			c |= f.claim
		}
	}
	return c
}

// stampAdminSettingClaims sets exactly the claimed sentinels on a settings
// value the omnibus save is about to write. Caller holds adminSettingsMu.
func stampAdminSettingClaims(s *AdminSettings) {
	c := adminSettingClaim(adminSettingClaims.Load())
	s.RateLimitSaved = c&claimRateLimit != 0
	s.IPFilterSaved = c&claimIPFilter != 0
	s.ConnLimitSaved = c&claimConnLimit != 0
	s.NetworkSettingsSaved = c&claimNetworkSettings != 0
	s.UIAllowIPsSaved = c&claimUIAllowIPs != 0
	s.OTLPSaved = c&claimOTLP != 0
	s.MetricsTokenSaved = c&claimMetricsToken != 0
	s.TrustedProxyCIDRsSaved = c&claimTrustedProxyCIDRs != 0
}

// securityUpdateClaims is what POST /api/security submitted: the rate limit
// when the body carried rateLimitRPM (nil means unchanged), and the IP
// filter when it set a mode or added or removed an entry. The exemption
// list has no sentinel of its own (CLU-010's recorded exception), so an
// exemption edit claims nothing.
func securityUpdateClaims(ipMode, ipAdd, ipRemove string, rateLimitSent bool) adminSettingClaim {
	var c adminSettingClaim
	if rateLimitSent {
		c |= claimRateLimit
	}
	if ipMode != "" || ipAdd != "" || ipRemove != "" {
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
