package main

// ui_access_policy_startup.go — startup-time loader for the admin-UI
// access-policy slice (PR3 expansion, Batch 2): merges the --ui-allow-ip
// CLI value with fc.UIAllowIPs and applies it via SetUIAllowedCIDRs,
// wires the external base URL (with an OIDC/SAML-aware warning when
// unset), and loads the generic IdP profiles registry.

import (
	"fmt"
	"strings"
)

// loadUIAccessPolicy applies cfg. Returns an error only for the
// IdP-profiles load path — the shim log.Fatalf's it verbatim to match
// the pre-pilot "IdP profiles load error:" message. Allowlist-parse
// failures are logged and do NOT fail startup, preserving original
// behaviour.
func loadUIAccessPolicy(cfg uiAccessPolicyStartupConfig) error {
	allowList := cfg.AllowList
	if cfg.AllowIPCLI != "" {
		for _, cidr := range strings.Split(cfg.AllowIPCLI, ",") {
			allowList = append(allowList, strings.TrimSpace(cidr))
		}
	}
	if len(allowList) > 0 {
		err := SetUIAllowedCIDRs(allowList)
		noteAccessCIDRResult(accessCIDRUIAllow, err)
		if err != nil {
			logger.Printf("UIGuard: invalid IP/CIDR (%v) — allowing all IPs", err)
		} else {
			logger.Printf("UIGuard: admin panel restricted to %v", allowList)
		}
	}

	// RISK-019 trusted-proxy set: merge --trusted-proxy-cidrs with
	// fc.Proxy.TrustedProxyCIDRs. Invalid entries are logged and leave the set
	// empty (fail-safe: X-Forwarded-For stays untrusted, admin-UI per-IP logic
	// keys on the direct peer).
	trustedProxies := cfg.TrustedProxyList
	if cfg.TrustedProxyCLI != "" {
		for _, cidr := range strings.Split(cfg.TrustedProxyCLI, ",") {
			trustedProxies = append(trustedProxies, strings.TrimSpace(cidr))
		}
	}
	if len(trustedProxies) > 0 {
		err := SetTrustedProxyCIDRs(trustedProxies)
		noteAccessCIDRResult(accessCIDRTrustedProxy, err)
		if err != nil {
			logger.Printf("TrustedProxy: invalid IP/CIDR (%v) — X-Forwarded-For will NOT be trusted", err)
		} else {
			logger.Printf("TrustedProxy: admin-UI client-IP trusts X-Forwarded-For from %v", ListTrustedProxyCIDRs())
		}
	}

	if cfg.BaseURL != "" {
		SetProxyBaseURL(cfg.BaseURL)
		logger.Printf("BaseURL: %s", cfg.BaseURL)
	} else if cfg.HasOIDCOrSAML {
		logger.Printf("WARNING: base_url not set — OIDC/SAML callbacks will use request Host header. Set proxy.base_url in config for reliable IdP redirects.")
	}

	if cfg.IdPProfilesFile != "" {
		if err := idpRegistry.Load(cfg.IdPProfilesFile); err != nil {
			return fmt.Errorf("IdP profiles load error: %w", err)
		}
		logger.Printf("IdP: loaded from %s (%d profiles)", cfg.IdPProfilesFile, len(idpRegistry.All()))
		// CHAOS-87: Load reports a compile failure with one log line and
		// leaves the profile enabled-but-not-live, which before this was
		// PERMANENT for the process lifetime — an IdP that was briefly
		// unreachable at boot (ordinary on a host reboot, where the container
		// and the network come up concurrently) stayed dark until somebody
		// restarted the appliance or re-saved the profile. The loop exits
		// immediately when every enabled profile compiled, so a healthy boot
		// costs one goroutine that returns at once.
		// Keyed on the loop's OWN predicate (every enabled profile with no
		// live provider, LDAP included), not on the interactive-only counts
		// the contract row reports — a start condition narrower than what the
		// loop recovers would leave a dark profile with no way back.
		// A profile that booted from the last-known-good cache is live, not
		// dark, but must still be revalidated so a recovered IdP's document
		// (and any rotated signing key) replaces the cached one.
		if len(idpRegistry.darkEnabledProfiles()) > 0 || idpRegistry.hasCacheServingProfile() {
			armIdPRecoveryLoop(resolveLifecycleCtx())
		}
		// Detection-only degradation watchdog. UNLIKE the recovery loop above
		// it is not gated on anything being dark, because the case it exists
		// for is a provider that IS live while serving a stale cached
		// document: nothing further compiles it, so nothing would ever
		// evaluate the elapsed-time degradation threshold and the documented
		// page would never fire (Codex review round 4).
		//
		// It is not gated on a remote profile EXISTING either, and that is
		// deliberate. The first shape guarded this with
		// hasEnabledRemoteMetadataProfile, evaluated ONCE here — so an
		// appliance that booted with no remote IdP and later gained one
		// (an admin Upsert, or a CP->DP snapshot) had no goroutine left to
		// notice its outage, and the documented alert could never fire on
		// exactly the profile an operator had just added (Codex review round
		// 5). Starting it per-profile would mean a lifecycle to own, so the
		// watchdog is simply unconditional: the gate's own justification was
		// that the cost is one sleeping goroutine, which is what a boot-time
		// gate saves and a correctness gap is not worth.
		//
		// It fetches nothing, compiles nothing and clears no episode; with no
		// open episode its sweep is a no-op.
	}

	// Started OUTSIDE the -idp-profiles-file block on purpose. A DP with no
	// profiles file still receives IdP profiles through the CP->DP snapshot
	// (ReplaceAll persists nothing there and says so, but the registry is
	// live), so leaving the watchdog inside that block left exactly the fleet
	// nodes that get their configuration pushed to them with nothing watching
	// for a metadata outage. This is the same round-5 finding one level out:
	// the start was conditional on boot-time state that a later write changes.
	go runIdPMetadataDegradationWatchdog(resolveLifecycleCtx(), idpMetadataWatchdogTicker)
	return nil
}
