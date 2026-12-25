package main

import (
	"net/http"
	"testing"
	"time"
)

// CFG-001 × ADR-0066 RC3: a claim stamps a value as this node's own choice,
// authoritative over config.yaml after a restart and after the node leaves
// the fleet. On a managed data plane a value the control plane owns must
// never be claimed: that would be an implicit transfer of authority.

// A rollback on a managed data plane leaves the IP filter and the rate limit
// as published, so it must not claim them either.
func TestCFG001_RollbackOnManagedDPClaimsNoGovernedSetting(t *testing.T) {
	settings := rc3Env(t)
	snapshotPolicyStoreForTest(t)
	origDir := configVersions.Dir()
	configVersions.SetDirForTest(t.TempDir())
	t.Cleanup(func() { configVersions.SetDirForTest(origDir) })

	bindFreshAdmissionOwners(t)
	rl.Configure(250, time.Minute)
	saveConfigVersion("cfg001-claims", "test.baseline-claims")
	target := configVersions.Seq()

	rc3Boot(t, "security:\n  ip_filter_mode: allow\n  ip_list: [\"192.0.2.0/24\"]\n  rate_limit_rpm: 100\n", settings)
	setClusterRoleForTest(t, "data-plane")
	if rec := postRollback(t, target); rec.Code != http.StatusOK {
		t.Fatalf("rollback = %d; body=%s", rec.Code, rec.Body.String())
	}
	adminSettingsSaveWG.Wait()
	if ipf.Mode() != "allow" || rl.Limit() != 100 {
		t.Fatalf("control: the rollback changed governed settings (mode %q, limit %d)", ipf.Mode(), rl.Limit())
	}
	if err := SaveAdminSettings(); err != nil {
		t.Fatal(err)
	}
	rc3RequireStamps(t, settings, nil)
}

// The two mixed doors accept the control plane's own value resubmitted
// unchanged, because the same body edits a node-owned field. Only the
// node-owned part is claimed.
func TestCFG001_MixedDoorsOnManagedDPClaimOnlyTheNodeOwnedPart(t *testing.T) {
	t.Run("network settings", func(t *testing.T) {
		settings := rc3Env(t)
		rc3Boot(t, "", settings)
		SetProxyBaseURL("https://cp.example.com")
		trustForwardedHeaders = true // as the control plane published it
		setClusterRoleForTest(t, "data-plane")
		rc3Door(t, apiNetworkSettings, "/api/settings/network",
			mdpNetworkBody("https://cp.example.com", true, []string{"node.example.com"}, nil))
		rc3RequireStamps(t, settings, []string{"ui_sans_saved", "trusted_proxy_cidrs_saved"})
	})
	t.Run("otlp", func(t *testing.T) {
		settings := rc3Env(t)
		rc3Boot(t, "", settings)
		setClusterRoleForTest(t, "data-plane")
		rc3Door(t, apiOTLPConfig, "/api/settings/otlp", map[string]any{"endpoint": ""})
		rc3RequireStamps(t, settings, nil)
	})
}

// The connection-limit sentinel stays claimable on a managed data plane: the
// cap is the control plane's, but switching the limit on or off is this
// node's (conn_limit_enabled), and an explicit off must survive a restart.
func TestCFG001_ConnLimitDisableOnManagedDPSurvivesRestart(t *testing.T) {
	const yaml = "security:\n  max_conns_per_ip: 50\n"
	settings := rc3Env(t)
	rc3Boot(t, yaml, settings)
	if !connLimiter.Enabled() {
		t.Fatal("control: the YAML connection limit is not live")
	}
	setClusterRoleForTest(t, "data-plane")
	rc3Door(t, apiConnLimit, "/api/connlimit", map[string]any{"enabled": false})
	rc3RequireStamps(t, settings, []string{"conn_limit_saved"})
	rc3Boot(t, yaml, settings)
	if connLimiter.Enabled() {
		t.Error("the connection limit this node switched off is on again after a restart")
	}
}

// Every claim names registry rows: an unmapped claim would skip the ownership
// check, and an unknown row would drop the claim on every managed data plane.
func TestCFG001_EveryAdminClaimNamesRegistryRows(t *testing.T) {
	for c := adminSettingClaim(1); c <= claimUISANs; c <<= 1 {
		rows := adminClaimRows[c]
		if len(rows) == 0 {
			t.Errorf("claim %#x names no config-surface row in adminClaimRows", uint32(c))
		}
		for _, id := range rows {
			if configSurfaceByID(id) == nil {
				t.Errorf("claim %#x names %q, which is not a config-surface row", uint32(c), id)
			}
		}
	}
	all := claimsFromAdminSettings(&AdminSettings{
		RateLimitSaved: true, IPFilterSaved: true, ConnLimitSaved: true, NetworkSettingsSaved: true,
		UIAllowIPsSaved: true, OTLPSaved: true, MetricsTokenSaved: true, TrustedProxyCIDRsSaved: true, UISANsSaved: true,
	})
	if got := (localAuthority{}).claimable(all); got != all {
		t.Errorf("a node that owns its configuration may claim %#x, want everything %#x", uint32(got), uint32(all))
	}
	want := claimConnLimit | claimUIAllowIPs | claimMetricsToken | claimTrustedProxyCIDRs | claimUISANs
	if got := (localAuthority{managed: true}).claimable(all); got != want {
		t.Errorf("a managed data plane may claim %#x, want only the node-owned settings %#x", uint32(got), uint32(want))
	}
}
