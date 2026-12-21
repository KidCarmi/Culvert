package main

import (
	"reflect"
	"testing"
)

// Every cluster-synced setting declares who may change it on a managed data
// plane, from its apply semantics, never by default; a governed row has a
// ConfigSnapshot binding the data plane applies (this checks the binding, not
// that every publish carries a value: an unproven list is published as absent,
// a recorded open decision); and a row the control plane never sends cannot
// be governed.
func TestConfigAuthority_SyncedRowsDeclareAuthority(t *testing.T) {
	for i := range configSurfaces {
		row := &configSurfaces[i]
		if row.Kind != kindConfig {
			if row.Authority != rowAuthorityUnset {
				t.Errorf("row %q: Authority is for operator settings (kindConfig) only", row.ID)
			}
			continue
		}
		if row.ClusterSynced && row.Authority == rowAuthorityUnset {
			t.Errorf("cluster-synced row %q declares no Authority; classify it from its DP apply semantics", row.ID)
		}
		if !row.ClusterSynced && controlPlaneGoverned(row) {
			t.Errorf("row %q is control-plane-governed but never sent to a data plane", row.ID)
		}
		if controlPlaneGoverned(row) && !cfgAuthorityAppliedOnDP(row) {
			t.Errorf("row %q is control-plane-governed but has no ConfigSnapshot binding a data plane applies", row.ID)
		}
	}
}

func cfgAuthorityAppliedOnDP(row *configSurfaceRow) bool {
	for _, b := range row.Bindings {
		if b.Struct == "ConfigSnapshot" && (b.Apply != semNA || b.AppliesOnDP) {
			return true
		}
	}
	return false
}

// The ownership view: everything is node-owned off a managed data plane; an
// unknown row is refused (fail-closed); unset synced rows read as governed.
func TestConfigAuthority_LocalAuthorityView(t *testing.T) {
	off, on := localAuthority{}, localAuthority{managed: true}
	if !off.mayChange("policy_rules") || !off.mayChange("no-such-row") {
		t.Error("off a managed data plane every row is node-owned")
	}
	if on.mayChange("policy_rules") || on.mayChange("blocklist") || on.mayChange("no-such-row") {
		t.Error("a managed data plane must not change governed, split or unknown rows")
	}
	if !on.mayChange("pac_proxy_host") {
		t.Error("a managed data plane owns its node-owned rows")
	}
	if on.mayChange("content_scan_bypass_hosts") {
		t.Error("the DPI bypass hosts are control-plane-owned on a managed data plane (CFG-001 decision 1)")
	}
	r := configSurfaceRow{ClusterSynced: true}
	if !controlPlaneGoverned(&r) {
		t.Error("an unset cluster-synced row must read as governed (fail-closed)")
	}
}

// importValueEmpty mirrors import's skip rule, the comparison canonicalises
// string lists as sets and drops rewrite runtime IDs, and every governed
// import field compares equal to itself through a JSON round trip.
func TestConfigAuthority_ComparisonPrimitives(t *testing.T) {
	for _, tc := range []struct {
		v    any
		want bool
	}{
		{"", true}, {"x", false}, {0, true}, {3, false}, {[]string{}, true}, {[]string{"a"}, false},
		{(*CategoryOverrides)(nil), true}, {&CategoryOverrides{}, true},
		{&CategoryOverrides{Tombstones: []string{"a"}}, false},
	} {
		if got := importValueEmpty(reflect.ValueOf(tc.v)); got != tc.want {
			t.Errorf("importValueEmpty(%#v) = %v, want %v", tc.v, got, tc.want)
		}
	}
	a := authorityCanon("ssl_bypass", reflect.ValueOf([]string{"b", "a"}))
	if a != authorityCanon("ssl_bypass", reflect.ValueOf([]string{"a", "b"})) {
		t.Error("string lists must compare as sets")
	}
	r1 := []RewriteRule{{ID: 1, Host: "h.example.com"}}
	r2 := []RewriteRule{{ID: 7, Host: "h.example.com"}}
	if authorityCanon("rewrite_rules", reflect.ValueOf(r1)) != authorityCanon("rewrite_rules", reflect.ValueOf(r2)) {
		t.Error("rewrite runtime IDs must not count as a configuration difference")
	}
}

// The connection cap is imported alongside the node-owned enable flag, so an
// equal cap passes the conflict check and is kept; re-read under the apply
// lock, a cap the control plane changed since the check is not undone on a
// managed data plane. Off a managed data plane the file's cap stands.
func TestConfigAuthority_ImportRefreshesCoupledCapUnderTheLock(t *testing.T) {
	wasOn, prevCap := connLimiter.Enabled(), connLimiter.MaxPerIP()
	t.Cleanup(func() {
		if wasOn {
			connLimiter.Enable(prevCap)
		} else {
			connLimiter.Disable()
		}
	})
	connLimiter.Enable(50) // the control plane's newer cap, applied after the check

	b := configBackup{ConnLimitEnabled: true, ConnLimitMaxPerIP: 30}
	localAuthority{managed: true}.refreshCoupledGovernedImport(&b)
	if b.ConnLimitMaxPerIP != 50 {
		t.Errorf("managed DP import would write cap %d over the control plane's 50", b.ConnLimitMaxPerIP)
	}
	b = configBackup{ConnLimitEnabled: true, ConnLimitMaxPerIP: 30}
	localAuthority{}.refreshCoupledGovernedImport(&b)
	if b.ConnLimitMaxPerIP != 30 {
		t.Errorf("off a managed DP the file's cap changed to %d", b.ConnLimitMaxPerIP)
	}
}

// configSurfaceByID returns the registry row with the given ID, or nil. Test
// only: production readers return values, so the management-surface gate can
// prove they never write the registry.
func configSurfaceByID(id string) *configSurfaceRow {
	for i := range configSurfaces {
		if configSurfaces[i].ID == id {
			return &configSurfaces[i]
		}
	}
	return nil
}
