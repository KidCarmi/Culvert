package main

// CFG-001 on a managed data plane, both sides of the invariant. A local
// rollback leaves every control-plane-governed setting exactly as the control
// plane last published it, and restores every node-owned one in full. The
// governed set is DERIVED from the registry (configSurfaceRow.Authority) and
// pinned below: reclassifying a row is a CFG-001 amendment that edits both,
// never a test edit alone.

import (
	"reflect"
	"sort"
	"testing"
)

// dpGovernedRollbackRows pins the rollback-surface rows a managed data plane
// does not own (registry Authority control-plane or split).
var dpGovernedRollbackRows = []string{
	"blocklist", "blocklist_mode", "category_groups", "category_overrides", "content_scan_bypass_hosts", "content_scan_patterns",
	"decryption_profiles", "default_action", "file_block_extensions", "ip_filter_mode",
	"ip_list", "pac_exclusions", "pac_pools", "pac_profiles", "policy_rules",
	"rate_limit_exempt", "rate_limit_rpm", "rewrite_rules", "saas_feed_enabled",
	"saas_feed_managed", "saas_feed_protocol", "saas_feed_refresh_seconds",
	"saas_feed_url", "ssl_bypass", "url_categories",
}

func TestConfigAuthority_GovernedRollbackRowsArePinned(t *testing.T) {
	la := localAuthority{managed: true}
	var got []string
	for i := range configSurfaces {
		row := &configSurfaces[i]
		if row.Kind == kindConfig && row.Rollback && !la.mayChange(row.ID) {
			got = append(got, row.ID)
		}
	}
	sort.Strings(got)
	want := append([]string(nil), dpGovernedRollbackRows...)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("registry-derived governed rollback rows changed:\n  registry: %v\n  pinned:   %v\nreclassifying a row is a CFG-001 amendment: update the registry, this list and the contract together", got, want)
	}
}

func TestConfigSurfaces_RollbackRoundTripOnManagedDataPlane(t *testing.T) {
	csrIsolateRollbackStores(t)

	csrSeedStateA()
	capA := captureConfigBackup()

	csrMutateStateB() // stands in for the control plane's published state
	capB := captureConfigBackup()

	f3a2SwapRole(t, "data-plane")
	if err := applyConfigBackup(capA); err != nil {
		t.Fatalf("apply: %v", err)
	}
	capA2 := captureConfigBackup()

	la := currentLocalAuthority()
	va, vb, va2 := reflect.ValueOf(*capA), reflect.ValueOf(*capB), reflect.ValueOf(*capA2)
	owned, local := 0, 0
	for i := range configSurfaces {
		row := &configSurfaces[i]
		if !row.Rollback {
			continue
		}
		for _, bnd := range row.Bindings {
			if bnd.Struct != "configBackup" {
				continue
			}
			stripID := row.ID == "rewrite_rules"
			got := csrCanon(t, va2.FieldByName(bnd.Field).Interface(), stripID)
			if !la.mayChange(row.ID) {
				owned++
				if cp := csrCanon(t, vb.FieldByName(bnd.Field).Interface(), stripID); got != cp {
					t.Errorf("managed DP rollback overwrote control-plane-governed %s (row %q):\n  control plane: %s\n  after rollback: %s", bnd.Field, row.ID, cp, got)
				}
				continue
			}
			local++
			if want := csrCanon(t, va.FieldByName(bnd.Field).Interface(), stripID); got != want {
				t.Errorf("managed DP rollback did not restore node-owned %s (row %q):\n  captured: %s\n  after rollback: %s", bnd.Field, row.ID, want, got)
			}
		}
	}
	if owned != len(dpGovernedRollbackRows) {
		t.Fatalf("compared %d governed bindings, want %d", owned, len(dpGovernedRollbackRows))
	}
	if local == 0 {
		t.Fatal("compared zero node-owned bindings")
	}
}
