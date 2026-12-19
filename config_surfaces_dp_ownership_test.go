package main

// CFG-001 on a managed data plane. The control plane owns the SaaS feed
// settings and the category overrides there (the settings PUT, the overrides
// PUT and the import all refuse them with 409), so a local rollback must leave
// them exactly as the control plane last published them. Every OTHER rollback
// surface keeps the full round-trip guarantee: this test fails if the
// exception grows past the rows named in dpControlPlaneOwnedRows, or if a
// control-plane-owned row is overwritten.
//
// The content-scan (DPI) patterns are the one other surface a managed data
// plane refuses to edit locally (ui_security.go), yet a rollback still
// restores them here. CFG-001 records that as an open ownership question:
// this test pins today's behaviour so a change to it is a deliberate
// amendment, not a certification that the restore is correct.

import (
	"reflect"
	"testing"
)

// dpControlPlaneOwnedRows are the rollback surfaces a managed data plane does
// not own. Extending this set is a CFG-001 amendment, not a test edit.
var dpControlPlaneOwnedRows = map[string]bool{
	"saas_feed_managed":         true,
	"saas_feed_enabled":         true,
	"saas_feed_url":             true,
	"saas_feed_protocol":        true,
	"saas_feed_refresh_seconds": true,
	"category_overrides":        true,
}

func TestConfigSurfaces_RollbackRoundTripOnManagedDataPlane(t *testing.T) {
	csrIsolateRollbackStores(t)

	csrSeedStateA()
	capA := captureConfigBackup()

	csrMutateStateB() // stands in for the control plane's published state
	capB := captureConfigBackup()

	f3a2SwapRole(t, "data-plane")
	applyConfigBackup(capA)
	capA2 := captureConfigBackup()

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
			if dpControlPlaneOwnedRows[row.ID] {
				owned++
				if cp := csrCanon(t, vb.FieldByName(bnd.Field).Interface(), stripID); got != cp {
					t.Errorf("managed DP rollback overwrote control-plane-owned %s (row %q):\n  control plane: %s\n  after rollback: %s", bnd.Field, row.ID, cp, got)
				}
				continue
			}
			local++
			if want := csrCanon(t, va.FieldByName(bnd.Field).Interface(), stripID); got != want {
				t.Errorf("managed DP rollback did not restore node-owned %s (row %q):\n  captured: %s\n  after rollback: %s", bnd.Field, row.ID, want, got)
			}
		}
	}
	if owned != len(dpControlPlaneOwnedRows) {
		t.Fatalf("compared %d control-plane-owned bindings, want %d: a row in dpControlPlaneOwnedRows lost its configBackup binding or rollback flag", owned, len(dpControlPlaneOwnedRows))
	}
	if local == 0 {
		t.Fatal("compared zero node-owned bindings")
	}
}
