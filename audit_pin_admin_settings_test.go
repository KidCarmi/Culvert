package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestAuditPin_OverriddenSurfacesNilBeforeAnySnapshot pins
// AdminSettingsOverriddenSurfaces' `return nil` arm: before any settings load
// or save has published a surface list, the accessor reports no overridden
// surfaces.
//
// The published list is process-lifetime state: the first LoadAdminSettings or
// SaveAdminSettings in a test binary stores it (possibly from an asynchronous
// adminSettingsSave goroutine) and nothing clears it, so the arm was reached
// only when a diagnostics read happened to precede every publish. The test
// clears the pointer itself and restores the previous value.
func TestAuditPin_OverriddenSurfacesNilBeforeAnySnapshot(t *testing.T) {
	prev := adminSettingsOverriddenSurfaces.Load()
	t.Cleanup(func() { adminSettingsOverriddenSurfaces.Store(prev) })

	adminSettingsOverriddenSurfaces.Store(nil)
	if got := AdminSettingsOverriddenSurfaces(); got != nil {
		t.Fatalf("no snapshot published: surfaces = %q, want nil", got)
	}

	// Control: once a snapshot is published the accessor returns it.
	snapshotOverriddenSurfaces(AdminSettings{BlocklistFeedsSaved: true})
	if got := AdminSettingsOverriddenSurfaces(); len(got) != 1 || got[0] != "blocklist feeds" {
		t.Fatalf("after snapshot: surfaces = %q, want [blocklist feeds]", got)
	}
}

// TestAuditPin_LoadedRedactPostureWithoutKeyMintsKey pins the settings-load
// mint in applyAdminTrafficPseudonym (admin_settings.go) and
// ensureTrafficPseudonymKey (traffic_redaction.go): a loaded file whose
// destination-privacy posture is ON but which carries no key (a node upgrading
// from the key-less legacy toggle) gets a fresh full-length key, so redaction
// produces real tokens instead of the fail-closed sentinel.
//
// Previously reached only by TestDecRedaction_PersistenceRoundTrip, and only
// when no earlier test had left a pseudonym key installed: the round trip saved
// whatever key was live, so with a leaked key the reloaded file carried it and
// nothing was minted.
func TestAuditPin_LoadedRedactPostureWithoutKeyMintsKey(t *testing.T) {
	swapTrafficKey(t, nil)
	swapTrafficRotationState(t) // applyAdminTrafficPseudonym restores the record from its input

	// Negative control: posture OFF and no key — nothing is minted.
	applyAdminTrafficPseudonym(&AdminSettings{})
	if k := getTrafficPseudonymKey(); k != nil {
		t.Fatalf("posture off: a key was minted (%d bytes), want none", len(k))
	}

	// Posture ON, no key stored: a full-length key and a generation id appear.
	applyAdminTrafficPseudonym(&AdminSettings{DecryptionRedactHosts: true})
	minted := append([]byte(nil), getTrafficPseudonymKey()...)
	if len(minted) != trafficKeyLen {
		t.Fatalf("posture on without a stored key: key length = %d, want %d", len(minted), trafficKeyLen)
	}
	if getTrafficPseudonymKeyID() == "" {
		t.Fatal("minted key has no generation id")
	}
	if tok := pseudonymizeHost("secret.example"); !strings.HasPrefix(tok, "h_") {
		t.Fatalf("token with the minted key = %q, want a keyed h_ token (not the fail-closed sentinel)", tok)
	}

	// A second load with the posture on and a live key must keep that key.
	applyAdminTrafficPseudonym(&AdminSettings{DecryptionRedactHosts: true})
	if !bytes.Equal(getTrafficPseudonymKey(), minted) {
		t.Fatal("a live full-length key was replaced on reload; the mint must run only when no valid key exists")
	}
}
