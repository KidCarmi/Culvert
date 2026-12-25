package main

import (
	"encoding/json"
	"os"
	"testing"
)

// TestTrustForwardedHeaders_AdminDisableSurvivesYAMLSeedRestart pins the
// restart precedence of the admin-durable trust_forwarded_headers setting.
//
// Startup applies the config.yaml / --trust-forwarded-headers seed first
// (initUIExtras), then LoadAdminSettings -> applyAdminNetwork. The admin
// network-settings API can turn forwarded-header trust OFF, and that choice
// is persisted to admin_settings.json. It must still be off after a restart
// with the same seed — otherwise a deliberate removal of a header-spoofing
// trust is silently undone (config_surfaces.go records exactly this risk for
// the setting), and the next unrelated admin save persists the re-enabled
// value over the admin's choice.
//
// A legacy file written before the choice was durably recorded must keep
// following the seed, mirroring TrustedProxyCIDRsSaved.
func TestTrustForwardedHeaders_AdminDisableSurvivesYAMLSeedRestart(t *testing.T) {
	// Every process global this test touches is restored: the overridden-
	// surfaces snapshot SaveAdminSettings publishes; the upstream pool, key,
	// boot-outcome latch, data dir and admin-settings path that
	// applyAdminNetwork -> applyUpstreamV2 and SaveAdminSettings reach (upEnv);
	// and the two UI-extras globals loadUIExtras overwrites.
	withAdminSettingsDurableState(t)
	upEnv(t)
	origTrust, origSANs := trustForwardedHeaders, uiExtraSANs
	t.Cleanup(func() { trustForwardedHeaders, uiExtraSANs = origTrust, origSANs })

	adminSettingsMu.Lock()
	path := adminSettingsPath // the per-test temp path upEnv installed
	adminSettingsMu.Unlock()

	// Boot 1: config.yaml carries trust_forwarded_headers: true.
	loadUIExtras(resolveUIExtrasStartupConfig(&FileConfig{}, "", true))
	if !trustForwardedHeaders {
		t.Fatal("seed: trust_forwarded_headers=true was not applied at startup")
	}

	// The admin turns forwarded-header trust off (what apiSettingsNetwork's
	// POST does) and the settings are persisted.
	trustForwardedHeaders = false
	claimAdminSettings(claimNetworkSettings) // the door stamps NetworkSettingsSaved
	if err := SaveAdminSettings(); err != nil {
		t.Fatalf("SaveAdminSettings: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read persisted settings: %v", err)
	}
	var persisted AdminSettings
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode persisted settings: %v", err)
	}

	// Boot 2: same seed, then the persisted admin settings are applied.
	loadUIExtras(resolveUIExtrasStartupConfig(&FileConfig{}, "", true))
	applyAdminNetwork(&persisted)
	if trustForwardedHeaders {
		t.Fatal("restart re-enabled trust_forwarded_headers that the admin turned off: " +
			"the persisted false lost to the config.yaml/CLI seed")
	}

	// A legacy file (no saved marker, field false) must NOT wipe the seed.
	var legacy AdminSettings
	if err := json.Unmarshal([]byte(`{"trust_forwarded_headers":false}`), &legacy); err != nil {
		t.Fatalf("decode legacy settings: %v", err)
	}
	loadUIExtras(resolveUIExtrasStartupConfig(&FileConfig{}, "", true))
	applyAdminNetwork(&legacy)
	if !trustForwardedHeaders {
		t.Fatal("a legacy settings file without the saved marker wiped the config.yaml/CLI seed")
	}

	// A persisted true still applies over a false seed.
	trustForwardedHeaders = true
	if err := SaveAdminSettings(); err != nil {
		t.Fatalf("SaveAdminSettings: %v", err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("read persisted settings: %v", err)
	}
	persisted = AdminSettings{}
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode persisted settings: %v", err)
	}
	loadUIExtras(resolveUIExtrasStartupConfig(&FileConfig{}, "", false))
	applyAdminNetwork(&persisted)
	if !trustForwardedHeaders {
		t.Fatal("a persisted trust_forwarded_headers=true was not applied")
	}
}
