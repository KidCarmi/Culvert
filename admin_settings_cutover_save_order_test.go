package main

// Regression for the legacy-LDAP cutover save racing the admin-settings load.
//
// LoadAdminSettings used to run applyLegacyLDAPRetirement before
// applyAdminNetwork, applyAdminYARA, the decompression-ratio, auto-exclusion,
// support-retention and policy-learning appliers and the redaction flag. On a
// cutover boot (legacy YAML ldap block + enabled registry LDAP profile, file
// without legacy_ldap_retired) it persists through an omnibus save that
// snapshots the LIVE globals, so whenever that save ran before the later
// appliers it wrote their init() defaults to admin_settings.json: the boot's
// live posture was right, the NEXT restart reverted the admin's choices.
//
// The detached save is forced inline (adminSettingsSaveStartHook) so it runs
// at the moment it is requested — the worst scheduling — instead of relying
// on a lost race to reproduce.

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/KidCarmi/Culvert/internal/secscan"
)

// inlineAdminSettingsSavesForTest runs every adminSettingsSave body on the
// calling goroutine and returns a pointer to the number of saves requested.
func inlineAdminSettingsSavesForTest(t *testing.T) *int {
	t.Helper()
	adminSettingsSaveWG.Wait() // no predecessor save may land behind the hook
	n := new(int)
	start := func(save func()) {
		*n++
		save()
	}
	adminSettingsSaveStartHook.Store(&start)
	t.Cleanup(func() { adminSettingsSaveStartHook.Store(nil) })
	return n
}

// cutoverOrderFixture is the admin's saved posture for the settings the
// cutover save used to snapshot before they were applied. Every value differs
// from the live value the test installs before the load.
const cutoverOrderRatio int64 = 128

func writeCutoverOrderFixture(t *testing.T, path string, retired bool) {
	t.Helper()
	// Start from a snapshot of the current live state so every other applier
	// re-applies the value it already holds (the load stays hermetic).
	if err := SaveAdminSettings(); err != nil {
		t.Fatalf("SaveAdminSettings (fixture base): %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture base: %v", err)
	}
	var s AdminSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("parse fixture base: %v", err)
	}
	s.LegacyLDAPRetired = retired
	s.YARASettingsSaved = true
	s.YARAEnabled = false
	s.YARATimeoutSecs = 15
	s.YARAMaxInflight = 25
	s.YARAOnTimeout = yaraFailOpenWithAlert
	s.YARAOnSaturation = yaraFailClosed
	s.YARAAlertDegraded = true
	s.ScanDecompressRatioLimit = cutoverOrderRatio
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// installCutoverOrderLiveDefaults puts the init()-style values the stale
// snapshot would capture into the live globals before the load.
func installCutoverOrderLiveDefaults(t *testing.T) {
	t.Helper()
	yaraSetEnabled(true)
	yaraSetOnTimeout(yaraFailClosed)
	if err := secscan.SetDecompressRatioLimit(secscan.DefaultDecompressRatioLimit); err != nil {
		t.Fatal(err)
	}
}

func assertCutoverOrderPosture(t *testing.T, where string, enabled bool, onTimeout string, ratio int64) {
	t.Helper()
	if enabled || onTimeout != yaraFailOpenWithAlert {
		t.Errorf("%s: YARA enabled=%v on_timeout=%q, want the admin's enabled=false on_timeout=%q",
			where, enabled, onTimeout, yaraFailOpenWithAlert)
	}
	if ratio != cutoverOrderRatio {
		t.Errorf("%s: decompression ratio limit = %d, want the admin's %d", where, ratio, cutoverOrderRatio)
	}
}

func TestLoadAdminSettings_LegacyLDAPCutoverSavePersistsLoadedSettings(t *testing.T) {
	cases := []struct {
		name string
		// retiredBeforeLoad: the startup shim (loadLegacyAuthProviders)
		// already observed the registry profile, before the settings path was
		// known — the real boot shape; the load then takes the omnibus
		// adminSettingsSave branch. false: the load itself observes the
		// profile, and markLegacyLDAPRetired saves synchronously.
		retiredBeforeLoad bool
	}{
		{name: "cutover observed earlier in boot", retiredBeforeLoad: true},
		{name: "cutover observed during the load", retiredBeforeLoad: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetYARASettings(t)
			restoreScanDecompressRatio(t)
			withTestIdPRegistry(t)
			withLegacyLDAPAuthorityReset(t)
			prevProvider := cfg.snapshotAuthBackend().provider
			t.Cleanup(func() { cfg.SetProvider(prevProvider) })
			if err := idpRegistry.Upsert(ldapTestProfile("ldap-cutover-order", "Registry AD")); err != nil {
				t.Fatalf("Upsert: %v", err)
			}
			path := currentAdminSettingsPath()
			writeCutoverOrderFixture(t, path, false)
			installCutoverOrderLiveDefaults(t)
			saves := inlineAdminSettingsSavesForTest(t)
			if tc.retiredBeforeLoad {
				legacyLDAPRetiredFlag.Store(true)
			}

			LoadAdminSettings(path)
			adminSettingsSaveWG.Wait()

			// CONTROL: the live posture of this boot was always right.
			assertCutoverOrderPosture(t, "live after load",
				yaraGetEnabled(), yaraGetOnTimeout(), secscan.DecompressRatioLimit())
			if *saves != 1 {
				t.Errorf("cutover load requested %d omnibus saves, want exactly 1", *saves)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read persisted settings: %v", err)
			}
			var got AdminSettings
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatalf("parse persisted settings: %v", err)
			}
			if !got.LegacyLDAPRetired {
				t.Error("the cutover load did not persist legacy_ldap_retired")
			}
			// The next restart reads these.
			ratio := got.ScanDecompressRatioLimit
			if ratio == 0 {
				ratio = secscan.DefaultDecompressRatioLimit
			}
			assertCutoverOrderPosture(t, "persisted by the cutover save", got.YARAEnabled, got.YARAOnTimeout, ratio)
		})
	}
}

// NEGATIVE CONTROL: a node whose file already records the cutover does not
// re-save on every boot.
func TestLoadAdminSettings_DurableLegacyLDAPRetirementDoesNotSaveOnBoot(t *testing.T) {
	resetYARASettings(t)
	restoreScanDecompressRatio(t)
	withTestIdPRegistry(t)
	withLegacyLDAPAuthorityReset(t)
	prevProvider := cfg.snapshotAuthBackend().provider
	t.Cleanup(func() { cfg.SetProvider(prevProvider) })
	if err := idpRegistry.Upsert(ldapTestProfile("ldap-cutover-order", "Registry AD")); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	path := currentAdminSettingsPath()
	writeCutoverOrderFixture(t, path, true)
	installCutoverOrderLiveDefaults(t)
	saves := inlineAdminSettingsSavesForTest(t)
	legacyLDAPRetiredFlag.Store(true)

	LoadAdminSettings(path)
	adminSettingsSaveWG.Wait()

	if !legacyLDAPRetired() {
		t.Fatal("durable sentinel not applied")
	}
	if *saves != 0 {
		t.Errorf("load of an already-retired node requested %d omnibus saves, want 0", *saves)
	}
}
