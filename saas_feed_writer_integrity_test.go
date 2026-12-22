package main

// The SaaS signed-feed configuration has one authority per node role and one
// meaning per value, on every writer: the settings PUT, config import,
// config-version rollback and the CP→DP snapshot. These tests pin three places
// where a writer disagreed with the PUT: rollback on a managed data plane
// replaced the control plane's configuration; rollback and import changed the
// configuration without waking the scheduler; and an interval too large to
// represent wrapped to the one-hour minimum instead of being rejected.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/catoverride"
)

// integritySwapScheduler installs a stub scheduler whose wake channel the
// test can observe (the production Wake() is a non-blocking send on it).
func integritySwapScheduler(t *testing.T) chan struct{} {
	t.Helper()
	prev := globalSaaSFeedScheduler
	wake := make(chan struct{}, 1)
	globalSaaSFeedScheduler = &saasFeedScheduler{wake: wake}
	t.Cleanup(func() { globalSaaSFeedScheduler = prev })
	return wake
}

// The settings PUT and the import both refuse feed changes on a managed data
// plane (409), and installSaaSFeedDurable's writer-domain comment says every
// local feed writer refuses there. Rollback must not install and persist a
// local feed configuration over the control plane's.
func TestSaaSFeedIntegrity_RollbackOnManagedDPDoesNotMutateFeedConfig(t *testing.T) {
	f3a2ResetFeedDurable(t)
	f3a2SwapOverrides(t)
	settingsPath := filepath.Join(t.TempDir(), "admin_settings.json")
	swapAdminSettingsPath(t, settingsPath)
	f3a2IsolateConfigWriters(t)
	f3a2SwapRole(t, "standalone")

	// Version recorded while standalone: feed explicitly enabled.
	setSaaSFeedDurable(saasFeedDurable{Managed: true, Enabled: true, URL: builtinSaaSFeedURL, Protocol: saasFeedProtocolV1, SchemaVersion: saasStoreSchemaVersion})
	saveConfigVersion("tester", "seed enabled")
	ver := configVersions.Seq()

	// Node now joins as a managed DP; the CP pushed an explicit disable.
	f3a2SwapRole(t, "data-plane")
	cpState := saasFeedDurable{Managed: true, Enabled: false, URL: builtinSaaSFeedURL, Protocol: saasFeedProtocolV1, RefreshSeconds: 86400, SchemaVersion: saasStoreSchemaVersion}
	setSaaSFeedDurable(cpState)
	// The node's settings file holds the CP's state before the rollback, so
	// the persisted check below reads a real file whether or not the
	// rollback writes it (on a managed DP every slice that persists to
	// admin_settings.json is control-plane-governed, so it need not).
	if err := SaveAdminSettings(); err != nil {
		t.Fatalf("seeding admin_settings.json: %v", err)
	}
	if _, err := os.Stat(settingsPath); err != nil {
		t.Fatalf("seeding admin_settings.json: %v", err)
	}

	body, _ := json.Marshal(map[string]any{"version": ver})
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/config/versions", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	rollbackConfigVersion(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("rollback on a managed DP must succeed for the node-owned surfaces: status %d: %s", w.Code, w.Body.String())
	}

	if got := getSaaSFeedDurable(); got != cpState {
		t.Errorf("rollback on a managed DP replaced the CP-authoritative feed config: got %+v, want %+v", got, cpState)
	}
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("admin_settings.json vanished during the rollback: %v", err)
	}
	var s AdminSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("admin_settings.json: %v", err)
	}
	if s.SaaSFeedEnabled {
		t.Errorf("rollback on a managed DP persisted saas_feed_enabled=true to admin_settings.json")
	}
}

// Rollback is a configuration change like the PUT, which wakes the scheduler
// so a disabled→enabled or interval change takes effect now rather than at
// the stale timer (up to the 24h default cadence).
func TestSaaSFeedIntegrity_RollbackFeedChangeWakesScheduler(t *testing.T) {
	f3a2ResetFeedDurable(t)
	f3a2SwapOverrides(t)
	swapAdminSettingsPath(t, filepath.Join(t.TempDir(), "admin_settings.json"))
	f3a2IsolateConfigWriters(t)
	f3a2SwapRole(t, "standalone")

	setSaaSFeedDurable(saasFeedDurable{Managed: true, Enabled: true, URL: builtinSaaSFeedURL, Protocol: saasFeedProtocolV1, SchemaVersion: saasStoreSchemaVersion})
	saveConfigVersion("tester", "seed enabled")
	ver := configVersions.Seq()
	setSaaSFeedDurable(saasFeedDurable{Managed: true, Enabled: false, URL: builtinSaaSFeedURL, Protocol: saasFeedProtocolV1, SchemaVersion: saasStoreSchemaVersion})

	wake := integritySwapScheduler(t)
	body, _ := json.Marshal(map[string]any{"version": ver})
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/config/versions", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	rollbackConfigVersion(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("rollback status %d: %s", w.Code, w.Body.String())
	}
	if d := getSaaSFeedDurable(); !d.Enabled {
		t.Fatalf("precondition: rollback did not re-enable the feed: %+v", d)
	}
	if len(wake) == 0 {
		t.Error("rollback changed the feed config (disabled→enabled) but never woke the signed-feed scheduler")
	}
}

// The same for config import.
func TestSaaSFeedIntegrity_ImportFeedChangeWakesScheduler(t *testing.T) {
	f3a2ResetFeedDurable(t)
	f3a2SwapOverrides(t)
	swapAdminSettingsPath(t, filepath.Join(t.TempDir(), "admin_settings.json"))
	f3a2IsolateConfigWriters(t)
	f3a2SwapRole(t, "standalone")
	setSaaSFeedDurable(saasFeedDurable{Managed: true, Enabled: false, URL: builtinSaaSFeedURL, Protocol: saasFeedProtocolV1, SchemaVersion: saasStoreSchemaVersion})

	wake := integritySwapScheduler(t)
	payload := `{"version":` + integrityJSONInt(configBackupVersion) + `,"saasFeedProtocol":"signed_manifest_v1","saasFeedManaged":true,"saasFeedEnabled":true,"saasFeedRefreshSeconds":3600}`
	ctx := context.WithValue(context.Background(), uiRoleKey{}, RoleAdmin)
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/config/import", strings.NewReader(payload))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	apiConfigImport(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("import status %d: %s", w.Code, w.Body.String())
	}
	if d := getSaaSFeedDurable(); !d.Enabled || d.RefreshSeconds != 3600 {
		t.Fatalf("precondition: import did not apply the feed config: %+v", d)
	}
	if len(wake) == 0 {
		t.Error("import changed the feed config (disabled→enabled, 24h→1h) but never woke the signed-feed scheduler")
	}
}

func integrityJSONInt(n int) string { b, _ := json.Marshal(n); return string(b) }

// The PUT cannot express an interval beyond time.Duration's range
// (ParseDuration overflows, 400), but import, the CP→DP snapshot validator and
// the resolver multiplied any positive int64 seconds without a bound: 10e9 s
// wrapped negative and was clamped to the one-hour MINIMUM, the opposite of
// the operator's intent, instead of being rejected.
func TestSaaSFeedIntegrity_RefreshOverflowRejectedNotWrappedToMinimum(t *testing.T) {
	const huge int64 = 10_000_000_000 // ≈317 years; × 1e9 overflows int64
	d, err := resolveFeedRefresh(huge)
	if err == nil && d < saasFeedDefaultRefresh {
		t.Errorf("resolveFeedRefresh(%d) = %v, nil: an out-of-range interval wrapped to below the default instead of being rejected", huge, d)
	}
	if err := validateSaaSFeedImport(&configBackup{SaaSFeedProtocol: saasFeedProtocolV1, SaaSFeedRefreshSeconds: huge}); err == nil {
		t.Errorf("import gate accepted saasFeedRefreshSeconds=%d (resolves to %v)", huge, d)
	}
	snap := ConfigSnapshot{SaaSFeedProtocol: saasFeedProtocolV1, SaaSFeedRefreshSeconds: huge}
	if err := validateConfigSnapshot(snap); err == nil {
		t.Errorf("CP→DP snapshot validator accepted saas_feed_refresh_seconds=%d", huge)
	}
	if _, perr := parseRefreshInterval("2562048h"); perr == nil {
		t.Logf("note: PUT parse accepted an out-of-range duration")
	}
}

// Category overrides are control-plane authority on a managed data plane too:
// the overrides PUT and the import refuse them there. Rollback replaced the
// CP's set with a locally recorded one and saved it, and the mismatch with the
// authority mirror's fingerprint then held the feed in WaitingForAuthority.
func TestSaaSFeedIntegrity_RollbackOnManagedDPDoesNotReplaceOverrides(t *testing.T) {
	f3a2ResetFeedDurable(t)
	ov := f3a2SwapOverrides(t)
	swapAdminSettingsPath(t, filepath.Join(t.TempDir(), "admin_settings.json"))
	f3a2IsolateConfigWriters(t)
	f3a2SwapRole(t, "standalone")

	if err := ov.ReplaceAll(catoverride.Overrides{Added: map[string]string{"local.example.com": "Business"}}); err != nil {
		t.Fatal(err)
	}
	saveConfigVersion("tester", "seed local overrides")
	ver := configVersions.Seq()

	f3a2SwapRole(t, "data-plane")
	cpSet := catoverride.Overrides{Added: map[string]string{"cp.example.com": "Business"}}
	if err := ov.ReplaceAllFromPeer(cpSet); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]any{"version": ver})
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/config/versions", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	rollbackConfigVersion(w, r)

	if got := ov.Get(); got.Added["cp.example.com"] == "" || got.Added["local.example.com"] != "" {
		t.Fatalf("rollback on a managed DP replaced the CP-authoritative category overrides: got %+v, want %+v", got, cpSet)
	}
	// resolveManagedDPAuthority compares this fingerprint with the authority
	// mirror's; a mismatch parks the feed in WaitingForAuthority until another
	// control-plane snapshot arrives. Equal means the feed keeps running.
	if got, want := saasFeedOverridesFingerprint(ov.Get()), saasFeedOverridesFingerprint(cpSet); got != want {
		t.Fatalf("rollback on a managed DP changed the overrides fingerprint (%s, mirror %s): the feed would wait for another control-plane snapshot", got, want)
	}
}
