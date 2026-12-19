package main

// A feed configuration this binary cannot honour (a pre-F3 legacy mirror URL
// kept through migration, or a settings file written by a newer schema) must
// leave the feed off and must survive untouched. These tests pin two places
// where it did neither: a node's own export of a legacy mirror URL was refused
// whole by the import gate, so the backup could not be restored; and a
// newer-schema file was turned into an enabled feed against the built-in host,
// then had its URL erased by the next unrelated save.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// The pre-F3 appliance keeps its mirror URL through migration
// (saas_feed_migrate_test pins that it is NOT rewritten). Export must produce
// a backup this node's own import gate accepts.
func TestSaaSFeedUnhonourable_ExportOfLegacyMirrorURLIsReimportable(t *testing.T) {
	f3a2ResetFeedDurable(t)
	f3a2SwapOverrides(t)
	f3a2SwapRole(t, "standalone")
	const legacyMirror = "https://mirror.example.com/x.json"
	setSaaSFeedDurable(saasFeedDurable{Managed: true, Enabled: true, URL: legacyMirror, Protocol: saasFeedProtocolV1, SchemaVersion: saasStoreSchemaVersion})

	b := exportFullBackup(t)
	if err := validateSaaSFeedImport(&b); err != nil {
		t.Fatalf("this node's own export is refused by the import gate (whole import → 400): %v", err)
	}
	// The block is exported as this version enforces it, OFF, so an
	// explicit disable (or an unusable configuration) still reaches the target
	// instead of leaving an enabled target enabled.
	if b.SaaSFeedProtocol != saasFeedProtocolV1 || b.SaaSFeedEnabled || b.SaaSFeedURL != "" || !b.SaaSFeedManaged {
		t.Fatalf("unusable feed configuration not exported as managed and off: protocol=%q managed=%t enabled=%t url=%q",
			b.SaaSFeedProtocol, b.SaaSFeedManaged, b.SaaSFeedEnabled, b.SaaSFeedURL)
	}
}

func exportFullBackup(t *testing.T) configBackup {
	t.Helper()
	ctx := context.WithValue(context.Background(), uiRoleKey{}, RoleAdmin)
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/config/export", http.NoBody)
	w := httptest.NewRecorder()
	apiConfigExport(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("export status %d: %s", w.Code, w.Body.String())
	}
	var b configBackup
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	return b
}

// LoadAdminSettings says a newer feed-store schema fails CLOSED and leaves the
// file untouched. It only blanked the URL in memory, so (a) a newer-schema
// file pointing at a URL this binary cannot honour became an ENABLED feed
// against the built-in host, and (b) the next unrelated save rewrote the file
// with the URL erased, losing it for a later re-upgrade.
func TestSaaSFeedUnhonourable_SchemaTooNewFailsClosedAndIsNotClobbered(t *testing.T) {
	f3a2ResetFeedDurable(t)
	f3a2SwapOverrides(t)
	path := filepath.Join(t.TempDir(), "admin_settings.json")
	swapAdminSettingsPath(t, path)
	const newerURL = "https://mirror.example.com/v2/manifest.json"
	file := `{"saas_store_schema_version":2,"saas_feed_managed":true,"saas_feed_enabled":true,` +
		`"saas_feed_protocol":"signed_manifest_v1","saas_feed_url":"` + newerURL + `"}`
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	LoadAdminSettings(path)

	if cfg, err := resolvedSaaSFeedConfig(); err == nil && cfg.runtimeEnabled() {
		t.Errorf("schema-too-new load did not fail closed: feed runtime-enabled against %q (file configured %q)", cfg.URL, newerURL)
	}

	if err := SaveAdminSettings(); err != nil {
		t.Fatalf("save: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s AdminSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	if s.SaaSFeedURL != newerURL {
		t.Errorf("an unrelated save after a refused downgrade erased the newer-schema feed URL: persisted %q, want %q (schema marker now %d)", s.SaaSFeedURL, newerURL, s.SaaSStoreSchemaVersion)
	}
}

// Negative control for the export fix: a configuration this binary resolves
// is still exported in full, so the fix cannot pass by dropping the feed
// block from every backup.
func TestSaaSFeedUnhonourable_ResolvableConfigIsStillExported(t *testing.T) {
	f3a2ResetFeedDurable(t)
	f3a2SwapOverrides(t)
	f3a2SwapRole(t, "standalone")
	setSaaSFeedDurable(saasFeedDurable{Managed: true, Enabled: false, URL: builtinSaaSFeedURL, Protocol: saasFeedProtocolV1, RefreshSeconds: 7200, SchemaVersion: saasStoreSchemaVersion})

	ctx := context.WithValue(context.Background(), uiRoleKey{}, RoleAdmin)
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/config/export", http.NoBody)
	w := httptest.NewRecorder()
	apiConfigExport(w, r)
	var b configBackup
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if b.SaaSFeedProtocol != saasFeedProtocolV1 || !b.SaaSFeedManaged || b.SaaSFeedEnabled || b.SaaSFeedRefreshSeconds != 7200 {
		t.Fatalf("a resolvable feed configuration was not exported as configured: protocol=%q managed=%t enabled=%t refresh=%d",
			b.SaaSFeedProtocol, b.SaaSFeedManaged, b.SaaSFeedEnabled, b.SaaSFeedRefreshSeconds)
	}
}

// A newer schema is refused whatever its URL: this binary does not know what
// the newer fields mean, so even the official URL must not enable the feed.
func TestSaaSFeedUnhonourable_SchemaTooNewWithOfficialURLStaysOff(t *testing.T) {
	f3a2ResetFeedDurable(t)
	f3a2SwapOverrides(t)
	path := filepath.Join(t.TempDir(), "admin_settings.json")
	swapAdminSettingsPath(t, path)
	file := `{"saas_store_schema_version":2,"saas_feed_managed":true,"saas_feed_enabled":true,` +
		`"saas_feed_protocol":"signed_manifest_v1","saas_feed_url":"` + builtinSaaSFeedURL + `"}`
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	LoadAdminSettings(path)
	if cfg, err := resolvedSaaSFeedConfig(); err == nil && cfg.runtimeEnabled() {
		t.Fatal("a newer-schema feed configuration was enabled by a binary that does not support that schema")
	}
}

// The scheduler resolves the node-local configuration through
// resolveFeedAuthority, not the admin view. It must refuse a newer schema too,
// or the view reports the feed off while the scheduler fetches.
func TestSaaSFeedUnhonourable_SchedulerRefusesNewerSchema(t *testing.T) {
	d := saasFeedDurable{Managed: true, Enabled: true, URL: builtinSaaSFeedURL, Protocol: saasFeedProtocolV1}
	for _, tc := range []struct {
		schema int
		want   bool
	}{{saasStoreSchemaVersion, true}, {saasStoreSchemaVersion + 1, false}} {
		d.SchemaVersion = tc.schema
		res := resolveFeedAuthority(resolveFeedAuthorityInput{Authority: authorityStandalone, Durable: d})
		if got := res.Config.runtimeEnabled(); got != tc.want {
			t.Errorf("schema %d: scheduler runtime-enabled=%t, want %t (%s)", tc.schema, got, tc.want, res.Detail)
		}
	}
}

// An explicit settings PUT is a full reconfiguration in THIS binary's schema.
// It must take effect on a node whose file carries a newer schema, or the only
// way back is a hand edit.
func TestSaaSFeedUnhonourable_PUTReconfiguresNewerSchemaNode(t *testing.T) {
	f3a2ResetFeedDurable(t)
	f3a2SwapOverrides(t)
	path := filepath.Join(t.TempDir(), "admin_settings.json")
	swapAdminSettingsPath(t, path)
	f3a2IsolateConfigWriters(t)
	f3a2SwapRole(t, "standalone")
	setSaaSFeedDurable(saasFeedDurable{Managed: true, Enabled: false, URL: builtinSaaSFeedURL, Protocol: saasFeedProtocolV1, SchemaVersion: saasStoreSchemaVersion + 1})

	if w := dispatchSettings(RoleAdmin, http.MethodPut, `{"managed":true,"enabled":true}`); w.Code != http.StatusOK {
		t.Fatalf("PUT: got %d (%s)", w.Code, w.Body.String())
	}
	cfg, err := resolvedSaaSFeedConfig()
	if err != nil || !cfg.runtimeEnabled() {
		t.Fatalf("an explicit PUT on a newer-schema node did not take effect: cfg=%+v err=%v", cfg, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s AdminSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	if s.SaaSStoreSchemaVersion != saasStoreSchemaVersion {
		t.Fatalf("PUT persisted schema %d, want this binary's %d (it would fail again after a restart)", s.SaaSStoreSchemaVersion, saasStoreSchemaVersion)
	}
}

// A control plane whose own configuration does not resolve has its feed off.
// It must not publish enabled=true to its data planes, which would overlay it
// onto their own URL and fetch while the control plane has failed closed.
func TestSaaSFeedUnhonourable_ControlPlanePublishesUnresolvableFeedAsOff(t *testing.T) {
	f3a2ResetFeedDurable(t)
	f3a2SwapRole(t, "control-plane")
	for name, d := range map[string]saasFeedDurable{
		"newer schema":  {Managed: true, Enabled: true, URL: builtinSaaSFeedURL, Protocol: saasFeedProtocolV1, SchemaVersion: saasStoreSchemaVersion + 1},
		"legacy mirror": {Managed: true, Enabled: true, URL: "https://mirror.example.com/x.json", Protocol: saasFeedProtocolV1, SchemaVersion: saasStoreSchemaVersion},
	} {
		setSaaSFeedDurable(d)
		snap := CurrentConfigSnapshot()
		if snap.SaaSFeedEnabled == nil || *snap.SaaSFeedEnabled {
			t.Errorf("%s: control plane published saas_feed_enabled=true (or absent) for a configuration it does not run", name)
		}
	}
	setSaaSFeedDurable(saasFeedDurable{Managed: true, Enabled: true, URL: builtinSaaSFeedURL, Protocol: saasFeedProtocolV1, SchemaVersion: saasStoreSchemaVersion})
	if snap := CurrentConfigSnapshot(); snap.SaaSFeedEnabled == nil || !*snap.SaaSFeedEnabled {
		t.Errorf("control: a resolvable enabled configuration was not published as enabled: %v", snap.SaaSFeedEnabled)
	}
}
