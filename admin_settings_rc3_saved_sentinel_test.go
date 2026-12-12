package main

// admin_settings_rc3_saved_sentinel_test.go — ADR-0066 RC3: an
// administrator's explicit off, zero or empty value must survive a restart.
//
// LoadAdminSettings restored these settings only when they were "truthy"
// (rate limit > 0, IP-filter mode non-empty, a non-empty list, a true bool),
// so a value the admin turned OFF through the management plane was silently
// replaced at the next start by whatever config.yaml or a flag seeded. The
// fix generalises the TrustedProxyCIDRsSaved pattern: a per-surface *_saved
// sentinel, stamped by every save, makes the persisted value (zero included)
// authoritative on load; a settings file WITHOUT the sentinel (written by an
// earlier build) keeps the historical truthy gate.
//
// Every test here drives the real admin handler as an admin, then simulates
// a process restart through the production start-up path: fresh owners, the
// YAML parsed by loadFileConfig and applied by the production start-up
// resolvers and loaders (see rc3ApplyUIAccessPolicy for the one exception),
// then LoadAdminSettings.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KidCarmi/Culvert/internal/upstream/backupstrip"
)

// rc3Env snapshots every global the RC3 boots and doors write and restores
// it on cleanup, and binds admin_settings.json to a per-test temp file.
func rc3Env(t *testing.T) (settingsPath string) {
	t.Helper()
	withAdminSettingsDurableState(t)
	durRestoreRewriteLoadState(t)
	settingsPath = filepath.Join(t.TempDir(), "admin_settings.json")
	swapAdminSettingsPath(t, settingsPath)

	origConn := connLimiter
	origSANs, origTrust := uiExtraSANs, trustForwardedHeaders
	origBase := proxyExternalBaseURL
	origAllow := ListUIAllowedCIDRs()
	origTrusted := ListTrustedProxyCIDRs()
	origToken := metricsToken
	origOTLP, origOTLPTraces := globalOTLP, globalOTLPTraces
	origCommit := requireCommitEnabled()
	t.Cleanup(func() {
		adminSettingsSaveWG.Wait()
		globalOTLP.Stop()
		globalOTLPTraces.Stop()
		globalOTLP, globalOTLPTraces = origOTLP, origOTLPTraces
		connLimiter = origConn
		uiExtraSANs, trustForwardedHeaders = origSANs, origTrust
		proxyExternalBaseURL = origBase
		_ = SetUIAllowedCIDRs(origAllow)
		_ = SetTrustedProxyCIDRs(origTrusted)
		metricsToken = origToken
		setRequireCommit(origCommit)
	})
	return settingsPath
}

// rc3Boot simulates one process start: fresh owners for every RC3 surface,
// the YAML applied by the production start-up loaders (no CLI flags), then
// the admin-settings restore.
func rc3Boot(t *testing.T, yaml, settingsPath string) {
	t.Helper()
	adminSettingsSaveWG.Wait()

	// A new process: nothing survives in memory.
	bindFreshAdmissionOwners(t)
	connLimiter = newConnLimiter()
	uiExtraSANs, trustForwardedHeaders = nil, false
	proxyExternalBaseURL = ""
	_ = SetUIAllowedCIDRs(nil)
	_ = SetTrustedProxyCIDRs(nil)
	metricsToken = ""
	globalOTLP.Stop()
	globalOTLPTraces.Stop()
	globalOTLP, globalOTLPTraces = freshOTLPExporter(), freshOTLPSpanExporter()

	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	fc, err := loadFileConfig(yamlPath)
	if err != nil {
		t.Fatalf("loadFileConfig: %v", err)
	}
	// main.go resolves the IP mode and rate limit with no flag set as
	// firstStr("", fc.Security.IPFilterMode) and fc.Security.RateLimit.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if stop := loadConnAndRateLimit(resolveConnAndRateLimitStartupConfig(fc, fc.Security.IPFilterMode, fc.Security.RateLimit), ctx); stop != nil {
		t.Cleanup(stop)
	}
	loadUIExtras(resolveUIExtrasStartupConfig(fc, "", false))
	rc3ApplyUIAccessPolicy(resolveUIAccessPolicyStartupConfig(fc, "", "", ""))
	loadMetricsToken(resolveMetricsTokenStartupConfig(fc, ""))
	loadObservability(observabilityStartupConfig{OTLPEndpoint: fc.OTLPEndpoint})

	LoadAdminSettings(settingsPath)
}

// rc3ApplyUIAccessPolicy applies the allow-list and base-URL half of
// loadUIAccessPolicy with the same calls. The loader itself is not called:
// it also starts the IdP metadata watchdog on the process lifecycle context,
// a goroutine a test cannot stop, which outlives the test and races later
// tests' IdP registry writes. The resolver above is the production one.
func rc3ApplyUIAccessPolicy(cfg uiAccessPolicyStartupConfig) {
	if len(cfg.AllowList) > 0 {
		noteAccessCIDRResult(accessCIDRUIAllow, SetUIAllowedCIDRs(cfg.AllowList))
	}
	if cfg.BaseURL != "" {
		SetProxyBaseURL(cfg.BaseURL)
	}
}

// rc3Door calls an admin handler as RoleAdmin and requires a 2xx answer,
// then waits for any detached settings save the door started.
func rc3Door(t *testing.T, h http.HandlerFunc, path string, body any) {
	t.Helper()
	rec := httptest.NewRecorder()
	h(rec, jsonReq(http.MethodPost, path, body))
	if rec.Code < 200 || rec.Code > 299 {
		t.Fatalf("POST %s = %d, want 2xx; body=%s", path, rec.Code, rec.Body.String())
	}
	adminSettingsSaveWG.Wait()
}

// rc3Case is one RC3 surface: the YAML that seeds a non-zero value, the admin
// door that turns it off, and the probe that reads the live value.
type rc3Case struct {
	name    string
	yaml    string
	handler http.HandlerFunc
	path    string
	body    any
	seeded  func() bool // the YAML value is live
	off     func() bool // the admin's off/zero/empty value is live
}

func rc3Cases() []rc3Case {
	return []rc3Case{
		{
			name:    "rate limit 0 (POST /api/security)",
			yaml:    "security:\n  rate_limit_rpm: 100\n",
			handler: apiSecurity, path: "/api/security",
			body:   map[string]any{"rateLimitRPM": 0},
			seeded: func() bool { return rl.Enabled() && rl.Limit() == 100 },
			off:    func() bool { return !rl.Enabled() && rl.Limit() == 0 },
		},
		{
			name:    "IP filter entry removed (POST /api/security ipRemove)",
			yaml:    "security:\n  ip_filter_mode: block\n  ip_list: [\"192.0.2.10\", \"192.0.2.11\"]\n",
			handler: apiSecurity, path: "/api/security",
			body: map[string]any{"ipRemove": "192.0.2.10"},
			seeded: func() bool {
				return ipf.Mode() == "block" && slices.Contains(ipf.List(), "192.0.2.10")
			},
			off: func() bool {
				return ipf.Mode() == "block" && !slices.Contains(ipf.List(), "192.0.2.10") &&
					slices.Contains(ipf.List(), "192.0.2.11")
			},
		},
		{
			name:    "connection limit disabled (POST /api/connlimit)",
			yaml:    "security:\n  max_conns_per_ip: 50\n",
			handler: apiConnLimit, path: "/api/connlimit",
			body:   map[string]any{"enabled": false},
			seeded: func() bool { return connLimiter.Enabled() && connLimiter.MaxPerIP() == 50 },
			off:    func() bool { return !connLimiter.Enabled() },
		},
		{
			name:    "forwarded-header trust off (POST /api/settings/network)",
			yaml:    "proxy:\n  trust_forwarded_headers: true\n",
			handler: apiNetworkSettings, path: "/api/settings/network",
			body:   map[string]any{"trust_forwarded_headers": false},
			seeded: func() bool { return trustForwardedHeaders },
			off:    func() bool { return !trustForwardedHeaders },
		},
		{
			name:    "UI SANs cleared (POST /api/settings/network)",
			yaml:    "proxy:\n  ui_sans: [\"yaml-san.example\"]\n",
			handler: apiNetworkSettings, path: "/api/settings/network",
			body:   map[string]any{"ui_sans": []string{}},
			seeded: func() bool { return slices.Equal(uiExtraSANs, []string{"yaml-san.example"}) },
			off:    func() bool { return len(uiExtraSANs) == 0 },
		},
		{
			name:    "base URL cleared (POST /api/settings/network)",
			yaml:    "proxy:\n  base_url: \"https://yaml.example\"\n",
			handler: apiNetworkSettings, path: "/api/settings/network",
			body:   map[string]any{"base_url": ""},
			seeded: func() bool { return proxyExternalBaseURL == "https://yaml.example" },
			off:    func() bool { return proxyExternalBaseURL == "" },
		},
		{
			name:    "UI allow-list removed (POST /api/ui-allow-ips [])",
			yaml:    "ui_allow_ips: [\"10.0.0.0/8\"]\n",
			handler: apiUIAllowIPs, path: "/api/ui-allow-ips",
			body:   map[string]any{"ips": []string{}},
			seeded: func() bool { return slices.Equal(ListUIAllowedCIDRs(), []string{"10.0.0.0/8"}) },
			off:    func() bool { return len(ListUIAllowedCIDRs()) == 0 },
		},
		{
			name:    "OTLP export disabled (POST /api/otlp endpoint \"\")",
			yaml:    "otlp_endpoint: \"https://otlp.rc3.invalid\"\n",
			handler: apiOTLPConfig, path: "/api/otlp",
			body:   map[string]any{"endpoint": ""},
			seeded: func() bool { return globalOTLP.Endpoint() == "https://otlp.rc3.invalid" },
			off:    func() bool { return !globalOTLP.Enabled() && globalOTLP.Endpoint() == "" },
		},
		{
			name:    "metrics token cleared (POST /api/metrics-config token \"\")",
			yaml:    "proxy:\n  metrics_token: \"yaml-token\"\n",
			handler: apiMetricsConfig, path: "/api/metrics-config",
			body:   map[string]any{"token": ""},
			seeded: func() bool { return metricsToken == "yaml-token" },
			off:    func() bool { return metricsToken == "" },
		},
	}
}

// TestRC3SavedSentinel_AdminOffSurvivesRestart is the RC3 defect gate. Before
// the fix every row failed at the post-restart assertion: the YAML value came
// back.
func TestRC3SavedSentinel_AdminOffSurvivesRestart(t *testing.T) {
	for _, tc := range rc3Cases() {
		t.Run(tc.name, func(t *testing.T) {
			settings := rc3Env(t)

			rc3Boot(t, tc.yaml, settings)
			if !tc.seeded() {
				t.Fatal("control: the YAML value is not live after the first boot — the test would be vacuous")
			}
			rc3Door(t, tc.handler, tc.path, tc.body)
			if !tc.off() {
				t.Fatal("control: the admin door did not turn the setting off in memory")
			}

			rc3Boot(t, tc.yaml, settings) // restart, same config.yaml
			if !tc.off() {
				t.Errorf("RC3: the admin's off/empty value was lost on restart — config.yaml's value is live again")
			}
		})
	}
}

// TestRC3SavedSentinel_IPFilterOffByRollbackSurvivesRestart covers the one
// management door that can turn the IP filter OFF (mode ""): a configuration
// rollback to a version captured while the filter was off. (POST
// /api/security cannot express "off": ADR-0066 RC4, out of scope here.)
func TestRC3SavedSentinel_IPFilterOffByRollbackSurvivesRestart(t *testing.T) {
	settings := rc3Env(t)
	snapshotPolicyStoreForTest(t)
	origDir := configVersions.Dir()
	configVersions.SetDirForTest(t.TempDir())
	t.Cleanup(func() { configVersions.SetDirForTest(origDir) })

	const yaml = "security:\n  ip_filter_mode: allow\n  ip_list: [\"192.0.2.0/24\"]\n"

	// A version captured while the filter was off.
	bindFreshAdmissionOwners(t)
	saveConfigVersion("rc3-test", "test.baseline-filter-off")
	target := configVersions.Seq()

	rc3Boot(t, yaml, settings)
	if ipf.Mode() != "allow" {
		t.Fatalf("control: mode = %q after the first boot, want the YAML allow", ipf.Mode())
	}
	if rec := postRollback(t, target); rec.Code != http.StatusOK {
		t.Fatalf("rollback = %d; body=%s", rec.Code, rec.Body.String())
	}
	adminSettingsSaveWG.Wait()
	if ipf.Mode() != "" {
		t.Fatalf("control: mode = %q after the rollback, want off", ipf.Mode())
	}

	rc3Boot(t, yaml, settings)
	if ipf.Mode() != "" {
		t.Errorf("RC3: the IP filter the admin turned off by rollback is %q again after a restart", ipf.Mode())
	}
}

// rc3ReadSettings decodes the persisted admin_settings.json.
func rc3ReadSettings(t *testing.T, path string) AdminSettings {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s AdminSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// rc3SentinelKeys are the JSON keys of the RC3 saved-sentinels.
var rc3SentinelKeys = []string{
	"rate_limit_saved", "ip_filter_saved", "conn_limit_saved",
	"network_settings_saved", "ui_allow_ips_saved", "otlp_saved", "metrics_token_saved",
}

// rc3StripSentinels rewrites admin_settings.json as an earlier build wrote
// it: every field the save produced, without the RC3 sentinels. It first
// requires each sentinel to be present and true, which is the save-side
// assertion (every save stamps them).
func rc3StripSentinels(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range rc3SentinelKeys {
		if v, ok := m[k].(bool); !ok || !v {
			t.Fatalf("the save did not stamp %s=true (got %v)", k, m[k])
		}
		delete(m, k)
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestRC3SavedSentinel_LegacyFileKeepsTruthyRestore is the compatibility
// gate: the same admin_settings.json an earlier build wrote (no RC3
// sentinel) keeps today's restore, so the YAML/flag value is live after the
// restart exactly as before the change. It is also the negative control for
// the defect gate above: with the sentinels removed, the same sequence
// reproduces the RC3 loss.
func TestRC3SavedSentinel_LegacyFileKeepsTruthyRestore(t *testing.T) {
	for _, tc := range rc3Cases() {
		t.Run(tc.name, func(t *testing.T) {
			settings := rc3Env(t)
			rc3Boot(t, tc.yaml, settings)
			rc3Door(t, tc.handler, tc.path, tc.body)
			rc3StripSentinels(t, settings)

			rc3Boot(t, tc.yaml, settings)
			if !tc.seeded() {
				t.Error("a sentinel-less (earlier-build) settings file no longer keeps the YAML value: the legacy truthy restore changed")
			}
		})
	}
}

// TestRC3SavedSentinel_SavedNonZeroStillWins pins the unchanged half: a
// non-zero value the admin saved still replaces the YAML value on restart,
// now through the sentinel branch.
func TestRC3SavedSentinel_SavedNonZeroStillWins(t *testing.T) {
	settings := rc3Env(t)
	const yaml = "security:\n  rate_limit_rpm: 100\n  max_conns_per_ip: 50\n"
	rc3Boot(t, yaml, settings)
	rc3Door(t, apiSecurity, "/api/security", map[string]any{"rateLimitRPM": 250})
	rc3Door(t, apiConnLimit, "/api/connlimit", map[string]any{"maxPerIP": 75})

	rc3Boot(t, yaml, settings)
	if !rl.Enabled() || rl.Limit() != 250 {
		t.Errorf("rate limit after restart = enabled %v limit %d, want the saved 250", rl.Enabled(), rl.Limit())
	}
	if !connLimiter.Enabled() || connLimiter.MaxPerIP() != 75 {
		t.Errorf("connection limit after restart = enabled %v max %d, want the saved 75", connLimiter.Enabled(), connLimiter.MaxPerIP())
	}
}

// TestRC3SavedSentinel_InvalidPersistedValueKeepsStartupValue: no door can
// save a negative rate limit or an enabled connection limit without a cap,
// so such a value is a hand-edited or corrupt file. The sentinel must not
// let it switch a limiter off; the start-up value stays.
func TestRC3SavedSentinel_InvalidPersistedValueKeepsStartupValue(t *testing.T) {
	settings := rc3Env(t)
	if err := os.WriteFile(settings, []byte(`{"rate_limit_saved":true,"rate_limit_rpm":-5,`+
		`"conn_limit_saved":true,"conn_limit_enabled":true,"conn_limit_max_per_ip":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rc3Boot(t, "security:\n  rate_limit_rpm: 100\n  max_conns_per_ip: 50\n", settings)
	if !rl.Enabled() || rl.Limit() != 100 {
		t.Errorf("a negative persisted rate limit changed the limiter: enabled %v limit %d, want the start-up 100", rl.Enabled(), rl.Limit())
	}
	if !connLimiter.Enabled() || connLimiter.MaxPerIP() != 50 {
		t.Errorf("an enabled-without-cap persisted connection limit changed the limiter: enabled %v max %d, want the start-up 50",
			connLimiter.Enabled(), connLimiter.MaxPerIP())
	}
}

// TestRC3SavedSentinel_BackupArchiveCarriesSentinels: the backup archives
// admin_settings.json through backupstrip.Strip (2F-D sanitisation). The
// sentinels must survive it, or a restored backup would silently fall back
// to the legacy truthy restore and lose every saved off value.
func TestRC3SavedSentinel_BackupArchiveCarriesSentinels(t *testing.T) {
	settings := rc3Env(t)
	rc3Boot(t, "security:\n  rate_limit_rpm: 100\n", settings)
	rc3Door(t, apiSecurity, "/api/security", map[string]any{"rateLimitRPM": 0})

	raw, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	archived, _, err := backupstrip.Strip(raw)
	if err != nil {
		t.Fatalf("backupstrip.Strip: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(archived, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range rc3SentinelKeys {
		if v, ok := m[k].(bool); !ok || !v {
			t.Errorf("the archived admin_settings.json lost %s (got %v)", k, m[k])
		}
	}
	if v, ok := m["rate_limit_rpm"].(float64); !ok || v != 0 {
		t.Errorf("the archived admin_settings.json carries rate_limit_rpm %v, want an explicit 0", m["rate_limit_rpm"])
	}
}

// TestRC3SavedSentinel_OverriddenSurfacesNameTheNewSentinels: the
// config_source_precedence diagnostics row lists the surfaces a save now
// pins, so an operator learns that config.yaml edits to them are ignored.
func TestRC3SavedSentinel_OverriddenSurfacesNameTheNewSentinels(t *testing.T) {
	settings := rc3Env(t)
	rc3Boot(t, "", settings)
	if err := SaveAdminSettings(); err != nil {
		t.Fatal(err)
	}
	got := AdminSettingsOverriddenSurfaces()
	for _, want := range []string{"rate limit", "IP filter", "connection limit",
		"network settings (base URL, UI SANs, forwarded-header trust)", "admin-UI IP allow-list",
		"OTLP export", "metrics token"} {
		if !slices.Contains(got, want) {
			t.Errorf("overridden surfaces %v do not name %q after a save", got, want)
		}
	}
	s := rc3ReadSettings(t, settings)
	if !s.RateLimitSaved || !s.IPFilterSaved || !s.ConnLimitSaved || !s.NetworkSettingsSaved ||
		!s.UIAllowIPsSaved || !s.OTLPSaved || !s.MetricsTokenSaved {
		t.Errorf("a save did not stamp every RC3 sentinel: %+v", s)
	}
}
