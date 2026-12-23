package main

// admin_settings_rc3_saved_sentinel_test.go — ADR-0066 RC3: an
// administrator's explicit off, zero or empty value must survive a restart.
//
// LoadAdminSettings restored these settings only when they were "truthy"
// (rate limit > 0, IP-filter mode non-empty, a non-empty list, a true bool),
// so a value the admin turned OFF through the management plane was silently
// replaced at the next start by whatever config.yaml or a flag seeded. The
// fix generalises the TrustedProxyCIDRsSaved pattern: a per-surface *_saved
// sentinel makes the persisted value (zero included) authoritative on load;
// a settings file WITHOUT the sentinel (written by an earlier build, or a
// setting never saved by its door) keeps the historical truthy gate.
//
// Owner decision "per-setting, align trust": a sentinel is stamped only when
// THAT setting is saved by its own admin door (or installed whole by a
// rollback, import or HA adoption that carries it), never by an unrelated
// save, and stays stamped from then on. trusted_proxy_cidrs_saved, which
// every save used to stamp, follows the same rule.
//
// Every test here drives the real admin handler as an admin, then simulates
// a process restart through the production start-up path: fresh owners, the
// YAML parsed by loadFileConfig and applied by the production start-up
// resolvers and loaders (see rc3ApplyUIAccessPolicy for the one exception),
// then LoadAdminSettings.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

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

	// A new process: nothing survives in memory, the per-setting saved
	// claims included (LoadAdminSettings seeds them from the file).
	adminSettingClaims.Store(0)
	haPendingSettingClaims.Store(0)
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

// rc3ApplyUIAccessPolicy applies the allow-list, trusted-proxy and base-URL
// half of loadUIAccessPolicy with the same calls (no CLI value is set). The loader itself is not called:
// it also starts the IdP metadata watchdog on the process lifecycle context,
// a goroutine a test cannot stop, which outlives the test and races later
// tests' IdP registry writes. The resolver above is the production one.
func rc3ApplyUIAccessPolicy(cfg uiAccessPolicyStartupConfig) {
	if len(cfg.AllowList) > 0 {
		noteAccessCIDRResult(accessCIDRUIAllow, SetUIAllowedCIDRs(cfg.AllowList))
	}
	if len(cfg.TrustedProxyList) > 0 {
		noteAccessCIDRResult(accessCIDRTrustedProxy, SetTrustedProxyCIDRs(cfg.TrustedProxyList))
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
	stamps  []string    // the sentinel keys this door, and only it, stamps
}

// rc3NetworkStamps is what every POST /api/settings/network stamps: its body
// is a full replace of base_url, ui_sans, trust_forwarded_headers and
// trusted_proxy_cidrs.
var rc3NetworkStamps = []string{"network_settings_saved", "ui_sans_saved", "trusted_proxy_cidrs_saved"}

func rc3Cases() []rc3Case {
	return []rc3Case{
		{
			name:    "rate limit 0 (POST /api/security)",
			yaml:    "security:\n  rate_limit_rpm: 100\n",
			handler: apiSecurity, path: "/api/security",
			body:   map[string]any{"rateLimitRPM": 0},
			seeded: func() bool { return rl.Enabled() && rl.Limit() == 100 },
			off:    func() bool { return !rl.Enabled() && rl.Limit() == 0 },
			stamps: []string{"rate_limit_saved"},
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
			stamps: []string{"ip_filter_saved"},
		},
		{
			name:    "IP filter list cleared (POST /api/security ipList [])",
			yaml:    "security:\n  ip_filter_mode: block\n  ip_list: [\"192.0.2.10\", \"192.0.2.11\"]\n",
			handler: apiSecurity, path: "/api/security",
			body: map[string]any{"ipList": []string{}},
			seeded: func() bool {
				return ipf.Mode() == "block" && len(ipf.List()) == 2
			},
			off:    func() bool { return ipf.Mode() == "block" && len(ipf.List()) == 0 },
			stamps: []string{"ip_filter_saved"},
		},
		{
			name:    "IP filter turned off (POST /api/security ipFilterMode \"\")",
			yaml:    "security:\n  ip_filter_mode: block\n  ip_list: [\"192.0.2.10\"]\n",
			handler: apiSecurity, path: "/api/security",
			body:   map[string]any{"ipFilterMode": ""},
			seeded: func() bool { return ipf.Mode() == "block" && slices.Contains(ipf.List(), "192.0.2.10") },
			off:    func() bool { return ipf.Mode() == "" && slices.Contains(ipf.List(), "192.0.2.10") },
			stamps: []string{"ip_filter_saved"},
		},
		{
			name:    "connection limit disabled (POST /api/connlimit)",
			yaml:    "security:\n  max_conns_per_ip: 50\n",
			handler: apiConnLimit, path: "/api/connlimit",
			body:   map[string]any{"enabled": false},
			seeded: func() bool { return connLimiter.Enabled() && connLimiter.MaxPerIP() == 50 },
			off:    func() bool { return !connLimiter.Enabled() },
			stamps: []string{"conn_limit_saved"},
		},
		{
			name:    "forwarded-header trust off (POST /api/settings/network)",
			yaml:    "proxy:\n  trust_forwarded_headers: true\n",
			handler: apiNetworkSettings, path: "/api/settings/network",
			body:   map[string]any{"trust_forwarded_headers": false},
			seeded: func() bool { return trustForwardedHeaders },
			off:    func() bool { return !trustForwardedHeaders },
			stamps: rc3NetworkStamps,
		},
		{
			name:    "UI SANs cleared (POST /api/settings/network)",
			yaml:    "proxy:\n  ui_sans: [\"yaml-san.example\"]\n",
			handler: apiNetworkSettings, path: "/api/settings/network",
			body:   map[string]any{"ui_sans": []string{}},
			seeded: func() bool { return slices.Equal(uiExtraSANs, []string{"yaml-san.example"}) },
			off:    func() bool { return len(uiExtraSANs) == 0 },
			stamps: rc3NetworkStamps,
		},
		{
			name:    "base URL cleared (POST /api/settings/network)",
			yaml:    "proxy:\n  base_url: \"https://yaml.example\"\n",
			handler: apiNetworkSettings, path: "/api/settings/network",
			body:   map[string]any{"base_url": ""},
			seeded: func() bool { return proxyExternalBaseURL == "https://yaml.example" },
			off:    func() bool { return proxyExternalBaseURL == "" },
			stamps: rc3NetworkStamps,
		},
		{
			name:    "UI allow-list removed (POST /api/ui-allow-ips [])",
			yaml:    "ui_allow_ips: [\"10.0.0.0/8\"]\n",
			handler: apiUIAllowIPs, path: "/api/ui-allow-ips",
			body:   map[string]any{"ips": []string{}},
			seeded: func() bool { return slices.Equal(ListUIAllowedCIDRs(), []string{"10.0.0.0/8"}) },
			off:    func() bool { return len(ListUIAllowedCIDRs()) == 0 },
			stamps: []string{"ui_allow_ips_saved"},
		},
		{
			name:    "OTLP export disabled (POST /api/otlp endpoint \"\")",
			yaml:    "otlp_endpoint: \"https://otlp.rc3.invalid\"\n",
			handler: apiOTLPConfig, path: "/api/otlp",
			body:   map[string]any{"endpoint": ""},
			seeded: func() bool { return globalOTLP.Endpoint() == "https://otlp.rc3.invalid" },
			off:    func() bool { return !globalOTLP.Enabled() && globalOTLP.Endpoint() == "" },
			stamps: []string{"otlp_saved"},
		},
		{
			name:    "metrics token cleared (POST /api/metrics-config token \"\")",
			yaml:    "proxy:\n  metrics_token: \"yaml-token\"\n",
			handler: apiMetricsConfig, path: "/api/metrics-config",
			body:   map[string]any{"token": ""},
			seeded: func() bool { return metricsToken == "yaml-token" },
			off:    func() bool { return metricsToken == "" },
			stamps: []string{"metrics_token_saved"},
		},
		{
			// Not an RC3 sentinel: the existing trusted-proxy sentinel, now
			// stamped by its own door only ("align trust").
			name:    "trusted-proxy CIDRs cleared (POST /api/settings/network)",
			yaml:    "proxy:\n  trusted_proxy_cidrs: [\"10.0.0.0/8\"]\n",
			handler: apiNetworkSettings, path: "/api/settings/network",
			body:   map[string]any{"trusted_proxy_cidrs": []string{}},
			seeded: func() bool { return slices.Equal(ListTrustedProxyCIDRs(), []string{"10.0.0.0/8"}) },
			off:    func() bool { return len(ListTrustedProxyCIDRs()) == 0 },
			stamps: rc3NetworkStamps,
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

// TestRC3SavedSentinel_IPFilterOffByRollbackSurvivesRestart covers the other
// management door that can turn the IP filter OFF (mode ""): a configuration
// rollback to a version captured while the filter was off. (POST
// /api/security with ipFilterMode "" is a row of rc3Cases.)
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
	// The rollback replaced the filter whole, so it claims it; the version's
	// rate limit was 0, which a rollback does not apply, so that is not
	// claimed (per-setting stamping).
	rc3RequireStamps(t, settings, []string{"ip_filter_saved"})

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

// rc3PerSettingKeys are every sentinel stamped per setting: the RC3 ones and
// the trusted-proxy one ("align trust").
var rc3PerSettingKeys = append(slices.Clone(rc3SentinelKeys), "ui_sans_saved", "trusted_proxy_cidrs_saved")

// rc3FileSentinels reads which per-setting sentinels admin_settings.json
// carries as true.
func rc3FileSentinels(t *testing.T, path string) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, k := range rc3PerSettingKeys {
		if v, ok := m[k].(bool); ok && v {
			got[k] = true
		}
	}
	return got
}

// rc3RequireStamps fails unless the file carries exactly the given
// per-setting sentinels as true.
func rc3RequireStamps(t *testing.T, path string, want []string) {
	t.Helper()
	got := rc3FileSentinels(t, path)
	for _, k := range rc3PerSettingKeys {
		if got[k] != slices.Contains(want, k) {
			t.Errorf("%s = %v in admin_settings.json, want %v (want stamped exactly %v, file has %v)",
				k, got[k], slices.Contains(want, k), want, got)
		}
	}
}

// rc3UnrelatedSave saves the admin settings through a door that touches no
// gated setting (POST /api/settings/session-timeout) and restores the TTL.
func rc3UnrelatedSave(t *testing.T) {
	t.Helper()
	orig := getSessionTTL()
	t.Cleanup(func() { SetSessionTTL(orig) })
	rc3Door(t, apiSessionTimeout, "/api/settings/session-timeout", map[string]any{"hours": 9})
}

// rc3StripSentinels rewrites admin_settings.json as an earlier build wrote
// it: every field the save produced, without the RC3 sentinels (and without
// trusted_proxy_cidrs_saved, which a pre-sentinel build did not write
// either). It first requires the door's own sentinels to be present and
// true, which is the save-side assertion.
func rc3StripSentinels(t *testing.T, path string, stamps []string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range stamps {
		if v, ok := m[k].(bool); !ok || !v {
			t.Fatalf("the save did not stamp %s=true (got %v)", k, m[k])
		}
	}
	for _, k := range rc3PerSettingKeys {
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
// reproduces the RC3 loss. Upgrade half: an unrelated save on the new build
// must not stamp a sentinel into such a file (only a door does), so the
// YAML value is still live after a second restart.
func TestRC3SavedSentinel_LegacyFileKeepsTruthyRestore(t *testing.T) {
	for _, tc := range rc3Cases() {
		t.Run(tc.name, func(t *testing.T) {
			settings := rc3Env(t)
			rc3Boot(t, tc.yaml, settings)
			rc3Door(t, tc.handler, tc.path, tc.body)
			rc3StripSentinels(t, settings, tc.stamps)

			rc3Boot(t, tc.yaml, settings)
			if !tc.seeded() {
				t.Error("a sentinel-less (earlier-build) settings file no longer keeps the YAML value: the legacy truthy restore changed")
			}

			rc3UnrelatedSave(t)
			rc3RequireStamps(t, settings, nil)
			rc3Boot(t, tc.yaml, settings)
			if !tc.seeded() {
				t.Error("after an unrelated save on the new build, the earlier-build file pinned the setting: the YAML value is gone")
			}
		})
	}
}

// TestRC3SavedSentinel_PerSettingStamping: each door stamps its own
// sentinel(s) and no other, and a door that touches no gated setting stamps
// none. Before the owner's per-setting decision every save stamped all of
// them.
func TestRC3SavedSentinel_PerSettingStamping(t *testing.T) {
	for _, tc := range rc3Cases() {
		t.Run(tc.name, func(t *testing.T) {
			settings := rc3Env(t)
			rc3Boot(t, "", settings)
			rc3Door(t, tc.handler, tc.path, tc.body)
			rc3RequireStamps(t, settings, tc.stamps)
		})
	}
	t.Run("unrelated door (session timeout)", func(t *testing.T) {
		settings := rc3Env(t)
		rc3Boot(t, "", settings)
		rc3UnrelatedSave(t)
		rc3RequireStamps(t, settings, nil)
	})
}

// TestRC3SavedSentinel_UnrelatedSaveKeepsYAMLAuthority is the owner's
// scenario: on a default install (the setting off, zero or empty) an admin
// saves something else, and the operator later tightens the setting in
// config.yaml. The tightened value must be live after the restart. With a
// sentinel stamped by every save, the unrelated save pinned the default and
// the YAML change was ignored. Every other door in the table is tried as the
// unrelated save, plus the session-timeout door, which touches no gated
// setting at all.
func TestRC3SavedSentinel_UnrelatedSaveKeepsYAMLAuthority(t *testing.T) {
	cases := rc3Cases()
	for _, tc := range cases {
		t.Run(tc.name+" after session-timeout save", func(t *testing.T) {
			settings := rc3Env(t)
			rc3Boot(t, "", settings)
			rc3UnrelatedSave(t)
			rc3Boot(t, tc.yaml, settings) // the operator tightened config.yaml
			if !tc.seeded() {
				t.Error("an unrelated save pinned the default: the tightened config.yaml value is ignored after a restart")
			}
		})
		for _, other := range cases {
			if rc3StampsOverlap(tc.stamps, other.stamps) {
				continue // the same door, or one that saves this setting too
			}
			t.Run(tc.name+" after "+other.name, func(t *testing.T) {
				settings := rc3Env(t)
				rc3Boot(t, "", settings)
				rc3Door(t, other.handler, other.path, other.body)
				rc3Boot(t, tc.yaml, settings)
				if !tc.seeded() {
					t.Error("another setting's save pinned this one: the tightened config.yaml value is ignored after a restart")
				}
			})
		}
	}
}

// rc3StampsOverlap reports whether two doors stamp a common sentinel.
func rc3StampsOverlap(a, b []string) bool {
	for _, k := range a {
		if slices.Contains(b, k) {
			return true
		}
	}
	return false
}

// TestRC3SavedSentinel_ClaimSurvivesRestartAndUnrelatedSave: once a door
// stamped a sentinel it stays stamped. A restart reloads it and a later
// unrelated save writes it again, so the admin's off value still wins over
// config.yaml after the next restart.
func TestRC3SavedSentinel_ClaimSurvivesRestartAndUnrelatedSave(t *testing.T) {
	for _, tc := range rc3Cases() {
		t.Run(tc.name, func(t *testing.T) {
			settings := rc3Env(t)
			rc3Boot(t, tc.yaml, settings)
			rc3Door(t, tc.handler, tc.path, tc.body)
			rc3Boot(t, tc.yaml, settings)
			rc3UnrelatedSave(t)
			rc3RequireStamps(t, settings, tc.stamps)
			rc3Boot(t, tc.yaml, settings)
			if !tc.off() {
				t.Error("after a restart and an unrelated save, the admin's off value lost to config.yaml")
			}
		})
	}
}

// TestRC3SavedSentinel_TrustedProxyLegacySentinelKept: a file that already
// carries trusted_proxy_cidrs_saved, possibly from an unrelated save by an
// earlier build, cannot be told apart from a deliberate save. It stays
// honoured, and an unrelated save on this build keeps it.
func TestRC3SavedSentinel_TrustedProxyLegacySentinelKept(t *testing.T) {
	settings := rc3Env(t)
	if err := os.WriteFile(settings, []byte(`{"trusted_proxy_cidrs_saved":true,"trusted_proxy_cidrs":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const yaml = "proxy:\n  trusted_proxy_cidrs: [\"10.0.0.0/8\"]\n"
	rc3Boot(t, yaml, settings)
	if got := ListTrustedProxyCIDRs(); len(got) != 0 {
		t.Fatalf("an existing trusted_proxy_cidrs_saved file no longer wins: trusted %v, want the saved empty list", got)
	}
	rc3UnrelatedSave(t)
	rc3RequireStamps(t, settings, []string{"trusted_proxy_cidrs_saved"})
	rc3Boot(t, yaml, settings)
	if got := ListTrustedProxyCIDRs(); len(got) != 0 {
		t.Errorf("after an unrelated save the persisted trusted-proxy choice was dropped: trusted %v", got)
	}
}

// TestRC3SavedSentinel_ImportClaimsWhatItCarries: a configuration import
// claims a gated setting only when the backup carries it, mirroring its
// apply conditions (a positive rate limit, an IP-filter mode or entries, a
// connection cap).
func TestRC3SavedSentinel_ImportClaimsWhatItCarries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		backup map[string]any
		stamps []string
	}{
		{"rate limit only", map[string]any{"rateLimitRPM": 250}, []string{"rate_limit_saved"}},
		{"IP filter and connection cap", map[string]any{
			"ipFilterMode": "block", "ipList": []string{"192.0.2.7"}, "connLimitMaxPerIP": 20, "connLimitEnabled": false,
		}, []string{"ip_filter_saved", "conn_limit_saved"}},
		{"none of them", map[string]any{"rateLimitRPM": 0}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := rc3Env(t)
			snapshotPolicyStoreForTest(t)
			origDir := configVersions.Dir()
			configVersions.SetDirForTest(t.TempDir())
			t.Cleanup(func() { configVersions.SetDirForTest(origDir) })
			rc3Boot(t, "", settings)

			backup := map[string]any{"version": 1, "exportedAt": "2026-12-14T00:00:00Z"}
			for k, v := range tc.backup {
				backup[k] = v
			}
			rec := httptest.NewRecorder()
			apiConfigImport(rec, jsonReq(http.MethodPost, "/api/config/import?mode=merge", backup))
			if rec.Code != http.StatusOK {
				t.Fatalf("import = %d; body=%s", rec.Code, rec.Body.String())
			}
			adminSettingsSaveWG.Wait()
			rc3RequireStamps(t, settings, tc.stamps)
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
	// The enable branch of POST /api/connlimit claims the limit too. Its
	// restore alone cannot show that: an enabled limit with a cap is
	// restored by the legacy truthy gate whether or not it is stamped, so
	// the stamp is asserted directly.
	rc3RequireStamps(t, settings, []string{"rate_limit_saved", "conn_limit_saved"})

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
//
// Every door runs first so that every per-setting sentinel is stamped (one
// door stamps only its own).
func TestRC3SavedSentinel_BackupArchiveCarriesSentinels(t *testing.T) {
	settings := rc3Env(t)
	rc3Boot(t, "security:\n  rate_limit_rpm: 100\n", settings)
	for _, tc := range rc3Cases() {
		rc3Door(t, tc.handler, tc.path, tc.body)
	}
	rc3RequireStamps(t, settings, rc3PerSettingKeys)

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
	for _, k := range rc3PerSettingKeys {
		if v, ok := m[k].(bool); !ok || !v {
			t.Errorf("the archived admin_settings.json lost %s (got %v)", k, m[k])
		}
	}
	if v, ok := m["rate_limit_rpm"].(float64); !ok || v != 0 {
		t.Errorf("the archived admin_settings.json carries rate_limit_rpm %v, want an explicit 0", m["rate_limit_rpm"])
	}
}

// TestRC3SavedSentinel_OverriddenSurfacesNameTheNewSentinels: the
// config_source_precedence diagnostics row lists the surfaces a save pinned,
// so an operator learns that config.yaml edits to them are ignored. A bare
// save (no door) pins none of the per-setting surfaces; once each door has
// saved, all of them are named. (This test asserted that a bare save pinned
// every RC3 surface while every save stamped every sentinel; the owner's
// per-setting decision reverses that.)
func TestRC3SavedSentinel_OverriddenSurfacesNameTheNewSentinels(t *testing.T) {
	names := []string{"rate limit", "IP filter", "connection limit",
		"network settings (base URL, forwarded-header trust)", "UI SANs", "admin-UI IP allow-list",
		"OTLP export", "metrics token", "trusted-proxy CIDRs"}
	settings := rc3Env(t)
	rc3Boot(t, "", settings)
	if err := SaveAdminSettings(); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if slices.Contains(AdminSettingsOverriddenSurfaces(), n) {
			t.Errorf("a save that no door made names %q as overridden", n)
		}
	}
	s := rc3ReadSettings(t, settings)
	if s.RateLimitSaved || s.IPFilterSaved || s.ConnLimitSaved || s.NetworkSettingsSaved ||
		s.UIAllowIPsSaved || s.OTLPSaved || s.MetricsTokenSaved || s.TrustedProxyCIDRsSaved || s.UISANsSaved {
		t.Errorf("a save that no door made stamped a per-setting sentinel: %+v", s)
	}

	for _, tc := range rc3Cases() {
		rc3Door(t, tc.handler, tc.path, tc.body)
	}
	got := AdminSettingsOverriddenSurfaces()
	for _, n := range names {
		if !slices.Contains(got, n) {
			t.Errorf("overridden surfaces %v do not name %q after its door saved", got, n)
		}
	}
}

// TestRC3SavedSentinel_HAPromotionStampsAdoptedSettings: a standby that
// adopted the leader's configuration (rate limit 0, IP filter off, OTLP off,
// forwarded-header trust off) and is promoted persists it as its own (the
// durability PR8 handover save), sentinels included for the settings the
// snapshot carries whole. A restart as leader then keeps the adopted off
// values instead of reviving the node's own boot settings and publishing
// them fleet-wide. The connection limit (cap only, enablement node-local)
// and the node-local settings the snapshot does not carry are not stamped.
func TestRC3SavedSentinel_HAPromotionStampsAdoptedSettings(t *testing.T) {
	path := handoverSetup(t) // the node's own file: rate limit 100, no sentinel
	origTrust, origBase := trustForwardedHeaders, proxyExternalBaseURL
	t.Cleanup(func() { trustForwardedHeaders, proxyExternalBaseURL = origTrust, origBase })
	if durRunApplyC(t, ConfigSnapshot{RateLimitRPM: 0}, durApplyRow{}, true) {
		t.Fatal("applyHABundle refused the bundle")
	}
	adminSettingsSaveWG.Wait()
	rc3RequireStamps(t, path, nil) // control: the follower apply writes nothing

	// A standby accepts admin writes. An unrelated save there must not stamp
	// the leader's adopted values as this node's own choice: until a
	// promotion they are pending claims only.
	if err := SaveAdminSettings(); err != nil {
		t.Fatal(err)
	}
	rc3RequireStamps(t, path, nil)

	h := standbyWith(func() error { return nil })
	if err := h.PromoteManually(); err != nil {
		t.Fatalf("PromoteManually: %v", err)
	}
	rc3RequireStamps(t, path, []string{"rate_limit_saved", "ip_filter_saved", "otlp_saved", "network_settings_saved"})

	// "Restart as leader" with the node's own config.yaml rate limit 100.
	bindFreshAdmissionOwners(t)
	rl.Configure(100, time.Minute)
	origRequireCommit := requireCommitEnabled()
	t.Cleanup(func() { setRequireCommit(origRequireCommit) })
	durRestoreRewriteLoadState(t)
	t.Cleanup(rewriter.Snapshot())
	origDefault := defaultPolicyAction()
	t.Cleanup(func() { setDefaultPolicyAction(origDefault) })
	s := rc3ReadSettings(t, path)
	applyAdminSecurity(&s)
	if rl.Enabled() || rl.Limit() != 0 {
		t.Errorf("after a restart as leader the rate limit is enabled %v limit %d, want the adopted 0", rl.Enabled(), rl.Limit())
	}
}

// TestRC3SavedSentinel_DataPlaneApplyClaimsNothing is the negative control
// for the HA claim: a data plane applying a control-plane snapshot does not
// own that configuration (its admin_settings.json is not the source of truth
// for CP-pushed values), so a later local save stamps nothing.
func TestRC3SavedSentinel_DataPlaneApplyClaimsNothing(t *testing.T) {
	path := handoverSetup(t)
	if durRunApplyB(t, ConfigSnapshot{RateLimitRPM: 0}) {
		t.Fatal("applyConfigSnapshot refused the snapshot")
	}
	if err := SaveAdminSettings(); err != nil {
		t.Fatal(err)
	}
	rc3RequireStamps(t, path, nil)
}

// rc3ReloadYAML is a SIGHUP reload of the distributed settings: the real
// loadFileConfig, then applyHotReloadDistributed.
func rc3ReloadYAML(t *testing.T, yaml string) {
	t.Helper()
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	fc, err := loadFileConfig(yamlPath)
	if err != nil {
		t.Fatalf("loadFileConfig: %v", err)
	}
	applyHotReloadDistributed(fc)
}

// TestRC3SavedSentinel_ReloadAgreesWithRestart: once the admin saved a
// setting (its sentinel stamped), a SIGHUP reload of an edited config.yaml
// must leave the same value live that a restart with that file restores.
// Before, the reload installed the YAML value in memory; the next restart
// then brought the admin's saved value back, or, if an unrelated save had
// captured the reloaded value in between, kept the YAML value for good.
// The unowned row is the control: a setting no door saved still follows a
// reload, and the restart agrees.
func TestRC3SavedSentinel_ReloadAgreesWithRestart(t *testing.T) {
	type row struct {
		name           string
		boot, reloaded string
		door           func(t *testing.T)
		probe          func() string
		want           string
	}
	rows := []row{
		{
			name: "rate limit 0 saved, reload sets 50",
			boot: "security:\n  rate_limit_rpm: 100\n", reloaded: "security:\n  rate_limit_rpm: 50\n",
			door:  func(t *testing.T) { rc3Door(t, apiSecurity, "/api/security", map[string]any{"rateLimitRPM": 0}) },
			probe: func() string { return fmt.Sprintf("enabled=%v limit=%d", rl.Enabled(), rl.Limit()) },
			want:  "enabled=false limit=0",
		},
		{
			name:     "IP filter saved in block mode, reload sets allow",
			boot:     "security:\n  ip_filter_mode: block\n  ip_list: [\"192.0.2.10\", \"192.0.2.11\"]\n",
			reloaded: "security:\n  ip_filter_mode: allow\n  ip_list: [\"192.0.2.10\", \"192.0.2.11\"]\n",
			door:     func(t *testing.T) { rc3Door(t, apiSecurity, "/api/security", map[string]any{"ipRemove": "192.0.2.10"}) },
			probe:    func() string { return "mode=" + ipf.Mode() },
			want:     "mode=block",
		},
		{
			name: "control: rate limit never saved, reload sets 50",
			boot: "", reloaded: "security:\n  rate_limit_rpm: 50\n",
			door:  func(t *testing.T) { rc3UnrelatedSave(t) },
			probe: func() string { return fmt.Sprintf("enabled=%v limit=%d", rl.Enabled(), rl.Limit()) },
			want:  "enabled=true limit=50",
		},
	}
	for _, r := range rows {
		for _, unrelatedSave := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s (unrelated save before restart: %v)", r.name, unrelatedSave), func(t *testing.T) {
				settings := rc3Env(t)
				rc3Boot(t, r.boot, settings)
				r.door(t)
				rc3ReloadYAML(t, r.reloaded)
				afterReload := r.probe()
				if unrelatedSave {
					rc3UnrelatedSave(t)
				}
				rc3Boot(t, r.reloaded, settings)
				afterRestart := r.probe()
				if afterReload != afterRestart {
					t.Errorf("reload and restart disagree: after the reload %s, after a restart with the same config.yaml %s", afterReload, afterRestart)
				}
				if afterRestart != r.want {
					t.Errorf("after the restart %s, want %s", afterRestart, r.want)
				}
			})
		}
	}
}

// TestRC3SavedSentinel_StandbyReplayClaimsForPromotion: a restarted standby
// replays the last leader bundle from disk (durability PR7); that adoption
// is pending too, and a promotion before the next sync stamps it.
func TestRC3SavedSentinel_StandbyReplayClaimsForPromotion(t *testing.T) {
	path := handoverSetup(t)
	isolateHAStandbyBundle(t)
	resetReplicatedLeaderVersion(t)
	origCS := globalConfigStore
	globalConfigStore = &ConfigStore{}
	t.Cleanup(func() { globalConfigStore = origCS })
	origTrust, origBase := trustForwardedHeaders, proxyExternalBaseURL
	t.Cleanup(func() { trustForwardedHeaders, proxyExternalBaseURL = origTrust, origBase })
	persistHAStandbyBundle(&HAStateBundle{Version: 9001, Config: ConfigSnapshot{Version: 9001, RateLimitRPM: 0}})
	isolateHAStandbyBundle(t) // a fresh boot: no in-memory state, the file stays

	if outcome, reason, _ := replayHAStandbyBundleOutcome(); outcome != "replayed" {
		t.Fatalf("replay outcome %q (%q), want replayed", outcome, reason)
	}
	if err := SaveAdminSettings(); err != nil {
		t.Fatal(err)
	}
	rc3RequireStamps(t, path, nil) // pending only until a promotion

	h := standbyWith(func() error { return nil })
	if err := h.PromoteManually(); err != nil {
		t.Fatalf("PromoteManually: %v", err)
	}
	rc3RequireStamps(t, path, []string{"rate_limit_saved", "ip_filter_saved", "otlp_saved", "network_settings_saved"})
}

// TestRC3SavedSentinel_RollbackClaimsAnAppliedRateLimit: a rollback to a
// version with a positive rate limit applies it and claims it. The restore
// alone cannot show the claim (a positive saved limit wins through the
// legacy truthy gate too), so the stamp is asserted directly.
func TestRC3SavedSentinel_RollbackClaimsAnAppliedRateLimit(t *testing.T) {
	settings := rc3Env(t)
	snapshotPolicyStoreForTest(t)
	origDir := configVersions.Dir()
	configVersions.SetDirForTest(t.TempDir())
	t.Cleanup(func() { configVersions.SetDirForTest(origDir) })

	bindFreshAdmissionOwners(t)
	rl.Configure(250, time.Minute)
	saveConfigVersion("rc3-test", "test.baseline-rate-250")
	target := configVersions.Seq()

	rc3Boot(t, "security:\n  rate_limit_rpm: 100\n", settings)
	if rec := postRollback(t, target); rec.Code != http.StatusOK {
		t.Fatalf("rollback = %d; body=%s", rec.Code, rec.Body.String())
	}
	adminSettingsSaveWG.Wait()
	if rl.Limit() != 250 {
		t.Fatalf("control: rate limit %d after the rollback, want 250", rl.Limit())
	}
	if err := SaveAdminSettings(); err != nil { // the rollback leaves the limit runtime-only (CHAOS-46)
		t.Fatal(err)
	}
	rc3RequireStamps(t, settings, []string{"ip_filter_saved", "rate_limit_saved"})
}
