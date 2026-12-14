package main

// mgmt_surface_engines_test.go — the engines of the Management Surface
// Contract binding rows proxy.security.ssl_bypass and
// proxy.policy.default_action (ADR-0066, product contract MGT-001). The
// harness that drives them is mgmt_surface_harness_test.go; their data-path
// probes are in mgmt_surface_datapath_test.go.

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/sslbypass"
)

// ── Engine: SSL-bypass patterns (internal/sslbypass) ───────────────────────

// mgmtSSLBypassProbeHost is the loopback probe host that SSL-bypass probe
// value v of the binding row names ("" for any other value): a dialable
// CONNECT target with a probe origin (mgmtProbeOrigins). It is a pure
// function of v, with no package state, so the engine's effective-state
// accessors and readers may call it (design §16.6, accessor rule).
func mgmtSSLBypassProbeHost(v string) string {
	switch v {
	case "127.0.0.2":
		return "127.0.0.2"
	case `~^127\.0\.0\.3$`:
		return "127.0.0.3"
	}
	return ""
}

// mgmtSSLBypassHost is the probe host of SSL-bypass probe value v.
func mgmtSSLBypassHost(t *testing.T, v string) string {
	t.Helper()
	h := mgmtSSLBypassProbeHost(v)
	if h == "" {
		t.Fatalf("SSL-bypass probe value %q names no probe host", v)
	}
	return h
}

// mgmtSSLBypassLoad returns a fresh matcher loaded from path.
func mgmtSSLBypassLoad(t *testing.T, path string) *SSLBypassMatcher {
	t.Helper()
	fresh := &SSLBypassMatcher{}
	if err := fresh.Load(path); err != nil {
		t.Fatalf("load SSL-bypass patterns: %v", err)
	}
	return fresh
}

func mgmtSSLBypassEngine() mgmtEngine {
	const file = "ssl_bypass.json"
	return mgmtEngine{
		Install: func(t *testing.T, dir string) []string {
			t.Helper()
			path := filepath.Join(dir, file)
			orig := sslBypass
			sslBypass = mgmtSSLBypassLoad(t, path)
			t.Cleanup(func() { sslBypass = orig })
			return []string{path}
		},
		Body: func(_ *testing.T, _ *mgmtSession, v string) any {
			return map[string]any{"pattern": v} // the request the legacy GUI's SSL-bypass control sends
		},
		// What the owner enforces for probe v: the pattern v itself when
		// the owner holds it and bypasses the probe host it names (as the
		// DPI row's Scan returns the pattern that matched), "" otherwise.
		// Read only through the owner sslBypass (design §16.6, accessor
		// rule), so no helper may take the probe and the owner together.
		Effective: func(v string) string {
			host := mgmtSSLBypassProbeHost(v)
			for _, p := range sslBypass.List() {
				if p == v && sslBypass.Matches(host) {
					return p
				}
			}
			return ""
		},
		Fingerprint: func() string { return strings.Join(sslBypass.List(), "\n") },
		// Reload and ReloadState read a fresh owner of the owning package
		// loaded from the state file, never the live one (reader rule).
		Reload: func(t *testing.T, files []string, v string) string {
			t.Helper()
			fresh := &sslbypass.Matcher{}
			if err := fresh.Load(files[0]); err != nil {
				t.Fatalf("reload SSL-bypass patterns: %v", err)
			}
			host := mgmtSSLBypassProbeHost(v)
			for _, p := range fresh.List() {
				if p == v && fresh.Matches(host) {
					return p
				}
			}
			return ""
		},
		Audited: func(e *AuditEntry, v string) bool { return e.Action == "ssl_bypass.add" && e.Detail == v },
		Shadow: func() func() {
			engine := sslBypass
			shadow := &SSLBypassMatcher{}
			_ = shadow.Set(engine.List())
			shadow.SetPathForTest(engine.Path())
			sslBypass = shadow
			return func() { sslBypass = engine }
		},
		Hold: func() func() {
			cur := sslBypass
			return func() { sslBypass = cur }
		},
		Seed:  []string{"mgt001-ssl-seed.example"},
		State: func() []string { return sslBypass.List() },
		ReloadState: func(t *testing.T, files []string) []string {
			t.Helper()
			fresh := &sslbypass.Matcher{}
			if err := fresh.Load(files[0]); err != nil {
				t.Fatalf("reload SSL-bypass patterns: %v", err)
			}
			return fresh.List()
		},
		Wipe:      func() { _ = sslBypass.Set(nil) },
		Boot:      mgmtBootInspectionRules,
		Durable:   func() []string { return mgmtNonEmpty(sslBypass.Path()) },
		Artifacts: []string{"ssl_bypass.json"},
		Relocate: func(fc *FileConfig, dir string) bool {
			fc.Proxy.SSLBypassFile = filepath.Join(dir, "ssl-bypass.json")
			return true
		},
		Persist: func(t *testing.T, files []string, values []string) {
			t.Helper()
			fresh := &SSLBypassMatcher{}
			if err := fresh.Set(values); err != nil {
				t.Fatalf("persist SSL-bypass patterns: %v", err)
			}
			fresh.SetPathForTest(files[0])
			if err := fresh.SaveErr(); err != nil {
				t.Fatalf("persist SSL-bypass patterns: %v", err)
			}
		},
		Synced: true,
		Probe:  mgmtSSLBypassProbe,
	}
}

// ── Engine: the policy default action (admin_settings.json) ────────────────

// mgmtSetAdminSettingsPath points the admin-settings store at path, under
// the lock LoadAdminSettings sets it under.
func mgmtSetAdminSettingsPath(path string) {
	adminSettingsMu.Lock()
	adminSettingsPath = path
	adminSettingsMu.Unlock()
}

// mgmtAdminSettingsPath is the admin-settings store's path.
func mgmtAdminSettingsPath() string {
	adminSettingsMu.Lock()
	defer adminSettingsMu.Unlock()
	return adminSettingsPath
}

// mgmtReadAdminSettings reads the settings file at path (zero settings when
// it does not exist).
func mgmtReadAdminSettings(t *testing.T, path string) AdminSettings {
	t.Helper()
	var s AdminSettings
	data, err := os.ReadFile(path) // #nosec G304 -- test-owned temp path
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return s
	case err != nil:
		t.Fatalf("read admin settings %s: %v", path, err)
	}
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatalf("parse admin settings %s: %v", path, err)
	}
	return s
}

// mgmtFreshDefaultAction is the action a fresh process's owner enforces
// before any loader runs: the zero defaultPolicyActionState word is deny.
const mgmtFreshDefaultAction = "deny"

// mgmtReloadDefaultAction is what a fresh owner loaded from the settings file
// enforces: the zero word's deny, then the file's default_action through
// applyAdminDefaultAction (the function LoadAdminSettings applies it with).
// The live owner is put back afterwards.
func mgmtReloadDefaultAction(t *testing.T, path string) string {
	t.Helper()
	live := defaultPolicyAction()
	defer setDefaultPolicyAction(live)
	setDefaultPolicyAction(mgmtFreshDefaultAction)
	applyAdminDefaultAction(mgmtReadAdminSettings(t, path).DefaultAction)
	return defaultPolicyAction()
}

// mgmtOtherAction is the canonical action that is not a.
func mgmtOtherAction(a string) string {
	if a == "allow" {
		return "deny"
	}
	return "allow"
}

func mgmtDefaultActionEngine() mgmtEngine {
	const file = "admin_settings.json"
	return mgmtEngine{
		Install: func(t *testing.T, dir string) []string {
			t.Helper()
			path := filepath.Join(dir, file)
			prevPath, prevAction := mgmtAdminSettingsPath(), defaultPolicyAction()
			t.Cleanup(func() {
				mgmtSetAdminSettingsPath(prevPath)
				setDefaultPolicyAction(prevAction)
			})
			mgmtSetAdminSettingsPath(path)
			setDefaultPolicyAction(mgmtFreshDefaultAction)
			applyAdminDefaultAction(mgmtReadAdminSettings(t, path).DefaultAction)
			return []string{path}
		},
		Body: func(_ *testing.T, _ *mgmtSession, v string) any {
			return map[string]any{"action": v} // the request DefaultActionControl sends (setDefaultAction)
		},
		Effective:   func(string) string { return defaultPolicyAction() },
		Fingerprint: defaultPolicyAction,
		Reload: func(t *testing.T, files []string, _ string) string {
			t.Helper()
			return mgmtReloadDefaultAction(t, files[0])
		},
		Audited: func(e *AuditEntry, v string) bool { return e.Action == "policy.default_action" && e.Object == v },
		Shadow: func() func() {
			// The owner is a process-wide word, not an object a copy can
			// stand in for: the write's apply is undone instead, after its
			// persist, audit and publish ran.
			live := defaultPolicyAction()
			return func() { setDefaultPolicyAction(live) }
		},
		Hold: func() func() {
			path, action := mgmtAdminSettingsPath(), defaultPolicyAction()
			return func() {
				mgmtSetAdminSettingsPath(path)
				setDefaultPolicyAction(action)
			}
		},
		Diverge: func(v string) {
			if defaultPolicyAction() == v {
				setDefaultPolicyAction(mgmtOtherAction(v))
			}
		},
		// Disjoint from Valid[0] and from the boot default with no rules
		// (allow), so the first write and the restart are both visible.
		Seed:  []string{"deny"},
		State: func() []string { return []string{defaultPolicyAction()} },
		ReloadState: func(t *testing.T, files []string) []string {
			t.Helper()
			return []string{mgmtReloadDefaultAction(t, files[0])}
		},
		// The owner has no empty state: a refusal that destroys it flips it.
		Wipe: func() { setDefaultPolicyAction(mgmtOtherAction(defaultPolicyAction())) },
		Boot: func(t *testing.T, s *startupState) {
			t.Helper()
			// A fresh process: the zero word, and the policy store
			// initPolicy loads on the default deployment, which holds no
			// rule (the harness never persists one; the session's isolate
			// restores the live rules). Then main's two loaders of the
			// action, in startup order: the YAML/derivation shim, and the
			// admin-settings restore at the production path.
			prevPath, prevAction := mgmtAdminSettingsPath(), defaultPolicyAction()
			t.Cleanup(func() {
				mgmtSetAdminSettingsPath(prevPath)
				setDefaultPolicyAction(prevAction)
			})
			setDefaultPolicyAction(mgmtFreshDefaultAction)
			policyStore.ReplaceAll(nil)
			initRewriteAndDefaultAction(s)
			LoadAdminSettings(resolvePersistentAdminStateStartupConfig(dataDir).AdminSettingsPath)
		},
		Durable:   func() []string { return mgmtNonEmpty(mgmtAdminSettingsPath()) },
		Artifacts: []string{"admin_settings.json"},
		Persist: func(t *testing.T, files []string, values []string) {
			t.Helper()
			s := mgmtReadAdminSettings(t, files[0])
			s.DefaultAction = ""
			if len(values) > 0 {
				s.DefaultAction = values[len(values)-1]
			}
			data, err := json.Marshal(s)
			if err != nil {
				t.Fatalf("persist default action: %v", err)
			}
			if err := os.WriteFile(files[0], data, 0o600); err != nil {
				t.Fatalf("persist default action: %v", err)
			}
		},
		Synced: true,
		Probe:  mgmtDefaultActionProbe,
	}
}
