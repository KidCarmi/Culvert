package main

// mgmt_surface_engines_test.go — the engines of the Management Surface
// Contract binding rows proxy.security.ssl_bypass and
// proxy.policy.default_action (ADR-0066, product contract MGT-001). The
// harness that drives them is mgmt_surface_harness_test.go; their data-path
// probes are in mgmt_surface_datapath_test.go.

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/adminsettings"
	"github.com/KidCarmi/Culvert/internal/defaultaction"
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

// ── Engine: the policy default action (internal/defaultaction) ─────────────
//
// The owner is defaultPolicyActionState, an internal/defaultaction.Word in
// package main; admin_settings.json is its state file. Effective, State and
// Fingerprint read through that word only. Reload and ReloadState rebuild a
// fresh Word from the file with the owner's own pure decision
// (adminsettings.Load, defaultaction.Decide, Word.Set): no root call and no
// read of the live word, so they cannot echo it. The POL-007 effects of a
// non-canonical stored value (the fenced record, the counter, the log) are
// main's and stay out of the readers; Witness covers them for the harness's
// no-write guard.

// mgmtFreshDefaultAction is what a fresh process's owner enforces before any
// loader runs: the zero Word is deny.
const mgmtFreshDefaultAction = "deny"

// mgmtOtherAction is the canonical action that is not a.
func mgmtOtherAction(a string) string {
	if a == "allow" {
		return "deny"
	}
	return "allow"
}

// mgmtLoadDefaultActionSettings reads the admin settings at path (zero
// settings when the file does not exist).
func mgmtLoadDefaultActionSettings(t *testing.T, path string) adminsettings.Settings {
	t.Helper()
	s, err := adminsettings.Load(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return adminsettings.Settings{}
	case err != nil:
		t.Fatalf("load admin settings %s: %v", path, err)
	}
	return s
}

// mgmtInstallDefaultAction points the admin-settings writer at dir and
// restores the live word from the file there as a fresh process does: the
// zero word's deny, then main's applyAdminDefaultAction (the function
// LoadAdminSettings applies the file's value with, POL-007 effects
// included). The path and the action are put back on cleanup.
func mgmtInstallDefaultAction(t *testing.T, dir string) []string {
	t.Helper()
	path := filepath.Join(dir, mgmtAdminSettingsFile)
	withAdminSettingsPathForTest(t, path)
	prev := defaultPolicyAction()
	t.Cleanup(func() { setDefaultPolicyAction(prev) })
	setDefaultPolicyAction(mgmtFreshDefaultAction)
	applyAdminDefaultAction(mgmtLoadDefaultActionSettings(t, path).DefaultAction)
	return []string{path}
}

// mgmtBootDefaultAction boots the owner as a fresh process of deployment s
// does: the zero word, the policy store initPolicy loads on the default
// deployment (it holds no rule: the harness never persists one, and the
// session's isolate restores the live rules), then main's two loaders of the
// action in startup order, the YAML/derivation shim (an empty action with no
// rule derives allow, POL-002) and the admin-settings restore at the
// production path. Everything else LoadAdminSettings restores is bound fresh
// and put back, as mgmtBootAdmission does.
func mgmtBootDefaultAction(t *testing.T, s *startupState) {
	t.Helper()
	mgmtBootDefaultActionOver(t, s, nil)
}

// mgmtBootDefaultActionOver is mgmtBootDefaultAction over a policy store
// holding rules.
func mgmtBootDefaultActionOver(t *testing.T, s *startupState, rules []PolicyRule) {
	t.Helper()
	bindFreshAdmissionOwners(t)
	withAdminSettingsPathForTest(t, currentAdminSettingsPath())
	durRestoreRewriteLoadState(t)
	origCommit, origAction := requireCommitEnabled(), defaultPolicyAction()
	t.Cleanup(func() { setRequireCommit(origCommit); setDefaultPolicyAction(origAction) })
	setDefaultPolicyAction(mgmtFreshDefaultAction)
	policyStore.ReplaceAll(rules)
	initRewriteAndDefaultAction(s)
	LoadAdminSettings(resolvePersistentAdminStateStartupConfig(dataDir).AdminSettingsPath)
}

// mgmtDefaultActionWitness is everything a reader must leave untouched: the
// whole packed word (its set counter moves on every set, even one that keeps
// the action) and POL-007's non-canonical record and per-source counters.
func mgmtDefaultActionWitness() string {
	return fmt.Sprintf("word=%d noncanonical=%p applied=%d,%d,%d", defaultPolicyActionState.Load(),
		noncanonicalDefaultActionState.Load(), noncanonicalDefaultActionApplied[0].Load(),
		noncanonicalDefaultActionApplied[1].Load(), noncanonicalDefaultActionApplied[2].Load())
}

func mgmtDefaultActionEngine() mgmtEngine {
	return mgmtEngine{
		Install: mgmtInstallDefaultAction,
		Body: func(_ *testing.T, _ *mgmtSession, v string) any {
			return map[string]any{"action": v} // the request DefaultActionControl sends (setDefaultAction)
		},
		Effective:   func(string) string { return defaultPolicyActionState.Action().String() },
		Fingerprint: func() string { return defaultPolicyActionState.Action().String() },
		Reload: func(t *testing.T, files []string, _ string) string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := &defaultaction.Word{}
			action, _ := defaultaction.Decide(s.DefaultAction)
			fresh.Set(action)
			return fresh.Action().String()
		},
		Audited: func(e *AuditEntry, v string) bool { return e.Action == "policy.default_action" && e.Object == v },
		Shadow: func() func() {
			// The owner is one process-wide word, not an object a copy can
			// stand in for: the write's apply is undone instead, after its
			// persist, audit and publish ran.
			live := defaultPolicyAction()
			return func() { setDefaultPolicyAction(live) }
		},
		Hold: func() func() {
			path, action := currentAdminSettingsPath(), defaultPolicyAction()
			return func() {
				adminSettingsMu.Lock()
				adminSettingsPath = path
				adminSettingsMu.Unlock()
				setDefaultPolicyAction(action)
			}
		},
		Diverge: func(v string) {
			if defaultPolicyAction() == v {
				setDefaultPolicyAction(mgmtOtherAction(v))
			}
		},
		Witness: mgmtDefaultActionWitness,
		// Disjoint from Valid[0] and from the boot default with no rules
		// (allow), so the first write and the restart are both visible.
		Seed:  []string{"deny"},
		State: func() []string { return strings.Fields(defaultPolicyActionState.Action().String()) },
		ReloadState: func(t *testing.T, files []string) []string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := &defaultaction.Word{}
			action, _ := defaultaction.Decide(s.DefaultAction)
			fresh.Set(action)
			return strings.Fields(fresh.Action().String())
		},
		// The owner has no empty state: a refusal that destroys it flips it.
		Wipe:      func() { setDefaultPolicyAction(mgmtOtherAction(defaultPolicyAction())) },
		Boot:      mgmtBootDefaultAction,
		Durable:   func() []string { return mgmtNonEmpty(currentAdminSettingsPath()) },
		Artifacts: []string{mgmtAdminSettingsFile},
		Persist: func(t *testing.T, files []string, values []string) {
			t.Helper()
			s := mgmtLoadDefaultActionSettings(t, files[0])
			s.DefaultAction = ""
			if len(values) > 0 {
				s.DefaultAction = values[len(values)-1]
			}
			mgmtPersistAdmission(t, files[0], s)
		},
		Synced: true,
		Probe:  mgmtDefaultActionProbe,
	}
}

// TestManagementSurfaceDefaultAction_EmptyValueThroughTheProxy pins, through
// main's production proxy handler, what a fresh process of the default
// deployment enforces for a request no rule matches when admin_settings.json
// leaves the default action empty, with and without configured rules, and
// that an explicit stored value wins over the rule count either way
// (POL-002, errata: an empty default action allows with zero rules and denies
// with rules; explicit configuration wins). The verdict is read off the wire
// and the request log (mgmtDefaultActionProbe), never off the owner.
func TestManagementSurfaceDefaultAction_EmptyValueThroughTheProxy(t *testing.T) {
	snapshotPolicyStoreForTest(t)
	keepDefaultPolicyAction(t)
	p := newMgmtProxy(t)
	unrelated := []PolicyRule{{Priority: 1, Name: "mgt001-unrelated", DestFQDN: "mgt001-unrelated.invalid", Action: ActionDrop}}
	for _, c := range []struct {
		name, stored string
		rules        []PolicyRule
		want         string
	}{
		{"empty with no rule allows", "", nil, "allow"},
		{"empty with a rule denies", "", unrelated, "deny"},
		{"explicit allow with a rule allows", "allow", unrelated, "allow"},
		{"explicit deny with no rule denies", "deny", nil, "deny"},
	} {
		t.Run(c.name, func(t *testing.T) {
			prev := dataDir
			t.Cleanup(func() { dataDir = prev })
			dataDir = t.TempDir()
			path := resolvePersistentAdminStateStartupConfig(dataDir).AdminSettingsPath
			mgmtPersistAdmission(t, path, adminsettings.Settings{DefaultAction: c.stored})
			mgmtBootDefaultActionOver(t, mgmtDefaultDeployment(), c.rules)
			if got := policyStore.ConfiguredRuleCount(); got != len(c.rules) {
				t.Fatalf("booted over %d rules, want %d: the case would not test the rule count", got, len(c.rules))
			}
			if got := mgmtDefaultActionProbe(t, p, ""); got != c.want {
				t.Errorf("stored default_action %q over %d rule(s): a request no rule matches is %q through the proxy, want %q", c.stored, len(c.rules), got, c.want)
			}
		})
	}
}
