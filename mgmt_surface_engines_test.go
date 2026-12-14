package main

// mgmt_surface_engines_test.go — the engine of the Management Surface
// Contract binding row proxy.security.ssl_bypass (ADR-0066, product contract
// MGT-001). The harness that drives it is mgmt_surface_harness_test.go; its
// data-path probe is in mgmt_surface_datapath_test.go.

import (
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
