package main

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/audit"
	"github.com/KidCarmi/Culvert/internal/configver"
)

// ADR-0066 RC6: a SIGHUP reload changes the running configuration through a
// host path. It must leave the trace an admin write leaves: one attributable
// audit entry naming what changed, a configuration version when versioned
// state changed, and a publish so the fleet runs what the control plane runs.
// Before this, the reload only logged: no audit, no version, and a reload that
// changed the rate limit or the IP filter mode without re-reading a policy
// file never reached a data plane.

// rc6Fixture is a control plane with a private audit ring, a private
// configuration-version store and restorable rate limiter and IP filter.
func rc6Fixture(t *testing.T) {
	t.Helper()
	ppControlPlane(t)
	snapshotConnAndRateLimitGlobals(t)
	t.Cleanup(audit.SwapRingForTest())
	prev := configVersions
	configVersions = configver.New(filepath.Join(t.TempDir(), "config_versions"), 0)
	configVersions.Init()
	t.Cleanup(func() { configVersions = prev })
}

// rc6ReloadEntries returns the audit entries the reload door wrote.
func rc6ReloadEntries() []AuditEntry {
	var out []AuditEntry
	all := auditGet()
	for i := range all {
		if all[i].Actor == hotReloadAuditActor {
			out = append(out, all[i])
		}
	}
	return out
}

// rc6ReloadVersions counts the configuration versions the reload door wrote.
func rc6ReloadVersions() int {
	n := 0
	for _, m := range configVersions.ListMeta() {
		if m.Actor == hotReloadAuditActor {
			n++
		}
	}
	return n
}

// rc6UpstreamWithCredential is an upstream URL carrying a user and password,
// built rather than written out so no credential-shaped literal is in source.
func rc6UpstreamWithCredential() string {
	return (&url.URL{Scheme: "http", User: url.UserPassword("user", "s3cret"), Host: "127.0.0.1:3128"}).String()
}

func rc6ReloadOf(rpm int, mode string) *FileConfig {
	fc := &FileConfig{}
	fc.Security.RateLimitRPM = &rpm
	fc.Security.RateLimit = rpm
	fc.Security.IPFilterMode = mode
	return fc
}

func TestSIGHUPReload_AppliedChangeIsAuditedVersionedAndPublished(t *testing.T) {
	rc6Fixture(t)
	rl.Configure(60, time.Minute)
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("baseline publish: %v", err)
	}
	v0 := globalConfigStore.Version()

	applyHotReload(rc6ReloadOf(120, "block"))

	if rl.Limit() != 120 || ipf.Mode() != "block" {
		t.Fatalf("control: the reload did not apply (rate limit %d, IP filter mode %q)", rl.Limit(), ipf.Mode())
	}
	if got := globalConfigStore.Version() - v0; got != 1 {
		t.Errorf("the committed snapshot advanced by %d versions, want exactly 1 publish", got)
	}
	snap := globalConfigStore.Get()
	if snap.RateLimitRPM != 120 || snap.IPFilterMode != "block" {
		t.Errorf("data planes are served rate limit %d / IP filter mode %q, the control plane runs 120 / \"block\"",
			snap.RateLimitRPM, snap.IPFilterMode)
	}
	entries := rc6ReloadEntries()
	if len(entries) != 1 {
		t.Fatalf("the reload wrote %d audit entries as %q, want exactly 1", len(entries), hotReloadAuditActor)
	}
	e := entries[0]
	if e.Action != hotReloadAuditAction {
		t.Errorf("audit action = %q, want %q", e.Action, hotReloadAuditAction)
	}
	for _, want := range []string{"rate limit 60 req/min → 120 req/min", `IP filter mode "" → "block"`} {
		if !strings.Contains(e.Detail, want) {
			t.Errorf("audit detail %q does not name the change %q", e.Detail, want)
		}
	}
	if got := rc6ReloadVersions(); got != 1 {
		t.Errorf("the reload wrote %d configuration versions, want 1", got)
	}
}

// A reload that changes nothing is still a host action and is audited, but
// it writes no version and publishes nothing.
func TestSIGHUPReload_UnchangedReloadIsAuditedOnly(t *testing.T) {
	rc6Fixture(t)
	rl.Configure(60, time.Minute)
	ipf.SetMode("block")
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("baseline publish: %v", err)
	}
	v0 := globalConfigStore.Version()

	applyHotReload(rc6ReloadOf(60, "block"))

	entries := rc6ReloadEntries()
	if len(entries) != 1 || !strings.Contains(entries[0].Detail, "no effective change") {
		t.Fatalf("an unchanged reload must write one entry saying so; got %+v", entries)
	}
	if got := rc6ReloadVersions(); got != 0 {
		t.Errorf("an unchanged reload wrote %d configuration versions", got)
	}
	if got := globalConfigStore.Version() - v0; got != 0 {
		t.Errorf("an unchanged reload published %d snapshots", got)
	}
}

// During an HA write hold the distributed part is not applied (ADR-0064): the
// audit entry says so, with the reason, and no version is written. The
// node-local part (the upstream pool) still applies and is named, without its
// URLs (they may carry credentials).
func TestSIGHUPReload_HeldReloadIsAuditedWithTheHold(t *testing.T) {
	snapshotConnAndRateLimitGlobals(t)
	snapshotUpstreamProxyAndPool(t)
	t.Cleanup(audit.SwapRingForTest())
	prev := configVersions
	configVersions = configver.New(filepath.Join(t.TempDir(), "config_versions"), 0)
	configVersions.Init()
	t.Cleanup(func() { configVersions = prev })
	newRevalFixture(t, revalStandby)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: the node must be revalidating")
	}
	if _, held := haWriteHold(); !held {
		t.Fatal("setup: the node must be in the write hold")
	}
	rl.Configure(60, time.Minute)
	fc := rc6ReloadOf(0, "")
	fc.Upstream.Proxies = []UpstreamEntry{{URL: rc6UpstreamWithCredential()}}

	applyHotReload(fc)

	entries := rc6ReloadEntries()
	if len(entries) != 1 {
		t.Fatalf("the held reload wrote %d audit entries, want 1", len(entries))
	}
	d := entries[0].Detail
	if !strings.Contains(d, "distributed settings NOT reloaded") {
		t.Errorf("audit detail %q does not record the hold", d)
	}
	if !strings.Contains(d, "upstream proxy pool") {
		t.Errorf("audit detail %q does not name the node-local change", d)
	}
	if strings.Contains(d, "s3cret") || strings.Contains(d, "127.0.0.1") || strings.Contains(d, "user") {
		t.Errorf("audit detail %q carries an upstream URL", d)
	}
	if got := rc6ReloadVersions(); got != 0 {
		t.Errorf("a held reload wrote %d configuration versions (no versioned state changed)", got)
	}
}

// Rewrite rules get new identities at every reload (the YAML-seed posture).
// Reloading the same rules is not a change: no version, no publish, and the
// entry says nothing changed. A changed rule is.
func TestSIGHUPReload_SameRewriteRulesAreNotAChange(t *testing.T) {
	rc6Fixture(t)
	prevRules := rewriter.List()
	t.Cleanup(func() { publishRewriteRules(prevRules) })
	fc := &FileConfig{}
	fc.Rewrite = []RewriteRule{{Host: "rc6.example", ReqSet: map[string]string{"X-RC6": "1"}}}

	applyHotReload(fc)
	if got := rc6ReloadVersions(); got != 1 {
		t.Fatalf("control: the first rewrite reload wrote %d versions, want 1", got)
	}
	v1 := globalConfigStore.Version()

	applyHotReload(fc)
	entries := rc6ReloadEntries()
	if len(entries) != 2 || !strings.Contains(entries[0].Detail+entries[1].Detail, "no effective change") {
		t.Fatalf("reloading the same rewrite rules must be recorded as no change; got %+v", entries)
	}
	if got := rc6ReloadVersions(); got != 1 {
		t.Errorf("reloading the same rewrite rules wrote a version (%d in all)", got)
	}
	if got := globalConfigStore.Version() - v1; got != 0 {
		t.Errorf("reloading the same rewrite rules published %d snapshots", got)
	}

	// A fresh rule, as a parsed file gives: editing the map the rewriter
	// already holds would change the running rule before the reload reads it.
	fc.Rewrite = []RewriteRule{{Host: "rc6.example", ReqSet: map[string]string{"X-RC6": "2"}}}
	applyHotReload(fc)
	if got := rc6ReloadVersions(); got != 2 {
		t.Errorf("a changed rewrite rule wrote %d versions in all, want 2", got)
	}
}

// Reloading the same upstream section, a credential included, is no change: a
// load re-seals the credential, and the entry must not report that as one.
func TestSIGHUPReload_SameUpstreamIsNotAChange(t *testing.T) {
	rc6Fixture(t)
	snapshotUpstreamProxyAndPool(t)
	fc := &FileConfig{}
	fc.Upstream.Proxies = []UpstreamEntry{{URL: rc6UpstreamWithCredential()}}
	applyHotReload(fc)
	applyHotReload(fc)
	entries := rc6ReloadEntries()
	if len(entries) != 2 {
		t.Fatalf("two reloads wrote %d entries", len(entries))
	}
	first, second := entries[0].Detail, entries[1].Detail
	if !strings.Contains(first+second, "upstream proxy pool 0 → 1") {
		t.Fatalf("control: the first reload's upstream change is not named: %q / %q", first, second)
	}
	if !strings.Contains(first+second, "no effective change") {
		t.Errorf("reloading the same upstream section was reported as a change: %q / %q", first, second)
	}
}
