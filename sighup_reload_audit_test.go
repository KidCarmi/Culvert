package main

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/audit"
	"github.com/KidCarmi/Culvert/internal/blocklist"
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

// rc6ReloadEntries returns the audit entries the reload door wrote, newest
// first (auditGet order).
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

// An inline YAML upstream password is held in memory only (never in
// Credential), and the pool authenticates with whatever the reload loaded. A
// reload that rotates or removes only that password changes what the node
// sends to its parent proxy, so it is a change: named, without the secret.
func TestSIGHUPReload_InlineUpstreamPasswordChangeIsNamed(t *testing.T) {
	rc6Fixture(t)
	snapshotUpstreamProxyAndPool(t)
	withPassword := func(pw string) *FileConfig {
		u := &url.URL{Scheme: "http", User: url.User("user"), Host: "127.0.0.1:3128"}
		if pw != "" {
			u.User = url.UserPassword("user", pw)
		}
		fc := &FileConfig{}
		fc.Upstream.Proxies = []UpstreamEntry{{URL: u.String()}}
		return fc
	}
	applyHotReload(withPassword("s3cret"))
	applyHotReload(withPassword("s3cret"))  // control: same password, no change
	applyHotReload(withPassword("r0tated")) // rotate
	applyHotReload(withPassword(""))        // remove
	entries := rc6ReloadEntries()
	if len(entries) != 4 {
		t.Fatalf("four reloads wrote %d entries", len(entries))
	}
	// Newest first: [0] removes, [1] rotates, [2] reloads the same password.
	if !strings.Contains(entries[2].Detail, "no effective change") {
		t.Errorf("control: reloading the same password was reported as a change: %q", entries[2].Detail)
	}
	for i, what := range map[int]string{1: "rotating", 0: "removing"} {
		d := entries[i].Detail
		if !strings.Contains(d, "upstream proxy pool 1 → 1") {
			t.Errorf("%s only the inline upstream password reported %q, want the upstream pool named", what, d)
		}
		for _, secret := range []string{"s3cret", "r0tated", "127.0.0.1", "user"} {
			if strings.Contains(d, secret) {
				t.Errorf("%s the password: the audit detail %q carries %q", what, d, secret)
			}
		}
	}
}

// The blocklist mode (block/allow, the .mode sidecar) inverts enforcement, is
// versioned by its admin door (apiBlocklistMode) and is restored by a
// rollback. A reload that changes only the mode is audited and versioned like
// that door. Like that door, it publishes: the mode is distributed with the
// list it gives meaning to (ConfigSnapshot.BlocklistMode, F13).
func TestSIGHUPReload_BlocklistModeChangeIsAuditedAndVersioned(t *testing.T) {
	rc6Fixture(t)
	prevBL := bl
	bl = blocklist.New()
	t.Cleanup(func() { bl = prevBL })
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	if err := os.WriteFile(path, []byte("blocked.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fc := &FileConfig{}
	fc.Proxy.Blocklist = path
	applyHotReload(fc) // loads the list in block mode
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("baseline publish: %v", err)
	}
	v0, versions0 := globalConfigStore.Version(), rc6ReloadVersions()

	if err := os.WriteFile(path+".mode", []byte("allow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	applyHotReload(fc)

	if bl.Mode() != "allow" {
		t.Fatalf("control: the reload did not apply the mode (mode %q)", bl.Mode())
	}
	entries := rc6ReloadEntries()
	d := entries[0].Detail // newest first
	if !strings.Contains(d, `blocklist mode "block" → "allow"`) {
		t.Errorf("a reload that inverted the blocklist reported %q, want the mode change named", d)
	}
	if got := rc6ReloadVersions() - versions0; got != 1 {
		t.Errorf("the mode change wrote %d configuration versions, want 1 (as apiBlocklistMode)", got)
	}
	if got := globalConfigStore.Version() - v0; got != 1 {
		t.Errorf("a distributed mode change published %d snapshots, want 1 (as apiBlocklistMode)", got)
	}
	if served := globalConfigStore.Get().BlocklistMode; served != "allow" {
		t.Errorf("after the reload data planes are served blocklist mode %q, the control plane enforces \"allow\"", served)
	}
	// The revert: the operator restores block mode by removing the sidecar.
	// A restart would run block mode; so does the reload, and it says so.
	if err := os.Remove(path + ".mode"); err != nil {
		t.Fatal(err)
	}
	applyHotReload(fc)
	if bl.Mode() != "block" {
		t.Fatalf("a reload after the sidecar was removed runs %q, a restart would run \"block\"", bl.Mode())
	}
	if d := rc6ReloadEntries()[0].Detail; !strings.Contains(d, `blocklist mode "allow" → "block"`) {
		t.Errorf("the revert reported %q, want the mode change named", d)
	}
}
