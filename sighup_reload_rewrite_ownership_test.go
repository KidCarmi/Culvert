package main

// A SIGHUP reload does not install config.yaml's rewrite rules over a rewrite
// set the admin settings own (admin_settings.json carries rewrite_rules_saved,
// or a legacy non-empty rewrite_rules), the same predicate LoadAdminSettings
// uses at start-up (AdminSettings.ownsRewriteRules): reload and restart agree.
// Before this, the reload replaced the admin's rules at runtime, published the
// YAML set to the fleet, and the next unrelated settings save recorded the YAML
// set as the saved-authoritative list, so the admin's rules were lost for good.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rewriteRulesHaveHost(rules []RewriteRule, host string) bool {
	for i := range rules {
		if rules[i].Host == host {
			return true
		}
	}
	return false
}

// rewriteOwnershipFixture is an RC6 control plane whose live rewrite rules and
// admin_settings.json path are restored after the test. It returns the path.
func rewriteOwnershipFixture(t *testing.T) string {
	t.Helper()
	rc6Fixture(t)
	// Snapshot restores the rules with their IDs, nextID and empty-list
	// authority; republishing a list would re-mint IDs and drop the flag.
	t.Cleanup(rewriter.Snapshot())
	path := filepath.Join(t.TempDir(), "admin_settings.json")
	swapAdminSettingsPath(t, path)
	return path
}

func yamlRewriteReload() *FileConfig {
	fc := &FileConfig{}
	fc.Rewrite = []RewriteRule{{Host: "yaml.example", ReqSet: map[string]string{"X-Yaml": "1"}}}
	return fc
}

func readSettingsForTest(t *testing.T, path string) AdminSettings {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- test temp file
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	var s AdminSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	return s
}

// The reproduction from the traffic-settings audit (D2): admin-owned rules
// survive a reload at runtime AND a later unrelated save.
func TestSIGHUPReload_AdminOwnedRewriteRulesSurviveReloadAndLaterSave(t *testing.T) {
	path := rewriteOwnershipFixture(t)
	admin := []RewriteRule{{Host: "admin-owned.example",
		RespSet: map[string]string{"Strict-Transport-Security": "max-age=31536000"}}}
	if err := installRewriteRulesDurable(admin); err != nil {
		t.Fatalf("seed admin-owned rewrite set: %v", err)
	}

	applyHotReload(yamlRewriteReload())

	if live := rewriter.List(); !rewriteRulesHaveHost(live, "admin-owned.example") || rewriteRulesHaveHost(live, "yaml.example") {
		t.Errorf("SIGHUP replaced the admin-owned rewrite set at runtime: live=%+v", live)
	}
	// Any later unrelated admin save (syslog, blocklist feed, …) snapshots the live set.
	if err := SaveAdminSettings(); err != nil {
		t.Fatalf("SaveAdminSettings: %v", err)
	}
	if s := readSettingsForTest(t, path); !s.RewriteRulesSaved || !rewriteRulesHaveHost(s.RewriteRules, "admin-owned.example") {
		t.Errorf("after SIGHUP + an unrelated save the persisted saved-authoritative rewrite list lost the admin rule "+
			"(saved=%v, %d rule(s)) — the YAML set now wins across restarts", s.RewriteRulesSaved, len(s.RewriteRules))
	}
}

// A skipped rewrite reload is logged, and the reload's audit entry, version
// and publish claim no rewrite change.
func TestSIGHUPReload_SkippedAdminOwnedRewriteIsLoggedNotRecordedOrPublished(t *testing.T) {
	rewriteOwnershipFixture(t)
	if err := installRewriteRulesDurable([]RewriteRule{{Host: "admin-owned.example",
		RespRemove: []string{"Server"}}}); err != nil {
		t.Fatalf("seed admin-owned rewrite set: %v", err)
	}
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("baseline publish: %v", err)
	}
	v0 := globalConfigStore.Version()

	out := captureLogger(t, func() { applyHotReload(yamlRewriteReload()) })

	if !strings.Contains(out, "Reload: rewrite 1 rules in config.yaml NOT applied") ||
		!strings.Contains(out, "saved through the admin UI") {
		t.Errorf("the skipped rewrite reload is not logged; log:\n%s", out)
	}
	if strings.Contains(out, "Reload: rewrite 1 rules\n") {
		t.Errorf("the reload logged the rewrite rules as applied; log:\n%s", out)
	}
	entries := rc6ReloadEntries()
	if len(entries) != 1 {
		t.Fatalf("the reload wrote %d audit entries, want 1", len(entries))
	}
	if d := entries[0].Detail; strings.Contains(d, "rewrite") || !strings.Contains(d, "no effective change") {
		t.Errorf("the reload's audit entry claims a change that did not happen: %q", d)
	}
	if got := rc6ReloadVersions(); got != 0 {
		t.Errorf("the skipped rewrite reload wrote %d configuration versions", got)
	}
	if got := globalConfigStore.Version() - v0; got != 0 {
		t.Errorf("the skipped rewrite reload published %d snapshots", got)
	}
	if snap := globalConfigStore.Get(); rewriteRulesHaveHost(snap.RewriteRules, "yaml.example") {
		t.Errorf("data planes are served the YAML rewrite rules the control plane did not install")
	}
}

// A legacy settings file (no sentinel, non-empty list) owns the rewrite set at
// start-up, so it does at reload too.
func TestSIGHUPReload_LegacyNonEmptySettingsListOwnsRewrite(t *testing.T) {
	path := rewriteOwnershipFixture(t)
	legacy := []RewriteRule{{Host: "legacy.example", ReqSet: map[string]string{"X-Legacy": "1"}}}
	publishRewriteRules(legacy)
	raw, err := json.Marshal(map[string]any{"rewrite_rules": rewriter.List()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	applyHotReload(yamlRewriteReload())

	if live := rewriter.List(); !rewriteRulesHaveHost(live, "legacy.example") || rewriteRulesHaveHost(live, "yaml.example") {
		t.Errorf("a reload replaced the rewrite set a legacy settings file owns: live=%+v", live)
	}
}

// Control: when the admin settings do not own the rewrite set (a settings file
// without a rewrite claim, or no settings file configured), the reload applies
// config.yaml's rules, records the change and publishes it, as before.
func TestSIGHUPReload_YAMLRewriteRulesApplyWhenSettingsDoNotOwnThem(t *testing.T) {
	for _, tc := range []struct {
		name  string
		write func(t *testing.T, path string)
	}{
		{"settings file without a rewrite claim", func(t *testing.T, path string) {
			t.Helper()
			if err := os.WriteFile(path, []byte(`{"rate_limit_rpm":0,"rewrite_rules_saved":false}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"no settings file yet", func(*testing.T, string) {}},
		{"no settings path configured", func(t *testing.T, _ string) {
			t.Helper()
			swapAdminSettingsPath(t, "")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := rewriteOwnershipFixture(t)
			publishRewriteRules(nil)
			tc.write(t, path)
			if err := publishCurrentConfigSnapshot(); err != nil {
				t.Fatalf("baseline publish: %v", err)
			}
			v0 := globalConfigStore.Version()

			out := captureLogger(t, func() { applyHotReload(yamlRewriteReload()) })

			if !rewriteRulesHaveHost(rewriter.List(), "yaml.example") {
				t.Fatalf("the reload did not apply config.yaml's rewrite rules: live=%+v", rewriter.List())
			}
			if !strings.Contains(out, "Reload: rewrite 1 rules") || strings.Contains(out, "NOT applied") {
				t.Errorf("unexpected reload log:\n%s", out)
			}
			entries := rc6ReloadEntries()
			if len(entries) != 1 || !strings.Contains(entries[0].Detail, "rewrite rules 0 → 1") {
				t.Errorf("the reload's audit entry does not name the rewrite change: %+v", entries)
			}
			if got := rc6ReloadVersions(); got != 1 {
				t.Errorf("the rewrite reload wrote %d configuration versions, want 1", got)
			}
			if got := globalConfigStore.Version() - v0; got != 1 {
				t.Errorf("the rewrite reload published %d snapshots, want 1", got)
			}
		})
	}
}

// An admin_settings.json the reload cannot decode cannot say whether the
// admin settings own the rewrite set: the running rules are kept and the
// refusal is logged, so a later successful save cannot persist config.yaml's
// set over a saved one.
func TestSIGHUPReload_UndecodableSettingsKeepTheRunningRewriteRules(t *testing.T) {
	path := rewriteOwnershipFixture(t)
	publishRewriteRules([]RewriteRule{{Host: "running.example", ReqSet: map[string]string{"X-Run": "1"}}})
	if err := os.WriteFile(path, []byte(`{"rewrite_rules_saved": tru`), 0o600); err != nil {
		t.Fatal(err)
	}

	out := captureLogger(t, func() { applyHotReload(yamlRewriteReload()) })

	if live := rewriter.List(); !rewriteRulesHaveHost(live, "running.example") || rewriteRulesHaveHost(live, "yaml.example") {
		t.Errorf("a reload installed config.yaml's rewrite rules with an unreadable ownership record: live=%+v", live)
	}
	if !strings.Contains(out, "NOT applied: cannot tell whether the admin settings own them") {
		t.Errorf("the kept rewrite rules are not logged; log:\n%s", out)
	}
}

// A settings file whose rewrite slice start-up REFUSES (a malformed or
// duplicate stableId) restores nothing, so the YAML set stays live and a
// restart applies the edited config.yaml. A reload must reach the same
// result: it decides ownership with the same rule as start-up, not with the
// bare saved claim, or it keeps a stale YAML set that a restart would replace
// and blames an admin set that is not running.
func TestSIGHUPReload_RefusedSettingsSliceAgreesWithRestart(t *testing.T) {
	rc6Fixture(t)
	path := dcFinYAMLBootEnv(t)
	if err := os.WriteFile(path, []byte(`{"rewrite_rules_saved":true,"rewrite_rules":[`+
		`{"stableId":"hello","host":"x.example","req_set":{"X-Test":"1"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	booted := dcFinBoot(t, path, []RewriteRule{{Host: "yaml-v1.example", ReqSet: map[string]string{"X-V": "1"}}})
	if !rewriteRulesHaveHost(booted, "yaml-v1.example") {
		t.Fatalf("fixture: start-up did not refuse the malformed slice; live=%v", rewriteRuleHosts(booted))
	}

	fc := &FileConfig{}
	fc.Rewrite = []RewriteRule{{Host: "yaml-v2.example", ReqSet: map[string]string{"X-V": "2"}}}
	applyHotReload(fc)
	afterReload := rewriter.List()
	afterRestart := dcFinBoot(t, path, fc.Rewrite)
	if !rewriteRulesHaveHost(afterRestart, "yaml-v2.example") {
		t.Fatalf("control: restart did not apply the edited YAML set; live=%v", rewriteRuleHosts(afterRestart))
	}
	if !rewriteRulesHaveHost(afterReload, "yaml-v2.example") {
		t.Errorf("reload and restart disagree: reload live=%v, restart live=%v",
			rewriteRuleHosts(afterReload), rewriteRuleHosts(afterRestart))
	}
}

func rewriteRuleHosts(rules []RewriteRule) []string {
	out := make([]string, 0, len(rules))
	for i := range rules {
		out = append(out, rules[i].Host)
	}
	return out
}
