package main

// CFG-001 behaviour on a managed data plane, through the real handlers:
// config import, config-version rollback (preview, apply and scope), the
// field-level doors, the SIGHUP reload, and the restart that follows. Each
// test drives only the public doors, so it reproduces the defect on the code
// before the ownership correction. No control plane is reachable in any of
// them, as during a control-plane outage: ownership follows the node's role,
// never the control plane answering.

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// cfg001ImportOn posts a backup to the import door and returns the recorder.
func cfg001ImportOn(t *testing.T, query string, backup any) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	apiConfigImport(rec, mdpReq(t, http.MethodPost, "/api/config/import"+query, backup))
	return rec
}

func cfg001PolicyNames() []string {
	rules := policyStore.List()
	out := make([]string, 0, len(rules))
	for i := range rules {
		out = append(out, rules[i].Name)
	}
	sort.Strings(out)
	return out
}

// A file that would change a governed setting is refused whole — preview and
// commit alike — before any section applies and before any audit entry or
// version, and the answer names the sections and the way out.
func TestCFG001_ImportOnManagedDPRefusesGovernedChangeBeforeAnything(t *testing.T) {
	csrIsolateRollbackStores(t)
	csrSeedStateA()
	mdpIsolate(t, "data-plane")

	file := map[string]any{
		"version":      configBackupVersion,
		"policyRules":  []PolicyRule{{Priority: 300, Name: "cfg001-imported", Action: ActionAllow}},
		"pacProxyHost": "cfg001-imported-proxy.example.com",
	}
	for _, q := range []string{"?mode=merge&dryRun=true", "?mode=merge", "?mode=replace"} {
		rec := cfg001ImportOn(t, q, file)
		body := rec.Body.String()
		if rec.Code != http.StatusConflict || !strings.Contains(body, "policyRules") || !strings.Contains(body, "control plane") {
			t.Errorf("import%s on a managed DP = %d %q, want 409 naming policyRules and the control plane", q, rec.Code, strings.TrimSpace(body))
		}
	}
	if got := cfg001PolicyNames(); !slices.Equal(got, []string{"csr-rt-rule"}) {
		t.Errorf("a refused import changed the policy: %v", got)
	}
	if got := pacStore.Get().ProxyHost; got != "csr-proxy.example.com" {
		t.Errorf("a refused import applied its node-owned section: pac host %q", got)
	}
	if a := auditGet(); len(a) != 0 {
		t.Errorf("a refused import left %d audit entries (first %q)", len(a), a[0].Action)
	}
	if v := configVersions.List(); len(v) != 0 {
		t.Errorf("a refused import saved %d configuration versions", len(v))
	}
}

// A full export of a converged data plane, edited only in its node-owned
// sections, imports back: the node-owned sections apply, every governed
// section is left exactly as published (no merge-mode duplicate of an equal
// list), and the preview shows the same.
func TestCFG001_ImportOnManagedDPAppliesNodeSectionsOfAConvergedExport(t *testing.T) {
	csrIsolateRollbackStores(t)
	csrSeedStateA()
	mdpIsolate(t, "data-plane")
	before := captureConfigBackup()

	exp := httptest.NewRecorder()
	apiConfigExport(exp, mdpReq(t, http.MethodGet, "/api/config/export", nil))
	if exp.Code != http.StatusOK {
		t.Fatalf("export = %d %s", exp.Code, exp.Body.String())
	}
	var file map[string]any
	if err := json.Unmarshal(exp.Body.Bytes(), &file); err != nil {
		t.Fatalf("export JSON: %v", err)
	}
	file["pacProxyHost"] = "cfg001-local-proxy.example.com"

	// The DPI bypass hosts are the control plane's (CFG-001 decision 1): a
	// file that would add one is refused whole, preview included, naming the
	// section; without it the node-owned sections import.
	withBypass := maps.Clone(file)
	withBypass["contentScanBypassHosts"] = []string{"cfg001-local-bypass.example.com"}
	for _, q := range []string{"?mode=merge&dryRun=true", "?mode=merge"} {
		refused := cfg001ImportOn(t, q, withBypass)
		if refused.Code != http.StatusConflict || !strings.Contains(refused.Body.String(), "contentScanBypassHosts") {
			t.Errorf("import%s adding a DPI bypass host on a managed DP = %d %q, want 409 naming contentScanBypassHosts", q, refused.Code, strings.TrimSpace(refused.Body.String()))
		}
	}
	if slices.Contains(dpiScanner.BypassHosts(), "cfg001-local-bypass.example.com") {
		t.Fatalf("a refused import added a DPI bypass host: %v", dpiScanner.BypassHosts())
	}

	preview := cfg001ImportOn(t, "?mode=merge&dryRun=true", file)
	if preview.Code != http.StatusOK {
		t.Fatalf("preview of a converged export on a managed DP = %d %q, want 200", preview.Code, strings.TrimSpace(preview.Body.String()))
	}
	rec := cfg001ImportOn(t, "?mode=merge", file)
	if rec.Code != http.StatusOK {
		t.Fatalf("import of a converged export on a managed DP = %d %q, want 200", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	if got := pacStore.Get().ProxyHost; got != "cfg001-local-proxy.example.com" {
		t.Errorf("node-owned pac host not imported: %q", got)
	}
	after := captureConfigBackup()
	for _, f := range []string{"PolicyRules", "PACExclusions", "Blocklist", "SSLBypass", "ContentScanPatterns", "ContentScanBypassHosts", "IPList", "RateLimitExempt", "URLCategories", "CategoryGroups"} {
		a := csrCanon(t, reflect.ValueOf(*before).FieldByName(f).Interface(), false)
		b := csrCanon(t, reflect.ValueOf(*after).FieldByName(f).Interface(), false)
		if a != b {
			t.Errorf("import changed governed %s on a managed DP:\n  before: %s\n  after:  %s", f, a, b)
		}
	}
	if got := pacStore.Get().Exclusions; len(got) != len(before.PACExclusions) {
		t.Errorf("merge import duplicated the published PAC exclusions: %v", got)
	}

	// Replace mode with only the node-owned PAC host: the published
	// exclusions stay.
	rep := cfg001ImportOn(t, "?mode=replace", map[string]any{"version": configBackupVersion, "pacProxyHost": "cfg001-replace-proxy.example.com"})
	if rep.Code != http.StatusOK {
		t.Fatalf("replace import of a node-owned section = %d %q", rep.Code, strings.TrimSpace(rep.Body.String()))
	}
	if got := pacStore.Get(); got.ProxyHost != "cfg001-replace-proxy.example.com" || !slices.Equal(got.Exclusions, before.PACExclusions) {
		t.Errorf("replace import of the PAC host on a managed DP = host %q exclusions %v, want the new host and the published exclusions %v",
			got.ProxyHost, got.Exclusions, before.PACExclusions)
	}
}

// Off a managed data plane nothing changes: the same file imports.
func TestCFG001_ImportOffDataPlaneIsUnchanged(t *testing.T) {
	csrIsolateRollbackStores(t)
	csrSeedStateA()
	mdpIsolate(t, "standalone")
	rec := cfg001ImportOn(t, "?mode=merge", map[string]any{
		"version":     configBackupVersion,
		"policyRules": []PolicyRule{{Priority: 300, Name: "cfg001-imported", Action: ActionAllow}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("standalone import = %d %q", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	if got := cfg001PolicyNames(); !slices.Contains(got, "cfg001-imported") {
		t.Errorf("standalone import did not apply the policy: %v", got)
	}
}

func cfg001Rollback(t *testing.T, ver int, dry bool) (code int, body map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	rollbackConfigVersion(rec, mdpReq(t, http.MethodPost, "/api/config/versions", map[string]any{"version": ver, "dry_run": dry}))
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

// The rollback preview and the rollback-scope answer describe what a rollback
// on a managed data plane actually does: governed settings are neither in the
// preview's changes nor restored, node-owned ones are both.
func TestCFG001_RollbackPreviewScopeAndApplyAgreeOnManagedDP(t *testing.T) {
	csrIsolateRollbackStores(t)
	mdpIsolate(t, "standalone")
	csrSeedStateA()
	saveConfigVersion("cfg001", "state A")
	ver := configVersions.Seq()
	csrMutateStateB()
	swapClusterRole(t, "data-plane")

	governedKeys := map[string]bool{"policy_rules": true, "ip_list": true, "ssl_bypass": true, "default_action": true}
	code, dry := cfg001Rollback(t, ver, true)
	if code != http.StatusOK {
		t.Fatalf("dry-run = %d %v", code, dry)
	}
	changes, _ := dry["changes"].([]any)
	sawNode := false
	for _, c := range changes {
		f, _ := c.(map[string]any)["field"].(string)
		if governedKeys[f] {
			t.Errorf("rollback preview on a managed DP lists governed %q, which the rollback leaves as published", f)
		}
		sawNode = sawNode || f == "pac_proxy_host"
	}
	if !sawNode {
		t.Errorf("rollback preview on a managed DP omits the node-owned pac_proxy_host change: %v", changes)
	}
	if held, _ := dry["held_by_control_plane"].([]any); len(held) == 0 {
		t.Error("rollback preview on a managed DP does not report the settings it leaves to the control plane")
	}

	scope := httptest.NewRecorder()
	apiConfigRollbackScope(scope, mdpReq(t, http.MethodGet, "/api/config/rollback-scope", nil))
	if !strings.Contains(scope.Body.String(), `"policy_rules"`) {
		t.Errorf("rollback scope on a managed DP does not list policy_rules as excluded: %s", scope.Body.String())
	}

	code, out := cfg001Rollback(t, ver, false)
	if code != http.StatusOK {
		t.Fatalf("rollback = %d %v", code, out)
	}
	// The runtime-only surfaces (default action, IP filter, rate limit) are
	// all governed here: the response must not claim it restored them.
	if ro, _ := out["runtime_only_surfaces"].([]any); len(ro) != 0 {
		t.Errorf("rollback on a managed DP reports runtime-only restores of governed surfaces: %v", ro)
	}
	if got := cfg001PolicyNames(); !slices.Equal(got, []string{"csr-rt-rule-b"}) {
		t.Errorf("rollback on a managed DP replaced the published policy: %v", got)
	}
	if got := pacStore.Get().ProxyHost; got != "csr-proxy.example.com" {
		t.Errorf("rollback on a managed DP did not restore the node-owned pac host: %q", got)
	}
}

// Persistence and restart: on a managed data plane a rollback leaves both
// halves of the shared DPI file (the patterns and, since CFG-001 decision 1,
// the bypass hosts) as published, on disk as in memory, so a restart that
// reloads the file finds the control plane's values.
func TestCFG001_RollbackOnManagedDPKeepsPublishedDPIAcrossRestart(t *testing.T) {
	csrIsolateRollbackStores(t)
	path := snapshotDPIScanner(t)
	mdpIsolate(t, "standalone")
	_ = dpiScanner.Set([]string{"cfg001-pattern-a"})
	dpiScanner.SetBypassHosts([]string{"cfg001-bypass-a.example.com"})
	if err := dpiScanner.Save(); err != nil {
		t.Fatal(err)
	}
	saveConfigVersion("cfg001", "dpi A")
	ver := configVersions.Seq()
	_ = dpiScanner.Set([]string{"cfg001-pattern-b"})
	dpiScanner.SetBypassHosts([]string{"cfg001-bypass-b.example.com"})
	if err := dpiScanner.Save(); err != nil {
		t.Fatal(err)
	}
	swapClusterRole(t, "data-plane")

	if code, out := cfg001Rollback(t, ver, false); code != http.StatusOK {
		t.Fatalf("rollback = %d %v", code, out)
	}
	restarted := newContentScanner(1 << 20)
	if err := restarted.Load(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := restarted.List(); !slices.Equal(got, []string{"cfg001-pattern-b"}) {
		t.Errorf("after restart the governed DPI patterns are %v, want the published [cfg001-pattern-b]", got)
	}
	if got := restarted.BypassHosts(); !slices.Equal(got, []string{"cfg001-bypass-b.example.com"}) {
		t.Errorf("after restart the governed DPI bypass hosts are %v, want the published [cfg001-bypass-b.example.com]", got)
	}
}

// Field-level doors: the governed half is refused, the node-owned half works.
func TestCFG001_BlocklistDeleteOnManagedDPKeepsControlPlaneEntries(t *testing.T) {
	mdpIsolate(t, "data-plane")
	orig := bl
	bl = blocklist.New()
	t.Cleanup(func() { bl = orig })
	bl.ReplaceFeedEntries([]string{"cfg001-cp-entry.example.com"})
	bl.AddManual("cfg001-dp-manual.example.com")

	for _, target := range []string{"/api/blocklist?host=cfg001-cp-entry.example.com", "/api/blocklist?scope=unattributed"} {
		rec := httptest.NewRecorder()
		apiBlocklist(rec, mdpReq(t, http.MethodDelete, target, nil))
		if rec.Code != http.StatusConflict {
			t.Errorf("DELETE %s on a managed DP = %d %q, want 409", target, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
	bulk := httptest.NewRecorder()
	apiBlocklist(bulk, mdpReq(t, http.MethodDelete, "/api/blocklist", map[string]any{"hosts": []string{"cfg001-dp-manual.example.com", "cfg001-cp-entry.example.com"}}))
	if bulk.Code != http.StatusConflict {
		t.Errorf("bulk DELETE naming a control-plane entry = %d, want 409", bulk.Code)
	}
	if !bl.IsBlocked("cfg001-cp-entry.example.com") || !bl.IsBlocked("cfg001-dp-manual.example.com") {
		t.Fatal("a refused removal changed the blocklist")
	}
	own := httptest.NewRecorder()
	apiBlocklist(own, mdpReq(t, http.MethodDelete, "/api/blocklist?host=cfg001-dp-manual.example.com", nil))
	if own.Code != http.StatusNoContent && own.Code != http.StatusOK {
		t.Errorf("removing this node's own manual block = %d %q, want success", own.Code, strings.TrimSpace(own.Body.String()))
	}
	if bl.IsBlocked("cfg001-dp-manual.example.com") {
		t.Error("this node's own manual block was not removed")
	}
}

func TestCFG001_PACConfigOnManagedDPRefusesExclusionChangeOnly(t *testing.T) {
	csrIsolateRollbackStores(t)
	mdpIsolate(t, "data-plane")
	_ = pacStore.Set(PACConfig{ProxyHost: "cfg001-host.example.com", ProxyPort: 3128, Exclusions: []string{"*.cfg001.local"}})
	post := func(c PACConfig) int {
		c.Revision = pacStore.Get().Revision
		rec := httptest.NewRecorder()
		apiPACConfig(rec, mdpReq(t, http.MethodPost, "/api/pac-config", c))
		return rec.Code
	}
	if code := post(PACConfig{ProxyHost: "cfg001-host.example.com", ProxyPort: 3128, Exclusions: []string{"*.other.local"}}); code != http.StatusConflict {
		t.Errorf("PAC exclusion change on a managed DP = %d, want 409", code)
	}
	if got := pacStore.Get().Exclusions; !slices.Equal(got, []string{"*.cfg001.local"}) {
		t.Errorf("refused PAC change altered the exclusions: %v", got)
	}
	if code := post(PACConfig{ProxyHost: "cfg001-new-host.example.com", ProxyPort: 3129, Exclusions: []string{"*.cfg001.local"}}); code != http.StatusOK {
		t.Errorf("PAC host/port change on a managed DP = %d, want 200", code)
	}
}

func TestCFG001_OTLPOnManagedDPRefusesEndpointChange(t *testing.T) {
	mdpIsolate(t, "data-plane")
	before := globalOTLP.Endpoint()
	rec := httptest.NewRecorder()
	apiOTLPConfig(rec, mdpReq(t, http.MethodPost, "/api/otlp", map[string]any{"endpoint": "https://cfg001-otel.example.com/v1/metrics"}))
	if rec.Code != http.StatusConflict {
		t.Errorf("OTLP endpoint change on a managed DP = %d %q, want 409", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	if got := globalOTLP.Endpoint(); got != before {
		t.Errorf("refused OTLP change moved the endpoint to %q", got)
	}
}

// The SIGHUP reload of a managed data plane leaves the governed settings to
// the control plane, and says so in its audit entry.
func TestCFG001_SIGHUPOnManagedDPLeavesGovernedSettings(t *testing.T) {
	mdpIsolate(t, "data-plane")
	snapshotConnAndRateLimitGlobals(t)
	rl.Configure(60, time.Minute)
	applyHotReload(rc6ReloadOf(5, ""))
	if got := rl.Limit(); got != 60 {
		t.Errorf("SIGHUP on a managed DP changed the governed rate limit to %d", got)
	}
	found := false
	for _, e := range rc6ReloadEntries() {
		found = found || strings.Contains(e.Detail, "NOT reloaded")
	}
	if !found {
		t.Error("the SIGHUP audit entry does not say the distributed settings were not reloaded")
	}
}
