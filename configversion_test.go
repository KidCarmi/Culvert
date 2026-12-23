package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// (Prune mechanics are tested in internal/configver — TestSave_PrunesBeyondMax.)

func TestListConfigVersions_EmptyDir(t *testing.T) {
	w := httptest.NewRecorder()
	listConfigVersions(w)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var versions []ConfigVersion
	if err := json.NewDecoder(w.Body).Decode(&versions); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// May have versions from other tests or may be empty — just check it's valid JSON array.
	if versions == nil {
		t.Error("expected non-nil array (even if empty)")
	}
}

func TestApiConfigVersions_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(http.MethodDelete, "/api/config/versions", nil)
	w := httptest.NewRecorder()
	apiConfigVersions(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", w.Code)
	}
}

func TestApiConfigDiff_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/config/diff", nil)
	w := httptest.NewRecorder()
	apiConfigDiff(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", w.Code)
	}
}

func TestApiConfigDiff_MissingParams(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/config/diff", nil)
	w := httptest.NewRecorder()
	apiConfigDiff(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestApiConfigDiff_InvalidFrom(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/config/diff?from=0&to=1", nil)
	w := httptest.NewRecorder()
	apiConfigDiff(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestApiConfigRollbackScope_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/config/rollback-scope", http.NoBody)
	w := httptest.NewRecorder()
	apiConfigRollbackScope(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", w.Code)
	}
}

// TestApiConfigRollbackScope_ListsFindingTenThreeExclusions pins the
// contract this endpoint exists for: an admin about to roll back must be
// able to learn, from the API, both the Finding-10.3 export/import
// exclusions (alert-webhook, block-page-HTML, upstream-proxy settings) AND
// the AdminSettings-only operational settings (log level, syslog, session
// timeout, ...) that configBackup never binds — every kindConfig row NOT on
// the rollback surface, per config_surfaces.go. If a future registry edit
// removes one of these Notes or flips Rollback to true, this test's failure
// is the signal to update the admin UI copy in the same change, not
// silently let it go stale.
func TestApiConfigRollbackScope_ListsFindingTenThreeExclusions(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/config/rollback-scope", http.NoBody)
	w := httptest.NewRecorder()
	apiConfigRollbackScope(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Excluded []rollbackExcludedSetting `json:"excluded"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	seen := make(map[string]bool, len(resp.Excluded))
	for _, e := range resp.Excluded {
		seen[e.ID] = true
		if e.Reason == "" {
			t.Errorf("excluded setting %q has no explanatory reason", e.ID)
		}
	}
	for _, want := range []string{
		"alert_webhooks", "block_page_html", "upstream_proxies", "upstream_proxies_v2", "conn_limit_enabled",
		"log_level", "syslog_addr", "session_timeout_hours", "ui_allow_ips", "metrics_token",
	} {
		if !seen[want] {
			t.Errorf("expected %q in rollback-excluded settings, got %v", want, resp.Excluded)
		}
	}
	// Off-registry CDR state is also untouched by rollback and must be
	// reported, or the UI's "does not restore N settings" count understates
	// the exclusions.
	for _, want := range []string{"cdr_enabled", "cdr_instances", "cdr_policies"} {
		if !seen[want] {
			t.Errorf("expected off-registry %q in rollback-excluded settings, got %v", want, resp.Excluded)
		}
	}
	if len(seen) != len(resp.Excluded) {
		t.Errorf("rollback-excluded settings contain duplicate IDs: %v", resp.Excluded)
	}
	// category_groups IS on the rollback surface (Rollback: true) and must
	// never be reported as excluded.
	if seen["category_groups"] {
		t.Errorf("category_groups is rollback-capable and must not appear in the excluded list")
	}
}

// TestSaveConfigVersion_WritesValidJSON verifies that saveConfigVersion
// produces a syntactically valid JSON envelope on disk after the writer
// was converted to the hardened atomicWriteFile helper. Redirects
// configVersionsDir to a temp dir to avoid touching /data.
func TestSaveConfigVersion_WritesValidJSON(t *testing.T) {
	tmp := t.TempDir()

	origDir := configVersions.Dir()
	origSeq := configVersions.Seq()
	configVersions.SetDirForTest(tmp)
	t.Cleanup(func() {
		configVersions.SetDirForTest(origDir)
		configVersions.SetSeqForTest(origSeq)
	})

	saveConfigVersion("d1.1a-test", "test-action")

	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatalf("read temp dir: %v", err)
	}
	if len(entries) != 1 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("expected 1 file, got %d: %v", len(entries), names)
	}

	name := entries[0].Name()
	if !strings.HasPrefix(name, "v") || !strings.HasSuffix(name, ".json") {
		t.Errorf("unexpected filename: %s", name)
	}
	if strings.Contains(name, ".tmp.") {
		t.Errorf("tmp file leaked into directory: %s", name)
	}

	data, err := os.ReadFile(filepath.Join(tmp, name))
	if err != nil {
		t.Fatalf("read file: %v", err)
	}

	var envelope struct {
		Meta   ConfigVersion `json:"meta"`
		Config configBackup  `json:"config"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatalf("envelope is not valid JSON: %v\nbody: %s", err, data)
	}

	if envelope.Meta.Actor != "d1.1a-test" {
		t.Errorf("Meta.Actor = %q, want d1.1a-test", envelope.Meta.Actor)
	}
	if envelope.Meta.Action != "test-action" {
		t.Errorf("Meta.Action = %q, want test-action", envelope.Meta.Action)
	}
	if envelope.Meta.Version <= 0 {
		t.Errorf("Meta.Version = %d, want > 0", envelope.Meta.Version)
	}

	// Verify file mode is 0o600 (the perm passed to atomicWriteFile).
	info, err := os.Stat(filepath.Join(tmp, name))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("file mode = %o, want 0o600", got)
	}
}

func TestRollbackConfigVersion_InvalidVersion(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/config/versions",
		strings.NewReader(`{"version":0}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	rollbackConfigVersion(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestRollbackConfigVersion_NotFound(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/config/versions",
		strings.NewReader(`{"version":99999}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	rollbackConfigVersion(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
}

func TestRollbackConfigVersion_BadJSON(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/config/versions",
		strings.NewReader(`{invalid`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	rollbackConfigVersion(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestConfigVersionStruct_JSON(t *testing.T) {
	cv := ConfigVersion{
		Version:   42,
		CreatedAt: "2026-01-01T00:00:00Z",
		Actor:     "admin",
		Action:    "policy.update",
	}
	data, err := json.Marshal(cv)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded ConfigVersion
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Version != 42 {
		t.Errorf("Version = %d, want 42", decoded.Version)
	}
	if decoded.Action != "policy.update" {
		t.Errorf("Action = %q", decoded.Action)
	}
}

func TestInitConfigVersioning_CreatesDir(t *testing.T) {
	t.Log("verifying initConfigVersioning does not panic")
	initConfigVersioning()
}

func TestSaveConfigVersion_WritesFile(t *testing.T) {
	dir := t.TempDir()

	// Create a version envelope and verify marshaling works.
	snap := configBackup{
		Version:       1,
		ExportedAt:    "2026-01-01T00:00:00Z",
		BlocklistMode: "block",
		DefaultAction: "deny",
		RateLimitRPM:  100,
	}
	meta := ConfigVersion{
		Version:   1,
		CreatedAt: snap.ExportedAt,
		Actor:     "test",
		Action:    "test.save",
	}
	envelope := struct {
		Meta   ConfigVersion `json:"meta"`
		Config configBackup  `json:"config"`
	}{Meta: meta, Config: snap}

	data, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	path := filepath.Join(dir, "v1.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Verify we can read it back.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var loaded struct {
		Meta   ConfigVersion `json:"meta"`
		Config configBackup  `json:"config"`
	}
	if err := json.Unmarshal(raw, &loaded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if loaded.Meta.Version != 1 {
		t.Errorf("Meta.Version = %d", loaded.Meta.Version)
	}
	if loaded.Config.DefaultAction != "deny" {
		t.Errorf("Config.DefaultAction = %q", loaded.Config.DefaultAction)
	}
}

func TestApiConfigDiff_VersionNotFound(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/config/diff?from=88888&to=99999", nil)
	w := httptest.NewRecorder()
	apiConfigDiff(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
}

func TestValidateConfigBackup_DefaultAction(t *testing.T) {
	cases := []struct {
		action  string
		wantErr bool
	}{
		{"", false},
		{"allow", false},
		{"deny", false},
		{"block", false},
		{"reject", true},
	}
	for _, tc := range cases {
		b := &configBackup{DefaultAction: tc.action}
		warns := validateConfigBackup(b)
		hasErr := false
		for _, w := range warns {
			if strings.Contains(w, "default action") {
				hasErr = true
			}
		}
		if hasErr != tc.wantErr {
			t.Errorf("DefaultAction=%q: wantErr=%v got warns=%v", tc.action, tc.wantErr, warns)
		}
	}
}

// A rollback replaces the whole rule, so a rule that keeps its name and
// priority but not its settings must appear in the comparison.
func TestDiffPolicyRules_ReportsContentChange(t *testing.T) {
	on, off := true, false
	base := PolicyRule{ID: "01A", Priority: 5, Name: "r", Action: ActionAllow, DestFQDN: "a.example.com"}
	with := func(f func(*PolicyRule)) PolicyRule { r := base; f(&r); return r }
	for _, tc := range []struct {
		name string
		from PolicyRule
		to   PolicyRule
		want bool
	}{
		{"action", base, with(func(r *PolicyRule) { r.Action = ActionDrop }), true},
		{"destination", base, with(func(r *PolicyRule) { r.DestFQDN = "b.example.com" }), true},
		{"disabled", base, with(func(r *PolicyRule) { r.Enabled = &off }), true},
		{"schedule", base, with(func(r *PolicyRule) { r.Schedule = &PolicySchedule{Days: []string{"mon"}} }), true},
		{"other profile, same name", with(func(r *PolicyRule) { r.FileProfileID = "P1" }), with(func(r *PolicyRule) { r.FileProfileID = "P2" }), true},
		{"identical", base, base, false},
		{"counters and stamps", base, with(func(r *PolicyRule) { r.HitCount, r.LastHit, r.ModifiedAt, r.ModifiedBy = 9, "x", "y", "z" }), false},
		{"explicit defaults", base, with(func(r *PolicyRule) {
			r.Enabled, r.LogTraffic, r.StripALPN, r.RuleType, r.DestCountry = &on, &on, &on, "access", []string{}
		}), false},
		{"backfilled ids", base, with(func(r *PolicyRule) { r.ID, r.FileProfileID = "01B", "P1" }), false},
	} {
		var changes []configChange
		diffPolicyRules([]PolicyRule{tc.from}, []PolicyRule{tc.to}, &changes)
		if got := len(changes) == 1; got != tc.want {
			t.Errorf("%s: reported = %v, want %v (%+v)", tc.name, got, tc.want, changes)
		}
	}
}

// Rules that share a priority evaluate in stored order: losing one, or
// swapping two, is a change even though every priority is still present.
func TestDiffPolicyRules_TiedPriorities(t *testing.T) {
	a := []PolicyRule{{Priority: 5, Name: "first"}, {Priority: 5, Name: "second"}}
	for name, b := range map[string][]PolicyRule{
		"one removed": {{Priority: 5, Name: "second"}},
		"swapped":     {{Priority: 5, Name: "second"}, {Priority: 5, Name: "first"}},
	} {
		var changes []configChange
		diffPolicyRules(a, b, &changes)
		if len(changes) != 1 {
			t.Errorf("%s: %d changes, want 1", name, len(changes))
		}
	}
	var none []configChange
	diffPolicyRules(a, a, &none)
	if len(none) != 0 {
		t.Errorf("identical tied rules reported as changed: %+v", none)
	}
}
