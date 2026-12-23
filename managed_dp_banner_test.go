package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

// managedDPRowViews maps every governed row the managed-data-plane gate names
// to the console views where an admin edits it.
var managedDPRowViews = map[string][]string{
	"policy_rules":              {"policy", "authpolicy", "policylearn"},
	"default_action":            {"policy"},
	"category_groups":           {"catgroups"},
	"decryption_profiles":       {"decprofiles"},
	"url_categories":            {"urlcat"},
	"category_overrides":        {"urlcat"},
	"saas_feed_managed":         {"urlcat"},
	"saas_feed_enabled":         {"urlcat"},
	"saas_feed_url":             {"urlcat"},
	"saas_feed_protocol":        {"urlcat"},
	"saas_feed_refresh_seconds": {"urlcat"},
	"rewrite_rules":             {"rewrite"},
	"file_block_extensions":     {"fileblock"},
	"file_profiles":             {"fileblock"},
	"ssl_bypass":                {"certificates"},
	"content_scan_patterns":     {"security"},
	"content_scan_bypass_hosts": {"security"},
	"ip_filter_mode":            {"security"},
	"ip_list":                   {"security"},
	"rate_limit_rpm":            {"security"},
	"rate_limit_exempt":         {"security"},
	"threat_domain_allowlist":   {"security"},
	"conn_limit_max_per_ip":     {"security"},
	"blocklist":                 {"blocklist"},
	"blocklist_mode":            {"blocklist"},
	"blocklist_exceptions":      {"blocklist"},
	"pac_profiles":              {"pac"},
	"pac_pools":                 {"pac"},
	"pac_exclusions":            {"pac"},
	"idp_profiles":              {"idproviders"},
	"session_hmac":              {"settings"},
	"otlp_endpoint":             {"settings"},
	"base_url":                  {"settings"},
	"trust_forwarded_headers":   {"settings"},
	"node_groups":               {"cluster"},
	"bandwidth_policies":        {"cluster"},
}

// A governed row whose view shows no notice puts the admin back to finding out
// from a 409 after filling in the form, so the console's view list must follow
// dpRouteGates in both directions.
func TestManagedDPBanner_CoversEveryGovernedRow(t *testing.T) {
	b, err := os.ReadFile(staticIndexHTMLPath())
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	_, rest, ok := strings.Cut(html, "const managedDPViews = {")
	block, _, closed := strings.Cut(rest, "\n};")
	if !ok || !closed {
		t.Fatal("managedDPViews not found in static/index.html")
	}
	inUI := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*(\w+)\s*:\s*\{ governed: '`).FindAllStringSubmatch(block, -1) {
		inUI[m[1]] = true
		if !strings.Contains(html, `id="view-`+m[1]+`"`) {
			t.Errorf("managedDPViews names %q, which is not a console view", m[1])
		}
	}

	wanted := map[string]bool{}
	for path, g := range dpRouteGates {
		for _, row := range append(append([]string{}, g.rows...), g.handlerRows...) {
			views := managedDPRowViews[row]
			if len(views) == 0 {
				t.Errorf("%s: governed row %q has no console view in managedDPRowViews; add it there and to managedDPViews in static/index.html", path, row)
			}
			for _, v := range views {
				wanted[v] = true
				if !inUI[v] {
					t.Errorf("%s: view %q edits governed row %q but has no managedDPViews entry", path, v, row)
				}
			}
		}
	}
	for v := range inUI {
		if !wanted[v] {
			t.Errorf("managedDPViews has %q, but no governed row is edited there", v)
		}
	}
}

// The flag follows the predicate the gate itself uses, is readable by a
// viewer, and is false on every role that owns its configuration.
func TestManagedDPBanner_StatsReportsManagedDataPlane(t *testing.T) {
	clusterRoleMu.Lock()
	prev := clusterRole.role
	clusterRoleMu.Unlock()
	setRole := func(role string) {
		clusterRoleMu.Lock()
		clusterRole.role = role
		clusterRoleMu.Unlock()
	}
	t.Cleanup(func() { setRole(prev) })

	for role, want := range map[string]bool{"standalone": false, "control-plane": false, "data-plane": true} {
		setRole(role)
		rec := httptest.NewRecorder()
		apiStats(rec, viewerCtx(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/stats", http.NoBody)))
		if rec.Code != http.StatusOK {
			t.Fatalf("role %s: status %d", role, rec.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if got, ok := body["managedDataPlane"].(bool); !ok || got != want {
			t.Errorf("role %s: managedDataPlane = %v, want %v", role, body["managedDataPlane"], want)
		}
	}
}
