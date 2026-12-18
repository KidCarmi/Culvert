package main

// Equivalence-audit pin: apiMCPPolicy's active-snapshot fields (ui_mcp.go,
// `if cur := store.Current(); cur != nil`) were reached only when an earlier
// test in the same process had left a snapshot published in the shared
// Gateway store (publishMCPPolicy with a non-loaded state leaves the store
// untouched, so an un-publish in a cleanup does not clear it). Which test
// preceded the GET /api/mcp/policy readers therefore decided coverage.

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestAuditPin_MCPPolicyActiveReadReportsSnapshot: with no snapshot the read
// carries no hash; once one is published the same read reports its revision,
// hash, rule count and default action.
func TestAuditPin_MCPPolicyActiveReadReportsSnapshot(t *testing.T) {
	mcpPolicy.resetForTest()
	t.Cleanup(mcpPolicy.resetForTest)

	read := func() map[string]any {
		t.Helper()
		w := mcpReq(http.MethodGet, "/api/mcp/policy", RoleViewer, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/mcp/policy = %d %s", w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v %s", err, w.Body.String())
		}
		return out
	}

	if out := read(); out["hash"] != nil || out["revision"] != float64(0) {
		t.Fatalf("empty store must report no active snapshot: %v", out)
	}

	snap := compileGatewayTestSnapshot(t)
	if err := publishMCPPolicy(mcpPolLoaded, "", snap); err != nil {
		t.Fatalf("publish: %v", err)
	}
	out := read()
	if out["capability"] != "gateway" || out["distribution_state"] != "local_only" {
		t.Fatalf("capability/distribution = %v/%v", out["capability"], out["distribution_state"])
	}
	if out["revision"] != float64(snap.Revision()) || out["hash"] != snap.Hash() ||
		out["rule_count"] != float64(snap.RuleCount()) || out["default_action"] != snap.DefaultAction().String() {
		t.Fatalf("active read = %v, want revision %d hash %q rules %d default %q",
			out, snap.Revision(), snap.Hash(), snap.RuleCount(), snap.DefaultAction().String())
	}
}
