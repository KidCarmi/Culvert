package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// SEC-HATOKEN-AUDIT-1 — enabling HA must not write join-token material into
// the audit log.
//
// The HA join token is the sole credential for the HASync RPC, and HASync
// answers with the cluster CA private key wrapped under that same token
// (SEC-HATOKEN-1, ha_deploy_token_role_test.go). apiClusterHAEnable recorded
// "token=<first 8 hex chars>…" in the cluster.ha-enable audit entry. The audit
// log is durable, exported and readable at RoleViewer (GET /api/audit), so a
// read-only viewer obtained 32 bits of the cluster secret. The entry now names
// the token by a SHA-256 fingerprint prefix (haTokenAuditRef), the repository's
// pattern for identifying a secret without disclosing it.

// haTokenWindow is the window length checked: 8 hex characters (32 bits) make
// an accidental match against unrelated audit content negligible, while still
// catching any prefix, suffix or interior slice of the token.
const haTokenWindow = 8

func TestSECHATOKENAUDIT1_EnableNeverAuditsTokenMaterial(t *testing.T) {
	setupProxyTest(t)
	defer swapGlobalHA(t)()
	origRole := clusterRole.role
	t.Cleanup(func() { clusterRole.role = origRole })
	clusterRole.role = "control-plane"
	origDB := clusterDBPathGlobal
	t.Cleanup(func() { clusterDBPathGlobal = origDB })
	clusterDBPathGlobal = filepath.Join(t.TempDir(), "cluster.db") // ha_config.json lands beside it

	rec := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/cluster/ha",
		strings.NewReader(`{"leader_addr":"cp1.sec-hatoken-audit.internal:50051"}`))
	r = r.WithContext(context.WithValue(r.Context(), uiRoleKey{}, RoleAdmin))
	apiClusterHA(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/cluster/ha = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	t.Cleanup(globalHA.Stop)

	globalHA.mu.Lock()
	token := globalHA.token
	globalHA.mu.Unlock()
	if len(token) < haTokenWindow {
		t.Fatalf("precondition: enable produced no usable token (%q)", token)
	}

	body := auditBodyAs(t, RoleViewer)
	if !strings.Contains(body, "cluster.ha-enable") || !strings.Contains(body, "sec-hatoken-audit") {
		t.Fatalf("precondition: the cluster.ha-enable entry is not in the viewer's audit view (a vacuous pass otherwise)\nbody=%s", body)
	}
	for i := 0; i+haTokenWindow <= len(token); i++ {
		if w := token[i : i+haTokenWindow]; strings.Contains(body, w) {
			t.Fatalf("DEFECT: the viewer's audit view carries join-token material %q (token offset %d)\nbody=%s", w, i, body)
		}
	}
	// Operators still correlate the enable with the token in use: the entry
	// names it by fingerprint (a prefix of the promise record's token_sha256).
	if ref := haTokenAuditRef(token); !strings.Contains(body, ref) || !strings.HasPrefix(haTokenFingerprint(token), strings.TrimPrefix(ref, "token_sha256=")) {
		t.Errorf("the cluster.ha-enable entry does not name the token by fingerprint %q\nbody=%s", ref, body)
	}
}

func auditBodyAs(t *testing.T, role UIRole) string {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/audit", http.NoBody)
	r = r.WithContext(context.WithValue(r.Context(), uiRoleKey{}, role))
	rec := httptest.NewRecorder()
	apiAudit(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/audit as %q = %d; body=%s", role, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}
