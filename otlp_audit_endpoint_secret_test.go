package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// GET /api/otlp is admin-only, and an OTLP endpoint can carry the collector's
// credential in userinfo, path or query. The audit log is viewer-readable, so
// what the save records there must not be the endpoint itself.
func TestOTLPSave_AuditDoesNotGiveViewerTheEndpointCredential(t *testing.T) {
	const (
		markUserinfo = "otlpaudit-userinfo-7f3a9c"
		markPath     = "otlpaudit-path-2b81e4"
		markQuery    = "otlpaudit-query-c05d16"
		origin       = "http://127.0.0.1:1"
	)
	endpoint := "http://tenant:" + markUserinfo + "@127.0.0.1:1/ingest/" + markPath + "?api-key=" + markQuery

	allowLoopbackSSRF(t) // the save's inline SSRF guard

	viewerAudit := func(t *testing.T) string {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/audit?limit=50", http.NoBody)
		apiAudit(rec, withRoleCtx(req, RoleViewer))
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer GET /api/audit = %d, want 200", rec.Code)
		}
		return rec.Body.String()
	}
	assertNoSecret := func(t *testing.T, body, action string) {
		t.Helper()
		// Positive control: the save was audited, and names where telemetry goes.
		if !strings.Contains(body, `"action":"`+action+`"`) || !strings.Contains(body, `"object":"`+origin+`"`) {
			t.Errorf("no %s entry for %s in the viewer's audit log: %s", action, origin, body)
		}
		for _, s := range []string{markUserinfo, markPath, markQuery} {
			if strings.Contains(body, s) {
				t.Errorf("viewer GET /api/audit returns the OTLP endpoint credential %q", s)
			}
		}
	}

	t.Run("saved", func(t *testing.T) {
		swapAdminSettingsPath(t, filepath.Join(t.TempDir(), "admin_settings.json"))
		swapOTLPGlobalsForTest(t)

		rec := httptest.NewRecorder()
		apiOTLPConfig(rec, jsonReq(http.MethodPost, "/api/otlp", map[string]any{"endpoint": endpoint}))
		if rec.Code != http.StatusOK {
			t.Fatalf("admin POST /api/otlp = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		// The readback that does show the endpoint refuses a viewer.
		rec = httptest.NewRecorder()
		apiOTLPConfig(rec, withRoleCtx(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/otlp", http.NoBody), RoleViewer))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer GET /api/otlp = %d, want 403", rec.Code)
		}
		assertNoSecret(t, viewerAudit(t), "settings.otlp")
	})

	t.Run("save failed", func(t *testing.T) {
		// A settings path below a regular file cannot be written.
		blocker := filepath.Join(t.TempDir(), "admin_settings.json")
		if err := os.WriteFile(blocker, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		swapAdminSettingsPath(t, filepath.Join(blocker, "below-a-file"))
		swapOTLPGlobalsForTest(t)

		rec := httptest.NewRecorder()
		apiOTLPConfig(rec, jsonReq(http.MethodPost, "/api/otlp", map[string]any{"endpoint": endpoint}))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("admin POST /api/otlp over an unwritable settings file = %d, want 500", rec.Code)
		}
		assertNoSecret(t, viewerAudit(t), "settings.otlp.unpersisted")
	})
}
