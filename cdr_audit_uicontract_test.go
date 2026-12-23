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

// ADR-0066 RC4 — the legacy CDR Audit tab (static/index.html cdrLoadAudit)
// fetched GET /api/requests, which no register*Routes helper and no uiRoutes
// entry ever served, and `.catch(() => ({ entries: [] }))` turned the failure
// into an empty table. The CDR outcomes are request-log rows (cdr_proxy.go
// recordRequest, status CDR_SANITIZED / CDR_BLOCKED / CDR_ERROR) served by
// GET /api/logs. This is the required-gate half of the contract; the browser
// half is ui_cdr_audit_e2e_test.go (uie2e tag, advisory).

func cdrAuditLoaderBody(t *testing.T) string {
	t.Helper()
	html, err := os.ReadFile(staticIndexHTMLPath())
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	s := string(html)
	const sig = "async function cdrLoadAudit() {"
	i := strings.Index(s, sig)
	if i < 0 {
		t.Fatalf("%s not found in static/index.html", sig)
	}
	body := s[i:]
	end := strings.Index(body, "\n}\n")
	if end < 0 {
		t.Fatalf("%s body is not terminated", sig)
	}
	return body[:end]
}

// legacyAPIPathRE captures the path of every api('/api/...') call; the query
// string and any concatenation after it are not part of the route.
var legacyAPIPathRE = regexp.MustCompile("api\\(\\s*['\"`](/api/[A-Za-z0-9_./-]+)")

func uiRouteServesGET(path string) bool {
	for i := range uiRoutes {
		if uiRoutes[i].Path != path {
			continue
		}
		for _, m := range uiRoutes[i].Methods {
			if m.Method == MethodAny || m.Method == http.MethodGet {
				return true
			}
		}
	}
	return false
}

func TestUIContract_CDRAuditReadsARoutedEndpoint(t *testing.T) {
	body := cdrAuditLoaderBody(t)
	matches := legacyAPIPathRE.FindAllStringSubmatch(body, -1)
	if len(matches) == 0 {
		t.Fatal("cdrLoadAudit makes no api('/api/...') call: the contract below would be vacuous")
	}
	for _, m := range matches {
		if !uiRouteServesGET(m[1]) {
			t.Errorf("cdrLoadAudit fetches %s, which has no GET uiRoutes entry: the Audit tab can never load", m[1])
		}
	}
	if strings.Contains(body, ".catch(") {
		t.Error("cdrLoadAudit must not swallow a failed load into an empty list (.catch): an operator would read a failure as \"no CDR events\"")
	}
	if !strings.Contains(body, ".logs") {
		t.Error("cdrLoadAudit must read the `logs` array GET /api/logs returns")
	}
}

// The endpoint the tab reads must actually return CDR rows, filtered by status,
// with the fields cdrRenderAudit renders.
func TestCDRAudit_RequestLogServesCDROutcomesByStatus(t *testing.T) {
	const host = "cdr-audit-contract.example.test"
	recordRequest("192.0.2.20", "CONNECT", host, "CDR_BLOCKED", "contract-profile", "encrypted archive", "", "inspect")
	recordRequest("192.0.2.21", "CONNECT", host, "OK", "", "", "", "inspect")

	rec := httptest.NewRecorder()
	d0WireMux(t).ServeHTTP(rec, viewerCtx(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/logs?status=CDR_BLOCKED&limit=200", http.NoBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs?status=CDR_BLOCKED = %d; body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Logs []map[string]any `json:"logs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	found := false
	for _, e := range resp.Logs {
		if e["status"] != "CDR_BLOCKED" {
			t.Errorf("status filter leaked a %v row", e["status"])
		}
		if e["host"] != host {
			continue
		}
		found = true
		for _, k := range []string{"time", "ip", "host", "status", "ruleMatched", "actionTaken"} {
			if _, ok := e[k]; !ok {
				t.Errorf("CDR row lacks %q, which cdrRenderAudit renders: %v", k, e)
			}
		}
		if e["actionTaken"] != "encrypted archive" || e["ruleMatched"] != "contract-profile" {
			t.Errorf("CDR row lost its profile/detail: %v", e)
		}
	}
	if !found {
		t.Errorf("the recorded CDR_BLOCKED row for %s is not in GET /api/logs?status=CDR_BLOCKED", host)
	}
}
