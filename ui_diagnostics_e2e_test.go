//go:build uie2e

package main

// Diagnostics panel E2E — advisory tier.
//
// The diagnostics panel runs the built-in self-checks (via /api/diagnostics) and
// renders an overall verdict plus a per-check list. This proves the panel is
// wired to the diagnostics engine end-to-end: opening it produces a verdict and
// at least one rendered check.
//
// Hermetic + in-process.

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/playwright-community/playwright-go"
)

func TestUIE2E_DiagnosticsPanelRuns(t *testing.T) {
	const adminUser, viewerUser, pass = "admin-e2e", "viewer-e2e", "Diag-e2e-pass-1!" // #nosec G101 -- test-only fixture credentials
	seedUIRoster(t, adminUser, viewerUser, pass)

	uiSrv := httptest.NewServer(newAdminUIHandler())
	t.Cleanup(uiSrv.Close)

	browser := uiE2EBrowser(t)
	_, page := newAuthedUIPage(t, browser, uiSrv.URL, adminUser, RoleAdmin)

	if err := page.Locator(`.nav-item[data-view="diagnostics"]`).First().Click(); err != nil {
		t.Fatalf("open diagnostics panel: %v", err)
	}

	// The verdict badge is populated from /api/diagnostics once the checks run.
	if _, err := page.WaitForFunction(
		`() => { const b = document.getElementById('diag-verdict-badge'); return b && b.textContent.trim().length > 0; }`,
		nil,
		playwright.PageWaitForFunctionOptions{Timeout: playwright.Float(10000)},
	); err != nil {
		t.Errorf("diagnostics verdict badge never populated (panel not wired to /api/diagnostics?): %v", err)
	}

	// The per-check list must render at least one check row.
	if _, err := page.WaitForFunction(
		`() => { const l = document.getElementById('diag-checks-list'); return l && l.textContent.trim().length > 0; }`,
		nil,
		playwright.PageWaitForFunctionOptions{Timeout: playwright.Float(10000)},
	); err != nil {
		got, _ := page.Locator("#diag-checks-list").TextContent()
		t.Errorf("diagnostics check list did not render any checks; got %q: %v", got, err)
	}
}

// TestUIE2E_DiagnosticsProblemsFirst pins the panel's presentation of a report
// whose WARN/FAIL rows arrive after healthy ones (backend order): the
// actionable rows render first (FAIL, then WARN, stable within a severity),
// the summary counts them, and the healthy rows are folded under a <details>
// that still contains every one of them. The fixture is served by routing
// /api/diagnostics so the ordering is deterministic.
func TestUIE2E_DiagnosticsProblemsFirst(t *testing.T) {
	const adminUser, viewerUser, pass = "admin-e2e", "viewer-e2e", "Diag-e2e-pass-1!" // #nosec G101 -- test-only fixture credentials
	seedUIRoster(t, adminUser, viewerUser, pass)

	uiSrv := httptest.NewServer(newAdminUIHandler())
	t.Cleanup(uiSrv.Close)

	browser := uiE2EBrowser(t)
	_, page := newAuthedUIPage(t, browser, uiSrv.URL, adminUser, RoleAdmin)

	const fixture = `{"verdict":"fail","generated_at":"2026-01-01T00:00:00Z","checks":[` +
		`{"code":"ok_a","status":"ok","message":"a"},` +
		`{"code":"warn_b","status":"warn","message":"b","operator_action":"fix b"},` +
		`{"code":"ok_c","status":"ok","message":"c"},` +
		`{"code":"warn_d","status":"warn","message":"d"},` +
		`{"code":"fail_e","status":"fail","message":"e"}]}`
	if err := page.Route("**/api/diagnostics", func(route playwright.Route) {
		_ = route.Fulfill(playwright.RouteFulfillOptions{
			Status: playwright.Int(200), ContentType: playwright.String("application/json"), Body: fixture,
		})
	}); err != nil {
		t.Fatalf("route /api/diagnostics: %v", err)
	}

	if err := page.Locator(`.nav-item[data-view="diagnostics"]`).First().Click(); err != nil {
		t.Fatalf("open diagnostics panel: %v", err)
	}
	if _, err := page.WaitForFunction(
		`() => !!document.getElementById('diag-healthy')`, nil,
		playwright.PageWaitForFunctionOptions{Timeout: playwright.Float(10000)},
	); err != nil {
		got, _ := page.Locator("#diag-checks-list").InnerHTML()
		t.Fatalf("healthy rows were not folded under #diag-healthy; list=%q: %v", got, err)
	}

	// Top-level rows (outside the fold) in render order.
	top, err := page.Evaluate(`() => [...document.querySelectorAll('#diag-checks-list > div span[style*="monospace"]')].map(e => e.textContent)`)
	if err != nil {
		t.Fatalf("read top-level rows: %v", err)
	}
	if got, want := fmt.Sprint(top), "[fail_e warn_b warn_d]"; got != want {
		t.Errorf("actionable rows = %s, want %s (FAIL first, then WARN in backend order)", got, want)
	}
	folded, err := page.Evaluate(`() => [...document.querySelectorAll('#diag-healthy span[style*="monospace"]')].map(e => e.textContent)`)
	if err != nil {
		t.Fatalf("read folded rows: %v", err)
	}
	if got, want := fmt.Sprint(folded), "[ok_a ok_c]"; got != want {
		t.Errorf("folded healthy rows = %s, want %s", got, want)
	}
	counts, _ := page.Locator("#diag-counts").TextContent()
	for _, want := range []string{"1 failing", "2 need attention", "2 healthy"} {
		if !strings.Contains(counts, want) {
			t.Errorf("summary %q missing %q", counts, want)
		}
	}
}
