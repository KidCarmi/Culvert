//go:build uie2e

package main

// Security-config panel E2E — advisory tier.
//
// The security panel surfaces the proxy's protective configuration from
// /api/security: the per-IP rate-limit state and the source-IP filter (allow/
// block list). This proves the panel is wired to that endpoint and renders the
// live security posture.
//
// Hermetic + in-process.

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"
)

func TestUIE2E_SecurityPanelRendersConfig(t *testing.T) {
	const adminUser, viewerUser, pass = "admin-e2e", "viewer-e2e", "Sec-e2e-pass-1!" // #nosec G101 -- test-only fixture credentials
	seedUIRoster(t, adminUser, viewerUser, pass)

	uiSrv := httptest.NewServer(newAdminUIHandler())
	t.Cleanup(uiSrv.Close)

	browser := uiE2EBrowser(t)
	_, page := newAuthedUIPage(t, browser, uiSrv.URL, adminUser, RoleAdmin)

	if err := page.Locator(`.nav-item[data-view="security"]`).First().Click(); err != nil {
		t.Fatalf("open security panel: %v", err)
	}

	// Rate-limit state is rendered as Enabled/Disabled from /api/security.
	if _, err := page.WaitForFunction(
		`() => { const e = document.getElementById('sec-rl-status'); return e && /Enabled|Disabled/.test(e.textContent); }`,
		nil,
		playwright.PageWaitForFunctionOptions{Timeout: playwright.Float(10000)},
	); err != nil {
		got, _ := page.Locator("#sec-rl-status").TextContent()
		t.Errorf("security panel should render the rate-limit state (Enabled/Disabled); got %q: %v", got, err)
	}

	// The source-IP filter management UI (add field + list) is present.
	if v, _ := page.Locator("#sec-ip-input").IsVisible(); !v {
		t.Error("security panel should expose the source-IP filter add field (#sec-ip-input)")
	}
}

// ADR-0066 RC4: the IP-filter "Off" radio (value="") must turn the filter off.
// Pre-fix the handler treated the posted ipFilterMode:"" as "unchanged": 200,
// an audit entry, a configuration version, an "IP filter mode set to: off"
// toast — and the block-list stayed enforced.
func TestUIE2E_SecurityIPFilterOffDisablesTheFilter(t *testing.T) {
	const adminUser, viewerUser, pass = "admin-e2e", "viewer-e2e", "Sec-e2e-pass-1!" // #nosec G101 -- test-only fixture credentials
	seedUIRoster(t, adminUser, viewerUser, pass)
	ipFilterModeEnv(t, "block")

	uiSrv := httptest.NewServer(newAdminUIHandler())
	t.Cleanup(uiSrv.Close)

	browser := uiE2EBrowser(t)
	_, page := newAuthedUIPage(t, browser, uiSrv.URL, adminUser, RoleAdmin)

	if err := page.Locator(`.nav-item[data-view="security"]`).First().Click(); err != nil {
		t.Fatalf("open security panel: %v", err)
	}
	if _, err := page.WaitForFunction(
		`() => { const e = document.getElementById('ip-mode-block'); return e && e.checked; }`,
		nil,
		playwright.PageWaitForFunctionOptions{Timeout: playwright.Float(10000)},
	); err != nil {
		t.Fatalf("the panel should show the live block-list mode before the change: %v", err)
	}
	if err := page.Locator("#ip-mode-off").Check(); err != nil {
		t.Fatalf("select Off: %v", err)
	}
	if err := page.Locator(`button[data-click="saveSecurity"]`).Click(); err != nil {
		t.Fatalf("click Apply Changes: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for ipf.Mode() != "" && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if got := ipf.Mode(); got != "" {
		t.Errorf("DEFECT: the Off radio was applied but the IP filter is still in %q mode", got)
	}
}

// With no radio selected (a stored mode the panel does not recognise, which
// IPFilter.Allowed fails closed on) Apply must not post "", which the API now
// reads as "turn the filter off".
func TestUIE2E_SecurityApplyWithoutAModeDoesNotDisableTheFilter(t *testing.T) {
	const adminUser, viewerUser, pass = "admin-e2e", "viewer-e2e", "Sec-e2e-pass-1!" // #nosec G101 -- test-only fixture credentials
	seedUIRoster(t, adminUser, viewerUser, pass)
	const corrupt = "e2e-unrecognised-mode"
	ipFilterModeEnv(t, corrupt)

	uiSrv := httptest.NewServer(newAdminUIHandler())
	t.Cleanup(uiSrv.Close)

	browser := uiE2EBrowser(t)
	_, page := newAuthedUIPage(t, browser, uiSrv.URL, adminUser, RoleAdmin)

	if err := page.Locator(`.nav-item[data-view="security"]`).First().Click(); err != nil {
		t.Fatalf("open security panel: %v", err)
	}
	// loadSecurity has rendered once the rate-limit state is filled in.
	if _, err := page.WaitForFunction(
		`() => { const e = document.getElementById('sec-rl-status'); return e && /Enabled|Disabled/.test(e.textContent); }`,
		nil,
		playwright.PageWaitForFunctionOptions{Timeout: playwright.Float(10000)},
	); err != nil {
		t.Fatalf("security panel did not load: %v", err)
	}
	if n, _ := page.Locator(`input[name="ip-mode"]:checked`).Count(); n != 0 {
		t.Fatalf("precondition: an unrecognised mode should leave no radio selected, got %d", n)
	}
	if err := page.Locator(`button[data-click="saveSecurity"]`).Click(); err != nil {
		t.Fatalf("click Apply Changes: %v", err)
	}
	time.Sleep(time.Second)
	if got := ipf.Mode(); got != corrupt {
		t.Errorf("Apply with no mode selected changed the IP filter mode to %q", got)
	}
}
