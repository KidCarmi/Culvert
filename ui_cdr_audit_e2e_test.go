//go:build uie2e

package main

// CDR Audit tab E2E — advisory tier (ADR-0066 RC4).
//
// The legacy CDR panel's Audit tab lists the request-log rows the CDR path
// records (cdr_proxy.go: recordRequest with status CDR_SANITIZED / CDR_BLOCKED
// / CDR_ERROR). It used to fetch GET /api/requests, a route that was never
// registered, and `.catch(() => ({ entries: [] }))` turned the 404 into an
// empty list — so the tab showed "No events" for every deployment, a silent
// false negative on CDR evidence. These tests drive the real page against the
// real admin-UI handler chain:
//
//   - recorded CDR outcomes appear in the table, non-CDR rows do not, and the
//     status filter buttons narrow the list;
//   - a failed load is shown as a failure, not as an empty list.
//
// Hermetic + in-process.

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"
)

func openCDRAuditTab(t *testing.T, page playwright.Page) {
	t.Helper()
	if err := page.Locator(`.nav-item[data-view="cdr"]`).First().Click(); err != nil {
		t.Fatalf("open CDR panel: %v", err)
	}
	if err := page.Locator(`#cdr-tabs button[data-arg="audit"]`).Click(); err != nil {
		t.Fatalf("open CDR audit tab: %v", err)
	}
}

func cdrAuditTableText(page playwright.Page) string {
	got, _ := page.Locator("#cdr-audit-tbody").TextContent()
	return got
}

func TestUIE2E_CDRAuditShowsRecordedCDROutcomes(t *testing.T) {
	const adminUser, viewerUser, pass = "admin-e2e", "viewer-e2e", "Sec-e2e-pass-1!" // #nosec G101 -- test-only fixture credentials
	seedUIRoster(t, adminUser, viewerUser, pass)

	// Unique hosts so the bounded request ring's other contents cannot satisfy
	// or confuse the assertions.
	const (
		sanitizedHost = "cdr-e2e-sanitized.example.test"
		blockedHost   = "cdr-e2e-blocked.example.test"
		errorHost     = "cdr-e2e-error.example.test"
		plainHost     = "cdr-e2e-plain.example.test"
	)
	recordRequest("192.0.2.10", "CONNECT", sanitizedHost, "CDR_SANITIZED", "e2e-profile", "macro removed", "", "inspect")
	recordRequest("192.0.2.11", "CONNECT", blockedHost, "CDR_BLOCKED", "e2e-profile", "encrypted archive", "", "inspect")
	recordRequest("192.0.2.12", "CONNECT", errorHost, "CDR_ERROR", "e2e-profile", "engine timeout", "", "inspect")
	recordRequest("192.0.2.13", "CONNECT", plainHost, "OK", "", "", "", "inspect")

	uiSrv := httptest.NewServer(newAdminUIHandler())
	t.Cleanup(uiSrv.Close)

	browser := uiE2EBrowser(t)
	_, page := newAuthedUIPage(t, browser, uiSrv.URL, adminUser, RoleAdmin)
	openCDRAuditTab(t, page)

	if _, err := page.WaitForFunction(
		`(h) => { const e = document.getElementById('cdr-audit-tbody'); return e && e.textContent.includes(h); }`,
		blockedHost,
		playwright.PageWaitForFunctionOptions{Timeout: playwright.Float(10000)},
	); err != nil {
		t.Fatalf("the CDR audit tab must list recorded CDR outcomes; table shows %q: %v", cdrAuditTableText(page), err)
	}
	all := cdrAuditTableText(page)
	for _, want := range []string{sanitizedHost, blockedHost, errorHost, "CDR_SANITIZED", "CDR_BLOCKED", "CDR_ERROR", "encrypted archive"} {
		if !strings.Contains(all, want) {
			t.Errorf("All filter: table missing %q; got %q", want, all)
		}
	}
	if strings.Contains(all, plainHost) {
		t.Errorf("All filter: a non-CDR request-log row leaked into the CDR audit table: %q", all)
	}

	// The Blocked filter narrows to CDR_BLOCKED rows only.
	if err := page.Locator(`#cdr-tab-audit button[data-arg="CDR_BLOCKED"]`).Click(); err != nil {
		t.Fatalf("click Blocked filter: %v", err)
	}
	if _, err := page.WaitForFunction(
		`(h) => { const e = document.getElementById('cdr-audit-tbody'); return e && !e.textContent.includes(h); }`,
		sanitizedHost,
		playwright.PageWaitForFunctionOptions{Timeout: playwright.Float(10000)},
	); err != nil {
		t.Errorf("Blocked filter must hide CDR_SANITIZED rows; table shows %q: %v", cdrAuditTableText(page), err)
	}
	if got := cdrAuditTableText(page); !strings.Contains(got, blockedHost) {
		t.Errorf("Blocked filter must keep CDR_BLOCKED rows; table shows %q", got)
	}
}

// A load failure must read as a failure. The pre-fix `.catch(() => ({ entries:
// [] }))` rendered every failure as "No events match the filter yet".
func TestUIE2E_CDRAuditSurfacesALoadFailure(t *testing.T) {
	const adminUser, viewerUser, pass = "admin-e2e", "viewer-e2e", "Sec-e2e-pass-1!" // #nosec G101 -- test-only fixture credentials
	seedUIRoster(t, adminUser, viewerUser, pass)

	uiSrv := httptest.NewServer(newAdminUIHandler())
	t.Cleanup(uiSrv.Close)

	browser := uiE2EBrowser(t)
	ctx, page := newAuthedUIPage(t, browser, uiSrv.URL, adminUser, RoleAdmin)
	// Fail the request-log read the tab depends on (and, pre-fix, the
	// unrouted path it actually used) with a distinctive server error.
	const failure = "cdr-e2e-forced-log-failure"
	failLogs := func(route playwright.Route) {
		_ = route.Fulfill(playwright.RouteFulfillOptions{Status: playwright.Int(500), Body: failure})
	}
	for _, pattern := range []string{"**/api/logs*", "**/api/requests*"} {
		if err := ctx.Route(pattern, failLogs); err != nil {
			t.Fatalf("route %s: %v", pattern, err)
		}
	}
	openCDRAuditTab(t, page)

	if _, err := page.WaitForFunction(
		`(m) => { const e = document.getElementById('cdr-audit-tbody'); return e && e.textContent.includes(m); }`,
		failure,
		playwright.PageWaitForFunctionOptions{Timeout: playwright.Float(10000)},
	); err != nil {
		t.Errorf("a failed CDR audit load must be shown as a failure, not an empty list; table shows %q: %v",
			cdrAuditTableText(page), err)
	}
}

// A response to a superseded filter selection must not overwrite the current
// one. Each load fetches only its selected status, so with Blocked -> Errors a
// late Blocked response used to render Blocked rows under the Errors filter,
// which cdrRenderAudit then filtered to "No events match the filter yet".
func TestUIE2E_CDRAuditIgnoresASupersededLoad(t *testing.T) {
	const adminUser, viewerUser, pass = "admin-e2e", "viewer-e2e", "Sec-e2e-pass-1!" // #nosec G101 -- test-only fixture credentials
	seedUIRoster(t, adminUser, viewerUser, pass)

	const (
		blockedHost = "cdr-e2e-stale-blocked.example.test"
		errorHost   = "cdr-e2e-stale-error.example.test"
	)
	recordRequest("192.0.2.21", "CONNECT", blockedHost, "CDR_BLOCKED", "e2e-profile", "encrypted archive", "", "inspect")
	recordRequest("192.0.2.22", "CONNECT", errorHost, "CDR_ERROR", "e2e-profile", "engine timeout", "", "inspect")

	uiSrv := httptest.NewServer(newAdminUIHandler())
	t.Cleanup(uiSrv.Close)

	browser := uiE2EBrowser(t)
	_, page := newAuthedUIPage(t, browser, uiSrv.URL, adminUser, RoleAdmin)
	openCDRAuditTab(t, page)
	if _, err := page.WaitForFunction(
		`(h) => { const e = document.getElementById('cdr-audit-tbody'); return e && e.textContent.includes(h); }`,
		errorHost,
		playwright.PageWaitForFunctionOptions{Timeout: playwright.Float(10000)},
	); err != nil {
		t.Fatalf("initial All load: table shows %q: %v", cdrAuditTableText(page), err)
	}

	// Hold the Blocked request until the Errors selection has rendered.
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	if err := page.Route("**/api/logs?status=CDR_BLOCKED*", func(route playwright.Route) {
		go func() {
			<-release
			_ = route.Continue()
		}()
	}); err != nil {
		t.Fatalf("route: %v", err)
	}

	if err := page.Locator(`#cdr-tab-audit button[data-arg="CDR_BLOCKED"]`).Click(); err != nil {
		t.Fatalf("click Blocked filter: %v", err)
	}
	if err := page.Locator(`#cdr-tab-audit button[data-arg="CDR_ERROR"]`).Click(); err != nil {
		t.Fatalf("click Errors filter: %v", err)
	}
	if _, err := page.WaitForFunction(
		`(b) => { const e = document.getElementById('cdr-audit-tbody'); return e && !e.textContent.includes(b); }`,
		blockedHost,
		playwright.PageWaitForFunctionOptions{Timeout: playwright.Float(10000)},
	); err != nil {
		t.Fatalf("Errors filter: table shows %q: %v", cdrAuditTableText(page), err)
	}

	// Release the superseded Blocked load and let it settle.
	if _, err := page.ExpectResponse("**/api/logs?status=CDR_BLOCKED*", func() error {
		close(release)
		return nil
	}, playwright.PageExpectResponseOptions{Timeout: playwright.Float(10000)}); err != nil {
		t.Fatalf("the held Blocked response never arrived: %v", err)
	}
	time.Sleep(500 * time.Millisecond)

	got := cdrAuditTableText(page)
	if !strings.Contains(got, errorHost) {
		t.Errorf("a late response from the superseded Blocked selection overwrote the Errors view; table shows %q", got)
	}
}
