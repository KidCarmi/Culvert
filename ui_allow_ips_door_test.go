package main

// ui_allow_ips_door_test.go — the POST /api/ui-allow-ips door contract:
//
//   - durability (2E-A, durability_door.go): the door persists synchronously
//     through saveAdminSettingsForDoor. A failed admin_settings.json write
//     answers 500 with the "settings.ui_allow_ips.unpersisted" audit and never
//     the success audit; the list stays enforced in memory exactly like every
//     other admin-settings door. No config version is taken (the door never
//     took one).
//   - self-lockout (finding F11): a non-empty list that does not admit the
//     caller's client IP, as the IP guard middleware resolves it
//     (realClientIP, trusted-proxy aware), is refused with 409 and nothing
//     changes. An empty list (allow all) is always accepted. A caller whose
//     address cannot be parsed is refused, because the guard would refuse it.
//
// The first two tests were the failing-first reproductions from the admin
// access-settings audit (A2, A3).

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func uiAllowReq(t *testing.T, remote string, ips []string) *http.Request {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"ips": ips})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/ui-allow-ips", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = remote
	return adminCtx(r)
}

// uiAllowIsolate isolates the door's globals: the allow-list, the trusted
// proxy set, admin-settings persistence (via durIsolateCommon) and config
// versions.
func uiAllowIsolate(t *testing.T) {
	t.Helper()
	durIsolateCommon(t)
	prevAllow := ListUIAllowedCIDRs()
	prevTP := ListTrustedProxyCIDRs()
	t.Cleanup(func() {
		_ = SetUIAllowedCIDRs(prevAllow)
		_ = SetTrustedProxyCIDRs(prevTP)
	})
	if err := SetUIAllowedCIDRs(nil); err != nil {
		t.Fatal(err)
	}
	if err := SetTrustedProxyCIDRs(nil); err != nil {
		t.Fatal(err)
	}
}

// uiGuardStatus runs one request from remote (with optional XFF) through the
// real IP guard middleware and returns the status it produced.
func uiGuardStatus(t *testing.T, remote, xff string) int {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/ui-allow-ips", nil)
	r.RemoteAddr = remote
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	uiIPGuardMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, r)
	return rec.Code
}

func readPersistedUIAllow(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read admin settings: %v", err)
	}
	var s AdminSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("decode admin settings: %v", err)
	}
	return s.UIAllowIPs
}

// A2: a save that never landed must not be answered with 200.
func TestUIAllowIPsDoor_FailedPersistIsNotReportedAsSuccess(t *testing.T) {
	uiAllowIsolate(t)
	broken := filepath.Join(t.TempDir(), "missing-subdir", "admin_settings.json")
	swapAdminSettingsPath(t, broken)

	rec := httptest.NewRecorder()
	apiUIAllowIPs(rec, uiAllowReq(t, "198.18.200.3:4711", []string{"198.18.200.0/24"}))
	adminSettingsSaveWG.Wait()
	if _, err := os.Stat(broken); err == nil {
		t.Fatal("precondition: broken path unexpectedly written")
	}
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("/api/ui-allow-ips answered %d over a save that never landed; want 500 (2E-A), like /api/settings/network", rec.Code)
	}
}

// A3 / F11: a list that excludes the caller must be refused, not applied.
func TestUIAllowIPsDoor_RefusesListThatLocksOutCaller(t *testing.T) {
	uiAllowIsolate(t)
	const caller = "203.0.113.9:5555"
	rec := httptest.NewRecorder()
	apiUIAllowIPs(rec, uiAllowReq(t, caller, []string{"10.0.0.0/8"}))
	adminSettingsSaveWG.Wait()

	next := uiGuardStatus(t, caller, "")
	if rec.Code == http.StatusOK && next == http.StatusForbidden {
		t.Fatalf("allow-list excluding the caller accepted (200); caller's next admin request is %d", next)
	}
	if rec.Code != http.StatusConflict {
		t.Errorf("status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "203.0.113.9") {
		t.Errorf("refusal must name the caller's address; body=%q", rec.Body.String())
	}
	if got := ListUIAllowedCIDRs(); len(got) != 0 {
		t.Errorf("refused request changed the live allow-list to %v", got)
	}
	if next != http.StatusOK {
		t.Errorf("caller's next request through the guard = %d, want 200", next)
	}
}

// Failed persist: 2E-A response in full — the .unpersisted audit, never the
// success audit, no config version, and the list stays enforced in memory
// (2E-A changes the response, not enforcement: rolling the restriction back
// would re-open the panel the operator just asked to restrict).
func TestUIAllowIPsDoor_FailedPersistAuditsUnpersistedOnly(t *testing.T) {
	uiAllowIsolate(t)
	broken := filepath.Join(t.TempDir(), "missing-subdir", "admin_settings.json")
	swapAdminSettingsPath(t, broken)
	actor := durActor()
	since := time.Now().UnixMilli()
	versionsBefore := configVersions.Seq()

	rec := httptest.NewRecorder()
	apiUIAllowIPs(rec, uiAllowReq(t, actor+":4711", []string{actor + "/32"}))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if got := durAuditAction(actor, since); got != "settings.ui_allow_ips.unpersisted" {
		t.Errorf("newest audit action = %q, want settings.ui_allow_ips.unpersisted", got)
	}
	for _, e := range auditGet() {
		if e.TS >= since && strings.Contains(e.Actor, actor) && e.Action == "settings.ui_allow_ips" {
			t.Errorf("a failed persist was audited as success: %+v", e)
		}
	}
	if n := configVersions.Seq(); n != versionsBefore {
		t.Errorf("config versions %d -> %d; the door takes no version", versionsBefore, n)
	}
	if got := ListUIAllowedCIDRs(); !slices.Equal(got, []string{actor + "/32"}) {
		t.Errorf("live allow-list = %v, want the applied [%s/32] (2E-A keeps enforcement)", got, actor)
	}
	if _, err := os.Stat(broken); err == nil {
		t.Error("broken path unexpectedly written")
	}
}

// A list that covers the caller: 200, audited, persisted to disk, and the
// caller still passes the guard.
func TestUIAllowIPsDoor_ListCoveringCallerIsPersisted(t *testing.T) {
	uiAllowIsolate(t)
	path := filepath.Join(t.TempDir(), "admin_settings.json")
	swapAdminSettingsPath(t, path)
	actor := durActor()
	since := time.Now().UnixMilli()

	rec := httptest.NewRecorder()
	apiUIAllowIPs(rec, uiAllowReq(t, actor+":4711", []string{"198.18.0.0/16", "10.0.0.0/8"}))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if got := durAuditAction(actor, since); got != "settings.ui_allow_ips" {
		t.Errorf("newest audit action = %q, want settings.ui_allow_ips", got)
	}
	want := []string{"198.18.0.0/16", "10.0.0.0/8"}
	if got := readPersistedUIAllow(t, path); !slices.Equal(got, want) {
		t.Errorf("persisted ui_allow_ips = %v, want %v", got, want)
	}
	if code := uiGuardStatus(t, actor+":4711", ""); code != http.StatusOK {
		t.Errorf("caller through the guard after the change = %d, want 200", code)
	}
}

// Behind a trusted proxy the door and the guard resolve the same client IP:
// the XFF client is what must be covered, not the proxy's address.
func TestUIAllowIPsDoor_TrustedProxyXFFAgreesWithGuard(t *testing.T) {
	uiAllowIsolate(t)
	if err := SetTrustedProxyCIDRs([]string{"192.0.2.10/32"}); err != nil {
		t.Fatal(err)
	}
	const proxy = "192.0.2.10:443"
	const client = "198.51.100.77"

	// A list covering only the proxy would lock the real client out.
	refused := uiAllowReq(t, proxy, []string{"192.0.2.0/24"})
	refused.Header.Set("X-Forwarded-For", client)
	rec := httptest.NewRecorder()
	apiUIAllowIPs(rec, refused)
	if rec.Code != http.StatusConflict {
		t.Fatalf("list covering only the trusted proxy: status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), client) {
		t.Errorf("refusal must name the resolved client %s; body=%q", client, rec.Body.String())
	}
	if len(ListUIAllowedCIDRs()) != 0 {
		t.Fatalf("refused request changed the live allow-list: %v", ListUIAllowedCIDRs())
	}

	// A list covering the XFF client is accepted, and the guard agrees.
	accepted := uiAllowReq(t, proxy, []string{"198.51.100.0/24"})
	accepted.Header.Set("X-Forwarded-For", client)
	rec = httptest.NewRecorder()
	apiUIAllowIPs(rec, accepted)
	if rec.Code != http.StatusOK {
		t.Fatalf("list covering the XFF client: status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if code := uiGuardStatus(t, proxy, client); code != http.StatusOK {
		t.Errorf("guard for the same proxied client = %d, want 200", code)
	}
	// Negative control: an untrusted peer cannot borrow the covered address via XFF.
	if code := uiGuardStatus(t, "203.0.113.50:443", client); code != http.StatusForbidden {
		t.Errorf("guard for an untrusted peer spoofing XFF = %d, want 403", code)
	}
}

// Clearing the list (allow all) is always accepted, even from an address the
// current list would not admit and even when the caller cannot be parsed.
func TestUIAllowIPsDoor_EmptyListAlwaysAccepted(t *testing.T) {
	uiAllowIsolate(t)
	if err := SetUIAllowedCIDRs([]string{"10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	for _, remote := range []string{"203.0.113.9:5555", "not-an-address"} {
		if err := SetUIAllowedCIDRs([]string{"10.0.0.0/8"}); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		apiUIAllowIPs(rec, uiAllowReq(t, remote, []string{}))
		if rec.Code != http.StatusOK {
			t.Errorf("remote %q: empty list status = %d, want 200; body=%s", remote, rec.Code, rec.Body.String())
		}
		if got := ListUIAllowedCIDRs(); len(got) != 0 {
			t.Errorf("remote %q: live allow-list = %v after clearing, want empty", remote, got)
		}
	}
}

// ADR-0066 RC3: only a list the door applied is claimed as saved. A refused one
// must leave no marker, or the next unrelated save would pin the untouched
// value over config.yaml.
func TestUIAllowIPsDoor_OnlyAnAppliedListIsMarkedSaved(t *testing.T) {
	uiAllowIsolate(t)
	prev := adminSettingClaims.Swap(0)
	t.Cleanup(func() { adminSettingClaims.Store(prev) })

	for _, ips := range [][]string{{"10.0.0.0/8"}, {"not-a-cidr"}} {
		rec := httptest.NewRecorder()
		apiUIAllowIPs(rec, uiAllowReq(t, "203.0.113.9:5555", ips))
		if rec.Code == http.StatusOK {
			t.Fatalf("list %v was accepted; the test needs a refusal", ips)
		}
		if adminSettingClaim(adminSettingClaims.Load())&claimUIAllowIPs != 0 {
			t.Errorf("refused list %v was marked as saved", ips)
		}
	}
	rec := httptest.NewRecorder()
	apiUIAllowIPs(rec, uiAllowReq(t, "203.0.113.9:5555", []string{}))
	if rec.Code != http.StatusOK || adminSettingClaim(adminSettingClaims.Load())&claimUIAllowIPs == 0 {
		t.Errorf("cleared list: status %d, claims %b; want 200 and the allow-list claim", rec.Code, adminSettingClaims.Load())
	}
}

// A caller whose address cannot be parsed is refused for any non-empty list:
// the guard would refuse that caller too.
func TestUIAllowIPsDoor_UnparsableCallerRefused(t *testing.T) {
	uiAllowIsolate(t)
	rec := httptest.NewRecorder()
	apiUIAllowIPs(rec, uiAllowReq(t, "not-an-address", []string{"0.0.0.0/0"}))
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "could not determine") {
		t.Errorf("refusal must say the caller address is unknown; body=%q", rec.Body.String())
	}
	if got := ListUIAllowedCIDRs(); len(got) != 0 {
		t.Errorf("refused request changed the live allow-list to %v", got)
	}
}

// An invalid entry is still a 400 and changes nothing (validation precedes
// the lockout check).
func TestUIAllowIPsDoor_InvalidEntryRejectedUnchanged(t *testing.T) {
	uiAllowIsolate(t)
	rec := httptest.NewRecorder()
	apiUIAllowIPs(rec, uiAllowReq(t, "203.0.113.9:5555", []string{"203.0.113.9/32", "999.1.1.1/40"}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if got := ListUIAllowedCIDRs(); len(got) != 0 {
		t.Errorf("rejected request changed the live allow-list to %v", got)
	}
}
