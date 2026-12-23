package main

// auth_delete_user_legacy_pair_test.go — a deleted admin must stop authenticating.
//
// First-time setup (apiSetupComplete → SetAuthDurably → SetAuth) installs the
// initial admin BOTH as a roster entry AND as the legacy single-user pair
// (c.user / c.passHash). DELETE /api/auth/users → DeleteUIUser removes only the
// roster entry. VerifyUIUser falls back to the legacy pair whenever the name is
// absent from the roster and answers RoleAdmin, so the deleted account keeps
// full admin authority over HTTP Basic (uiAuthMiddleware → verifyUIBasicAuth →
// VerifyUIUser) for the rest of the process's life — and with no second factor,
// because UserHasTOTP consults the roster only.

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDeleteUIUser_DeletedSetupAdminLosesLegacyPairAccess(t *testing.T) {
	withRosterOnDisk(t, "") // fresh install, durable roster path configured
	snapshotLoginLimiter(t)
	resetSetupLockout()
	t.Cleanup(resetSetupLockout)

	const (
		setupUser = "admin"
		setupPass = "Initial-Pass-123"
		newAdmin  = "alice"
		newPass   = "Alice-Pass-456"
	)

	// 1. Operator completes the first-run wizard.
	w := httptest.NewRecorder()
	r := jsonReq(http.MethodPost, "/api/setup/complete", map[string]string{"user": setupUser, "pass": setupPass})
	apiSetupComplete(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("setup: got %d %s", w.Code, w.Body.String())
	}

	// 2. Operator creates a named admin, then deletes the wizard account
	//    (departing / compromised / just the generic default name).
	w = httptest.NewRecorder()
	apiAuthUsers(w, jsonReq(http.MethodPost, "/api/auth/users",
		map[string]string{"username": newAdmin, "password": newPass, "role": string(RoleAdmin)}))
	if w.Code != http.StatusOK {
		t.Fatalf("create %s: got %d %s", newAdmin, w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	apiAuthUsers(w, jsonReq(http.MethodDelete, "/api/auth/users?username="+setupUser, nil))
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete %s: got %d %s", setupUser, w.Code, w.Body.String())
	}
	if cfg.UIUserExists(setupUser) {
		t.Fatalf("premise: %q must be gone from the roster after a 204 delete", setupUser)
	}
	for _, u := range cfg.ListUIUsers() {
		if u.Username == setupUser {
			t.Fatalf("premise: %q still listed in the Administrators panel", setupUser)
		}
	}

	// 3. The deleted account's credential, over HTTP Basic, on an admin-only route.
	granted := false
	h := uiAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		granted = true
		w.WriteHeader(http.StatusOK)
	}))
	basic := func(user, pass string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/users", http.NoBody)
		req.RemoteAddr = "203.0.113.7:4444"
		req.SetBasicAuth(user, pass)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	// Control: the window is closed and a wrong password is refused, so a grant
	// below is the credential being accepted, not a bootstrap/open-mode grant.
	if bootstrapWindowOpen() {
		t.Fatal("premise: first-run window must be closed after setup")
	}
	if rr := basic(setupUser, "Wrong-Pass-999"); granted || rr.Code == http.StatusOK {
		t.Fatalf("control: wrong password was granted (status %d)", rr.Code)
	}
	rr := basic(setupUser, setupPass)

	if granted || rr.Code == http.StatusOK {
		t.Fatalf("deleted admin %q still authenticated as RoleAdmin over HTTP Basic (status %d): "+
			"DeleteUIUser removed the roster entry but VerifyUIUser fell back to the legacy "+
			"c.user/c.passHash pair that setup's SetAuth also wrote", setupUser, rr.Code)
	}
	if _, ok := cfg.VerifyUIUser(setupUser, setupPass); ok {
		t.Fatalf("VerifyUIUser still accepts the deleted account %q", setupUser)
	}
	// Positive control: the surviving admin keeps working.
	if rr := basic(newAdmin, newPass); !granted || rr.Code != http.StatusOK {
		t.Fatalf("surviving admin %q refused after the delete (status %d)", newAdmin, rr.Code)
	}
}
