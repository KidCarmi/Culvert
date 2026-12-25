package main

// session_plane_confusion_test.go: an admin-console session cookie is not a
// proxy identity.
//
// Both cookies (ps_ui_session, ps_session) are signed with one key and share
// one payload schema, and the cookie NAME is chosen by the caller. The admin
// plane already refuses a proxy-issued token replayed under its cookie name
// (SEC-UISESS-1, classifyUISession). These tests cover the opposite direction:
// a token the admin plane minted, replayed under the proxy cookie name.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// adminCookieAsProxyRequest mints a real admin-console session through the
// production minter and returns a proxied request that presents that token
// under the PROXY cookie name.
func adminCookieAsProxyRequest(t *testing.T, user string, role UIRole) *http.Request {
	t.Helper()
	login := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://culvert.example/api/auth/login", http.NoBody)
	rec := httptest.NewRecorder()
	if err := setUISessionCookie(rec, login, user, role); err != nil {
		t.Fatalf("setUISessionCookie: %v", err)
	}
	var token string
	for _, c := range rec.Result().Cookies() {
		if c.Name == uiSessionCookieName {
			token = c.Value
		}
	}
	if token == "" {
		t.Fatal("the admin login minted no session cookie")
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com/", http.NoBody)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token}) // #nosec G124 -- request-side fixture; AddCookie serialises only name=value
	return r
}

// The proxy requires authentication. A read-only console account has no proxy
// credential at all, so its console cookie must not authenticate proxied
// traffic. Before the fix this returned proceed=true, identity "viewer-bob",
// source "local".
func TestAdminSessionCookieIsNotAProxyIdentity(t *testing.T) {
	c72Setup(t, "deleted") // proxy authentication required, no IdP configured

	// Control: with no cookie this request is challenged, so a pass below is
	// the cookie's doing and not the fixture's.
	w := httptest.NewRecorder()
	bare := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com/", http.NoBody)
	if _, proceed := resolveRequestAuth(w, bare, "192.0.2.10", "plane-control"); proceed {
		t.Fatal("fixture: an unauthenticated request was admitted, so the test below would prove nothing")
	}

	for _, role := range []UIRole{RoleViewer, RoleOperator, RoleAdmin} {
		t.Run(string(role), func(t *testing.T) {
			w := httptest.NewRecorder()
			r := adminCookieAsProxyRequest(t, "viewer-bob", role)
			outcome, proceed := resolveRequestAuth(w, r, "192.0.2.10", "plane-confusion")
			if proceed || outcome.identity != "" {
				t.Fatalf("an admin-console cookie authenticated proxied traffic: proceed=%v identity=%q source=%q status=%d",
					proceed, outcome.identity, outcome.source, w.Code)
			}
		})
	}
}

// Control: the reader still returns a session the proxy plane minted. The
// cheapest way to pass the test above is to stop honouring session cookies.
func TestProxySessionCookieStillReadsAfterPlaneCheck(t *testing.T) {
	c72Setup(t, "live")
	sess, err := readSessionCookie(c72Request(t, "corp"))
	if err != nil || sess == nil || sess.Sub != "alice@corp.example" {
		t.Fatalf("proxy-minted session refused: sess=%+v err=%v", sess, err)
	}
	// A cookie minted before the provider field existed names no plane and
	// keeps reading, as sessionProviderLive already admits it.
	if sess, err := readSessionCookie(c72Request(t, "")); err != nil || sess == nil {
		t.Fatalf("pre-provider-field session refused: sess=%+v err=%v", sess, err)
	}
}
