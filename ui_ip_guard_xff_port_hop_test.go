package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The admin-UI IP allowlist behind a trusted L7 proxy that appends the client
// as "ip:port" (Azure Application Gateway's X-Forwarded-For format). The
// proxy-appended hop is the only one it vouches for; everything to its left
// came from the client. A non-allowlisted attacker who writes an allowlisted
// address into X-Forwarded-For must still be refused, and a genuinely
// allowlisted admin must still be admitted.
func TestUIIPGuard_PortSuffixedXFFHopCannotBeBypassed(t *testing.T) {
	withTrustedProxies(t, []string{"10.0.0.0/8"})
	prev := ListUIAllowedCIDRs()
	t.Cleanup(func() { _ = SetUIAllowedCIDRs(prev) })
	if err := SetUIAllowedCIDRs([]string{"192.0.2.0/24"}); err != nil {
		t.Fatalf("SetUIAllowedCIDRs: %v", err)
	}

	h := uiIPGuardMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	serve := func(xff string) int {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/stats", http.NoBody)
		r.RemoteAddr = "10.0.0.5:443" // the trusted gateway
		r.Header.Set("X-Forwarded-For", xff)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	// Attacker 45.33.22.11 sent "X-Forwarded-For: 192.0.2.10".
	if code := serve("192.0.2.10, 45.33.22.11:51234"); code != http.StatusForbidden {
		t.Errorf("spoofed allowlisted XFF left of an ip:port hop: status %d, want 403", code)
	}
	// The real allowlisted admin, no client-supplied XFF.
	if code := serve("192.0.2.10:40000"); code != http.StatusOK {
		t.Errorf("allowlisted admin behind an ip:port-appending gateway: status %d, want 200", code)
	}
}
