package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A threat-feed URL row must refuse the listed URL however its path is
// spelled. Before the fix an extra slash or a dot segment in the request path
// took a listed URL past the dispatch gate. Driven through the real
// preDispatchBlocked; the key rules are tested in internal/threatfeed.
func TestPreDispatch_ListedURLIsRefusedInEveryPathSpelling(t *testing.T) {
	withURLThreatFeed(t, map[string]string{"http://evil.example.com/dl/payload.exe": "urlhaus"})

	cases := []struct {
		target  string
		blocked bool
	}{
		{"http://evil.example.com/dl/payload.exe", true}, // control
		{"http://evil.example.com//dl/payload.exe", true},
		{"http://evil.example.com/dl//payload.exe", true},
		{"http://evil.example.com/dl/./payload.exe", true},
		{"http://evil.example.com/x/../dl/payload.exe", true},
		{"http://evil.example.com/dl/payload.exe/more", false}, // negative controls
		{"http://evil.example.com/dl/.payload.exe", false},
		{"http://evil.example.com//other//payload.exe", false},
	}
	for _, tc := range cases {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, tc.target, http.NoBody)
		w := httptest.NewRecorder()
		status, blocked := preDispatchBlocked(w, r, "203.0.113.7", r.URL.Hostname(), "req-1", "", AuthLogFields{})
		if blocked != tc.blocked {
			t.Errorf("preDispatchBlocked(%q) = (%q, blocked=%v), want blocked=%v", tc.target, status, blocked, tc.blocked)
		}
	}
}
