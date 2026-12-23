package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// TestBlocklistExceptionWarning_AgreesWithTheMatcher is the differential
// oracle for the inert-entry warning: an exception is flagged as inert if and
// only if storing it does NOT unblock the destination the operator plainly
// meant. It uses the real Store, the real stored key and the proxy's host
// derivation (bareDestHost, then IsBlocked's own normalization).
func TestBlocklistExceptionWarning_AgreesWithTheMatcher(t *testing.T) {
	cases := []struct {
		entry     string // as the operator typed it
		authority string // what a client asking for that destination sends
		wantInert bool
	}{
		{"ok.pxexc.invalid", "ok.pxexc.invalid:443", false},
		{"*.pxexc.invalid", "cdn.pxexc.invalid:443", false},
		{"ok.pxexc.invalid.", "ok.pxexc.invalid:443", false}, // canonicalized on store
		{"OK.PXEXC.invalid", "ok.pxexc.invalid:443", false},
		// Negative controls: each was accepted, reported as added, and never unblocked.
		{"https://ok.pxexc.invalid/login", "ok.pxexc.invalid:443", true},
		{"ok.pxexc.invalid/login", "ok.pxexc.invalid:443", true},
		{"ok.pxexc.invalid:443", "ok.pxexc.invalid:443", true},
		{"ok pxexc.invalid", "ok.pxexc.invalid:443", true},
	}
	for _, tc := range cases {
		store := blocklist.New()
		store.AddManualBulk([]string{"*.pxexc.invalid", "pxexc.invalid"})
		store.AddException(tc.entry)
		keys := store.ListExceptions()
		if len(keys) != 1 || keys[0] != normalizeHost(strings.TrimSpace(tc.entry)) {
			t.Fatalf("entry %q: stored %v; the feedback key no longer matches the store", tc.entry, keys)
		}
		blocked := store.IsBlocked(bareDestHost(tc.authority))
		warning := blocklistExceptionWarning(keys[0])
		if (warning != "") != tc.wantInert {
			t.Errorf("entry %q: warning = %q; want warning = %t", tc.entry, warning, tc.wantInert)
		}
		if blocked != tc.wantInert {
			t.Errorf("entry %q: IsBlocked(%q) = %t, so wantInert=%t misdescribes the matcher",
				tc.entry, tc.authority, blocked, tc.wantInert)
		}
	}
}

// TestBlocklistExceptionWarning_Broad: an exception over a whole top-level
// domain is flagged, and it really does exempt unrelated hosts.
func TestBlocklistExceptionWarning_Broad(t *testing.T) {
	for _, key := range []string{"invalid", "*.invalid"} {
		if w := blocklistExceptionWarning(key); !strings.Contains(w, "exempts every host") {
			t.Errorf("broad exception %q: warning = %q; want the broad-scope warning", key, w)
		}
	}
	for _, key := range []string{"pxexc.invalid", "*.pxexc.invalid", "2001:db8::1"} {
		if w := blocklistExceptionWarning(key); w != "" {
			t.Errorf("ordinary exception %q flagged: %q", key, w)
		}
	}
	store := blocklist.New()
	store.AddManualBulk([]string{"unrelated.other.invalid"})
	store.AddException("invalid")
	if store.IsBlocked("unrelated.other.invalid") {
		t.Error("a TLD exception did not exempt an unrelated host; the warning's premise no longer holds")
	}
}

// TestBlocklistExceptionAdd_ReportsWhatActuallyHappened pins the response the
// Exceptions panel renders, and that the feedback is description only: every
// entry stored before is still stored.
func TestBlocklistExceptionAdd_ReportsWhatActuallyHappened(t *testing.T) {
	origBL := bl
	bl = blocklist.New()
	t.Cleanup(func() { bl = origBL })

	tooLong := strings.Repeat("a", 254)
	body, err := json.Marshal(map[string]any{"hosts": []string{
		"ok.pxexc.invalid",
		"https://url.pxexc.invalid/path",
		"invalid",
		tooLong,
	}})
	if err != nil {
		t.Fatal(err)
	}
	r := adminCtx(httptest.NewRequestWithContext(context.Background(),
		http.MethodPost, "/api/blocklist/exceptions", strings.NewReader(string(body))))
	w := httptest.NewRecorder()
	apiBlocklistExceptions(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (%s)", w.Code, w.Body.String())
	}
	var got struct {
		OK           bool                 `json:"ok"`
		Added        int                  `json:"added"`
		SkippedCount int                  `json:"skipped_count"`
		WarningCount int                  `json:"warning_count"`
		Skipped      []blocklistEntryNote `json:"skipped"`
		Warnings     []blocklistEntryNote `json:"warnings"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode %s: %v", w.Body.String(), err)
	}
	if !got.OK || got.Added != 3 || got.SkippedCount != 1 || got.WarningCount != 2 {
		t.Fatalf("ok=%t added=%d skipped=%d warnings=%d; want true/3/1/2 (%s)",
			got.OK, got.Added, got.SkippedCount, got.WarningCount, w.Body.String())
	}
	if len(got.Warnings) != 2 || got.Warnings[0].Host != "https://url.pxexc.invalid/path" || got.Warnings[1].Host != "invalid" {
		t.Errorf("warnings = %+v; want the pasted URL then the TLD", got.Warnings)
	}
	if len(got.Skipped) != 1 || !strings.Contains(got.Skipped[0].Reason, "253") {
		t.Errorf("skipped = %+v; want the over-length entry with its reason", got.Skipped)
	}
	// Behaviour unchanged: every accepted entry is still stored as before.
	stored := strings.Join(bl.ListExceptions(), "\n")
	for _, want := range []string{"ok.pxexc.invalid", "https://url.pxexc.invalid/path", "invalid"} {
		if !strings.Contains(stored, want) {
			t.Errorf("exception %q must still be stored; the feedback must not change what is accepted", want)
		}
	}
}
