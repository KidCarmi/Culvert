package main

// blocklist_feed_url_viewer_exposure_test.go — a blocklist feed URL is a
// credential, the same way a webhook URL is
// (alerts_webhook_url_viewer_exposure_test.go).
//
// Commercial and community threat feeds authenticate the subscriber by the URL
// alone: an API key in the path or query, or userinfo that net/http turns into
// a Basic Authorization header. Managing feeds needs RoleOperator; these tests
// pin that a VIEWER cannot read the URL back through the viewer-readable
// surfaces it reaches: the feed listing (its "url" and its "last_error", which
// quotes the URL), the per-entry attribution in the blocklist listing, and the
// audit log.

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const (
	feedPathMarker  = "FEEDPATHTOKENa1b2c3"
	feedQueryMarker = "FEEDQUERYTOKENd4e5f6"
	feedUserMarker  = "FEEDUSERINFOg7h8i9"
)

func assertNoFeedMarker(t *testing.T, surface, body string) {
	t.Helper()
	for _, tok := range []string{feedPathMarker, feedQueryMarker, feedUserMarker} {
		if strings.Contains(body, tok) {
			t.Errorf("%s discloses blocklist feed URL credential %q to a viewer:\n%s", surface, tok, body)
		}
	}
}

func TestBlocklistFeedURL_NotReadableBelowOperator(t *testing.T) {
	swapFeedSyncer(t, newTestBlocklistSyncer(t))
	swapAdminSettingsPath(t, "")
	allowLoopbackSSRF(t)

	// The origin refuses the fetch, so the engine records a LastError.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "subscription lapsed", http.StatusForbidden)
	}))
	defer srv.Close()
	origin := srv.URL // http://127.0.0.1:<port>, unique to this test
	secretURL := strings.Replace(origin, "http://", "http://u:"+feedUserMarker+"@", 1) +
		"/v1/" + feedPathMarker + "/domains.txt?key=" + feedQueryMarker

	create := serveAs(RoleOperator, apiBlocklistFeed, http.MethodPost, "/api/blocklist/feed",
		`{"url":"`+secretURL+`","interval":"off"}`)
	if create.Code != http.StatusOK {
		t.Fatalf("operator create = %d: %s", create.Code, create.Body.String())
	}
	sync := serveAs(RoleOperator, apiBlocklistFeedSync, http.MethodPost,
		"/api/blocklist/feed/sync?url="+url.QueryEscape(secretURL), "")
	if sync.Code != http.StatusBadGateway {
		t.Fatalf("operator sync = %d, want 502 from the refusing origin: %s", sync.Code, sync.Body.String())
	}
	if feeds := blFeedSyncer.Feeds(); len(feeds) != 1 || feeds[0].LastError == "" {
		t.Fatalf("fixture: want one feed with a recorded LastError, got %+v", feeds)
	}

	// Control: the role that manages feeds still reads the full URL (delete and
	// sync address a feed by it) and the full error.
	opList := serveAs(RoleOperator, apiBlocklistFeed, http.MethodGet, "/api/blocklist/feed", "")
	if !strings.Contains(opList.Body.String(), feedPathMarker) {
		t.Fatalf("operator listing lost the feed URL: %s", opList.Body.String())
	}

	list := serveAs(RoleViewer, apiBlocklistFeed, http.MethodGet, "/api/blocklist/feed", "")
	if list.Code != http.StatusOK {
		t.Fatalf("viewer list = %d", list.Code)
	}
	assertNoFeedMarker(t, "GET /api/blocklist/feed", list.Body.String())
	// The viewer still learns WHERE the deny list comes from and that it is
	// failing, just not the capability.
	if !strings.Contains(list.Body.String(), `"url":"`+origin+`"`) {
		t.Errorf("viewer listing should keep scheme and host: %s", list.Body.String())
	}
	if strings.Contains(list.Body.String(), `"last_error":""`) {
		t.Errorf("viewer listing should still show that the feed is failing: %s", list.Body.String())
	}

	// An entry the feed imported is attributed to it by URL in the blocklist
	// listing, which is viewer-readable too.
	const feedHost = "feed-url-exposure.invalid"
	bl.MergeFromLines([]string{feedHost}, secretURL)
	t.Cleanup(func() { _, _ = bl.RemoveByFeedSourceErr(secretURL) })
	opEntries := serveAs(RoleOperator, apiBlocklist, http.MethodGet, "/api/blocklist?q="+feedHost, "")
	if !strings.Contains(opEntries.Body.String(), feedPathMarker) {
		t.Fatalf("fixture: operator blocklist listing does not attribute %s to the feed: %s", feedHost, opEntries.Body.String())
	}
	entries := serveAs(RoleViewer, apiBlocklist, http.MethodGet, "/api/blocklist?q="+feedHost, "")
	assertNoFeedMarker(t, "GET /api/blocklist", entries.Body.String())
	if !strings.Contains(entries.Body.String(), `"feed":"`+origin+`"`) {
		t.Errorf("viewer blocklist listing should keep the feed's scheme and host: %s", entries.Body.String())
	}

	audit := serveAs(RoleViewer, apiAudit, http.MethodGet, "/api/audit", "")
	assertNoFeedMarker(t, "GET /api/audit", audit.Body.String())
	if !strings.Contains(audit.Body.String(), origin) {
		t.Errorf("audit log should still name the feed's origin %s", origin)
	}
}
