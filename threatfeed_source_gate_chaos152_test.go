package main

// threatfeed_source_gate_chaos152_test.go — CHAOS-152: the startup gate that
// holds scheduled threat-list rounds until the operator's saved choice of
// lists is installed must not open from the COMPILED DEFAULTS when the saved
// choice could not be read.
//
// The gate (scanning_startup.go:68-72) exists because the choice is restored
// later in startup than the feed is started, and its own comment states the
// purpose: "a node restarting with a list turned off sends that supplier
// nothing from the defaults". LoadAdminSettings reaches
// applyAdminThreatFeedSources only on a file it decoded; a present-but-
// unreadable file and a present-but-corrupt one both return before it, leaving
// tf.sources at DefaultSources() — both lists ON, no Auth-Key — and the
// release in persistent_admin_state_startup.go then ran unconditionally.
//
// Positive case: the choice is readable, so the gate opens and the node
// fetches exactly the list the operator left on.
// Negative cases: the choice is unreadable or corrupt, so no supplier is
// contacted at all — the node keeps enforcing its last-known-good copy
// instead of guessing that the operator consented.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/threatfeed"
)

// feedGateProbe installs a cold, enabled feed whose two lists are served by a
// local server that records every path it is asked for.
func feedGateProbe(t *testing.T) (tf *threatfeed.Feed, requested <-chan string) {
	t.Helper()
	hits := make(chan string, 8)
	lists := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hits <- r.URL.Path:
		default:
		}
		_, _ = w.Write([]byte("http://malware.example.org/x\n"))
	}))
	t.Cleanup(lists.Close)

	orig := globalThreatFeed
	t.Cleanup(func() { globalThreatFeed = orig })
	feed := threatfeed.New()
	feed.Init("", time.Hour) // no persistence, never synced: the scheduler runs at once
	feed.SetSourceURLsForTest(lists.URL+"/urlhaus", lists.URL+"/openphish")
	globalThreatFeed = feed
	return feed, hits
}

// runStartupSourceGate replays the two startup steps that own the gate:
// startThreatFeedIfEnabled's hold, LoadAdminSettings, and the release
// loadPersistentAdminState performs once the choice has been installed.
func runStartupSourceGate(t *testing.T, tf *threatfeed.Feed, settingsPath string) {
	t.Helper()
	tf.HoldSources()
	LoadAdminSettings(settingsPath)
	releaseThreatFeedSourceGate()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	tf.Start(ctx)
}

func TestSourceGate_ReadableChoiceFetchesOnlyTheListLeftOn(t *testing.T) {
	isolateStateCorruption(t)
	isolateRewriterForTest(t)
	captureStartupAlerts(t)

	tf, hits := feedGateProbe(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "admin_settings.json")
	if err := os.WriteFile(path, []byte(`{"threat_feed_urlhaus_off":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	swapAdminSettingsPath(t, path)

	runStartupSourceGate(t, tf, path)

	select {
	case got := <-hits:
		if got != "/openphish" {
			t.Fatalf("requested %q; the operator turned URLhaus off and left OpenPhish on", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the gate never opened for a readable choice: no list was fetched")
	}
	if !tf.Sources().OpenPhish || tf.Sources().URLhaus {
		t.Fatalf("saved choice not restored: %+v", tf.Sources())
	}
}

func TestSourceGate_UnreadableChoiceContactsNoSupplier(t *testing.T) {
	isolateStateCorruption(t)
	isolateRewriterForTest(t)
	captureStartupAlerts(t)

	tf, hits := feedGateProbe(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "admin_settings.json")
	// A settings file that exists and cannot be read. os.ReadFile returns
	// EISDIR, which is not IsNotExist, so LoadAdminSettings takes the
	// read-error branch — the same branch EACCES on a remounted volume and
	// EIO on a failing one take.
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	swapAdminSettingsPath(t, path)

	runStartupSourceGate(t, tf, path)

	select {
	case got := <-hits:
		t.Fatalf("requested %q from a supplier on a node whose saved list choice could NOT be read: "+
			"an operator who turned that list off is sending the supplier traffic they revoked", got)
	case <-time.After(2 * time.Second):
	}
}

func TestSourceGate_CorruptChoiceContactsNoSupplier(t *testing.T) {
	isolateStateCorruption(t)
	isolateRewriterForTest(t)
	captureStartupAlerts(t)

	tf, hits := feedGateProbe(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "admin_settings.json")
	// The operator's choice is visibly in the bytes; the write was torn.
	if err := os.WriteFile(path, []byte(`{"threat_feed_urlhaus_off":true,`), 0o600); err != nil {
		t.Fatal(err)
	}
	swapAdminSettingsPath(t, path)

	runStartupSourceGate(t, tf, path)

	select {
	case got := <-hits:
		t.Fatalf("requested %q from a supplier after the saved list choice was quarantined as corrupt: "+
			"the compiled default was presented as the operator's consent", got)
	case <-time.After(2 * time.Second):
	}
}

// TestSourceGate_RefusedChoiceIsVisibleOnTheAdminSurface: the operator has to
// be able to see why the lists stopped updating. Before the fix the status
// surface reported the compiled default as the choice, with a healthy list
// beside it; now every list reports that the saved choice could not be read.
func TestSourceGate_RefusedChoiceIsVisibleOnTheAdminSurface(t *testing.T) {
	isolateStateCorruption(t)
	isolateRewriterForTest(t)
	captureStartupAlerts(t)

	tf, _ := feedGateProbe(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "admin_settings.json")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	swapAdminSettingsPath(t, path)

	tf.HoldSources()
	LoadAdminSettings(path)
	releaseThreatFeedSourceGate()

	rec := feedSourcesCall(t, http.MethodGet, RoleViewer, "198.51.100.61", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: %d", rec.Code)
	}
	var got struct {
		Sources []struct {
			ID     string `json:"id"`
			State  string `json:"state"`
			Reason string `json:"reason"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Sources) != 2 {
		t.Fatalf("want 2 lists, got %d", len(got.Sources))
	}
	for _, src := range got.Sources {
		if src.State != "failing" {
			t.Fatalf("%s: state %q — a node that cannot read its saved choice must not report the compiled default as healthy",
				src.ID, src.State)
		}
		if !strings.Contains(src.Reason, "could not read its saved choice") {
			t.Fatalf("%s: reason %q does not name the cause", src.ID, src.Reason)
		}
	}
}
