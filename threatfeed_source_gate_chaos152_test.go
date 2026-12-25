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

// isolateListChoiceState starts the test on a node that knows its list choice
// and restores what was there: LoadAdminSettings sets this from any corrupt or
// unreadable file a test hands it.
func isolateListChoiceState(t *testing.T) {
	t.Helper()
	prev := adminSettingsChoiceUnavailable.Swap(false)
	t.Cleanup(func() { adminSettingsChoiceUnavailable.Store(prev) })
}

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

// bootSourceGate replays one process start against settingsPath with a new
// feed, up to the point where scheduled rounds may or may not run.
func bootSourceGate(t *testing.T, settingsPath string) (tf *threatfeed.Feed, hits <-chan string) {
	t.Helper()
	tf, hits = feedGateProbe(t)
	tf.HoldSources()
	LoadAdminSettings(settingsPath)
	releaseThreatFeedSourceGate()
	return tf, hits
}

func lostChoiceNode(t *testing.T) (path string, tf *threatfeed.Feed, hits <-chan string) {
	t.Helper()
	isolateStateCorruption(t)
	isolateRewriterForTest(t)
	captureStartupAlerts(t)
	path = filepath.Join(t.TempDir(), "admin_settings.json")
	if err := os.WriteFile(path, []byte(`{"threat_feed_urlhaus_off":true,`), 0o600); err != nil {
		t.Fatal(err)
	}
	swapAdminSettingsPath(t, path)
	tf, hits = bootSourceGate(t, path)
	if !tf.SourcesUnconfirmed() {
		t.Fatal("premise broken: the corrupt file did not refuse the lists")
	}
	return path, tf, hits
}

// The corrupt file is moved aside, so the next boot finds no file, or a file
// an unrelated save or the rewrite ledger wrote from the defaults. None of
// those is the operator choosing both lists.
func TestSourceGate_LostChoiceSurvivesARestart(t *testing.T) {
	for name, between := range map[string]func(*testing.T){
		"nothing saved": func(*testing.T) {},
		"unrelated setting saved": func(t *testing.T) {
			if err := SaveAdminSettings(); err != nil {
				t.Fatal(err)
			}
		},
		"rewrite ledger written": func(t *testing.T) {
			if err := persistRewriteIdentityMutation(func(*AdminSettings) {}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			path, _, _ := lostChoiceNode(t)
			between(t)
			for boot := 2; boot <= 3; boot++ {
				tf, _ := bootSourceGate(t, path)
				if !tf.SourcesUnconfirmed() {
					t.Fatalf("boot %d forgot that the choice was lost and would request every list", boot)
				}
			}
		})
	}
}

func TestSourceGate_ManualSyncContactsNoSupplierWhileUnknown(t *testing.T) {
	_, tf, hits := lostChoiceNode(t)
	w := httptest.NewRecorder()
	apiSecFeedsSync(w, adminCtx(httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/security-scan/feeds/sync", http.NoBody)))
	if w.Code != http.StatusConflict {
		t.Errorf("manual sync answered %d, want 409", w.Code)
	}
	tf.Sync() // the owner refuses too, whatever the door did
	select {
	case got := <-hits:
		t.Fatalf("a manual sync requested %q while the saved choice was unknown", got)
	default:
	}
}

// Naming one list, or only the key, would confirm the other list's default.
func TestSourceGate_ChoosingAgainNeedsBothLists(t *testing.T) {
	path, tf, hits := lostChoiceNode(t)
	for _, body := range []string{`{}`, `{"openphish":true}`, `{"urlhaus":false}`, `{"urlhaus_auth_key":"` + feedTestKey + `"}`} {
		if rec := feedSourcesCall(t, http.MethodPost, RoleAdmin, "198.51.100.64", body); rec.Code != http.StatusConflict {
			t.Errorf("partial choice answered %d, want 409", rec.Code)
		}
		if !tf.SourcesUnconfirmed() || !adminSettingsChoiceUnavailable.Load() {
			t.Fatal("a partial choice lifted the refusal")
		}
	}
	rec := feedSourcesCall(t, http.MethodPost, RoleAdmin, "198.51.100.65", `{"urlhaus":false,"openphish":true}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"choice_unknown":false`) {
		t.Fatalf("full choice: %d %s", rec.Code, rec.Body.String())
	}
	if err := SaveAdminSettings(); err != nil { // the door's own save is asynchronous
		t.Fatal(err)
	}
	tf.Sync()
	if got := <-hits; got != "/openphish" || len(hits) != 0 {
		t.Fatalf("requested %q (+%d more), want only the chosen list", got, len(hits))
	}
	// The quarantined copy is still beside the file; the new choice stands.
	next, _ := bootSourceGate(t, path)
	if next.SourcesUnconfirmed() || next.Sources().URLhaus || !next.Sources().OpenPhish {
		t.Fatalf("after a restart: unconfirmed=%v sources=%+v, want the new choice", next.SourcesUnconfirmed(), next.Sources())
	}
}
