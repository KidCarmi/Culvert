package main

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

// A synthetic credential; never a real key.
const feedTestKey = "feedfacefeedfacefeedfacefeedface"

// withFeedForTest installs a fresh, enabled feed whose two lists are served
// by a local server, and restores the global afterwards.
func withFeedForTest(t *testing.T) *threatfeed.Feed {
	t.Helper()
	isolateListChoiceState(t)
	orig := globalThreatFeed
	t.Cleanup(func() { globalThreatFeed = orig })
	lists := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/openphish") {
			_, _ = w.Write([]byte("https://phish.example.net/login\n"))
			return
		}
		_, _ = w.Write([]byte("http://malware.example.org/x\n"))
	}))
	t.Cleanup(lists.Close)
	tf := threatfeed.New()
	tf.Init("", time.Hour)
	tf.SetSourceURLsForTest(lists.URL+"/urlhaus", lists.URL+"/openphish")
	globalThreatFeed = tf
	return tf
}

func feedSourcesCall(t *testing.T, method string, role UIRole, actorIP, body string) *httptest.ResponseRecorder {
	t.Helper()
	ctx := context.WithValue(t.Context(), uiRoleKey{}, role)
	req := httptest.NewRequestWithContext(ctx, method, "/api/security-scan/feeds/sources", strings.NewReader(body))
	req.RemoteAddr = actorIP + ":0"
	rec := httptest.NewRecorder()
	apiSecFeedSources(rec, req)
	return rec
}

func TestFeedSources_RolesAndMethods(t *testing.T) {
	withFeedForTest(t)
	withAdminSettingsPathForTest(t, "")
	if rec := feedSourcesCall(t, http.MethodGet, RoleViewer, "198.51.100.60", ""); rec.Code != http.StatusOK {
		t.Fatalf("viewer GET: %d", rec.Code)
	}
	for _, role := range []UIRole{RoleViewer, RoleOperator} {
		rec := feedSourcesCall(t, http.MethodPost, role, "198.51.100.60", `{"openphish":false}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%v POST: %d, want 403", role, rec.Code)
		}
	}
	if !globalThreatFeed.Sources().OpenPhish {
		t.Fatal("a refused request changed the setting")
	}
	if rec := feedSourcesCall(t, http.MethodDelete, RoleAdmin, "198.51.100.60", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE: %d, want 405", rec.Code)
	}
}

// The default a fresh node reports: both lists on, no key.
func TestFeedSources_DefaultView(t *testing.T) {
	withFeedForTest(t)
	rec := feedSourcesCall(t, http.MethodGet, RoleViewer, "198.51.100.61", "")
	var view struct {
		Sources []threatfeed.SourceStatus `json:"sources"`
		KeySet  bool                      `json:"urlhaus_auth_key_set"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Sources) != 2 || view.KeySet {
		t.Fatalf("view = %+v", view)
	}
	for _, s := range view.Sources {
		if !s.Enabled || s.State != threatfeed.StateNeverSynced {
			t.Errorf("%s: enabled=%v state=%s, want on and never_synced", s.ID, s.Enabled, s.State)
		}
	}
}

// Setting the key: it is stored, and it appears in no response, no audit
// entry and no status report.
func TestFeedSources_KeyIsWriteOnly(t *testing.T) {
	tf := withFeedForTest(t)
	withAdminSettingsPathForTest(t, "")
	baseline := time.Now().UnixMilli()

	rec := feedSourcesCall(t, http.MethodPost, RoleAdmin, "198.51.100.62", `{"urlhaus_auth_key":"`+feedTestKey+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST: %d %s", rec.Code, rec.Body.String())
	}
	if got := tf.Sources().URLhausAuthKey; got != feedTestKey {
		t.Fatal("the key was not installed")
	}
	get := feedSourcesCall(t, http.MethodGet, RoleViewer, "198.51.100.62", "")
	status, _ := json.Marshal(secScanStatusMap())
	for name, text := range map[string]string{"POST response": rec.Body.String(), "GET response": get.Body.String(), "status report": string(status)} {
		if strings.Contains(text, feedTestKey) {
			t.Errorf("the key appears in the %s", name)
		}
	}
	if !strings.Contains(get.Body.String(), `"urlhaus_auth_key_set":true`) {
		t.Errorf("GET does not say a key is saved: %s", get.Body.String())
	}
	found := false
	for _, e := range auditGet() {
		if e.TS < baseline || e.Action != "threatfeed.sources" {
			continue
		}
		blob, _ := json.Marshal(e)
		if strings.Contains(string(blob), feedTestKey) {
			t.Errorf("the key appears in the audit entry: %s", blob)
		}
		if strings.Contains(e.Detail, "urlhaus_auth_key=set") && strings.Contains(string(blob), "198.51.100.62") {
			found = true
		}
	}
	if !found {
		t.Error("no audit entry records that the key was set")
	}

	// Clearing it.
	rec = feedSourcesCall(t, http.MethodPost, RoleAdmin, "198.51.100.62", `{"urlhaus_auth_key":""}`)
	if rec.Code != http.StatusOK || tf.Sources().URLhausAuthKey != "" {
		t.Fatalf("clear: %d, key still set=%v", rec.Code, tf.Sources().URLhausAuthKey != "")
	}
}

func TestFeedSources_InvalidKeyIsRefused(t *testing.T) {
	tf := withFeedForTest(t)
	withAdminSettingsPathForTest(t, "")
	for _, bad := range []string{"short", "0123456789abcdef/../x", "0123456789abcdef?a=b", "0123456789abcdef#frag", "0123456789abcdef@host"} {
		body, _ := json.Marshal(map[string]any{"urlhaus_auth_key": bad, "openphish": false})
		rec := feedSourcesCall(t, http.MethodPost, RoleAdmin, "198.51.100.63", string(body))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%q: %d, want 400", bad, rec.Code)
		}
		if strings.Contains(rec.Body.String(), bad) {
			t.Errorf("%q: the refusal echoes the submitted value", bad)
		}
	}
	if got := tf.Sources(); got != threatfeed.DefaultSources() {
		t.Fatalf("a refused request changed the setting: %+v", got)
	}
}

// Turning a list off through the API removes its entries at once and leaves
// the other list alone; fields that are absent are not changed.
func TestFeedSources_TurnOffRemovesEntries(t *testing.T) {
	tf := withFeedForTest(t)
	withAdminSettingsPathForTest(t, "")
	tf.Sync()
	if hit, _ := tf.CheckDomain("phish.example.net"); !hit {
		t.Fatal("precondition: the OpenPhish entry is enforced")
	}
	rec := feedSourcesCall(t, http.MethodPost, RoleAdmin, "198.51.100.64", `{"openphish":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST: %d", rec.Code)
	}
	if hit, _ := tf.CheckDomain("phish.example.net"); hit {
		t.Error("the turned-off list is still enforced")
	}
	if hit, _ := tf.CheckDomain("malware.example.org"); !hit {
		t.Error("the other list lost its entries")
	}
	if src := tf.Sources(); !src.URLhaus || src.OpenPhish {
		t.Errorf("sources = %+v, want only OpenPhish off", src)
	}
}

// The choice survives a restart, the key is in the 0600 settings file and
// nowhere else, and a settings file written before these fields existed
// restores the default.
func TestFeedSources_PersistAndRestore(t *testing.T) {
	// Directory before the cleanups (see admin_settings_nilfeed_test.go).
	dir := t.TempDir()
	path := filepath.Join(dir, "admin_settings.json")
	tf := withFeedForTest(t)
	withAdminSettingsPathForTest(t, path)

	tf.ApplySources(threatfeed.Sources{URLhaus: true, OpenPhish: false, URLhausAuthKey: feedTestKey})
	if err := SaveAdminSettings(); err != nil {
		t.Fatalf("save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("the settings file holding the key is mode %o", perm)
	}
	var saved AdminSettings
	data, _ := os.ReadFile(path)
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.ThreatFeedURLhausOff || !saved.ThreatFeedOpenPhishOff || saved.ThreatFeedURLhausAuthKey != feedTestKey {
		t.Fatalf("saved = urlhaus_off:%v openphish_off:%v key_set:%v", saved.ThreatFeedURLhausOff, saved.ThreatFeedOpenPhishOff, saved.ThreatFeedURLhausAuthKey != "")
	}

	// A new process: defaults until the saved choice is applied.
	fresh := withFeedForTest(t)
	applyAdminThreatFeedSources(&saved)
	if got := fresh.Sources(); got.URLhaus != true || got.OpenPhish != false || got.URLhausAuthKey != feedTestKey {
		t.Fatalf("restored = %+v", got)
	}

	// A file from before the fields existed.
	legacy := withFeedForTest(t)
	applyAdminThreatFeedSources(&AdminSettings{})
	if got := legacy.Sources(); got != threatfeed.DefaultSources() {
		t.Fatalf("a legacy settings file restored %+v, want the default (both lists on)", got)
	}

	// A corrupted key on disk is dropped, not sent to the supplier as a path.
	bad := withFeedForTest(t)
	applyAdminThreatFeedSources(&AdminSettings{ThreatFeedURLhausAuthKey: "x/../../y"})
	if got := bad.Sources().URLhausAuthKey; got != "" {
		t.Fatalf("an invalid saved key was installed: %q", got)
	}
}

// The status report says which list is refused, and does not call a refused
// feed healthy.
func TestFeedSources_StatusReportsRefusal(t *testing.T) {
	orig := globalThreatFeed
	t.Cleanup(func() { globalThreatFeed = orig })
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/urlhaus") {
			http.Error(w, "an Auth-Key is required", http.StatusGone)
			return
		}
		_, _ = w.Write([]byte("https://phish.example.net/login\n"))
	}))
	t.Cleanup(refusing.Close)
	tf := threatfeed.New()
	tf.Init("", time.Hour)
	tf.SetSourceURLsForTest(refusing.URL+"/urlhaus", refusing.URL+"/openphish")
	globalThreatFeed = tf
	tf.Sync()

	m := secScanStatusMap()
	if ok, _ := m["threat_feed_sync_ok"].(bool); ok {
		t.Error("threat_feed_sync_ok is true while a list is refused")
	}
	sources, _ := m["threat_feed_sources"].([]threatfeed.SourceStatus)
	got := map[string]string{}
	for _, s := range sources {
		got[s.ID] = s.State
	}
	if got["urlhaus"] != threatfeed.StateAccessRefused || got["openphish"] != threatfeed.StateHealthy {
		t.Fatalf("states = %v, want urlhaus access_refused and openphish healthy", got)
	}
}
