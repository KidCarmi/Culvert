package threatfeed

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/obs"
)

// testKey is a synthetic credential. It is not, and never was, a real key.
const testKey = "0123456789abcdef0123456789abcdef"

// supplier is a local stand-in for both suppliers. Nothing here contacts a
// real one: the rows are synthetic, in the two shapes the lists arrive in.
type supplier struct {
	t         *testing.T
	urlhaus   *httptest.Server
	openphish *httptest.Server
	uhStatus  atomic.Int32
	opStatus  atomic.Int32
	uhHits    atomic.Int32
	opHits    atomic.Int32
	uhPath    atomic.Value
	uhBody    atomic.Value
	opBody    atomic.Value
	// uhHook and opHook run inside the stand-in while it serves a request.
	uhHook atomic.Pointer[func()]
	opHook atomic.Pointer[func()]
}

const (
	uhText = "# synthetic\nhttp://malware-a.example.org/x.exe\nhttp://malware-b.example.org/y,z.bin\n"
	uhCSV  = "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n" +
		`"1","2026-12-01 00:00:00","http://malware-c.example.org/payload","online","","malware_download","elf,mirai","https://urlhaus.abuse.ch/url/1/","anon"` + "\n"
	opText = "https://phish-a.example.net/login\nhttps://phish-b.example.net/verify\n"
)

func newSupplier(t *testing.T) (*supplier, *Feed) {
	t.Helper()
	s := &supplier{t: t}
	s.uhStatus.Store(200)
	s.opStatus.Store(200)
	s.uhBody.Store(uhText)
	s.opBody.Store(opText)
	s.uhPath.Store("")
	s.urlhaus = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.uhHits.Add(1)
		s.uhPath.Store(r.URL.Path)
		if h := s.uhHook.Load(); h != nil {
			(*h)()
		}
		w.WriteHeader(int(s.uhStatus.Load()))
		_, _ = w.Write([]byte(s.uhBody.Load().(string)))
	}))
	s.openphish = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.opHits.Add(1)
		if h := s.opHook.Load(); h != nil {
			(*h)()
		}
		w.WriteHeader(int(s.opStatus.Load()))
		_, _ = w.Write([]byte(s.opBody.Load().(string)))
	}))
	t.Cleanup(s.urlhaus.Close)
	t.Cleanup(s.openphish.Close)
	tf := New()
	tf.Init(filepath.Join(t.TempDir(), "feed.json"), time.Hour)
	tf.SetSourceURLsForTest(s.urlhaus.URL, s.openphish.URL)
	return s, tf
}

func states(tf *Feed) map[string]SourceStatus {
	out := map[string]SourceStatus{}
	all := tf.SourceStatuses(time.Now())
	for i := range all {
		out[all[i].ID] = all[i]
	}
	return out
}

func blocked(tf *Feed, host string) bool {
	hit, _ := tf.CheckDomain(host)
	return hit
}

// A node nobody configured behaves as every installed node does today: both
// lists on, no credential, the legacy URLs. An update must not change that.
func TestSources_DefaultIsTodaysBehaviour(t *testing.T) {
	if d := DefaultSources(); !d.URLhaus || !d.OpenPhish || d.URLhausAuthKey != "" {
		t.Fatalf("DefaultSources = %+v, want both lists on and no key", d)
	}
	if got := New().Sources(); got != DefaultSources() {
		t.Fatalf("a new feed starts with %+v, want the default", got)
	}
	tf := New()
	plan := tf.plan()
	if plan[0].url != urlHausTextFeed || plan[1].url != openPhishFeed || !plan[0].enabled || !plan[1].enabled || plan[0].secret != "" {
		t.Fatalf("default plan changed: %+v", plan)
	}
	s, tf := newSupplier(t)
	if !tf.syncRound(context.Background()) {
		t.Fatal("a clean round must report ok")
	}
	if s.uhHits.Load() != 1 || s.opHits.Load() != 1 {
		t.Fatalf("both lists are fetched by default; got urlhaus=%d openphish=%d", s.uhHits.Load(), s.opHits.Load())
	}
	for _, h := range []string{"malware-a.example.org", "malware-b.example.org", "phish-a.example.net"} {
		if !blocked(tf, h) {
			t.Errorf("%s is listed and not enforced", h)
		}
	}
	// A plain URL containing a comma is not split as CSV.
	if hit, _ := tf.CheckURL("http://malware-b.example.org/y,z.bin"); !hit {
		t.Error("a listed URL with a comma in its path was truncated at the comma")
	}
	for id, st := range states(tf) {
		if st.State != StateHealthy || !st.Enabled {
			t.Errorf("%s: state %s after a clean fetch", id, st.State)
		}
	}
}

// Turning a list off stops the requests to that supplier and removes its
// entries at the next round. It is not a failure and does not disturb the
// other list.
func TestSources_DisabledListIsNotFetchedAndIsRemoved(t *testing.T) {
	s, tf := newSupplier(t)
	tf.syncRound(context.Background())
	if !blocked(tf, "phish-a.example.net") {
		t.Fatal("precondition: the OpenPhish entry is enforced")
	}
	tf.SetSources(Sources{URLhaus: true, OpenPhish: false})
	if !tf.syncRound(context.Background()) {
		t.Fatal("a round with one list turned off is clean, not failed")
	}
	if got := s.opHits.Load(); got != 1 {
		t.Fatalf("a turned-off list must not be requested; OpenPhish was requested %d times", got)
	}
	if blocked(tf, "phish-a.example.net") {
		t.Error("the turned-off list's entries are still enforced")
	}
	if !blocked(tf, "malware-a.example.org") {
		t.Error("turning one list off removed the other list's entries")
	}
	st := states(tf)
	if st[sourceOpenPhish].State != StateDisabled || st[sourceOpenPhish].Entries != 0 {
		t.Errorf("OpenPhish status = %+v, want disabled with no entries", st[sourceOpenPhish])
	}
	if st[sourceURLhaus].State != StateHealthy {
		t.Errorf("URLhaus status = %+v, want healthy", st[sourceURLhaus])
	}
	if ok, _, _ := tf.SyncStatus(); !ok {
		t.Error("the overall sync status reports a failure for an operator's own choice")
	}
}

// The supplier refuses the credential-less request. The node keeps enforcing
// its last good copy, says so, and does not call the list healthy.
func TestSources_RefusalKeepsLastGoodAndIsNotHealthy(t *testing.T) {
	for _, code := range []int32{401, 403, 410} {
		s, tf := newSupplier(t)
		tf.syncRound(context.Background())
		s.uhStatus.Store(code)
		s.uhBody.Store("auth required")
		if tf.syncRound(context.Background()) {
			t.Fatalf("HTTP %d: the round must not report ok", code)
		}
		if !blocked(tf, "malware-a.example.org") {
			t.Errorf("HTTP %d: the last good copy was dropped; protection silently reduced", code)
		}
		st := states(tf)[sourceURLhaus]
		if st.State != StateAccessRefused || st.HTTPStatus != int(code) || st.Entries == 0 {
			t.Errorf("HTTP %d: status = %+v, want access_refused with the last good entries", code, st)
		}
		if !strings.Contains(st.Reason, "enforcing the last good copy") {
			t.Errorf("HTTP %d: the status does not say the node is enforcing an old copy: %q", code, st.Reason)
		}
		if states(tf)[sourceOpenPhish].State != StateHealthy {
			t.Errorf("HTTP %d: one supplier's refusal changed the other's state", code)
		}
		if ok, _, _ := tf.SyncStatus(); ok {
			t.Errorf("HTTP %d: the overall status reads healthy", code)
		}
	}
}

// A node that has never fetched a list successfully holds nothing from it and
// must not read as healthy either.
func TestSources_NeverSyncedAndRefusedOnFirstFetch(t *testing.T) {
	_, tf := newSupplier(t)
	for id, st := range states(tf) {
		if st.State != StateNeverSynced {
			t.Errorf("%s before any fetch: state %s, want never_synced", id, st.State)
		}
	}
	s, tf := newSupplier(t)
	s.uhStatus.Store(410)
	tf.syncRound(context.Background())
	st := states(tf)[sourceURLhaus]
	if st.State != StateAccessRefused || st.Entries != 0 || !st.LastSuccess.IsZero() {
		t.Errorf("first fetch refused: %+v, want access_refused, no entries, no last success", st)
	}
	if strings.Contains(st.Reason, "last good copy") {
		t.Errorf("there is no last good copy to claim: %q", st.Reason)
	}
}

func TestSources_FailureClasses(t *testing.T) {
	for _, tc := range []struct {
		code  int32
		body  string
		state string
		class string
	}{
		{429, "slow down", StateFailing, classRateLimited},
		{500, "oops", StateFailing, classHTTP},
		{200, "# maintenance\n", StateFailing, classEmpty},
		{200, "<html>not a list</html>\n", StateFailing, classEmpty},
	} {
		s, tf := newSupplier(t)
		tf.syncRound(context.Background())
		s.uhStatus.Store(tc.code)
		s.uhBody.Store(tc.body)
		tf.syncRound(context.Background())
		st := states(tf)[sourceURLhaus]
		if st.State != tc.state || !strings.HasPrefix(st.Reason, tc.class) {
			t.Errorf("HTTP %d %q: status %+v, want %s / %s", tc.code, tc.body, st, tc.state, tc.class)
		}
		if !blocked(tf, "malware-a.example.org") {
			t.Errorf("HTTP %d %q: the last good copy was dropped", tc.code, tc.body)
		}
	}
	// Unreachable supplier.
	s, tf := newSupplier(t)
	tf.syncRound(context.Background())
	s.urlhaus.Close()
	tf.syncRound(context.Background())
	if st := states(tf)[sourceURLhaus]; st.State != StateFailing || !strings.HasPrefix(st.Reason, classNetwork) || st.HTTPStatus != 0 {
		t.Errorf("unreachable: %+v, want failing / network", st)
	}
	if !blocked(tf, "malware-a.example.org") {
		t.Error("unreachable: the last good copy was dropped")
	}
}

func TestSources_StaleAfterTwoIntervals(t *testing.T) {
	_, tf := newSupplier(t)
	tf.syncRound(context.Background())
	later := time.Now().Add(staleFactor*time.Hour + time.Minute)
	for _, st := range tf.SourceStatuses(later) {
		if st.State != StateStale {
			t.Errorf("%s: %s two intervals after its last success, want stale", st.ID, st.State)
		}
	}
}

// With the operator's key the node requests the authenticated export, reads
// its CSV rows, and never ingests the supplier's own reference link.
func TestSources_AuthenticatedExport(t *testing.T) {
	s, tf := newSupplier(t)
	s.uhBody.Store(uhCSV)
	tf.SetSources(Sources{URLhaus: true, OpenPhish: true, URLhausAuthKey: testKey})
	if !tf.syncRound(context.Background()) {
		t.Fatal("authenticated round must be clean")
	}
	if got := s.uhPath.Load().(string); got != "/"+testKey+"/recent.csv" {
		t.Fatalf("requested path %q, want the key as the export's path segment", got)
	}
	if !blocked(tf, "malware-c.example.org") {
		t.Error("the URL field of the CSV row is not enforced")
	}
	if blocked(tf, "urlhaus.abuse.ch") {
		t.Error("the supplier's reference link was ingested as a threat")
	}
	if st := states(tf)[sourceURLhaus]; !st.Authenticated || st.State != StateHealthy {
		t.Errorf("status %+v, want authenticated and healthy", st)
	}
	// Production URL shape, without contacting it.
	prod := New()
	prod.SetSources(Sources{URLhaus: true, URLhausAuthKey: testKey})
	if got, want := prod.plan()[0].url, "https://urlhaus-api.abuse.ch/v2/files/exports/"+testKey+"/recent.csv"; got != want {
		t.Fatalf("production export URL = %q, want %q", got, want)
	}
}

// The key is part of the request URL, and net/http quotes the URL in its
// errors. It must not reach the log, the status the admin API serves, the
// error summary, or the database file.
func TestSources_KeyNeverLeaks(t *testing.T) {
	var (
		mu   sync.Mutex
		logs bytes.Buffer
	)
	obs.SetSink(func(line string) {
		mu.Lock()
		defer mu.Unlock()
		logs.WriteString(line + "\n")
	})
	// The package default: lines go to stderr.
	t.Cleanup(func() { obs.SetSink(func(line string) { fmt.Fprintln(os.Stderr, line) }) })

	s, tf := newSupplier(t)
	tf.SetSources(Sources{URLhaus: true, OpenPhish: true, URLhausAuthKey: testKey})
	for _, breakIt := range []func(){
		func() { s.uhStatus.Store(403) },
		func() { s.uhStatus.Store(200); s.uhBody.Store("") },
		func() { s.urlhaus.Close() }, // transport error: net/http quotes the full URL
	} {
		breakIt()
		tf.syncRound(context.Background())
	}
	_, _, summary := tf.SyncStatus()
	status, _ := json.Marshal(tf.SourceStatuses(time.Now()))
	health, _ := json.Marshal(tf.Health())
	db, err := os.ReadFile(tf.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	logged := logs.String()
	mu.Unlock()
	if !strings.Contains(logged, "URLhaus sync failed") {
		t.Fatal("the log capture saw no failure line; the test would prove nothing")
	}
	for name, text := range map[string]string{
		"log": logged, "sync error summary": summary, "source status": string(status),
		"health": string(health), "database file": string(db),
	} {
		if strings.Contains(text, testKey) {
			t.Errorf("the key appears in the %s", name)
		}
	}
	if !strings.Contains(summary, redactedMark) {
		t.Errorf("the transport error should carry the redaction mark, proving the URL passed through it: %q", summary)
	}
}

func TestRedactSecret(t *testing.T) {
	if got := redactSecret(`Get "https://h/exports/a b/x": refused`, "a b"); strings.Contains(got, "a b") {
		t.Errorf("verbatim secret left in %q", got)
	}
	if got := redactSecret(`Get "https://h/exports/a%20b/x": refused`, "a b"); strings.Contains(got, "a%20b") {
		t.Errorf("escaped secret left in %q", got)
	}
	if got := redactSecret("nothing here", ""); got != "nothing here" {
		t.Errorf("an empty secret must change nothing, got %q", got)
	}
}

func TestValidAuthKey(t *testing.T) {
	for key, want := range map[string]bool{
		testKey: true, "short": false, "": false,
		"0123456789abcdef/../../x": false, "0123456789abcdef?x=1": false,
		"0123456789abcdef 0123": false, "0123456789abcdef@evil.example": false,
		strings.Repeat("a", 129): false,
	} {
		if got := ValidAuthKey(key); got != want {
			t.Errorf("ValidAuthKey(%q) = %v, want %v", key, got, want)
		}
	}
}

// The per-list history survives a restart, so a list that was refused before
// the restart is not reported as never synced, or healthy, after it.
func TestSources_HistorySurvivesRestart(t *testing.T) {
	s, tf := newSupplier(t)
	tf.syncRound(context.Background())
	s.uhStatus.Store(410)
	tf.syncRound(context.Background())

	again := New()
	again.Init(tf.DBPath(), time.Hour)
	st := map[string]SourceStatus{}
	for _, x := range again.SourceStatuses(time.Now()) {
		st[x.ID] = x
	}
	if st[sourceURLhaus].State != StateAccessRefused || st[sourceURLhaus].Entries == 0 {
		t.Errorf("after restart URLhaus = %+v, want access_refused with the last good entries", st[sourceURLhaus])
	}
	if st[sourceOpenPhish].State != StateHealthy {
		t.Errorf("after restart OpenPhish = %+v, want healthy", st[sourceOpenPhish])
	}
}

func TestFeedLineURL(t *testing.T) {
	for in, want := range map[string]string{
		"http://a.example/x":   "http://a.example/x",
		`"http://a.example/x"`: "http://a.example/x",
		"http://a.example/x,y": "http://a.example/x,y",
		"# comment":            "",
		"":                     "",
		"a.example/path":       "a.example/path",
		`"7","2026","https://b.example/p","online","t","a,b","https://urlhaus.abuse.ch/url/7/","r"`: "https://b.example/p",
		`"7","2026","no url here"`: `7","2026","no url here`,
	} {
		if got := feedLineURL(in); got != want {
			t.Errorf("feedLineURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// Turning a list off takes effect at once, with no request to any supplier.
func TestSources_ApplyRemovesTurnedOffListWithoutNetwork(t *testing.T) {
	s, tf := newSupplier(t)
	tf.syncRound(context.Background())
	uh, op := s.uhHits.Load(), s.opHits.Load()
	removed := tf.ApplySources(Sources{URLhaus: false, OpenPhish: true})
	if removed == 0 || blocked(tf, "malware-a.example.org") {
		t.Fatalf("removed=%d; the turned-off list is still enforced", removed)
	}
	if !blocked(tf, "phish-a.example.net") {
		t.Error("the other list lost its entries")
	}
	if s.uhHits.Load() != uh || s.opHits.Load() != op {
		t.Error("applying the choice contacted a supplier")
	}
	again := New()
	again.Init(tf.DBPath(), time.Hour)
	if blocked(again, "malware-a.example.org") {
		t.Error("the removed entries came back from the database after a restart")
	}
	// Turning it back on removes nothing and waits for the next sync.
	if n := tf.ApplySources(DefaultSources()); n != 0 {
		t.Errorf("re-enabling removed %d entries", n)
	}
}

// A scheduled round waits for the saved choice; a restart with a list turned
// off therefore sends that supplier nothing.
func TestSources_ScheduledRoundWaitsForSavedChoice(t *testing.T) {
	s, tf := newSupplier(t)
	tf.HoldSources()
	run := tf.schedulerConfig().Run
	done := make(chan bool, 1)
	go func() { done <- run(context.Background()) }()
	select {
	case <-done:
		t.Fatal("a scheduled round ran before the saved choice was installed")
	case <-time.After(150 * time.Millisecond):
	}
	if s.uhHits.Load()+s.opHits.Load() != 0 {
		t.Fatal("a supplier was contacted while the choice was held")
	}
	tf.ApplySources(Sources{URLhaus: true, OpenPhish: false})
	tf.ReleaseSources()
	tf.ReleaseSources() // idempotent
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the round did not run after release")
	}
	if s.opHits.Load() != 0 || s.uhHits.Load() != 1 {
		t.Fatalf("after release: urlhaus=%d openphish=%d, want 1 and 0", s.uhHits.Load(), s.opHits.Load())
	}
	// A cancelled context ends the wait instead of leaking the goroutine.
	_, held := newSupplier(t)
	held.HoldSources()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if held.schedulerConfig().Run(ctx) {
		t.Error("a round cancelled while waiting must report not-ok")
	}
}

// A list turned off while its own download is in flight must not come back
// when that download finishes.
func TestSources_TurnedOffDuringItsOwnDownloadStaysOff(t *testing.T) {
	s, tf := newSupplier(t)
	off := func() { tf.ApplySources(Sources{URLhaus: true, OpenPhish: false}) }
	s.opHook.Store(&off)
	tf.Sync()
	if bad, _ := tf.CheckDomain("phish-a.example.net"); bad {
		t.Fatal("the round re-installed a list the operator turned off while it was downloading")
	}
	if bad, _ := tf.CheckDomain("malware-a.example.org"); !bad {
		t.Fatal("the other list must still be installed")
	}
	if st := states(tf)[sourceOpenPhish]; st.State != StateDisabled || st.Entries != 0 {
		t.Fatalf("OpenPhish = %+v, want disabled with no entries", st)
	}
}

// A list turned off while an earlier list is downloading is not requested at all.
func TestSources_TurnedOffMidRoundIsNotRequested(t *testing.T) {
	s, tf := newSupplier(t)
	off := func() { tf.ApplySources(Sources{URLhaus: true, OpenPhish: false}) }
	s.uhHook.Store(&off)
	tf.Sync()
	if n := s.opHits.Load(); n != 0 {
		t.Fatalf("OpenPhish was requested %d times after being turned off", n)
	}
}

// Saving while rounds record their outcome must not race on the history map.
func TestSources_SaveDoesNotRaceWithRecordedAttempts(t *testing.T) {
	_, tf := newSupplier(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 50 {
				tf.recordAttempt(sourceURLhaus, time.Now(), classOK, 200, 1)
			}
		}()
		go func() {
			defer wg.Done()
			for range 50 {
				if err := tf.saveToDisk(); err != nil {
					t.Errorf("save: %v", err)
				}
			}
		}()
	}
	wg.Wait()
}
