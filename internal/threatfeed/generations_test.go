package threatfeed

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

func trackedFeed(t *testing.T) (*Feed, *storegen.Tracker, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "threatfeed.json")
	tf := New()
	tf.Init(dbPath, time.Hour)
	if err := tf.saveToDisk(); err != nil {
		t.Fatal(err)
	}
	tr := storegen.New()
	tf.SetGenerations(tr)
	return tf, tr, dbPath
}

// Every change to what the DB file holds marks it; the self-saving setters
// leave nothing ahead once their write lands; a sync round and a cluster
// import stay ahead until the save that follows them lands.
func TestGenerations_EveryMutatorMarksTheDB(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(tf *Feed)
		ahead  bool
	}{
		{name: "SetDomainAllowlist (saves)", mutate: func(tf *Feed) { _ = tf.SetDomainAllowlist([]string{"a.example"}) }},
		{name: "AddDomainAllowlist (saves)", mutate: func(tf *Feed) { _ = tf.AddDomainAllowlist("b.example") }},
		{name: "RemoveDomainAllowlist (saves)", mutate: func(tf *Feed) { _ = tf.RemoveDomainAllowlist("github.com") }},
		{name: "applySync", mutate: func(tf *Feed) {
			tf.applySync(map[string]entry{"http://x.example/a": {Source: sourceURLhaus}}, map[string]entry{}, nil,
				map[string]bool{sourceURLhaus: true}, time.Now())
		}, ahead: true},
		{name: "ImportFeedData", mutate: func(tf *Feed) { tf.ImportFeedData(map[string]int64{"http://y.example/b": 1}, nil) }, ahead: true},
		{name: "ApplyControlPlaneFeed", mutate: func(tf *Feed) {
			tf.ApplyControlPlaneFeed(nil, map[string]int64{"z.example": 1})
		}, ahead: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tf, tr, dbPath := trackedFeed(t)
			tc.mutate(tf)
			var want []string
			if tc.ahead {
				want = []string{dbPath}
			}
			if got := tr.Ahead(); !slices.Equal(got, want) {
				t.Fatalf("ahead = %v, want %v", got, want)
			}
			if err := tf.saveToDisk(); err != nil || tr.AnyAhead() {
				t.Fatalf("a landed save did not clear it: err %v, ahead %v", err, tr.Ahead())
			}
		})
	}
}

// A failed DB write leaves the file ahead; the next landed write clears it.
func TestGenerations_FailedDBWriteStaysAhead(t *testing.T) {
	tf, tr, dbPath := trackedFeed(t)
	dir := filepath.Dir(dbPath)
	if err := os.Rename(dir, dir+".gone"); err != nil {
		t.Fatal(err)
	}
	if err := tf.AddDomainAllowlist("c.example"); err == nil {
		t.Fatal("the allowlist write into a missing directory succeeded")
	}
	if !slices.Equal(tr.Ahead(), []string{dbPath}) {
		t.Fatalf("after a failed write ahead = %v", tr.Ahead())
	}
	if err := os.Rename(dir+".gone", dir); err != nil {
		t.Fatal(err)
	}
	if err := tf.saveToDisk(); err != nil || tr.AnyAhead() {
		t.Fatalf("the landed write did not clear it: err %v, ahead %v", err, tr.Ahead())
	}
}

// Two saves of the DB must not overlap (the sync loop and an admin
// allowlist edit), or the older snapshot could be renamed last while the
// tracker recorded the newer one.
func TestGenerations_SavesAreSerialized(t *testing.T) {
	tf, _, _ := trackedFeed(t)
	tf.saveMu.Lock()
	done := make(chan error, 1)
	go func() { done <- tf.saveToDisk() }()
	select {
	case <-done:
		tf.saveMu.Unlock()
		t.Fatal("a save ran while another save held the save lock")
	case <-time.After(100 * time.Millisecond):
	}
	tf.saveMu.Unlock()
	if err := <-done; err != nil {
		t.Fatalf("save after the lock was released: %v", err)
	}
}
