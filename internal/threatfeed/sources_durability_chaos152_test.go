package threatfeed

// sources_durability_chaos152_test.go — CHAOS-152, second half: ApplySources
// is a production writer of tf.urls/tf.domains, so the write-generation ledger
// (internal/storegen, config_store_generations.go) must see memory move ahead
// of the DB file, and a removal that touched only the URL table must reach the
// file at all.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// TestApplySources_LedgerSeesTheRemovalUntilItLands pins the G1 contract for the
// one mutator that did not report it: a save that never lands must leave the DB
// listed ahead of its file, so a configuration version committed meanwhile is not
// recorded durable over a change the file does not hold.
func TestApplySources_LedgerSeesTheRemovalUntilItLands(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "feed.json")
	tf := New()
	tf.Init(dbPath, time.Hour)
	tf.SeedForTest(
		map[string]string{"http://a.example/x": sourceURLhaus, "http://b.example/y": sourceOpenPhish},
		map[string]string{"a.example": sourceURLhaus, "b.example": sourceOpenPhish},
	)
	if err := tf.saveToDisk(); err != nil {
		t.Fatal(err)
	}
	tr := storegen.New()
	tf.SetGenerations(tr)
	if tr.AnyAhead() {
		t.Fatalf("ahead before the mutation: %v", tr.Ahead())
	}

	// The volume stops accepting writes (disk full / read-only remount) exactly
	// when the operator turns a list off.
	prev := writeFile
	writeFile = func(string, []byte, os.FileMode) error { return errors.New("read-only file system") }
	t.Cleanup(func() { writeFile = prev })

	if removed := tf.ApplySources(Sources{OpenPhish: true}); removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if got, want := tr.Ahead(), []string{dbPath}; !slices.Equal(got, want) {
		t.Fatalf("ahead = %v, want %v — the removal is published to the request path and absent from the file, "+
			"and the durability ledger cannot see it", got, want)
	}
	// Recovery: once a write lands, the ledger agrees with the file again.
	writeFile = prev
	if err := tf.saveToDisk(); err != nil {
		t.Fatal(err)
	}
	if tr.AnyAhead() {
		t.Fatalf("a landed save did not clear it: %v", tr.Ahead())
	}
}

// TestApplySources_PersistsAURLOnlyRemoval: a list can own URL entries whose
// HOST is owned in the domain table by the other list (both fetches fill the
// same maps, and the second one wins the shared host). Removing it then changes
// the URL table and not the domain count, which the write was gated on.
func TestApplySources_PersistsAURLOnlyRemoval(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "feed.json")
	tf := New()
	tf.Init(dbPath, time.Hour)
	tf.SeedForTest(
		map[string]string{
			"http://shared.example/from-urlhaus":   sourceURLhaus,
			"http://shared.example/from-openphish": sourceOpenPhish,
		},
		// One host, listed by both, owned in the domain table by OpenPhish.
		map[string]string{"shared.example": sourceOpenPhish},
	)
	if err := tf.saveToDisk(); err != nil {
		t.Fatal(err)
	}

	if removed := tf.ApplySources(Sources{OpenPhish: true}); removed != 0 {
		t.Fatalf("removed = %d, want 0 domain entries for this shape", removed)
	}
	if _, ok := tf.ExportURLs()["http://shared.example/from-urlhaus"]; ok {
		t.Fatal("the turned-off list's URL is still enforced in memory")
	}

	var db struct {
		URLs map[string]json.RawMessage `json:"urls"`
	}
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &db); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.URLs["http://shared.example/from-urlhaus"]; ok {
		t.Fatal("the turned-off list's URL is still on disk: a restart before the next round restores it")
	}
}

// TestRefuseSources_ShutsTheGateAndSaysSo: the refusal keeps the published
// tables and reports every list as not updating, with the reason.
func TestRefuseSources_ShutsTheGateAndSaysSo(t *testing.T) {
	tf := New()
	tf.Init("", time.Hour)
	tf.SeedForTest(map[string]string{"http://keep.example/x": sourceURLhaus}, map[string]string{"keep.example": sourceURLhaus})
	tf.SeedSyncSuccessForTest(time.Now())
	tf.HoldSources()
	tf.RefuseSources("test")

	if !tf.SourcesUnconfirmed() {
		t.Fatal("the refusal was not recorded")
	}
	if ok, _ := tf.CheckDomain("keep.example"); !ok {
		t.Fatal("the refusal dropped the last-known-good copy; it must only stop fetching")
	}
	if tf.waitSources(doneContext()) {
		t.Fatal("the gate opened while the saved choice was unknown")
	}
	for _, st := range tf.SourceStatuses(time.Now()) {
		if st.State != StateFailing {
			t.Fatalf("%s: state %q, want %q — a compiled default must not be reported healthy", st.ID, st.State, StateFailing)
		}
		if st.Reason == "" {
			t.Fatalf("%s: no reason given", st.ID)
		}
	}

	// Recovery without a restart: the operator re-states the choice.
	tf.ApplySources(Sources{URLhaus: true, OpenPhish: true})
	if tf.SourcesUnconfirmed() {
		t.Fatal("ApplySources did not lift the refusal")
	}
	if !tf.waitSources(doneContext()) {
		t.Fatal("the gate did not open after the operator re-stated the choice")
	}
}

// doneContext returns a context that is already finished, so waitSources
// reports the gate's state rather than waiting on it.
func doneContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}
