package blocklist

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// trackedStore returns a store loaded from a fresh file holding one feed host,
// one wildcard and one manual host, with a tracker that starts clean.
func trackedStore(t *testing.T) (*Store, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	if err := os.WriteFile(path, []byte("feed.example\n*.wild.example\nman.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".manual", []byte("man.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := New()
	if err := b.Load(path); err != nil {
		t.Fatal(err)
	}
	b.RestoreFeedSources(map[string]string{"feed.example": "https://f.example/list"})
	if err := b.SaveErr(); err != nil {
		t.Fatal(err)
	}
	tr := storegen.New()
	b.SetGenerations(tr)
	return b, tr, path
}

// Every mutator marks exactly the files whose content it changes. A mutator
// that also saves leaves nothing ahead once its writes land; the others stay
// ahead until the store's save lands.
func TestGenerations_EveryMutatorMarksItsFiles(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(b *Store)
		// ahead after the mutation alone, before any save the test makes
		main, manual bool
	}{
		{name: "Add", mutate: func(b *Store) { b.Add("new.example") }, main: true},
		{name: "ReplaceFeedEntries", mutate: func(b *Store) { b.ReplaceFeedEntries([]string{"cp.example"}) }, main: true},
		{name: "AddManual (saves both)", mutate: func(b *Store) { b.AddManual("adm.example") }},
		{name: "AddManualBulkErr (saves both)", mutate: func(b *Store) { _, _ = b.AddManualBulkErr([]string{"bulk.example"}) }},
		{name: "RemoveErr (saves .manual only)", mutate: func(b *Store) { _ = b.RemoveErr("man.example") }, main: true},
		{name: "ClearAll", mutate: func(b *Store) { b.ClearAll() }, main: true, manual: true},
		{name: "RemoveByFeedSourceErr (saves)", mutate: func(b *Store) { _, _ = b.RemoveByFeedSourceErr("https://f.example/list") }},
		{name: "RestoreFeedSources", mutate: func(b *Store) { b.RestoreFeedSources(map[string]string{"*.wild.example": "https://g.example"}) }, main: true},
		{name: "RemoveUnattributedFeedEntriesErr (saves)", mutate: func(b *Store) { _, _ = b.RemoveUnattributedFeedEntriesErr() }},
		{name: "MergeFromLines (saves)", mutate: func(b *Store) { b.MergeFromLines([]string{"merged.example"}, "https://f.example/list") }},
		{name: "ApplyDelta", mutate: func(b *Store) { b.ApplyDelta([]string{"d.example"}, nil) }, main: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, tr, path := trackedStore(t)
			tc.mutate(b)
			var want []string
			if tc.main {
				want = append(want, path)
			}
			if tc.manual {
				want = append(want, path+".manual")
			}
			if got := tr.Ahead(); !slices.Equal(got, want) {
				t.Fatalf("ahead after %s = %v, want %v", tc.name, got, want)
			}
			if err := b.SaveErr(); err != nil {
				t.Fatal(err)
			}
			if err := b.saveManualErr(); err != nil {
				t.Fatal(err)
			}
			if tr.AnyAhead() {
				t.Fatalf("still ahead after both files were written: %v", tr.Ahead())
			}
		})
	}
}

// No-op mutations (nothing changed) mark nothing: a steady-state feed
// re-sync must not make every commit look not durable.
func TestGenerations_NoOpMutationsMarkNothing(t *testing.T) {
	b, tr, _ := trackedStore(t)
	_, _ = b.AddManualBulkErr([]string{"man.example"})
	_, _ = b.RemoveByFeedSourceErr("https://unknown.example")
	_, _ = b.RemoveUnattributedFeedEntriesErr() // man.example is manual, the others attributed or wildcard-only
	b.ApplyDelta(nil, nil)
	if tr.AnyAhead() {
		t.Fatalf("a no-op mutation marked %v", tr.Ahead())
	}
}

// A failed write leaves its file ahead; the next landed write clears it.
func TestGenerations_FailedSaveStaysAhead(t *testing.T) {
	b, tr, path := trackedStore(t)
	b.Add("late.example")
	dir := filepath.Dir(path)
	moved := dir + ".gone"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := b.SaveErr(); err == nil {
		t.Fatal("the save into a missing directory succeeded")
	}
	if !slices.Equal(tr.Ahead(), []string{path}) {
		t.Fatalf("after a failed save ahead = %v, want the main file", tr.Ahead())
	}
	if err := os.Rename(moved, dir); err != nil {
		t.Fatal(err)
	}
	if err := b.SaveErr(); err != nil || tr.AnyAhead() {
		t.Fatalf("the landed save did not clear it: err %v, ahead %v", err, tr.Ahead())
	}
}

// Without a tracker, or without a path, nothing is tracked and nothing
// panics.
func TestGenerations_UntrackedStoreIsUnchanged(t *testing.T) {
	b := New()
	b.Add("x.example")
	b.AddManual("y.example")
	if err := b.SaveErr(); err != nil {
		t.Fatal(err)
	}
	tr := storegen.New()
	b.SetGenerations(tr)
	b.Add("z.example") // no path: persistence disabled
	if tr.AnyAhead() {
		t.Fatalf("a store with no path was tracked: %v", tr.Ahead())
	}
}
