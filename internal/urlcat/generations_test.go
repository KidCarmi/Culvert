package urlcat

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

func trackedCategories(t *testing.T) (*Store, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "url_categories.json")
	s := New(nil)
	if err := s.Load(path); err != nil { // seeds the defaults (never written: CLU-010)
		t.Fatal(err)
	}
	tr := storegen.New()
	s.SetGenerations(tr)
	return s, tr, path
}

// probeWrites runs every write through fail (nil lands the real write) and
// records whether the file was ahead while the write ran.
func probeWrites(t *testing.T, tr *storegen.Tracker, path string, fail error) *[]bool {
	t.Helper()
	prev := writeFile
	var seen []bool
	writeFile = func(p string, data []byte, mode os.FileMode) error {
		seen = append(seen, tr.IsAhead(path))
		if fail != nil {
			return fail
		}
		return prev(p, data, mode)
	}
	t.Cleanup(func() { writeFile = prev })
	return &seen
}

// Every writer — the fenced primitive, the legacy self-saving mutator and
// AddHost's incremental fold — marks its change before the save; the landed
// save clears it.
func TestGenerations_MutationIsAheadBeforeItsSave(t *testing.T) {
	s, tr, path := trackedCategories(t)
	seen := probeWrites(t, tr, path, nil)
	if err := s.CreateDurable(nil, "c1", []string{"a.example"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("c2", []string{"b.example"}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.AddHost("c2", "c.example"); err != nil {
		t.Fatal(err)
	}
	if len(*seen) != 3 {
		t.Fatalf("writes = %d, want 3", len(*seen))
	}
	for i, ahead := range *seen {
		if !ahead {
			t.Fatalf("write %d: the change was not marked before its save", i)
		}
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after the saves landed")
	}
}

// A bulk install stays ahead until the caller's Save lands.
func TestGenerations_ReplaceAllAheadUntilSave(t *testing.T) {
	s, tr, path := trackedCategories(t)
	s.ReplaceAll([]Entry{{Name: "bulk", Hosts: []string{"a.example"}}})
	if !tr.IsAhead(path) {
		t.Fatal("ReplaceAll not marked")
	}
	if err := s.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after Save landed")
	}
}

// An unpersisted fenced mutation is rolled back: not ahead. A legacy mutator
// whose save fails keeps its change in memory: ahead.
func TestGenerations_RollbackOfACleanStoreIsNotAhead(t *testing.T) {
	s, tr, path := trackedCategories(t)
	probeWrites(t, tr, path, errors.New("gen-probe: disk full"))
	if err := s.CreateDurable(nil, "c1", nil); !errors.Is(err, ErrPersist) {
		t.Fatalf("err = %v, want ErrPersist", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after an unpersisted mutation was rolled back")
	}
	_ = s.AddHost("Social Media", "legacy.example") // legacy: the save error is discarded
	if !tr.IsAhead(path) {
		t.Fatal("a legacy change whose save failed is not ahead")
	}
}

// A rollback restores memory that was ALREADY ahead: it stays ahead.
func TestGenerations_RollbackOverAnUnsavedChangeStaysAhead(t *testing.T) {
	s, tr, path := trackedCategories(t)
	s.ReplaceAll([]Entry{{Name: "bulk", Hosts: []string{"a.example"}}})
	probeWrites(t, tr, path, errors.New("gen-probe: disk full"))
	if err := s.CreateDurable(nil, "c1", nil); !errors.Is(err, ErrPersist) {
		t.Fatalf("err = %v, want ErrPersist", err)
	}
	if !tr.IsAhead(path) {
		t.Fatal("a rollback cleared an unsaved bulk install")
	}
}

// Loading a file is not a change, and neither is seeding the defaults for a
// missing one: the seed is not authority, so it is never written (CLU-010),
// and every start rebuilds the same seed from the missing file, so memory is
// not ahead of it. (Before CLU-010 the seed was saved, and stayed ahead until
// that save landed.)
func TestGenerations_LoadIsNotAChange(t *testing.T) {
	s, tr, path := trackedCategories(t)
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("a load marked the file ahead")
	}
	fresh := filepath.Join(t.TempDir(), "url_categories.json")
	seen := probeWrites(t, tr, fresh, errors.New("gen-probe: disk full"))
	if err := s.Load(fresh); err != nil {
		t.Fatal(err)
	}
	if len(*seen) != 0 {
		t.Fatalf("seeding the defaults wrote the file %d time(s): an unproven taxonomy is never persisted", len(*seen))
	}
	if tr.IsAhead(fresh) {
		t.Fatal("seeded defaults marked ahead: a restart rebuilds the same seed, so no commit is undurable on its account")
	}
	// The first real change proves the taxonomy and must reach the file.
	if err := s.CreateDurable(nil, "gen-first-change", nil); !errors.Is(err, ErrPersist) {
		t.Fatalf("err = %v, want ErrPersist (the first change is written, and this write fails)", err)
	}
}
