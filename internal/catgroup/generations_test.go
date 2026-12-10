package catgroup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

func trackedGroups(t *testing.T) (*Store, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "category_groups.json")
	s := New()
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if err := s.MutateDurable(nil, func() error { _, err := s.Add("seed", []string{"news"}); return err }); err != nil {
		t.Fatal(err)
	}
	tr := storegen.New()
	s.SetGenerations(tr)
	return s, tr, path
}

func failWrites(t *testing.T) {
	t.Helper()
	prev := writeFile
	writeFile = func(string, []byte, os.FileMode) error { return errors.New("gen-probe: disk full") }
	t.Cleanup(func() { writeFile = prev })
}

// The change is marked while it is made, before its save: a commit that
// captures it mid-mutation sees the file behind memory. The landed save
// clears it.
func TestGenerations_MutationIsAheadBeforeItsSave(t *testing.T) {
	s, tr, path := trackedGroups(t)
	var during bool
	if err := s.MutateDurable(nil, func() error {
		_, err := s.Add("g1", []string{"ai"})
		during = tr.IsAhead(path)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !during {
		t.Fatal("the change was not marked before its save: a commit capturing it would be recorded durable")
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after the save landed")
	}
}

// A bulk install stays ahead until the caller's Save lands.
func TestGenerations_ReplaceAllAheadUntilSave(t *testing.T) {
	s, tr, path := trackedGroups(t)
	s.ReplaceAll([]Group{{ID: "x1", Name: "bulk", Categories: []string{"ai"}}})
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

// A refused or unpersisted mutation is rolled back: memory equals the file
// again, so it is not ahead (the ledger carries a failed write).
func TestGenerations_RollbackOfACleanStoreIsNotAhead(t *testing.T) {
	s, tr, path := trackedGroups(t)
	refuse := errors.New("refused")
	if err := s.MutateDurable(nil, func() error { _, _ = s.Add("g2", []string{"ai"}); return refuse }); !errors.Is(err, refuse) {
		t.Fatalf("err = %v", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after a refused mutation was rolled back")
	}
	failWrites(t)
	if err := s.MutateDurable(nil, func() error { _, err := s.Add("g3", []string{"ai"}); return err }); !errors.Is(err, ErrPersist) {
		t.Fatalf("err = %v, want ErrPersist", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after an unpersisted mutation was rolled back")
	}
}

// A rollback restores memory that was ALREADY ahead (an unsaved bulk
// install): it stays ahead.
func TestGenerations_RollbackOverAnUnsavedChangeStaysAhead(t *testing.T) {
	s, tr, path := trackedGroups(t)
	s.ReplaceAll([]Group{{ID: "x1", Name: "bulk", Categories: []string{"ai"}}})
	if err := s.MutateDurable(nil, func() error { return errors.New("refused") }); err == nil {
		t.Fatal("setup: not refused")
	}
	if !tr.IsAhead(path) {
		t.Fatal("a rollback cleared an unsaved bulk install")
	}
}

// Loading is not a change; a load that backfills IDs is, until its save.
func TestGenerations_LoadIsNotAChange(t *testing.T) {
	s, tr, path := trackedGroups(t)
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("a load marked the file ahead")
	}
	failWrites(t)
	if err := os.WriteFile(path, []byte(`[{"name":"legacy","categories":["ai"]}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if !tr.IsAhead(path) {
		t.Fatal("backfilled IDs whose save failed are not ahead")
	}
}
