package decryptprofile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

func trackedProfiles(t *testing.T) (*Store, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "decryption_profiles.json")
	s := New()
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if err := s.MutateDurable(nil, func() error { _, err := s.Add(Profile{Name: "seed"}); return err }); err != nil {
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

// The change is marked while it is made, before its save; the landed save
// clears it.
func TestGenerations_MutationIsAheadBeforeItsSave(t *testing.T) {
	s, tr, path := trackedProfiles(t)
	var during bool
	if err := s.MutateDurable(nil, func() error {
		_, err := s.Add(Profile{Name: "p1"})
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
	s, tr, path := trackedProfiles(t)
	s.ReplaceAll([]Profile{{ID: "x1", Name: "bulk"}})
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
	s, tr, path := trackedProfiles(t)
	refuse := errors.New("refused")
	if err := s.MutateDurable(nil, func() error { _, _ = s.Add(Profile{Name: "p2"}); return refuse }); !errors.Is(err, refuse) {
		t.Fatalf("err = %v", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after a refused mutation was rolled back")
	}
	failWrites(t)
	if err := s.MutateDurable(nil, func() error { _, err := s.Add(Profile{Name: "p3"}); return err }); !errors.Is(err, ErrPersist) {
		t.Fatalf("err = %v, want ErrPersist", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after an unpersisted mutation was rolled back")
	}
}

// A rollback restores memory that was ALREADY ahead: it stays ahead.
func TestGenerations_RollbackOverAnUnsavedChangeStaysAhead(t *testing.T) {
	s, tr, path := trackedProfiles(t)
	s.ReplaceAll([]Profile{{ID: "x1", Name: "bulk"}})
	if err := s.MutateDurable(nil, func() error { return errors.New("refused") }); err == nil {
		t.Fatal("setup: not refused")
	}
	if !tr.IsAhead(path) {
		t.Fatal("a rollback cleared an unsaved bulk install")
	}
}

// Loading is not a change, including a load that skips a duplicate (the
// file keeps it and the next load skips it again). A load that backfills
// IDs is a change until its save lands.
func TestGenerations_LoadIsNotAChange(t *testing.T) {
	s, tr, path := trackedProfiles(t)
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("a load marked the file ahead")
	}
	dup := `{"schema_version":1,"version":3,"profiles":[{"id":"a1","name":"d"},{"id":"a2","name":"d"}]}`
	if err := os.WriteFile(path, []byte(dup), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if s.SkippedAtLoad() != 1 || tr.IsAhead(path) {
		t.Fatalf("skipped=%d ahead=%v: a load that only skipped must not be ahead", s.SkippedAtLoad(), tr.IsAhead(path))
	}
	failWrites(t)
	legacy := `{"schema_version":1,"version":3,"profiles":[{"name":"legacy"}]}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if !tr.IsAhead(path) {
		t.Fatal("backfilled IDs whose save failed are not ahead")
	}
}

// A case-only rename changes the stored name in place, without the reindex
// that marks every other change; it is marked too.
func TestGenerations_CaseOnlyRenameIsAChange(t *testing.T) {
	s, tr, path := trackedProfiles(t)
	p := s.GetByName("seed")
	if p == nil {
		t.Fatal("setup: seed missing")
	}
	if _, err := s.Rename(p.ID, "SEED"); err != nil {
		t.Fatal(err)
	}
	if !tr.IsAhead(path) {
		t.Fatal("a case-only rename was not marked")
	}
}
