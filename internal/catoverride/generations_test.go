package catoverride

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

func trackedOverrides(t *testing.T) (*Store, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "category_overrides.json")
	s := New()
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReplaceAllDurable(nil, Overrides{Added: map[string]string{"seed.example": "CRM"}}, testRevOf); err != nil {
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

// The replacement is marked before its save; the landed save clears it.
func TestGenerations_MutationIsAheadBeforeItsSave(t *testing.T) {
	s, tr, path := trackedOverrides(t)
	seen := probeWrites(t, tr, path, nil)
	if _, err := s.ReplaceAllDurable(nil, Overrides{Tombstones: []string{"gone.example"}}, testRevOf); err != nil {
		t.Fatal(err)
	}
	if len(*seen) != 1 || !(*seen)[0] {
		t.Fatalf("seen = %v: the replacement was not marked before its save", *seen)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after the save landed")
	}
}

// A bulk install stays ahead until the caller's Save lands.
func TestGenerations_ReplaceAllAheadUntilSave(t *testing.T) {
	s, tr, path := trackedOverrides(t)
	if err := s.ReplaceAll(Overrides{Added: map[string]string{"bulk.example": "CRM"}}); err != nil {
		t.Fatal(err)
	}
	if !tr.IsAhead(path) {
		t.Fatal("ReplaceAll not marked")
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after Save landed")
	}
}

// An unpersisted replacement is rolled back: memory equals the file, not ahead.
func TestGenerations_RollbackOfACleanStoreIsNotAhead(t *testing.T) {
	s, tr, path := trackedOverrides(t)
	probeWrites(t, tr, path, errors.New("gen-probe: disk full"))
	if _, err := s.ReplaceAllDurable(nil, Overrides{}, testRevOf); !errors.Is(err, ErrPersist) {
		t.Fatalf("err = %v, want ErrPersist", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after an unpersisted replacement was rolled back")
	}
}

// A rollback restores memory that was ALREADY ahead: it stays ahead.
func TestGenerations_RollbackOverAnUnsavedChangeStaysAhead(t *testing.T) {
	s, tr, path := trackedOverrides(t)
	if err := s.ReplaceAll(Overrides{Added: map[string]string{"bulk.example": "CRM"}}); err != nil {
		t.Fatal(err)
	}
	probeWrites(t, tr, path, errors.New("gen-probe: disk full"))
	if _, err := s.ReplaceAllDurable(nil, Overrides{}, testRevOf); !errors.Is(err, ErrPersist) {
		t.Fatalf("err = %v, want ErrPersist", err)
	}
	if !tr.IsAhead(path) {
		t.Fatal("a rollback cleared an unsaved bulk install")
	}
}

// Loading a file is not a change.
func TestGenerations_LoadIsNotAChange(t *testing.T) {
	s, tr, path := trackedOverrides(t)
	if err := s.ReplaceAll(Overrides{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("a load of the file left it ahead")
	}
}
