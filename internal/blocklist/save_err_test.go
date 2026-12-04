package blocklist

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// brokenStore persists inside a directory that does not exist, so every
// AtomicWrite fails for every uid (the established fault-injection technique).
func brokenStore(t *testing.T) *Store {
	t.Helper()
	s := New()
	_ = s.Load(filepath.Join(t.TempDir(), "missing-subdir", "blocklist.txt"))
	return s
}

func healthyStore(t *testing.T) (s *Store, path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "blocklist.txt")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s = New()
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	return s, path
}

// TestErrMutators_ReportFailedWriteButApplyInMemory: each error-returning
// mutator reports the failed write and still applies the change (the 2E-A
// contract the operator doors build on); the healthy twin reports nil.
func TestErrMutators_ReportFailedWriteButApplyInMemory(t *testing.T) {
	cases := []struct {
		name    string
		seed    func(s *Store)
		mutate  func(s *Store) error
		applied func(s *Store) bool
	}{
		{"AddManualBulkErr", nil,
			func(s *Store) error { _, err := s.AddManualBulkErr([]string{"a.example"}); return err },
			func(s *Store) bool { return s.IsBlocked("a.example") }},
		{"RemoveErr+SaveErr", func(s *Store) { s.AddManual("a.example") },
			func(s *Store) error { return errors.Join(s.RemoveErr("a.example"), s.SaveErr()) },
			func(s *Store) bool { return !s.IsBlocked("a.example") }},
		{"SetModeErr", nil,
			func(s *Store) error { return s.SetModeErr("allow") },
			func(s *Store) bool { return s.Mode() == "allow" }},
		{"AddExceptionErr", nil,
			func(s *Store) error { return s.AddExceptionErr("x.example") },
			func(s *Store) bool { return len(s.ListExceptions()) == 1 }},
		{"RemoveExceptionErr", func(s *Store) { s.AddException("x.example") },
			func(s *Store) error { return s.RemoveExceptionErr("x.example") },
			func(s *Store) bool { return len(s.ListExceptions()) == 0 }},
		{"RemoveByFeedSourceErr", func(s *Store) { s.MergeFromLines([]string{"f.example"}, "https://feed.example/a") },
			func(s *Store) error { _, err := s.RemoveByFeedSourceErr("https://feed.example/a"); return err },
			func(s *Store) bool { return !s.IsBlocked("f.example") }},
		{"RemoveUnattributedFeedEntriesErr", func(s *Store) { s.MergeFromLines([]string{"o.example"}, "") },
			func(s *Store) error { _, err := s.RemoveUnattributedFeedEntriesErr(); return err },
			func(s *Store) bool { return !s.IsBlocked("o.example") }},
	}
	for _, c := range cases {
		t.Run(c.name+"/broken", func(t *testing.T) {
			s := brokenStore(t)
			if c.seed != nil {
				c.seed(s)
			}
			if err := c.mutate(s); err == nil {
				t.Fatal("want the failed write reported, got nil")
			}
			if !c.applied(s) {
				t.Error("change not applied in memory")
			}
		})
		t.Run(c.name+"/healthy", func(t *testing.T) {
			s, _ := healthyStore(t)
			if c.seed != nil {
				c.seed(s)
			}
			if err := c.mutate(s); err != nil {
				t.Fatalf("healthy write reported %v", err)
			}
			if !c.applied(s) {
				t.Error("change not applied in memory")
			}
		})
	}
}

// TestSaveErr_LostSourcesSidecarIsAFailure: the main file landing is not
// enough. Without .sources a restart strands feed entries as unattributed,
// where the unattributed-cleanup door would purge them, so SaveErr reports it.
func TestSaveErr_LostSourcesSidecarIsAFailure(t *testing.T) {
	s, path := healthyStore(t)
	s.MergeFromLines([]string{"f.example"}, "https://feed.example/a")
	// A non-empty directory where the sidecar's rename lands makes only that
	// write fail (the merge above may already have written the file).
	if err := os.RemoveAll(path + ".sources"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path+".sources", "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveErr(); err == nil {
		t.Fatal("SaveErr = nil with the .sources write failing")
	}
	// The main file still landed: the failure is the sidecar alone.
	fresh := New()
	if err := fresh.Load(path); err != nil {
		t.Fatal(err)
	}
	if !fresh.IsBlocked("f.example") {
		t.Error("main file did not land")
	}
}

// TestNoPathIsNotAFailure: a store without a persistence path (tests, the
// pre-Load state) has nothing to persist; the Err forms report nil.
func TestNoPathIsNotAFailure(t *testing.T) {
	s := New()
	if _, err := s.AddManualBulkErr([]string{"a.example"}); err != nil {
		t.Errorf("AddManualBulkErr = %v", err)
	}
	if err := s.SetModeErr("allow"); err != nil {
		t.Errorf("SetModeErr = %v", err)
	}
	if err := s.SaveErr(); err != nil {
		t.Errorf("SaveErr = %v", err)
	}
}
