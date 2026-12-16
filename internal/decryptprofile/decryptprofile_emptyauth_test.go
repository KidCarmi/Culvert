package decryptprofile

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

// TestEmptyAuthoritative_LoadOutcomes (CLU-010): only an existing file that
// parsed makes an empty store authoritative. A missing file, an unreadable
// path (a directory where the file should be) and a corrupt file all restored
// nothing.
func TestEmptyAuthoritative_LoadOutcomes(t *testing.T) {
	dir := t.TempDir()
	corrupt := filepath.Join(dir, "corrupt.json")
	empty := filepath.Join(dir, "empty.json")
	unreadable := filepath.Join(dir, "unreadable.json")
	if err := os.WriteFile(corrupt, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(empty, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(unreadable, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		want       bool
	}{
		{"missing file", filepath.Join(dir, "missing.json"), false},
		{"unreadable path", unreadable, false},
		{"corrupt file", corrupt, false},
		{"parsed empty file", empty, true},
	} {
		s := New()
		_ = s.Load(tc.path)
		if n := len(s.List()); n != 0 {
			t.Fatalf("%s: loaded %d profiles, want 0", tc.name, n)
		}
		if got := s.EmptyAuthoritative(); got != tc.want {
			t.Errorf("%s: EmptyAuthoritative = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestEmptyAuthoritative_Mutations: a committed admin mutation or a bulk
// install proves the store's contents; a mutation that fails, before or at
// persistence, rolls the signal back with the contents.
func TestEmptyAuthoritative_Mutations(t *testing.T) {
	s, _ := newDurableStore(t)
	boom := errors.New("boom")
	if err := s.MutateDurable(nil, func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("MutateDurable = %v, want boom", err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a mutation whose fn failed made the empty store authoritative")
	}

	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.SetPathForTest(filepath.Join(blocker, "decryption_profiles.json"))
	err := s.MutateDurable(nil, func() error {
		_, aerr := s.Add(Profile{Name: "doomed"})
		return aerr
	})
	if !errors.Is(err, ErrPersist) {
		t.Fatalf("persist failure = %v, want ErrPersist", err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a mutation rolled back on persist failure left the empty store authoritative")
	}

	s.SetPathForTest(filepath.Join(t.TempDir(), "decryption_profiles.json"))
	if err := s.MutateDurable(nil, func() error {
		_, aerr := s.Add(Profile{Name: "kept"})
		return aerr
	}); err != nil {
		t.Fatalf("MutateDurable: %v", err)
	}
	if err := s.MutateDurable(nil, func() error { return s.Delete("kept") }); err != nil {
		t.Fatalf("MutateDurable delete: %v", err)
	}
	if len(s.List()) != 0 || !s.EmptyAuthoritative() {
		t.Fatalf("deleting the last profile: %d profiles, EmptyAuthoritative = %v; want an authoritative empty store", len(s.List()), s.EmptyAuthoritative())
	}

	bulk := New()
	bulk.ReplaceAll(nil)
	if bulk.EmptyAuthoritative() {
		t.Error("a bulk install of an empty set over an unproven empty one is authoritative (CLU-010 R1)")
	}
	bulk.ReplaceAll([]Profile{{Name: "bulk"}})
	bulk.ReplaceAll(nil)
	if !bulk.EmptyAuthoritative() {
		t.Error("a bulk clear of a non-empty set is not authoritative")
	}
}

// TestEmptyAuthoritative_RollbackRestoresAuthorityWithContents (CLU-010): a
// MutateDurable whose persist fails reinstates the previous contents AND
// their authority in ONE critical section. Over an unproven empty store a
// failed first create goes [] → [p] → [], authority false → true → false; a
// reader that takes the store lock (as the control plane's capture does)
// must never see the restored empty list paired with the failed mutation's
// true, which it would publish to every data plane as a clear. No hook can
// stop the rollback between the two writes, so this is a stress test: it
// reads the fields under the lock while failed creates run.
func TestEmptyAuthoritative_RollbackRestoresAuthorityWithContents(t *testing.T) {
	s := New()
	s.SetPathForTest(filepath.Join(t.TempDir(), "profiles.json"))
	prev := writeFile
	writeFile = func(string, []byte, os.FileMode) error { return errors.New("injected persistence failure") }
	t.Cleanup(func() { writeFile = prev })

	const writes = 5000
	var done atomic.Bool
	var reads, torn atomic.Int64
	var wg sync.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !done.Load() {
				s.mu.RLock()
				empty, auth := len(s.order) == 0, s.emptyAuth.Load()
				s.mu.RUnlock()
				reads.Add(1)
				if empty && auth {
					torn.Add(1)
				}
			}
		}()
	}
	for i := 0; i < writes; i++ {
		err := s.MutateDurable(nil, func() error { _, err := s.Add(Profile{Name: "stress"}); return err })
		if !errors.Is(err, ErrPersist) {
			done.Store(true)
			wg.Wait()
			t.Fatalf("write %d: %v, want ErrPersist", i, err)
		}
	}
	done.Store(true)
	wg.Wait()
	if n := torn.Load(); n > 0 {
		t.Errorf("%d of %d locked reads saw the rolled-back empty set still authoritative (%d failed creates)", n, reads.Load(), writes)
	}
	if s.EmptyAuthoritative() {
		t.Error("the store is authoritative after only failed writes")
	}
	t.Logf("%d locked reads against %d failed creates", reads.Load(), writes)
}
