package decryptprofile

import (
	"errors"
	"os"
	"path/filepath"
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
