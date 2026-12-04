package pac

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestEmptyAuthoritative_StoreOutcomes (CLU-010): the exclusions store proves
// an empty list only from an existing file that parsed or a committed Set; a
// missing file (first run) and a Set whose durable write failed do not.
func TestEmptyAuthoritative_StoreOutcomes(t *testing.T) {
	dir := t.TempDir()
	s := &Store{}
	if err := s.Load(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatalf("Load missing: %v", err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a missing file made the empty exclusion list authoritative")
	}
	prev := storeAtomicWrite
	storeAtomicWrite = func(string, []byte, os.FileMode) error { return errors.New("injected write failure") }
	t.Cleanup(func() { storeAtomicWrite = prev })
	if err := s.Set(Config{}); err == nil {
		t.Fatal("Set succeeded despite the injected write failure")
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a Set whose durable write failed made the empty list authoritative")
	}
	storeAtomicWrite = prev
	if err := s.Set(Config{}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if !s.EmptyAuthoritative() {
		t.Error("a committed Set of an empty list is not authoritative")
	}

	parsed := filepath.Join(dir, "parsed.json")
	if err := os.WriteFile(parsed, []byte(`{"exclusions":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := &Store{}
	if err := fresh.Load(parsed); err != nil {
		t.Fatalf("Load parsed: %v", err)
	}
	if !fresh.EmptyAuthoritative() {
		t.Error("an existing file that parsed as empty is not authoritative")
	}
	snap := fresh.Snapshot()
	other := &Store{}
	other.Restore(snap)
	if !other.EmptyAuthoritative() {
		t.Error("Restore dropped the authoritative-empty signal of its State")
	}
}

// TestEmptyAuthoritative_ProfileStoreOutcomes: likewise for profiles/pools.
func TestEmptyAuthoritative_ProfileStoreOutcomes(t *testing.T) {
	dir := t.TempDir()
	s := &ProfileStore{}
	if err := s.Load(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatalf("Load missing: %v", err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a missing file made the empty profile/pool lists authoritative")
	}
	s.mu.Lock()
	s.path = filepath.Join(dir, "no-such-dir", "pac_profiles.json") // the durable write fails
	s.mu.Unlock()
	if err := s.Set(ProfilesConfig{}); err == nil {
		t.Fatal("Set succeeded despite an unwritable path")
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a Set whose durable write failed made the empty lists authoritative")
	}
	s.mu.Lock()
	s.path = filepath.Join(dir, "pac_profiles.json")
	s.mu.Unlock()
	if err := s.Set(ProfilesConfig{}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if !s.EmptyAuthoritative() {
		t.Error("a committed Set of empty lists is not authoritative")
	}
	fresh := &ProfileStore{}
	if err := fresh.Load(filepath.Join(dir, "pac_profiles.json")); err != nil {
		t.Fatalf("Load parsed: %v", err)
	}
	if !fresh.EmptyAuthoritative() {
		t.Error("an existing file that parsed as empty is not authoritative")
	}
}
