package pac

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestEmptyAuthoritative_StoreOutcomes (CLU-010): the exclusions store proves
// an empty list only from an existing file that records it or a committed Set
// that CHANGES it (R1); a missing file (first run), a Set whose durable write
// failed and a Set that leaves an empty list empty do not.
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
	if err := s.Set(Config{ProxyHost: "proxy.example"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a committed host-only Set over an unproven empty list made it authoritative (R1)")
	}
	if err := s.Set(Config{Exclusions: []string{"intranet.example"}}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Set(Config{}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if !s.EmptyAuthoritative() {
		t.Error("a committed Set that cleared the list is not authoritative")
	}
	for _, tc := range []struct {
		file string
		want bool
	}{{`{"exclusions":null}`, false}, {`{"proxyHost":"p"}`, false}} {
		p := filepath.Join(dir, "null.json")
		if err := os.WriteFile(p, []byte(tc.file), 0o600); err != nil {
			t.Fatal(err)
		}
		fresh := &Store{}
		if err := fresh.Load(p); err != nil {
			t.Fatalf("Load %s: %v", tc.file, err)
		}
		if fresh.EmptyAuthoritative() != tc.want {
			t.Errorf("Load %s: EmptyAuthoritative=%v, want %v", tc.file, fresh.EmptyAuthoritative(), tc.want)
		}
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

// TestEmptyAuthoritative_ProfileStoreOutcomes: likewise for profiles/pools,
// whose authority is per list although they share one file.
func TestEmptyAuthoritative_ProfileStoreOutcomes(t *testing.T) {
	dir := t.TempDir()
	s := &ProfileStore{}
	if err := s.Load(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatalf("Load missing: %v", err)
	}
	if s.ProfilesEmptyAuthoritative() || s.PoolsEmptyAuthoritative() {
		t.Fatal("a missing file made the empty profile/pool lists authoritative")
	}
	pool := Pool{ID: "p1", Name: "p1", Endpoints: []PoolEndpoint{{Host: "proxy.example", Port: 3128}}}
	s.mu.Lock()
	s.path = filepath.Join(dir, "no-such-dir", "pac_profiles.json") // the durable write fails
	s.mu.Unlock()
	if err := s.Set(ProfilesConfig{Pools: []Pool{pool}}); err == nil {
		t.Fatal("Set succeeded despite an unwritable path")
	}
	if s.ProfilesEmptyAuthoritative() || s.PoolsEmptyAuthoritative() {
		t.Fatal("a Set whose durable write failed made the empty lists authoritative")
	}
	path := filepath.Join(dir, "pac_profiles.json")
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
	if err := s.Set(ProfilesConfig{}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if s.ProfilesEmptyAuthoritative() || s.PoolsEmptyAuthoritative() {
		t.Fatal("a committed Set of empty lists over unproven empty lists made them authoritative (R1)")
	}
	if err := s.Set(ProfilesConfig{Pools: []Pool{pool}}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if s.ProfilesEmptyAuthoritative() {
		t.Error("creating the first pool proved the unrestored profile list")
	}
	if err := s.Set(ProfilesConfig{}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if !s.PoolsEmptyAuthoritative() {
		t.Error("deleting the last pool left the empty pool list unproven")
	}
	fresh := &ProfileStore{}
	if err := fresh.Load(path); err != nil {
		t.Fatalf("Load parsed: %v", err)
	}
	if fresh.ProfilesEmptyAuthoritative() || !fresh.PoolsEmptyAuthoritative() {
		t.Errorf("a restart loaded profiles/pools authority %v/%v, want false/true",
			fresh.ProfilesEmptyAuthoritative(), fresh.PoolsEmptyAuthoritative())
	}
	parsed := filepath.Join(dir, "parsed.json")
	if err := os.WriteFile(parsed, []byte(`{"profiles":[],"pools":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	other := &ProfileStore{}
	if err := other.Load(parsed); err != nil {
		t.Fatalf("Load parsed: %v", err)
	}
	if !other.ProfilesEmptyAuthoritative() || !other.PoolsEmptyAuthoritative() {
		t.Error("an existing file that records both lists as empty is not authoritative")
	}
	restored := &ProfileStore{}
	restored.Restore(other.Snapshot())
	if !restored.ProfilesEmptyAuthoritative() || !restored.PoolsEmptyAuthoritative() {
		t.Error("Restore dropped the authoritative-empty signals of its State")
	}
}
