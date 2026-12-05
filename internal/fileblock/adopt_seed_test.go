package fileblock

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// CLU-010 seeded-configuration adoption for the file-block extension set and
// the file-extension profiles: a seed is unproven and never written; only an
// explicit AdoptSeed (or a change) proves it.

func seededBlocker(t *testing.T, path string) *FileBlocker {
	t.Helper()
	fb := NewBlocker()
	fb.SeedDefaults([]string{".seedb", ".seeda"})
	fb.SetPath(path) // missing file: the seed stays, unproven
	return fb
}

func TestBlockerAdoptSeed_ProvesAndWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fileblock.json")
	fb := seededBlocker(t, path)
	if _, auth := fb.ListForPublish(); auth {
		t.Fatal("a seed is authority")
	}
	var seen []string
	ok, err := fb.AdoptSeed(func(cur []string) error { seen = cur; return nil })
	if err != nil || !ok {
		t.Fatalf("AdoptSeed = %v, %v; want true, nil", ok, err)
	}
	if want := []string{".seeda", ".seedb"}; !slices.Equal(seen, want) {
		t.Fatalf("the fence saw %v, want the sorted seed %v", seen, want)
	}
	if !fb.EmptyAuthoritative() {
		t.Fatal("an adopted seed is not authority")
	}
	fresh := NewBlocker()
	fresh.SetPath(path)
	got := fresh.List()
	slices.Sort(got)
	if !fresh.EmptyAuthoritative() || !slices.Equal(got, []string{".seeda", ".seedb"}) {
		t.Fatalf("a restart restored %v (authority %v); want the adopted seed", got, fresh.EmptyAuthoritative())
	}
}

func TestBlockerAdoptSeed_RefusalAndFailureChangeNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fileblock.json")
	fb := seededBlocker(t, path)
	refuse := errors.New("stale fingerprint")
	if ok, err := fb.AdoptSeed(func([]string) error { return refuse }); ok || !errors.Is(err, refuse) {
		t.Fatalf("refused AdoptSeed = %v, %v", ok, err)
	}
	if fb.EmptyAuthoritative() {
		t.Fatal("a refused adoption proved the set")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a refused adoption wrote the set (stat err %v)", err)
	}

	broken := seededBlocker(t, filepath.Join(t.TempDir(), "missing-subdir", "fileblock.json"))
	if ok, err := broken.AdoptSeed(func([]string) error { return nil }); ok || err == nil {
		t.Fatalf("AdoptSeed over a failing write = %v, %v", ok, err)
	}
	if broken.EmptyAuthoritative() {
		t.Fatal("an adoption whose save failed kept its authority")
	}
}

func TestBlockerAdoptSeed_AlreadyProvenReportsFalse(t *testing.T) {
	fb := seededBlocker(t, filepath.Join(t.TempDir(), "fileblock.json"))
	fb.Add(".operator")
	called := false
	if ok, err := fb.AdoptSeed(func([]string) error { called = true; return nil }); ok || err != nil || called {
		t.Fatalf("AdoptSeed on a proven set = %v, %v (check ran: %v)", ok, err, called)
	}
}

func TestProfileAdoptSeed_ProvesAndWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	s := &FileProfileStore{}
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("the seeded built-ins are authority")
	}
	var seen int
	ok, err := s.AdoptSeed(func(cur []FileExtProfile) error { seen = len(cur); return nil })
	if err != nil || !ok {
		t.Fatalf("AdoptSeed = %v, %v; want true, nil", ok, err)
	}
	if seen != len(builtInProfiles) {
		t.Fatalf("the fence saw %d profiles, want the %d built-ins", seen, len(builtInProfiles))
	}
	fresh := &FileProfileStore{}
	if err := fresh.Load(path); err != nil || !fresh.EmptyAuthoritative() || len(fresh.List()) != len(builtInProfiles) {
		t.Fatalf("a restart: err %v, authority %v, %d profiles", err, fresh.EmptyAuthoritative(), len(fresh.List()))
	}
	if ok, err := s.AdoptSeed(func([]FileExtProfile) error { return nil }); ok || err != nil {
		t.Fatalf("a second AdoptSeed = %v, %v; want false, nil", ok, err)
	}
}

func TestProfileAdoptSeed_RefusalAndFailureChangeNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	s := &FileProfileStore{}
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	refuse := errors.New("stale fingerprint")
	if ok, err := s.AdoptSeed(func([]FileExtProfile) error { return refuse }); ok || !errors.Is(err, refuse) {
		t.Fatalf("refused AdoptSeed = %v, %v", ok, err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a refused adoption proved the set")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a refused adoption wrote the set (stat err %v)", err)
	}

	broken := &FileProfileStore{}
	if err := broken.Load(filepath.Join(t.TempDir(), "missing-subdir", "profiles.json")); err != nil {
		t.Fatal(err)
	}
	if ok, err := broken.AdoptSeed(func([]FileExtProfile) error { return nil }); ok || err == nil {
		t.Fatalf("AdoptSeed over a failing write = %v, %v", ok, err)
	}
	if broken.EmptyAuthoritative() {
		t.Fatal("an adoption whose save failed kept its authority")
	}
}

// An extension set in a peer's configuration snapshot is the leader's
// authority: ReplaceAllFromPeer proves it even when it equals this node's own
// unproven seed, and writes it. The local ReplaceAll of the same set (a
// rollback or import) keeps it unproven and unwritten.
func TestBlockerReplaceAllFromPeer_IdenticalToTheSeedProvesAndWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fileblock.json")
	fb := seededBlocker(t, path)
	seed := []string{".seeda", ".seedb"}
	fb.ReplaceAll(seed)
	if fb.EmptyAuthoritative() {
		t.Fatal("a local re-install of the seed proved it")
	}
	fb.ReplaceAllFromPeer(seed)
	if !fb.EmptyAuthoritative() {
		t.Fatal("a peer install of the seed is not authority")
	}
	fresh := NewBlocker()
	fresh.SetPath(path)
	got := fresh.List()
	slices.Sort(got)
	if !fresh.EmptyAuthoritative() || !slices.Equal(got, seed) {
		t.Fatalf("a restart restored %v (authority %v); want the peer-installed seed", got, fresh.EmptyAuthoritative())
	}
}

// The same for the file-extension profiles (the seeded built-ins).
func TestProfileReplaceAllFromPeer_IdenticalToTheSeedProvesAndWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	s := &FileProfileStore{}
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	seed, _ := s.ListForPublish()
	if err := s.ReplaceAll(seed); err != nil || s.EmptyAuthoritative() {
		t.Fatalf("a local re-install of the seed: err %v, authority %v; want unproven", err, s.EmptyAuthoritative())
	}
	if err := s.ReplaceAllFromPeer(seed); err != nil {
		t.Fatal(err)
	}
	if !s.EmptyAuthoritative() {
		t.Fatal("a peer install of the seed is not authority")
	}
	fresh := &FileProfileStore{}
	if err := fresh.Load(path); err != nil || !fresh.EmptyAuthoritative() || len(fresh.List()) != len(seed) {
		t.Fatalf("a restart: err %v, authority %v, %d profiles", err, fresh.EmptyAuthoritative(), len(fresh.List()))
	}
}
