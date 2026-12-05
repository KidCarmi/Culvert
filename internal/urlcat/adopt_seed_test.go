package urlcat

import (
	"errors"
	"os"
	"testing"
)

// CLU-010 seeded-configuration adoption for the URL-category taxonomy: the
// built-in names are an unproven seed; AdoptSeed proves them as they stand
// and persists them, and the parsed file is authority after a restart.

func seededCategories(t *testing.T) (s *Store, path string) {
	t.Helper()
	s, tr, path := unprovenCategories(t)
	if n := s.SeedBuiltInNames([]string{"adopt-a", "adopt-b"}); n != 2 {
		t.Fatalf("seeded %d names, want 2", n)
	}
	if tr.IsAhead(path) {
		t.Fatal("the seed left the store ahead")
	}
	return s, path
}

func TestAdoptSeed_ProvesAndWrites(t *testing.T) {
	s, path := seededCategories(t)
	want := len(s.All())
	var seen []Entry
	ok, err := s.AdoptSeed(func(cur []Entry) error { seen = cur; return nil })
	if err != nil || !ok {
		t.Fatalf("AdoptSeed = %v, %v; want true, nil", ok, err)
	}
	if len(seen) != want {
		t.Fatalf("the fence saw %d entries, want the %d seeded", len(seen), want)
	}
	if _, auth := s.AllForPublish(); !auth {
		t.Fatal("an adopted seed is not authority")
	}
	if s.gens.IsAhead(path) {
		t.Fatal("a landed adoption left the store ahead")
	}
	r := New(nil)
	if err := r.Load(path); err != nil {
		t.Fatal(err)
	}
	if got, auth := r.AllForPublish(); !auth || len(got) != want {
		t.Fatalf("a restart restored %d entries (authority %v); want the adopted seed", len(got), auth)
	}
	if ok, err := s.AdoptSeed(func([]Entry) error { return nil }); ok || err != nil {
		t.Fatalf("a second adoption = %v, %v; want false, nil", ok, err)
	}
}

func TestAdoptSeed_CheckRefusalChangesNothing(t *testing.T) {
	s, path := seededCategories(t)
	refuse := errors.New("stale fingerprint")
	if ok, err := s.AdoptSeed(func([]Entry) error { return refuse }); ok || !errors.Is(err, refuse) {
		t.Fatalf("refused AdoptSeed = %v, %v", ok, err)
	}
	if _, auth := s.AllForPublish(); auth {
		t.Fatal("a refused adoption proved the taxonomy")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a refused adoption wrote the taxonomy (stat err %v)", err)
	}
}

func TestAdoptSeed_FailedSaveTakesAuthorityBack(t *testing.T) {
	s, path := seededCategories(t)
	probeWrites(t, s.gens, path, errors.New("probe: disk full"))
	ok, err := s.AdoptSeed(func([]Entry) error { return nil })
	if ok || !errors.Is(err, ErrPersist) {
		t.Fatalf("AdoptSeed over a failing write = %v, %v; want false, ErrPersist", ok, err)
	}
	if _, auth := s.AllForPublish(); auth {
		t.Fatal("an adoption whose save failed kept its authority")
	}
	if s.gens.IsAhead(path) {
		t.Fatal("a failed adoption left the store ahead: memory is again the seed a restart rebuilds")
	}
}
