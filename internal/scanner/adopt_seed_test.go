package scanner

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// CLU-010 seeded-configuration adoption: the configuration seed is unproven
// (left out of the file, not ahead), and only an explicit AdoptSeed (or a
// change) proves it.

var adoptSeedPatterns = []string{`(?i)seed-secret`, `\bseed-card\b`}

func seededScanner(t *testing.T) (*ContentScanner, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dpi.json")
	s := New(1 << 20)
	tr := storegen.New()
	s.SetGenerations(tr)
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if err := s.Seed(adoptSeedPatterns); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("Seed left the scanner ahead of its missing file")
	}
	return s, tr, path
}

// reloaded is what a restart restores from path (before any re-seed).
func reloaded(t *testing.T, path string) (r *ContentScanner, patterns []string) {
	t.Helper()
	r = New(1 << 20)
	if err := r.Load(path); err != nil {
		t.Fatal(err)
	}
	patterns = r.List()
	return r, patterns
}

func TestSeed_IsUnprovenAndLeftOutOfTheFile(t *testing.T) {
	s, _, path := seededScanner(t)
	if got, auth := s.ListForPublish(); auth || !slices.Equal(got, adoptSeedPatterns) {
		t.Fatalf("ListForPublish = %v, %v; want the seed, unproven", got, auth)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	r, got := reloaded(t, path)
	if r.EmptyAuthoritative() || len(got) != 0 {
		t.Fatalf("a restart restored %v (authority %v) from a saved seed; want nothing, unproven", got, r.EmptyAuthoritative())
	}
}

func TestSeed_SetOfTheSeedStaysUnproven(t *testing.T) {
	s, _, _ := seededScanner(t)
	if err := s.Set(slices.Clone(adoptSeedPatterns)); err != nil {
		t.Fatal(err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("re-installing the seed proved it")
	}
}

func TestAdoptSeed_ProvesAndWrites(t *testing.T) {
	s, tr, path := seededScanner(t)
	var seen []string
	ok, err := s.AdoptSeed(func(cur []string) error { seen = cur; return nil })
	if err != nil || !ok {
		t.Fatalf("AdoptSeed = %v, %v; want true, nil", ok, err)
	}
	if !slices.Equal(seen, adoptSeedPatterns) || !s.EmptyAuthoritative() {
		t.Fatalf("fence saw %v, authority %v", seen, s.EmptyAuthoritative())
	}
	if tr.IsAhead(path) {
		t.Fatal("a landed adoption left the scanner ahead")
	}
	r, got := reloaded(t, path)
	if !r.EmptyAuthoritative() || !slices.Equal(got, adoptSeedPatterns) {
		t.Fatalf("a restart restored %v (authority %v); want the adopted seed, authority", got, r.EmptyAuthoritative())
	}
}

func TestAdoptSeed_CheckRefusalChangesNothing(t *testing.T) {
	s, _, path := seededScanner(t)
	refuse := errors.New("stale fingerprint")
	if ok, err := s.AdoptSeed(func([]string) error { return refuse }); ok || !errors.Is(err, refuse) {
		t.Fatalf("AdoptSeed = %v, %v; want false, the refusal", ok, err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a refused adoption proved the list")
	}
	if r, got := reloaded(t, path); r.EmptyAuthoritative() || len(got) != 0 {
		t.Fatalf("a refused adoption persisted %v", got)
	}
}

func TestAdoptSeed_FailedSaveTakesAuthorityBack(t *testing.T) {
	s, tr, path := seededScanner(t)
	s.SetWriteFileForTest(func(string, []byte) error { return errors.New("probe: disk full") })
	if ok, err := s.AdoptSeed(func([]string) error { return nil }); ok || err == nil {
		t.Fatalf("AdoptSeed = %v, %v; want false and the write error", ok, err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("an adoption whose save failed kept its authority")
	}
	if tr.IsAhead(path) {
		t.Fatal("a failed adoption left the scanner ahead")
	}
}

func TestAdoptSeed_AlreadyProvenReportsFalse(t *testing.T) {
	s, _, _ := seededScanner(t)
	if err := s.Add(`operator-added`); err != nil {
		t.Fatal(err)
	}
	called := false
	if ok, err := s.AdoptSeed(func([]string) error { called = true; return nil }); ok || err != nil || called {
		t.Fatalf("AdoptSeed on a proven list = %v, %v (check ran: %v)", ok, err, called)
	}
}
