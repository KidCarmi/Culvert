package scanner

import (
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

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

// A capture (ListForPublish) must observe only a COMPLETED adoption: while the
// adoption's save is pending, publishing the seed as authority would hand the
// fleet a list the failed save then takes back, and the rollback cannot
// retract that snapshot. The write is held at its boundary; a publish started
// there must not report authority, and after the save fails it reports the
// seed unproven.
func TestAdoptSeed_PublishWaitsForTheSaveOutcome(t *testing.T) {
	s, _, _ := seededScanner(t)
	entered := make(chan struct{})
	release := make(chan error)
	s.SetWriteFileForTest(func(string, []byte) error {
		close(entered)
		return <-release
	})
	adoptErr := make(chan error, 1)
	go func() {
		_, err := s.AdoptSeed(func([]string) error { return nil })
		adoptErr <- err
	}()
	<-entered

	type published struct {
		list []string
		auth bool
	}
	got := make(chan published, 1)
	go func() {
		l, a := s.ListForPublish()
		got <- published{l, a}
	}()
	var early *published
	select {
	case p := <-got:
		early = &p
		if p.auth {
			t.Errorf("a capture published the seed as authority while the adoption's save was pending: %v", p.list)
		}
	case <-time.After(200 * time.Millisecond): // bounded wait for absence: the capture must not complete
	}

	release <- errors.New("probe: disk full")
	if err := <-adoptErr; err == nil {
		t.Fatal("AdoptSeed over a failing write returned no error")
	}
	p := early
	if p == nil {
		r := <-got
		p = &r
	}
	if p.auth || !slices.Equal(p.list, adoptSeedPatterns) {
		t.Fatalf("after the failed adoption the capture saw %v (authority %v); want the seed, unproven", p.list, p.auth)
	}
}

// A list in a peer's configuration snapshot is the leader's authority (it
// publishes only proven lists): SetFromPeer proves it even when it equals
// this node's own unproven seed, and the following save writes it.
func TestSetFromPeer_IdenticalToTheSeedProvesAndWrites(t *testing.T) {
	s, tr, path := seededScanner(t)
	if err := s.SetFromPeer(slices.Clone(adoptSeedPatterns)); err != nil {
		t.Fatal(err)
	}
	if got, auth := s.ListForPublish(); !auth || !slices.Equal(got, adoptSeedPatterns) {
		t.Fatalf("after a peer install of the seed: %v, authority %v; want the seed, authority", got, auth)
	}
	if !tr.IsAhead(path) {
		t.Fatal("a peer install that proved the list did not mark the file behind memory")
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	r, got := reloaded(t, path)
	if !r.EmptyAuthoritative() || !slices.Equal(got, adoptSeedPatterns) {
		t.Fatalf("a restart restored %v (authority %v); want the peer-installed seed, authority", got, r.EmptyAuthoritative())
	}
}

// Set of exactly the seed (a local rollback or import) keeps it unproven.
func TestSet_IdenticalToTheSeedStaysUnproven(t *testing.T) {
	s, _, _ := seededScanner(t)
	if err := s.Set(slices.Clone(adoptSeedPatterns)); err != nil {
		t.Fatal(err)
	}
	if _, auth := s.ListForPublish(); auth {
		t.Fatal("re-installing the seed locally proved it")
	}
}

// TestSetFromPeer_DuringAFailingAdoptionKeepsThePeersAuthority: on an HA
// standby an adoption can be waiting on its write when the leader's snapshot
// installs the same list. The adoption holds authority only provisionally;
// the peer install is the leader's authority and must outlive the adoption's
// rollback (Codex P2 on #2243 at f6d4291).
func TestSetFromPeer_DuringAFailingAdoptionKeepsThePeersAuthority(t *testing.T) {
	s, _, _ := seededScanner(t)
	entered := make(chan struct{})
	release := make(chan error)
	var first sync.Once
	s.SetWriteFileForTest(func(string, []byte) error {
		blocked := false
		first.Do(func() { blocked = true })
		if !blocked {
			return nil
		}
		close(entered)
		return <-release
	})
	adoptErr := make(chan error, 1)
	go func() {
		_, err := s.AdoptSeed(func([]string) error { return nil })
		adoptErr <- err
	}()
	<-entered
	if err := s.SetFromPeer(adoptSeedPatterns); err != nil {
		t.Fatal(err)
	}
	release <- errors.New("probe: disk full")
	if err := <-adoptErr; err == nil {
		t.Fatal("AdoptSeed over a failing write returned no error")
	}
	if l, auth := s.ListForPublish(); !auth || !slices.Equal(l, adoptSeedPatterns) {
		t.Fatalf("after the adoption's rollback the peer's list is %v (authority %v); want it, authoritative", l, auth)
	}
}
