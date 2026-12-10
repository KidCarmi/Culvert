package sslbypass

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"time"
)

// CLU-010 seeded-configuration adoption: the configuration seed is unproven
// (never written, not ahead), and only an explicit AdoptSeed (or a change)
// proves it.

var adoptSeedPatterns = []string{"*.seed.example", "~^bank\\."}

func seededMatcher(t *testing.T) (m *Matcher, path string) {
	t.Helper()
	m, tr, path := unprovenMatcher(t)
	if err := m.Seed(adoptSeedPatterns); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("Seed left the matcher ahead of its missing file")
	}
	return m, path
}

func acceptAll([]string) error { return nil }

func TestSeed_IsUnprovenAndNeverWritten(t *testing.T) {
	m, path := seededMatcher(t)
	if m.EmptyAuthoritative() {
		t.Fatal("a configuration seed is authority")
	}
	if got, auth := m.ListForPublish(); auth || !slices.Equal(got, adoptSeedPatterns) {
		t.Fatalf("ListForPublish = %v, %v; want the seed, unproven", got, auth)
	}
	if err := m.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a seed was written (stat err %v)", err)
	}
}

// Set of exactly the seed changes nothing (R1): a rollback or import of the
// seeded list keeps it unproven.
func TestSeed_SetOfTheSeedStaysUnproven(t *testing.T) {
	m, path := seededMatcher(t)
	if err := m.Set(slices.Clone(adoptSeedPatterns)); err != nil {
		t.Fatal(err)
	}
	if m.EmptyAuthoritative() {
		t.Fatal("re-installing the seed proved it")
	}
	m.Save()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("re-installing the seed wrote it (stat err %v)", err)
	}
}

func TestAdoptSeed_ProvesAndWrites(t *testing.T) {
	m, path := seededMatcher(t)
	var seen []string
	ok, err := m.AdoptSeed(func(cur []string) error { seen = cur; return nil })
	if err != nil || !ok {
		t.Fatalf("AdoptSeed = %v, %v; want true, nil", ok, err)
	}
	if !slices.Equal(seen, adoptSeedPatterns) {
		t.Fatalf("the fence saw %v, want the seed", seen)
	}
	if !m.EmptyAuthoritative() {
		t.Fatal("an adopted seed is not authority")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the adopted list was not written: %v", err)
	}
	var onDisk []string
	if err := json.Unmarshal(data, &onDisk); err != nil || !slices.Equal(onDisk, adoptSeedPatterns) {
		t.Fatalf("file holds %q (%v), want the seed", data, err)
	}
	if m.gens.IsAhead(path) {
		t.Fatal("a landed adoption left the matcher ahead")
	}
	// A restart parses the file as authority.
	r := &Matcher{}
	if err := r.Load(path); err != nil || !r.EmptyAuthoritative() {
		t.Fatalf("after a restart: load err %v, authority %v", err, r.EmptyAuthoritative())
	}
}

func TestAdoptSeed_CheckRefusalChangesNothing(t *testing.T) {
	m, path := seededMatcher(t)
	refuse := errors.New("stale fingerprint")
	ok, err := m.AdoptSeed(func([]string) error { return refuse })
	if ok || !errors.Is(err, refuse) {
		t.Fatalf("AdoptSeed = %v, %v; want false, the refusal", ok, err)
	}
	if m.EmptyAuthoritative() {
		t.Fatal("a refused adoption proved the list")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a refused adoption wrote the list (stat err %v)", err)
	}
}

func TestAdoptSeed_FailedSaveTakesAuthorityBack(t *testing.T) {
	m, path := seededMatcher(t)
	failMatcherWrites(t)
	ok, err := m.AdoptSeed(acceptAll)
	if ok || err == nil {
		t.Fatalf("AdoptSeed = %v, %v; want false and the write error", ok, err)
	}
	if m.EmptyAuthoritative() {
		t.Fatal("an adoption whose save failed kept its authority")
	}
	if m.gens.IsAhead(path) {
		t.Fatal("a failed adoption left the matcher ahead: memory is again the seed a restart rebuilds")
	}
}

func TestAdoptSeed_AlreadyProvenReportsFalse(t *testing.T) {
	m, _ := seededMatcher(t)
	if err := m.Add("*.operator.example"); err != nil {
		t.Fatal(err)
	}
	called := false
	ok, err := m.AdoptSeed(func([]string) error { called = true; return nil })
	if ok || err != nil || called {
		t.Fatalf("AdoptSeed on a proven list = %v, %v (check ran: %v); want false, nil, not run", ok, err, called)
	}
}

// A capture (ListForPublish) must observe only a COMPLETED adoption: while the
// adoption's save is pending, publishing the seed as authority would hand the
// fleet a list the failed save then takes back, and the rollback cannot
// retract that snapshot. The write is held at its boundary; a publish started
// there must not report authority, and after the save fails it reports the
// seed unproven.
func TestAdoptSeed_PublishWaitsForTheSaveOutcome(t *testing.T) {
	m, _ := seededMatcher(t)
	entered := make(chan struct{})
	release := make(chan error)
	prev := writeFile
	writeFile = func(string, []byte, os.FileMode) error {
		close(entered)
		return <-release
	}
	t.Cleanup(func() { writeFile = prev })
	adoptErr := make(chan error, 1)
	go func() {
		_, err := m.AdoptSeed(acceptAll)
		adoptErr <- err
	}()
	<-entered

	type published struct {
		list []string
		auth bool
	}
	got := make(chan published, 1)
	go func() {
		l, a := m.ListForPublish()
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
// this node's own unproven seed, and the following save writes the file.
func TestSetFromPeer_IdenticalToTheSeedProvesAndWrites(t *testing.T) {
	m, path := seededMatcher(t)
	if err := m.SetFromPeer(slices.Clone(adoptSeedPatterns)); err != nil {
		t.Fatal(err)
	}
	if got, auth := m.ListForPublish(); !auth || !slices.Equal(got, adoptSeedPatterns) {
		t.Fatalf("after a peer install of the seed: %v, authority %v; want the seed, authority", got, auth)
	}
	if !m.gens.IsAhead(path) {
		t.Fatal("a peer install that proved the list did not mark the file behind memory")
	}
	if err := m.SaveErr(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the peer-installed list was not written: %v", err)
	}
	var onDisk []string
	if err := json.Unmarshal(data, &onDisk); err != nil || !slices.Equal(onDisk, adoptSeedPatterns) {
		t.Fatalf("file holds %q (%v), want the seed", data, err)
	}
}

// TestSetFromPeer_DuringAFailingAdoptionKeepsThePeersAuthority: the leader's
// identical list installed while an adoption waits on its write must outlive
// the adoption's rollback (Codex P2 on #2243 at f6d4291).
func TestSetFromPeer_DuringAFailingAdoptionKeepsThePeersAuthority(t *testing.T) {
	m, _ := seededMatcher(t)
	entered := make(chan struct{})
	release := make(chan error)
	var first sync.Once
	prev := writeFile
	writeFile = func(string, []byte, os.FileMode) error {
		blocked := false
		first.Do(func() { blocked = true })
		if !blocked {
			return nil
		}
		close(entered)
		return <-release
	}
	t.Cleanup(func() { writeFile = prev })
	adoptErr := make(chan error, 1)
	go func() {
		_, err := m.AdoptSeed(acceptAll)
		adoptErr <- err
	}()
	<-entered
	if err := m.SetFromPeer(adoptSeedPatterns); err != nil {
		t.Fatal(err)
	}
	release <- errors.New("probe: disk full")
	if err := <-adoptErr; err == nil {
		t.Fatal("AdoptSeed over a failing write returned no error")
	}
	if l, auth := m.ListForPublish(); !auth || !slices.Equal(l, adoptSeedPatterns) {
		t.Fatalf("after the adoption's rollback the peer's list is %v (authority %v); want it, authoritative", l, auth)
	}
}
