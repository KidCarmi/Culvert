package threatfeed

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// CLU-010 seeded-configuration adoption for the domain allowlist: the seeded
// defaults are unproven; AdoptAllowlistSeed proves them as they stand and the
// database then restores them as authority.

func TestAdoptAllowlistSeed_ProvesAndPersists(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "feed.json")
	tf := New()
	tf.Init(dbPath, time.Hour)
	if _, auth := tf.DomainAllowlistForPublish(); auth {
		t.Fatal("the seeded defaults are authority")
	}
	var seen []string
	ok, err := tf.AdoptAllowlistSeed(func(cur []string) error { seen = cur; return nil })
	if err != nil || !ok {
		t.Fatalf("AdoptAllowlistSeed = %v, %v; want true, nil", ok, err)
	}
	if len(seen) != len(defaultDomainAllowlist) || !slices.IsSorted(seen) {
		t.Fatalf("the fence saw %d entries (sorted %v), want the %d defaults, sorted", len(seen), slices.IsSorted(seen), len(defaultDomainAllowlist))
	}
	if _, auth := tf.DomainAllowlistForPublish(); !auth {
		t.Fatal("an adopted allowlist is not authority")
	}

	restarted := New()
	restarted.Init(dbPath, time.Hour)
	got, auth := restarted.DomainAllowlistForPublish()
	if !auth || !slices.Equal(got, seen) {
		t.Fatalf("a restart restored %d entries (authority %v); want the adopted defaults as authority", len(got), auth)
	}

	if ok, err := tf.AdoptAllowlistSeed(func([]string) error { return nil }); ok || err != nil {
		t.Fatalf("a second adoption = %v, %v; want false, nil", ok, err)
	}
}

func TestAdoptAllowlistSeed_RefusalChangesNothing(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "feed.json")
	tf := New()
	tf.Init(dbPath, time.Hour)
	refuse := errors.New("stale fingerprint")
	if ok, err := tf.AdoptAllowlistSeed(func([]string) error { return refuse }); ok || !errors.Is(err, refuse) {
		t.Fatalf("refused adoption = %v, %v", ok, err)
	}
	if _, auth := tf.DomainAllowlistForPublish(); auth {
		t.Fatal("a refused adoption proved the allowlist")
	}
}

func TestAdoptAllowlistSeed_FailedSaveTakesAuthorityBack(t *testing.T) {
	tf := New()
	tf.Init(filepath.Join(t.TempDir(), "missing-subdir", "feed.json"), time.Hour)
	if ok, err := tf.AdoptAllowlistSeed(func([]string) error { return nil }); ok || err == nil {
		t.Fatalf("adoption over a failing write = %v, %v; want false and the error", ok, err)
	}
	if _, auth := tf.DomainAllowlistForPublish(); auth {
		t.Fatal("an adoption whose save failed kept its authority")
	}
}

func TestAdoptAllowlistSeed_AlreadyProvenReportsFalse(t *testing.T) {
	tf := New()
	tf.Init(filepath.Join(t.TempDir(), "feed.json"), time.Hour)
	if err := tf.AddDomainAllowlist("operator.example"); err != nil {
		t.Fatal(err)
	}
	called := false
	if ok, err := tf.AdoptAllowlistSeed(func([]string) error { called = true; return nil }); ok || err != nil || called {
		t.Fatalf("adoption of a proven allowlist = %v, %v (check ran: %v)", ok, err, called)
	}
}

// A capture (DomainAllowlistForPublish) must observe only a COMPLETED
// adoption: while the adoption's save is pending, publishing the seeded
// defaults as authority would hand the fleet an allowlist the failed save
// then takes back, and the rollback cannot retract that snapshot. The write
// is held at its boundary; a publish started there must not report
// authority, and after the save fails it reports the defaults unproven.
func TestAdoptAllowlistSeed_PublishWaitsForTheSaveOutcome(t *testing.T) {
	tf := New()
	tf.Init(filepath.Join(t.TempDir(), "feed.json"), time.Hour)
	before, _ := tf.DomainAllowlistForPublish()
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
		_, err := tf.AdoptAllowlistSeed(func([]string) error { return nil })
		adoptErr <- err
	}()
	<-entered

	type published struct {
		list []string
		auth bool
	}
	got := make(chan published, 1)
	go func() {
		l, a := tf.DomainAllowlistForPublish()
		got <- published{l, a}
	}()
	var early *published
	select {
	case p := <-got:
		early = &p
		if p.auth {
			t.Errorf("a capture published the seeded allowlist as authority while the adoption's save was pending (%d entries)", len(p.list))
		}
	case <-time.After(200 * time.Millisecond): // bounded wait for absence: the capture must not complete
	}

	release <- errors.New("probe: disk full")
	if err := <-adoptErr; err == nil {
		t.Fatal("AdoptAllowlistSeed over a failing write returned no error")
	}
	p := early
	if p == nil {
		r := <-got
		p = &r
	}
	if p.auth || !slices.Equal(p.list, before) {
		t.Fatalf("after the failed adoption the capture saw %d entries (authority %v); want the seeded defaults, unproven", len(p.list), p.auth)
	}
}

// inAdoption reports whether the calling goroutine is inside
// AdoptAllowlistSeed (the write seam tells the adoption's own write from an
// ordinary save's by its stack).
func inAdoption() bool {
	buf := make([]byte, 16<<10)
	return strings.Contains(string(buf[:runtime.Stack(buf, false)]), ".AdoptAllowlistSeed(")
}

// An ordinary database save (the sync loop, an import, an allowlist edit)
// must never land the adoption's authority before the adoption's own write
// is known: if that write then fails, the rollback clears the authority only
// in memory, and a restart would restore the rejected adoption from the
// database as authority. An ordinary save is queued while the adoption is
// in flight; the adoption's write fails; the database must not record the
// allowlist as proven, and memory must be unproven.
func TestAdoptAllowlistSeed_QueuedSaveCannotPersistAFailedAdoption(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "feed.json")
	tf := New()
	tf.Init(dbPath, time.Hour)
	prev := writeFile
	writeFile = func(path string, data []byte, mode os.FileMode) error {
		if inAdoption() {
			return errors.New("probe: disk full")
		}
		return prev(path, data, mode)
	}
	t.Cleanup(func() { writeFile = prev })

	saved := make(chan struct{})
	check := func([]string) error {
		// Queue an ordinary save while the adoption holds its lock, and give
		// it a bounded chance to reach the database lock first (it must not
		// be able to: the adoption fences every database write).
		go func() { tf.Save(); close(saved) }()
		deadline := time.Now().Add(200 * time.Millisecond)
		for time.Now().Before(deadline) {
			if !tf.saveMu.TryLock() {
				break // the ordinary save holds the database lock
			}
			tf.saveMu.Unlock()
			runtime.Gosched()
		}
		return nil
	}
	if ok, err := tf.AdoptAllowlistSeed(check); ok || err == nil {
		t.Fatalf("AdoptAllowlistSeed over a failing write = %v, %v; want false and the error", ok, err)
	}
	<-saved

	if _, auth := tf.DomainAllowlistForPublish(); auth {
		t.Fatal("a failed adoption left the allowlist authority in memory")
	}
	restarted := New()
	restarted.Init(dbPath, time.Hour)
	if _, auth := restarted.DomainAllowlistForPublish(); auth {
		t.Fatal("a queued ordinary save persisted the failed adoption: a restart restores it as authority")
	}
}

// An allowlist in a peer's configuration snapshot is the leader's authority:
// SetDomainAllowlistFromPeer proves it even when it equals this node's own
// seeded defaults, and persists it. The local SetDomainAllowlist of the same
// list keeps it unproven.
func TestSetDomainAllowlistFromPeer_IdenticalToTheSeedProvesAndPersists(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "feed.json")
	tf := New()
	tf.Init(dbPath, time.Hour)
	seed, _ := tf.DomainAllowlistForPublish()
	if err := tf.SetDomainAllowlist(seed); err != nil {
		t.Fatal(err)
	}
	if _, auth := tf.DomainAllowlistForPublish(); auth {
		t.Fatal("a local re-install of the seeded defaults proved them")
	}
	if err := tf.SetDomainAllowlistFromPeer(seed); err != nil {
		t.Fatal(err)
	}
	if got, auth := tf.DomainAllowlistForPublish(); !auth || !slices.Equal(got, seed) {
		t.Fatalf("after a peer install of the defaults: %d entries, authority %v; want them, authority", len(got), auth)
	}
	restarted := New()
	restarted.Init(dbPath, time.Hour)
	if got, auth := restarted.DomainAllowlistForPublish(); !auth || !slices.Equal(got, seed) {
		t.Fatalf("a restart restored %d entries (authority %v); want the peer-installed defaults as authority", len(got), auth)
	}
}

// TestSetDomainAllowlistFromPeer_DuringAFailingAdoptionKeepsThePeersAuthority:
// the leader's identical allowlist installed while an adoption waits on its
// write must outlive the adoption's rollback (Codex P2 on #2243 at f6d4291).
func TestSetDomainAllowlistFromPeer_DuringAFailingAdoptionKeepsThePeersAuthority(t *testing.T) {
	tf := New()
	tf.Init(filepath.Join(t.TempDir(), "feed.json"), time.Hour)
	seed, _ := tf.DomainAllowlistForPublish()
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
		_, err := tf.AdoptAllowlistSeed(func([]string) error { return nil })
		adoptErr <- err
	}()
	<-entered
	tf.mu.RLock()
	revBefore := tf.allowlistRev
	tf.mu.RUnlock()
	peerErr := make(chan error, 1)
	go func() { peerErr <- tf.SetDomainAllowlistFromPeer(seed) }() // its save waits for the adoption
	// Wait (bounded) until the peer's in-memory install has run while the
	// adoption still holds its write; a peer install that is not recorded as
	// a change never advances the revision, and the rollback then wins.
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		tf.mu.RLock()
		moved := tf.allowlistRev != revBefore
		tf.mu.RUnlock()
		if moved {
			break
		}
	}
	release <- errors.New("probe: disk full")
	if err := <-adoptErr; err == nil {
		t.Fatal("AdoptAllowlistSeed over a failing write returned no error")
	}
	if err := <-peerErr; err != nil {
		t.Fatal(err)
	}
	if l, auth := tf.DomainAllowlistForPublish(); !auth || len(l) != len(seed) {
		t.Fatalf("after the adoption's rollback the peer's allowlist has %d entries (authority %v); want the seed, authoritative", len(l), auth)
	}
}
