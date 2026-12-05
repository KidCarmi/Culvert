package threatfeed

import (
	"errors"
	"path/filepath"
	"slices"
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
