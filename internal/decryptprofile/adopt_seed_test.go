package decryptprofile

import (
	"errors"
	"os"
	"testing"
)

// CLU-010 seeded-configuration adoption for the decryption profiles: the
// recommended-h2 seed is unproven; AdoptSeed proves it as it stands and
// persists it, and the parsed file is authority after a restart.

func seededProfiles(t *testing.T) (s *Store, path string) {
	t.Helper()
	s, tr, path := unprovenProfiles(t)
	if ok, err := s.SeedDefault(Profile{ID: "adopt-seed", Name: "recommended-h2", InspectHTTP2: awBool(true)}); err != nil || !ok {
		t.Fatalf("seed: %v %v", ok, err)
	}
	if tr.IsAhead(path) {
		t.Fatal("the seed left the store ahead")
	}
	return s, path
}

func TestAdoptSeed_ProvesAndWrites(t *testing.T) {
	s, path := seededProfiles(t)
	var seen []Profile
	ok, err := s.AdoptSeed(func(cur []Profile) error { seen = cur; return nil })
	if err != nil || !ok {
		t.Fatalf("AdoptSeed = %v, %v; want true, nil", ok, err)
	}
	if len(seen) != 1 || seen[0].ID != "adopt-seed" {
		t.Fatalf("the fence saw %+v, want the seed", seen)
	}
	if _, auth := s.ListForPublish(); !auth {
		t.Fatal("an adopted seed is not authority")
	}
	if s.gens.IsAhead(path) {
		t.Fatal("a landed adoption left the store ahead")
	}
	r := New()
	if err := r.Load(path); err != nil {
		t.Fatal(err)
	}
	if got, auth := r.ListForPublish(); !auth || len(got) != 1 || got[0].ID != "adopt-seed" {
		t.Fatalf("a restart restored %+v (authority %v); want the adopted seed", got, auth)
	}
	if ok, err := s.AdoptSeed(func([]Profile) error { return nil }); ok || err != nil {
		t.Fatalf("a second adoption = %v, %v; want false, nil", ok, err)
	}
}

func TestAdoptSeed_CheckRefusalChangesNothing(t *testing.T) {
	s, path := seededProfiles(t)
	refuse := errors.New("stale fingerprint")
	if ok, err := s.AdoptSeed(func([]Profile) error { return refuse }); ok || !errors.Is(err, refuse) {
		t.Fatalf("refused AdoptSeed = %v, %v", ok, err)
	}
	if _, auth := s.ListForPublish(); auth {
		t.Fatal("a refused adoption proved the set")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a refused adoption wrote the set (stat err %v)", err)
	}
}

func TestAdoptSeed_FailedSaveTakesAuthorityBack(t *testing.T) {
	s, path := seededProfiles(t)
	failWrites(t)
	ok, err := s.AdoptSeed(func([]Profile) error { return nil })
	if ok || !errors.Is(err, ErrPersist) {
		t.Fatalf("AdoptSeed over a failing write = %v, %v; want false, ErrPersist", ok, err)
	}
	if _, auth := s.ListForPublish(); auth {
		t.Fatal("an adoption whose save failed kept its authority")
	}
	if s.gens.IsAhead(path) {
		t.Fatal("a failed adoption left the store ahead")
	}
}

// A profile set in a peer's configuration snapshot is the leader's
// authority: ReplaceAllFromPeer proves it even when it equals this node's own
// unproven seed, and the following save writes it. The local ReplaceAll of
// the same set (a rollback or import) keeps it unproven.
func TestReplaceAllFromPeer_IdenticalToTheSeedProvesAndWrites(t *testing.T) {
	s, path := seededProfiles(t)
	seed := s.List()
	s.ReplaceAll(seed)
	if _, auth := s.ListForPublish(); auth {
		t.Fatal("a local re-install of the seed proved it")
	}
	s.ReplaceAllFromPeer(seed)
	if got, auth := s.ListForPublish(); !auth || len(got) != 1 {
		t.Fatalf("after a peer install of the seed: %+v, authority %v; want the seed, authority", got, auth)
	}
	if err := s.SaveErr(); err != nil {
		t.Fatal(err)
	}
	r := New()
	if err := r.Load(path); err != nil {
		t.Fatal(err)
	}
	if got, auth := r.ListForPublish(); !auth || len(got) != 1 || got[0].ID != "adopt-seed" {
		t.Fatalf("a restart restored %+v (authority %v); want the peer-installed seed", got, auth)
	}
}
