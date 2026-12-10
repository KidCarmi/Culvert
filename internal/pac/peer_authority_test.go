package pac

// peer_authority_test.go — CLU-010 peer installs. A non-nil list in a peer's
// configuration snapshot is the leader's authority (the leader publishes only
// proven lists and sends an unproven one as absent), so installing it proves
// that list even when it is empty over an empty, unproven one. Only the lists
// the snapshot carried are proven: profiles and pools keep separate
// authority. The operator Set keeps "only a change proves" (R1).

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreSetFromPeer_EmptyExclusionsOverUnprovenEmptyProveAndPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pac_config.json")
	s := &Store{}
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("precondition: a missing file made the empty exclusion list authoritative")
	}
	if err := s.SetFromPeer(Config{Exclusions: []string{}}); err != nil {
		t.Fatal(err)
	}
	if _, auth := s.GetForPublish(); !auth {
		t.Fatal("a peer's empty exclusion list installed over an unproven empty one stayed unproven: a promoted standby would publish pac_exclusions as absent")
	}
	r := &Store{}
	if err := r.Load(path); err != nil {
		t.Fatal(err)
	}
	if !r.EmptyAuthoritative() {
		t.Fatal("after a restart the peer-installed empty exclusion list is unproven")
	}
}

// A failed durable write commits nothing, the authority included.
func TestStoreSetFromPeer_FailedWriteProvesNothing(t *testing.T) {
	s := &Store{}
	if err := s.Load(filepath.Join(t.TempDir(), "pac_config.json")); err != nil {
		t.Fatal(err)
	}
	prev := storeAtomicWrite
	storeAtomicWrite = func(string, []byte, os.FileMode) error { return errors.New("injected write failure") }
	t.Cleanup(func() { storeAtomicWrite = prev })
	if err := s.SetFromPeer(Config{}); err == nil {
		t.Fatal("SetFromPeer succeeded despite the injected write failure")
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a peer install whose durable write failed proved the list")
	}
}

// The operator path is unchanged (negative control, CLU-010 R1).
func TestStoreSet_EmptyOverUnprovenEmptyStaysUnproven(t *testing.T) {
	s := &Store{}
	if err := s.Load(filepath.Join(t.TempDir(), "pac_config.json")); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(Config{Exclusions: []string{}}); err != nil {
		t.Fatal(err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("R1: an operator empty-over-empty Set proved the exclusion list")
	}
}

func TestProfileStoreSetFromPeer_ProvesOnlyTheListsCarried(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		profiles, pools         bool
		wantProfiles, wantPools bool
	}{
		{"profiles only", true, false, true, false},
		{"pools only", false, true, false, true},
		{"both", true, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pac_profiles.json")
			s := &ProfileStore{}
			if err := s.Load(path); err != nil {
				t.Fatal(err)
			}
			if err := s.SetFromPeer(ProfilesConfig{}, tc.profiles, tc.pools); err != nil {
				t.Fatal(err)
			}
			_, profilesAuth, poolsAuth := s.GetForPublish()
			if profilesAuth != tc.wantProfiles || poolsAuth != tc.wantPools {
				t.Fatalf("after a peer install: profiles authority %v, pools authority %v; want %v, %v",
					profilesAuth, poolsAuth, tc.wantProfiles, tc.wantPools)
			}
			r := &ProfileStore{}
			if err := r.Load(path); err != nil {
				t.Fatal(err)
			}
			if r.ProfilesEmptyAuthoritative() != tc.wantProfiles || r.PoolsEmptyAuthoritative() != tc.wantPools {
				t.Fatalf("after a restart: profiles authority %v, pools authority %v; want %v, %v",
					r.ProfilesEmptyAuthoritative(), r.PoolsEmptyAuthoritative(), tc.wantProfiles, tc.wantPools)
			}
		})
	}
}

// The operator path is unchanged (negative control, CLU-010 R1).
func TestProfileStoreSet_EmptyOverUnprovenEmptyStaysUnproven(t *testing.T) {
	s := &ProfileStore{}
	if err := s.Load(filepath.Join(t.TempDir(), "pac_profiles.json")); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(ProfilesConfig{Profiles: []Profile{}, Pools: []Pool{}}); err != nil {
		t.Fatal(err)
	}
	if s.ProfilesEmptyAuthoritative() || s.PoolsEmptyAuthoritative() {
		t.Fatal("R1: an operator empty-over-empty Set proved the profile or pool list")
	}
}
