package decryptprofile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// unprovenProfiles is a tracked store on a first run: no file, so the set
// restored nothing and is not authority (CLU-010).
func unprovenProfiles(t *testing.T) (*Store, *storegen.Tracker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "decryption_profiles.json")
	s := New()
	tr := storegen.New()
	s.SetGenerations(tr)
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	return s, tr, path
}

// A bulk install that changes nothing over an unproven set (empty over
// empty, or the seed over the seed) proves nothing, so its save is skipped
// (CLU-010 R1/R2). Memory still equals what a restart rebuilds from the
// missing file, so the store is not ahead of it.
func TestGenerations_UnprovenNoChangeInstallIsNotAhead(t *testing.T) {
	t.Run("empty over empty", func(t *testing.T) {
		s, tr, path := unprovenProfiles(t)
		s.ReplaceAll(nil)
		if err := s.SaveErr(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("an unproven empty set was written (stat err %v)", err)
		}
		if tr.IsAhead(path) {
			t.Fatal("an empty install over an unproven empty set left the store ahead of its missing file")
		}
	})
	t.Run("seed over seed", func(t *testing.T) {
		s, tr, path := unprovenProfiles(t)
		if ok, err := s.SeedDefault(Profile{ID: "gen-seed", Name: "recommended-h2", InspectHTTP2: awBool(true)}); err != nil || !ok {
			t.Fatalf("seed: %v %v", ok, err)
		}
		s.ReplaceAll(s.List())
		if err := s.SaveErr(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("the unproven seed was written (stat err %v)", err)
		}
		if tr.IsAhead(path) {
			t.Fatal("the seed installed over itself left the store ahead of its missing file")
		}
	})
}

// Negative control: a real change whose write fails stays ahead.
func TestGenerations_UnprovenThenUnsavedChangeStaysAhead(t *testing.T) {
	s, tr, path := unprovenProfiles(t)
	failWrites(t)
	s.ReplaceAll([]Profile{{ID: "real1", Name: "real", InspectHTTP2: awBool(false)}})
	if err := s.SaveErr(); err == nil {
		t.Fatal("the probe write did not fail")
	}
	if !tr.IsAhead(path) {
		t.Fatal("an unsaved real change is not ahead")
	}
}

// Negative control: a proven empty set (a change emptied it) is written.
func TestGenerations_ProvenEmptyIsWritten(t *testing.T) {
	s, tr, path := unprovenProfiles(t)
	s.ReplaceAll([]Profile{{ID: "real1", Name: "real", InspectHTTP2: awBool(false)}})
	s.ReplaceAll(nil)
	if err := s.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a proven empty set was not written: %v", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("ahead after the proven empty set's write landed")
	}
}
