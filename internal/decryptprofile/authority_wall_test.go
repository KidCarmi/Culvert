package decryptprofile

// authority_wall_test.go — CLU-010 authority wall (Codex P1 on #2216): every
// exported mutator, driven the way production drives it with a REAL change
// against a seeded, unproven store (the recommended-h2 profile start-up
// seeds on a first run), must leave the store proven, persisted and
// published. The memory mutators are steps of a MutateDurable transaction
// (that is how every admin handler calls them), so they are driven inside
// one; the bulk installer is followed by the Save its callers make.
//
// Every exported method of *Store is enumerated by reflection and must be
// classified, so a new mutator cannot be added without being driven here.

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const awSeedID = "builtin-recommended-h2"

func awBool(b bool) *bool { return &b }

// awSeeded is a first-run store: no file, the recommended-h2 seed installed
// (not authority), nothing on disk.
func awSeeded(t *testing.T) (store *Store, filePath string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "decryption_profiles.json")
	s := New()
	if err := s.Load(path); err != nil {
		t.Fatalf("load missing file: %v", err)
	}
	if ok, err := s.SeedDefault(Profile{ID: awSeedID, Name: "recommended-h2", InspectHTTP2: awBool(true)}); err != nil || !ok {
		t.Fatalf("seed: %v %v", ok, err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("precondition: the seeded profile set reports authority")
	}
	return s, path
}

func awProven(s *Store, path string) []string {
	var errs []string
	if !s.EmptyAuthoritative() {
		errs = append(errs, "the store is still unproven")
	}
	if _, auth := s.ListForPublish(); !auth {
		errs = append(errs, "ListForPublish reports no authority: the change is published as absent")
	}
	if _, err := os.Stat(path); err != nil {
		errs = append(errs, fmt.Sprintf("nothing persisted (%v): a restart loses the change", err))
	}
	return errs
}

// awTx runs a memory mutator inside MutateDurable, as the admin handlers do.
func awTx(t *testing.T, s *Store, fn func() error) {
	t.Helper()
	awMust(t, s.MutateDurable(nil, fn))
}

var awMutators = map[string]func(t *testing.T, s *Store){
	"Add": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { _, err := s.Add(Profile{Name: "aw"}); return err })
	},
	"Update": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { return s.Update(Profile{Name: "recommended-h2", InspectHTTP2: awBool(false)}) })
	},
	"Delete": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { return s.Delete("recommended-h2") })
	},
	"UpdateByID": func(t *testing.T, s *Store) {
		awTx(t, s, func() error {
			return s.UpdateByID(awSeedID, Profile{Name: "recommended-h2", InspectHTTP2: awBool(false)})
		})
	},
	"Rename": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { _, err := s.Rename(awSeedID, "aw-renamed"); return err })
	},
	"DeleteByID": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { _, err := s.DeleteByID(awSeedID); return err })
	},
	"ReplaceAll": func(t *testing.T, s *Store) {
		s.ReplaceAll([]Profile{{Name: "aw"}})
		awMust(t, s.SaveErr()) // bulk installs are memory-only; callers save
	},
	"ReplaceAllFromPeer": func(t *testing.T, s *Store) {
		s.ReplaceAllFromPeer([]Profile{{Name: "aw"}})
		awMust(t, s.SaveErr())
	},
}

var awNonMutators = map[string]string{
	"EmptyAuthoritative": "reader", "FailOpenScope": "reader", "FailOpenScopeByID": "reader",
	"GetByID": "reader", "GetByName": "reader", "List": "reader", "ListForPublish": "reader",
	"Names": "reader", "Path": "reader", "SkippedAtLoad": "reader", "SnapshotView": "reader", "Version": "reader",
	"Load":           "restores a parsed file (proven) or nothing (unproven) — not a change",
	"SeedDefault":    "start-up seed (recommended-h2): deliberately not a proof",
	"AdoptSeed":      "explicit seeded-list adoption (CLU-010): proves the seed as it stands, changes no contents (adopt_seed_test.go)",
	"MutateDurable":  "the transaction wrapper every memory mutator above is driven inside",
	"Save":           "persists what is held; never changes contents",
	"SaveErr":        "persists what is held; never changes contents",
	"SetPathForTest": "test seam: the persistence path",
	"SetGenerations": "wiring: injects the write-generation tracker (internal/storegen); changes no contents",
}

var awNoOps = map[string]func(t *testing.T, s *Store){
	"Update identical": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { return s.Update(Profile{Name: "recommended-h2", InspectHTTP2: awBool(true)}) })
	},
	"UpdateByID identical": func(t *testing.T, s *Store) {
		awTx(t, s, func() error {
			return s.UpdateByID(awSeedID, Profile{Name: "recommended-h2", InspectHTTP2: awBool(true)})
		})
	},
	"empty transaction":  func(t *testing.T, s *Store) { awTx(t, s, func() error { return nil }) },
	"failed transaction": func(t *testing.T, s *Store) { _ = s.MutateDurable(nil, func() error { return s.Delete("no-such") }) },
	"ReplaceAll identical": func(t *testing.T, s *Store) {
		s.ReplaceAll(s.List())
		awMust(t, s.SaveErr())
	},
}

func awMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// awClassify requires every exported method of typ to be classified exactly
// once, and every classified name to exist.
func awClassify(t *testing.T, typ reflect.Type, mutators, others []string) {
	t.Helper()
	seen := map[string]int{}
	for _, n := range mutators {
		seen[n]++
	}
	for _, n := range others {
		seen[n]++
	}
	var missing []string
	for i := 0; i < typ.NumMethod(); i++ {
		name := typ.Method(i).Name
		switch seen[name] {
		case 0:
			missing = append(missing, name)
		case 2:
			t.Errorf("%s.%s is classified both as a mutator and as a non-mutator", typ, name)
		}
		delete(seen, name)
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("exported methods of %s not classified: %s — drive each content mutator in the wall with a real change, or list it with the reason it changes no contents",
			typ, strings.Join(missing, ", "))
	}
	for n := range seen {
		t.Errorf("the wall classifies %s.%s, which does not exist (stale entry)", typ, n)
	}
}

func awKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestAuthorityWall_EveryMutatorProvesPersistsAndPublishes(t *testing.T) {
	awClassify(t, reflect.TypeOf((*Store)(nil)), awKeys(awMutators), awKeys(awNonMutators))
	for name, mutate := range awMutators {
		t.Run(name, func(t *testing.T) {
			s, path := awSeeded(t)
			before := awContents(s)
			mutate(t, s)
			if before == awContents(s) {
				t.Fatalf("control: %s changed nothing — the driver is not a real change", name)
			}
			for _, e := range awProven(s, path) {
				t.Errorf("%s on the seeded profile set: %s", name, e)
			}
		})
	}
}

// awContents is the profile set without timestamps.
func awContents(s *Store) string {
	ps := s.List()
	for i := range ps {
		ps[i].CreatedAt, ps[i].UpdatedAt = "", ""
	}
	return fmt.Sprintf("%+v", ps)
}

func TestAuthorityWall_NoOpKeepsSeededStoreUnproven(t *testing.T) {
	for name, noop := range awNoOps {
		t.Run(name, func(t *testing.T) {
			s, path := awSeeded(t)
			noop(t, s)
			if s.EmptyAuthoritative() {
				t.Errorf("%s changed nothing but proved the seeded profile set", name)
			}
			if _, err := os.Stat(path); err == nil {
				t.Errorf("%s changed nothing but wrote the seed to disk", name)
			}
		})
	}
}

// awDeleteWithoutProof deletes a profile inside the commit lock the way a
// transaction step would, then saves — without the proof. The wall must
// reject it.
func awDeleteWithoutProof(s *Store, name string) {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	s.mu.Lock()
	key := strings.ToLower(name)
	delete(s.profiles, key)
	for i, k := range s.order {
		if k == key {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	s.reindexLocked()
	s.mu.Unlock()
	_ = s.saveErrLocked()
}

func TestAuthorityWall_DetectsAMutatorThatSkipsTheProof(t *testing.T) {
	s, path := awSeeded(t)
	awDeleteWithoutProof(s, "recommended-h2")
	if s.GetByName("recommended-h2") != nil {
		t.Fatal("control: the broken mutator changed nothing")
	}
	if len(awProven(s, path)) == 0 {
		t.Fatal("the wall accepts a mutator that changes the contents without proving them")
	}
}
