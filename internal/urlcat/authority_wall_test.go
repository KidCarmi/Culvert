package urlcat

// authority_wall_test.go — CLU-010 authority wall (Codex P1 on #2216): every
// exported mutator, driven with a REAL change against a seeded, unproven
// store (the built-in taxonomy Load seeds for a missing file), must leave the
// store proven, persisted and published. A mutator that forgets the proof
// keeps an operator's edit in memory only: not written (the unproven-save
// guard) and published as absent, so a restart loses it.
//
// Every exported method of *Store is enumerated by reflection and must be
// classified, so a new mutator cannot be added without being driven here.

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// awSeeded is a store whose file is missing: Load seeded the built-in
// taxonomy, which is not authority, and nothing is on disk.
func awSeeded(t *testing.T) (store *Store, filePath string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "url_categories.json")
	s := New(nil)
	if err := s.Load(path); err != nil {
		t.Fatalf("load missing file: %v", err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("precondition: the seeded taxonomy reports authority")
	}
	if s.GetByName("Social Media") == nil || s.GetByName("Malicious") == nil {
		t.Fatal("precondition: the seed lacks the categories the drivers edit")
	}
	return s, path
}

// awProven lists what is wrong with a store that a real change should have
// proven: authority, publication and persistence.
func awProven(s *Store, path string) []string {
	var errs []string
	if !s.EmptyAuthoritative() {
		errs = append(errs, "the store is still unproven")
	}
	if _, auth := s.AllForPublish(); !auth {
		errs = append(errs, "AllForPublish reports no authority: the change is published as absent")
	}
	if _, err := os.Stat(path); err != nil {
		errs = append(errs, fmt.Sprintf("nothing persisted (%v): a restart loses the change", err))
	}
	return errs
}

func awMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// awMutators drives every exported content mutator with a real change, the
// way production calls it.
var awMutators = map[string]func(t *testing.T, s *Store){
	"AddHost":        func(t *testing.T, s *Store) { awMust(t, s.AddHost("Social Media", "aw.example")) },
	"AddHostDurable": func(t *testing.T, s *Store) { awMust(t, s.AddHostDurable(nil, "Social Media", "aw.example")) },
	"CreateDurable":  func(t *testing.T, s *Store) { awMust(t, s.CreateDurable(nil, "aw-new", []string{"aw.example"})) },
	"Delete":         func(t *testing.T, s *Store) { awMust(t, s.Delete("Malicious")) },
	"DeleteDurable":  func(t *testing.T, s *Store) { awMust(t, s.DeleteDurable(nil, "Malicious")) },
	"RemoveHost":     func(t *testing.T, s *Store) { awMust(t, s.RemoveHost("Social Media", "facebook.com")) },
	"RemoveHostDurable": func(t *testing.T, s *Store) {
		awMust(t, s.RemoveHostDurable(nil, "Social Media", "facebook.com"))
	},
	"ReplaceAll": func(t *testing.T, s *Store) {
		s.ReplaceAll([]Entry{{Name: "aw", Hosts: []string{"aw.example"}}})
		awMust(t, s.SaveErr()) // bulk installs are memory-only; callers save
	},
	"ReplaceAllChecked": func(t *testing.T, s *Store) {
		awMust(t, s.ReplaceAllChecked([]Entry{{Name: "aw", Hosts: []string{"aw.example"}}}))
		awMust(t, s.SaveErr())
	},
	"ReplaceAllCheckedFromPeer": func(t *testing.T, s *Store) {
		awMust(t, s.ReplaceAllCheckedFromPeer([]Entry{{Name: "aw", Hosts: []string{"aw.example"}}}))
		awMust(t, s.SaveErr())
	},
	"ReplaceHostsDurable": func(t *testing.T, s *Store) {
		awMust(t, s.ReplaceHostsDurable(nil, "Social Media", []string{"aw.example"}))
	},
	"Set": func(t *testing.T, s *Store) { awMust(t, s.Set("Social Media", []string{"aw.example"}, true)) },
}

// awNonMutators are the exported methods that change no contents an operator
// owns, with the reason.
var awNonMutators = map[string]string{
	"All": "reader", "AllForPublish": "reader", "BuiltInFlag": "reader",
	"BuiltInHostCategories": "reader", "BuiltInHostMemberships": "reader",
	"ContentFingerprint": "reader", "EmptyAuthoritative": "reader", "GetByName": "reader",
	"LookupHost": "reader", "LookupHostAdmin": "reader", "MatchesHost": "reader",
	"MatchesHostAdmin": "reader", "MatchesHostAdminNorm": "reader", "MatchesHostNorm": "reader",
	"Path": "reader", "Revision": "reader", "SnapshotWithRevision": "reader",
	"Load":             "restores a parsed file (proven) or seeds the built-ins (unproven) — not a change",
	"SeedBuiltInNames": "start-up seed (UT1 names): deliberately not a proof",
	"AdoptSeed":        "explicit seeded-list adoption (CLU-010): proves the seed as it stands, changes no contents (adopt_seed_test.go)",
	"Save":             "persists what is held; never changes contents",
	"SaveErr":          "persists what is held; never changes contents",
	"SetPathForTest":   "test seam: the persistence path",
	"SetGenerations":   "wiring: injects the write-generation tracker (internal/storegen); changes no contents",
}

// awNoOps change nothing on a seeded store; it must stay unproven and
// unwritten (CLU-010 R1/R2).
var awNoOps = map[string]func(t *testing.T, s *Store){
	"AddHost existing":        func(t *testing.T, s *Store) { awMust(t, s.AddHost("Social Media", "facebook.com")) },
	"AddHostDurable existing": func(t *testing.T, s *Store) { awMust(t, s.AddHostDurable(nil, "Social Media", "facebook.com")) },
	"Set identical": func(t *testing.T, s *Store) {
		awMust(t, s.Set("Social Media", s.GetByName("Social Media").Hosts, true))
	},
	"ReplaceHostsDurable identical": func(t *testing.T, s *Store) {
		awMust(t, s.ReplaceHostsDurable(nil, "Social Media", slices.Clone(s.GetByName("Social Media").Hosts)))
	},
	"ReplaceAll identical": func(t *testing.T, s *Store) { s.ReplaceAll(s.All()); awMust(t, s.SaveErr()) },
	"failed Delete":        func(t *testing.T, s *Store) { _ = s.Delete("no-such-category") },
	"failed DeleteDurable": func(t *testing.T, s *Store) { _ = s.DeleteDurable(nil, "no-such-category") },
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
			before := s.All()
			mutate(t, s)
			if reflect.DeepEqual(before, s.All()) {
				t.Fatalf("control: %s changed nothing — the driver is not a real change", name)
			}
			for _, e := range awProven(s, path) {
				t.Errorf("%s on a seeded taxonomy: %s", name, e)
			}
		})
	}
}

func TestAuthorityWall_NoOpKeepsSeededStoreUnproven(t *testing.T) {
	for name, noop := range awNoOps {
		t.Run(name, func(t *testing.T) {
			s, path := awSeeded(t)
			noop(t, s)
			if s.EmptyAuthoritative() {
				t.Errorf("%s changed nothing but proved the seeded taxonomy", name)
			}
			if _, err := os.Stat(path); err == nil {
				t.Errorf("%s changed nothing but wrote the seed to disk", name)
			}
		})
	}
}

// awReplaceHostsWithoutProof is ReplaceHostsDurable as it shipped at c5a6bec:
// the hosts change, the proof does not happen. The wall must reject it.
func awReplaceHostsWithoutProof(s *Store, name string, hosts []string) {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	s.mu.Lock()
	for _, e := range s.entries {
		if strings.EqualFold(e.Name, name) {
			e.Hosts = hosts
		}
	}
	s.rebuildIndex()
	s.mu.Unlock()
	_ = s.saveErrLocked()
}

func TestAuthorityWall_DetectsAMutatorThatSkipsTheProof(t *testing.T) {
	s, path := awSeeded(t)
	awReplaceHostsWithoutProof(s, "Social Media", []string{"aw.example"})
	if !slices.Contains(s.GetByName("Social Media").Hosts, "aw.example") {
		t.Fatal("control: the broken mutator changed nothing")
	}
	if len(awProven(s, path)) == 0 {
		t.Fatal("the wall accepts a mutator that changes the contents without proving them")
	}
}
