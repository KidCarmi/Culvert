package fileblock

// authority_wall_test.go — CLU-010 authority wall (Codex P1 on #2216): every
// exported mutator of both owners in this package (the blocked-extension set
// and the file profiles), driven with a REAL change against a seeded,
// unproven store, must leave the store proven, persisted and published. A
// mutator that forgets the proof keeps an operator's edit in memory only:
// not written (the unproven-save guard) and published as absent.
//
// Every exported method of *FileBlocker and *FileProfileStore is enumerated
// by reflection and must be classified, so a new mutator cannot be added
// without being driven here.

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

func awFileErr(path string) []string {
	if _, err := os.Stat(path); err != nil {
		return []string{fmt.Sprintf("nothing persisted (%v): a restart loses the change", err)}
	}
	return nil
}

// ── blocked extensions ──

// awSeededBlocker is start-up with no configured extensions and no file:
// the built-in defaults are seeded (not authority), nothing is on disk.
func awSeededBlocker(t *testing.T) (store *FileBlocker, filePath string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fileblock.json")
	fb := NewBlocker()
	fb.SeedDefaults(DefaultBlockedExts)
	fb.SetPath(path)
	if fb.EmptyAuthoritative() || fb.Count() == 0 {
		t.Fatal("precondition: the seeded extension set is empty or reports authority")
	}
	return fb, path
}

func awBlockerProven(fb *FileBlocker, path string) []string {
	var errs []string
	if !fb.EmptyAuthoritative() {
		errs = append(errs, "the set is still unproven")
	}
	if _, auth := fb.ListForPublish(); !auth {
		errs = append(errs, "ListForPublish reports no authority: the change is published as absent")
	}
	return append(errs, awFileErr(path)...)
}

var awBlockerMutators = map[string]func(t *testing.T, fb *FileBlocker){
	"Add":                func(t *testing.T, fb *FileBlocker) { fb.Add(".aw") },
	"Remove":             func(t *testing.T, fb *FileBlocker) { fb.Remove(".exe") },
	"AddErr":             func(t *testing.T, fb *FileBlocker) { awMust(t, fb.AddErr(".aw")) },
	"RemoveErr":          func(t *testing.T, fb *FileBlocker) { awMust(t, fb.RemoveErr(".exe")) },
	"ReplaceAll":         func(t *testing.T, fb *FileBlocker) { fb.ReplaceAll([]string{".aw"}) },
	"ReplaceAllFromPeer": func(t *testing.T, fb *FileBlocker) { fb.ReplaceAllFromPeer([]string{".aw"}) },
	"ClearAll":           func(t *testing.T, fb *FileBlocker) { fb.ClearAll() },
}

var awBlockerNonMutators = map[string]string{
	"CheckContentDisposition": "reader", "CheckContentType": "reader", "CheckExt": "reader",
	"CheckPath": "reader", "Count": "reader", "EmptyAuthoritative": "reader", "List": "reader",
	"ListForPublish": "reader", "LoadErr": "reader", "Path": "reader",
	"SeedDefaults": "start-up seed (built-in defaults): deliberately not a proof",
	"AdoptSeed":    "explicit seeded-list adoption (CLU-010): proves the seed as it stands, changes no contents (adopt_seed_test.go)",
	"SetPath":      "restores a parsed file (proven) or keeps the seed (unproven) — not a change",
}

var awBlockerNoOps = map[string]func(t *testing.T, fb *FileBlocker){
	"Add existing":         func(t *testing.T, fb *FileBlocker) { fb.Add(".exe") },
	"Remove absent":        func(t *testing.T, fb *FileBlocker) { fb.Remove(".aw-absent") },
	"AddErr existing":      func(t *testing.T, fb *FileBlocker) { awMust(t, fb.AddErr(".exe")) },
	"RemoveErr absent":     func(t *testing.T, fb *FileBlocker) { awMust(t, fb.RemoveErr(".aw-absent")) },
	"ReplaceAll identical": func(t *testing.T, fb *FileBlocker) { fb.ReplaceAll(fb.List()) },
}

func TestAuthorityWall_BlockerEveryMutatorProvesPersistsAndPublishes(t *testing.T) {
	awClassify(t, reflect.TypeOf((*FileBlocker)(nil)), awKeys(awBlockerMutators), awKeys(awBlockerNonMutators))
	for name, mutate := range awBlockerMutators {
		t.Run(name, func(t *testing.T) {
			fb, path := awSeededBlocker(t)
			before := fb.List()
			mutate(t, fb)
			if slices.Equal(before, fb.List()) {
				t.Fatalf("control: %s changed nothing — the driver is not a real change", name)
			}
			for _, e := range awBlockerProven(fb, path) {
				t.Errorf("%s on the seeded extension set: %s", name, e)
			}
		})
	}
}

func TestAuthorityWall_BlockerNoOpKeepsSeededSetUnproven(t *testing.T) {
	for name, noop := range awBlockerNoOps {
		t.Run(name, func(t *testing.T) {
			fb, path := awSeededBlocker(t)
			noop(t, fb)
			if fb.EmptyAuthoritative() {
				t.Errorf("%s changed nothing but proved the seeded set", name)
			}
			if _, err := os.Stat(path); err == nil {
				t.Errorf("%s changed nothing but wrote the seed to disk", name)
			}
		})
	}
}

// awBlockerAddWithoutProof adds an extension and saves without the proof.
func awBlockerAddWithoutProof(fb *FileBlocker, ext string) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	next := make(map[string]bool, len(fb.extensions)+1)
	for e := range fb.extensions {
		next[e] = true
	}
	next[fb.norm(ext)] = true
	fb.extensions = next
	fb.publishLocked()
	fb.save()
}

func TestAuthorityWall_BlockerDetectsAMutatorThatSkipsTheProof(t *testing.T) {
	fb, path := awSeededBlocker(t)
	awBlockerAddWithoutProof(fb, ".aw")
	if !slices.Contains(fb.List(), ".aw") {
		t.Fatal("control: the broken mutator changed nothing")
	}
	if len(awBlockerProven(fb, path)) == 0 {
		t.Fatal("the wall accepts a mutator that changes the contents without proving them")
	}
}

// ── file profiles ──

// awSeededProfiles is a store whose file is missing: Load seeded the
// built-in profiles (not authority), nothing is on disk.
func awSeededProfiles(t *testing.T) (store *FileProfileStore, filePath string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file_profiles.json")
	s := &FileProfileStore{}
	awMust(t, s.Load(path))
	if s.EmptyAuthoritative() || s.GetByID("builtin-executables") == nil {
		t.Fatal("precondition: the seeded profiles are missing or report authority")
	}
	return s, path
}

func awProfilesProven(s *FileProfileStore, path string) []string {
	var errs []string
	if !s.EmptyAuthoritative() {
		errs = append(errs, "the store is still unproven")
	}
	if _, auth := s.ListForPublish(); !auth {
		errs = append(errs, "ListForPublish reports no authority: the change is published as absent")
	}
	return append(errs, awFileErr(path)...)
}

func awProfilesContents(s *FileProfileStore) string {
	ps, _ := s.ListForPublish()
	return fmt.Sprintf("%+v", ps)
}

var awProfileMutators = map[string]func(t *testing.T, s *FileProfileStore){
	"Create": func(t *testing.T, s *FileProfileStore) { _, err := s.Create("aw", []string{".aw"}); awMust(t, err) },
	"CreateFenced": func(t *testing.T, s *FileProfileStore) {
		_, err := s.CreateFenced(s.Revision(), "aw", []string{".aw"})
		awMust(t, err)
	},
	"Update": func(t *testing.T, s *FileProfileStore) {
		awMust(t, s.Update("builtin-executables", "Executables", []string{".aw"}))
	},
	"UpdateFenced": func(t *testing.T, s *FileProfileStore) {
		awMust(t, s.UpdateFenced(s.Revision(), "builtin-executables", "Executables", []string{".aw"}))
	},
	"Delete": func(t *testing.T, s *FileProfileStore) { awMust(t, s.Delete("builtin-executables")) },
	"DeleteFenced": func(t *testing.T, s *FileProfileStore) {
		awMust(t, s.DeleteFenced(s.Revision(), "builtin-executables"))
	},
	"ReplaceAll": func(t *testing.T, s *FileProfileStore) {
		awMust(t, s.ReplaceAll([]FileExtProfile{{ID: "aw-id", Name: "aw", Extensions: []string{".aw"}}}))
	},
	"ReplaceAllFromPeer": func(t *testing.T, s *FileProfileStore) {
		awMust(t, s.ReplaceAllFromPeer([]FileExtProfile{{ID: "aw-id", Name: "aw", Extensions: []string{".aw"}}}))
	},
}

var awProfileNonMutators = map[string]string{
	"EmptyAuthoritative": "reader", "GetByID": "reader", "GetByName": "reader", "List": "reader",
	"ListForPublish": "reader", "NameByID": "reader", "Path": "reader", "Revision": "reader", "SnapshotWithRevision": "reader",
	"Load":      "restores a parsed file (proven) or seeds the built-ins (unproven) — not a change",
	"AdoptSeed": "explicit seeded-list adoption (CLU-010): proves the seed as it stands, changes no contents (adopt_seed_test.go)",
	"SetPath":   "test and wiring seam: the persistence path",
	"Save":      "persists what is held; never changes contents",
}

var awProfileNoOps = map[string]func(t *testing.T, s *FileProfileStore){
	"Update identical": func(t *testing.T, s *FileProfileStore) {
		p := s.GetByID("builtin-executables")
		awMust(t, s.Update(p.ID, p.Name, slices.Clone(p.Extensions)))
	},
	"ReplaceAll identical": func(t *testing.T, s *FileProfileStore) {
		ps, _ := s.ListForPublish()
		awMust(t, s.ReplaceAll(ps))
	},
	"failed Delete": func(t *testing.T, s *FileProfileStore) { _ = s.Delete("no-such-id") },
}

func TestAuthorityWall_ProfilesEveryMutatorProvesPersistsAndPublishes(t *testing.T) {
	awClassify(t, reflect.TypeOf((*FileProfileStore)(nil)), awKeys(awProfileMutators), awKeys(awProfileNonMutators))
	for name, mutate := range awProfileMutators {
		t.Run(name, func(t *testing.T) {
			s, path := awSeededProfiles(t)
			before := awProfilesContents(s)
			mutate(t, s)
			if before == awProfilesContents(s) {
				t.Fatalf("control: %s changed nothing — the driver is not a real change", name)
			}
			for _, e := range awProfilesProven(s, path) {
				t.Errorf("%s on the seeded file profiles: %s", name, e)
			}
		})
	}
}

func TestAuthorityWall_ProfilesNoOpKeepsSeededStoreUnproven(t *testing.T) {
	for name, noop := range awProfileNoOps {
		t.Run(name, func(t *testing.T) {
			s, path := awSeededProfiles(t)
			noop(t, s)
			if s.EmptyAuthoritative() {
				t.Errorf("%s changed nothing but proved the seeded profiles", name)
			}
			if _, err := os.Stat(path); err == nil {
				t.Errorf("%s changed nothing but wrote the seed to disk", name)
			}
		})
	}
}

// awProfilesDeleteWithoutProof drops a profile from memory without the
// proof (and without a write, which an unproven store would skip anyway).
func awProfilesDeleteWithoutProof(s *FileProfileStore, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles = slices.DeleteFunc(slices.Clone(s.profiles), func(p *FileExtProfile) bool { return p.ID == id })
}

func TestAuthorityWall_ProfilesDetectsAMutatorThatSkipsTheProof(t *testing.T) {
	s, path := awSeededProfiles(t)
	awProfilesDeleteWithoutProof(s, "builtin-executables")
	if s.GetByID("builtin-executables") != nil {
		t.Fatal("control: the broken mutator changed nothing")
	}
	if len(awProfilesProven(s, path)) == 0 {
		t.Fatal("the wall accepts a mutator that changes the contents without proving them")
	}
}
