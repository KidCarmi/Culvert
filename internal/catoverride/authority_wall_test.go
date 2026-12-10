package catoverride

// authority_wall_test.go — CLU-010 authority wall (Codex P1 on #2216): every
// exported mutator, driven with a REAL change against an unproven store,
// must leave the store proven, persisted and published. This owner seeds
// nothing, so production reaches an unproven state only while it is empty;
// the wall forces an unproven set that HOLDS overrides (white-box) — the
// state a seed would create. Every exported method of *Store is enumerated
// by reflection and must be classified, so a new mutator cannot be added
// without being driven here.

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func awSeeded(t *testing.T) (store *Store, filePath string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "category_overrides.json")
	s := New()
	if err := s.Load(path); err != nil {
		t.Fatalf("load missing file: %v", err)
	}
	awMust(t, s.ReplaceAll(Overrides{Tombstones: []string{"aw-seed.example"}}))
	s.mu.Lock()
	s.emptyAuth = false // contents this process never proved
	s.mu.Unlock()
	return s, path
}

func awProven(s *Store, path string) []string {
	var errs []string
	if !s.EmptyAuthoritative() {
		errs = append(errs, "the store is still unproven")
	}
	if _, auth := s.GetForPublish(); !auth {
		errs = append(errs, "GetForPublish reports no authority: the change is published as absent")
	}
	if _, err := os.Stat(path); err != nil {
		errs = append(errs, fmt.Sprintf("nothing persisted (%v): a restart loses the change", err))
	}
	return errs
}

func awRev(o Overrides) string { return fmt.Sprintf("%+v", o) }

var awChanged = Overrides{Added: map[string]string{"aw.example": "AI"}}

var awMutators = map[string]func(t *testing.T, s *Store){
	"ReplaceAll": func(t *testing.T, s *Store) {
		awMust(t, s.ReplaceAll(awChanged))
		awMust(t, s.Save()) // bulk installs are memory-only; callers save
	},
	"ReplaceAllDurable": func(t *testing.T, s *Store) {
		_, err := s.ReplaceAllDurable(nil, awChanged, awRev)
		awMust(t, err)
	},
	"ReplaceAllFromPeer": func(t *testing.T, s *Store) {
		awMust(t, s.ReplaceAllFromPeer(awChanged))
		awMust(t, s.Save()) // bulk installs are memory-only; callers save
	},
}

var awNonMutators = map[string]string{
	"EmptyAuthoritative": "reader", "Get": "reader", "GetForPublish": "reader", "Path": "reader",
	"Load":           "restores a parsed file (proven) or nothing (unproven) — not a change",
	"Save":           "persists what is held; never changes contents",
	"SetPathForTest": "test seam: the persistence path",
	"SetGenerations": "wiring: injects the write-generation tracker (internal/storegen); changes no contents",
}

var awNoOps = map[string]func(t *testing.T, s *Store){
	"ReplaceAll identical": func(t *testing.T, s *Store) { awMust(t, s.ReplaceAll(s.Get())) },
	"ReplaceAllDurable identical": func(t *testing.T, s *Store) {
		_, err := s.ReplaceAllDurable(nil, s.Get(), awRev)
		awMust(t, err)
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
			before := awRev(s.Get())
			mutate(t, s)
			if before == awRev(s.Get()) {
				t.Fatalf("control: %s changed nothing — the driver is not a real change", name)
			}
			for _, e := range awProven(s, path) {
				t.Errorf("%s on an unproven override set: %s", name, e)
			}
		})
	}
}

func TestAuthorityWall_NoOpKeepsSeededStoreUnproven(t *testing.T) {
	for name, noop := range awNoOps {
		t.Run(name, func(t *testing.T) {
			s, _ := awSeeded(t)
			noop(t, s)
			if s.EmptyAuthoritative() {
				t.Errorf("%s changed nothing but proved the unproven override set", name)
			}
		})
	}
}

// awReplaceWithoutProof installs a new set inside the commit lock and saves,
// without the proof. The wall must reject it.
func awReplaceWithoutProof(s *Store, next Overrides) {
	norm, _ := Normalize(next)
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	s.mu.Lock()
	s.ov = norm
	s.mu.Unlock()
	_ = s.saveLocked()
}

func TestAuthorityWall_DetectsAMutatorThatSkipsTheProof(t *testing.T) {
	s, path := awSeeded(t)
	awReplaceWithoutProof(s, awChanged)
	if len(s.Get().Added) == 0 {
		t.Fatal("control: the broken mutator changed nothing")
	}
	if len(awProven(s, path)) == 0 {
		t.Fatal("the wall accepts a mutator that changes the contents without proving them")
	}
}
