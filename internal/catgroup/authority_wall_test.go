package catgroup

// authority_wall_test.go — CLU-010 authority wall (Codex P1 on #2216): every
// exported mutator, driven the way production drives it with a REAL change
// against an unproven store, must leave the store proven, persisted and
// published. The memory mutators are steps of a MutateDurable transaction
// (that is how every admin handler calls them); the bulk installer is
// followed by the Save its callers make.
//
// This owner seeds nothing, so production reaches an unproven state only
// while it is empty. The wall forces an unproven set that HOLDS groups
// (white-box) — the state a seed would create — so every mutator, including
// the ones that need an existing group, is driven against unproven contents.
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

const awGroupID = "aw-group-id"

func awSeeded(t *testing.T) (store *Store, filePath string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "category_groups.json")
	s := New()
	if err := s.Load(path); err != nil {
		t.Fatalf("load missing file: %v", err)
	}
	s.ReplaceAll([]Group{
		{ID: awGroupID, Name: "aw-group", Categories: []string{"Social Media"}},
		{ID: "aw-other-id", Name: "aw-other", Categories: []string{"Malicious"}},
	})
	s.emptyAuth.Store(false) // contents this process never proved
	if _, err := os.Stat(path); err == nil {
		t.Fatal("precondition: the unproven set is on disk")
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

func awTx(t *testing.T, s *Store, fn func() error) {
	t.Helper()
	awMust(t, s.MutateDurable(nil, fn))
}

var awMutators = map[string]func(t *testing.T, s *Store){
	"Add": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { _, err := s.Add("aw-new", []string{"Gambling"}); return err })
	},
	"Update": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { return s.Update("aw-group", []string{"Gambling"}) })
	},
	"Delete": func(t *testing.T, s *Store) { awTx(t, s, func() error { return s.Delete("aw-group") }) },
	"UpdateByID": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { return s.UpdateByID(awGroupID, []string{"Gambling"}) })
	},
	"Rename": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { _, err := s.Rename(awGroupID, "aw-renamed"); return err })
	},
	"DeleteByID": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { _, err := s.DeleteByID(awGroupID); return err })
	},
	"ReplaceAll": func(t *testing.T, s *Store) {
		s.ReplaceAll([]Group{{Name: "aw", Categories: []string{"Gambling"}}})
		awMust(t, s.SaveErr())
	},
	"ReplaceAllFromPeer": func(t *testing.T, s *Store) {
		s.ReplaceAllFromPeer([]Group{{Name: "aw", Categories: []string{"Gambling"}}})
		awMust(t, s.SaveErr())
	},
}

var awNonMutators = map[string]string{
	"ContainsCategory": "reader", "EmptyAuthoritative": "reader", "GetByID": "reader",
	"GetByName": "reader", "List": "reader", "ListForPublish": "reader",
	"MatchesCategory": "reader", "MatchesCategoryByID": "reader", "MatchesCategoryKey": "reader",
	"MatchesCategoryKeyByID": "reader", "MatchesMemberKey": "reader", "MatchesMemberKeyByID": "reader",
	"Names": "reader", "Path": "reader", "Revision": "reader", "SnapshotView": "reader", "Version": "reader",
	"Load":           "restores a parsed file (proven) or nothing (unproven) — not a change",
	"MutateDurable":  "the transaction wrapper every memory mutator above is driven inside",
	"Save":           "persists what is held; never changes contents",
	"SaveErr":        "persists what is held; never changes contents",
	"SetPathForTest": "test seam: the persistence path",
	"SetGenerations": "wiring: injects the write-generation tracker (internal/storegen); changes no contents",
}

var awNoOps = map[string]func(t *testing.T, s *Store){
	"Update identical": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { return s.Update("aw-group", []string{"Social Media"}) })
	},
	"UpdateByID identical": func(t *testing.T, s *Store) {
		awTx(t, s, func() error { return s.UpdateByID(awGroupID, []string{"Social Media"}) })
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

// awContents is the group set without timestamps.
func awContents(s *Store) string {
	gs := s.List()
	for i := range gs {
		gs[i].CreatedAt, gs[i].UpdatedAt = "", ""
	}
	return fmt.Sprintf("%+v", gs)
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
				t.Errorf("%s on an unproven group set: %s", name, e)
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
				t.Errorf("%s changed nothing but proved the unproven group set", name)
			}
		})
	}
}

// awDeleteWithoutProof removes a group inside the commit lock and saves,
// without the proof. The wall must reject it.
func awDeleteWithoutProof(s *Store, name string) {
	s.mutMu.Lock()
	defer s.mutMu.Unlock()
	s.mu.Lock()
	key := strings.ToLower(name)
	delete(s.groups, key)
	for i, k := range s.order {
		if k == key {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	s.rev.Add(1)
	s.reindexByIDLocked()
	s.publishLocked()
	s.mu.Unlock()
	_ = s.saveErrLocked()
}

func TestAuthorityWall_DetectsAMutatorThatSkipsTheProof(t *testing.T) {
	s, path := awSeeded(t)
	awDeleteWithoutProof(s, "aw-group")
	if s.GetByName("aw-group") != nil {
		t.Fatal("control: the broken mutator changed nothing")
	}
	if len(awProven(s, path)) == 0 {
		t.Fatal("the wall accepts a mutator that changes the contents without proving them")
	}
}
