package nodegroup

import (
	"path/filepath"
	"testing"
)

// A directory that does not exist makes every AtomicWrite fail for every uid.
func brokenStore(t *testing.T) *Store {
	t.Helper()
	return NewStore(filepath.Join(t.TempDir(), "missing-subdir", "node_groups.json"))
}

func has(m *Store, name string) bool {
	_, ok := m.Get(name)
	return ok
}

func TestAddErrDeleteErr_ReportFailedWriteButApplyInMemory(t *testing.T) {
	m := brokenStore(t)
	_, perr, err := m.AddErr(Group{Name: "p", LabelSelector: map[string]string{"a": "b"}})
	if err != nil || perr == nil {
		t.Fatalf("AddErr: err=%v persistErr=%v, want nil and a persist failure", err, perr)
	}
	if !has(m, "p") {
		t.Fatal("added group not live in memory")
	}
	found, perr := m.DeleteErr("p")
	if !found || perr == nil {
		t.Fatalf("DeleteErr: found=%v persistErr=%v, want true and a persist failure", found, perr)
	}
	if has(m, "p") {
		t.Error("deleted group still live in memory")
	}
}

func TestAddErrDeleteErr_HealthyReportsNilAndLands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node_groups.json")
	m := NewStore(path)
	if _, perr, err := m.AddErr(Group{Name: "p", LabelSelector: map[string]string{"a": "b"}}); err != nil || perr != nil {
		t.Fatalf("AddErr: err=%v persistErr=%v", err, perr)
	}
	if !has(NewStore(path), "p") {
		t.Fatal("add did not land on disk")
	}
	if found, perr := m.DeleteErr("p"); !found || perr != nil {
		t.Fatalf("DeleteErr: found=%v persistErr=%v", found, perr)
	}
	if has(NewStore(path), "p") {
		t.Error("delete did not land on disk")
	}
}

// A validation refusal changes nothing and is not a persist failure.
func TestAddErr_ValidationRefusalIsNotAPersistFailure(t *testing.T) {
	m := brokenStore(t)
	_, perr, err := m.AddErr(Group{Name: "no-selector"})
	if err == nil || perr != nil {
		t.Fatalf("err=%v persistErr=%v, want a refusal and no persist failure", err, perr)
	}
	if len(m.List()) != 0 {
		t.Error("a refused add changed memory")
	}
}

// An in-memory manager has nothing to persist.
func TestNoPathIsNotAFailure(t *testing.T) {
	m := NewStore("")
	if _, perr, err := m.AddErr(Group{Name: "p", LabelSelector: map[string]string{"a": "b"}}); err != nil || perr != nil {
		t.Fatalf("AddErr: err=%v persistErr=%v", err, perr)
	}
	if _, perr := m.DeleteErr("p"); perr != nil {
		t.Fatalf("DeleteErr persistErr=%v", perr)
	}
}
