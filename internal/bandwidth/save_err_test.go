package bandwidth

import (
	"path/filepath"
	"testing"
)

// A directory that does not exist makes every AtomicWrite fail for every uid.
func brokenManager(t *testing.T) *Manager {
	t.Helper()
	return NewManager(filepath.Join(t.TempDir(), "missing-subdir", "bandwidth.json"))
}

func has(m *Manager, name string) bool {
	for _, p := range m.List() {
		if p.Name == name {
			return true
		}
	}
	return false
}

func TestAddErrDeleteErr_ReportFailedWriteButApplyInMemory(t *testing.T) {
	m := brokenManager(t)
	_, perr, err := m.AddErr(Policy{Name: "p", LabelSelector: map[string]string{"a": "b"}, MaxBytesPerSec: 10})
	if err != nil || perr == nil {
		t.Fatalf("AddErr: err=%v persistErr=%v, want nil and a persist failure", err, perr)
	}
	if !has(m, "p") {
		t.Fatal("added policy not live in memory")
	}
	found, perr := m.DeleteErr("p")
	if !found || perr == nil {
		t.Fatalf("DeleteErr: found=%v persistErr=%v, want true and a persist failure", found, perr)
	}
	if has(m, "p") {
		t.Error("deleted policy still live in memory")
	}
}

func TestAddErrDeleteErr_HealthyReportsNilAndLands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bandwidth.json")
	m := NewManager(path)
	if _, perr, err := m.AddErr(Policy{Name: "p", LabelSelector: map[string]string{"a": "b"}}); err != nil || perr != nil {
		t.Fatalf("AddErr: err=%v persistErr=%v", err, perr)
	}
	if !has(NewManager(path), "p") {
		t.Fatal("add did not land on disk")
	}
	if found, perr := m.DeleteErr("p"); !found || perr != nil {
		t.Fatalf("DeleteErr: found=%v persistErr=%v", found, perr)
	}
	if has(NewManager(path), "p") {
		t.Error("delete did not land on disk")
	}
}

// A validation refusal changes nothing and is not a persist failure.
func TestAddErr_ValidationRefusalIsNotAPersistFailure(t *testing.T) {
	m := brokenManager(t)
	_, perr, err := m.AddErr(Policy{MaxBytesPerSec: 1})
	if err == nil || perr != nil {
		t.Fatalf("err=%v persistErr=%v, want a refusal and no persist failure", err, perr)
	}
	if len(m.List()) != 0 {
		t.Error("a refused add changed memory")
	}
}

// An in-memory manager has nothing to persist.
func TestNoPathIsNotAFailure(t *testing.T) {
	m := NewManager("")
	if _, perr, err := m.AddErr(Policy{Name: "p", LabelSelector: map[string]string{"a": "b"}}); err != nil || perr != nil {
		t.Fatalf("AddErr: err=%v persistErr=%v", err, perr)
	}
	if _, perr := m.DeleteErr("p"); perr != nil {
		t.Fatalf("DeleteErr persistErr=%v", perr)
	}
}
