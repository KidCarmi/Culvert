package fileblock

import (
	"path/filepath"
	"slices"
	"testing"
)

// AddErr and RemoveErr report a failed write while the change is applied in
// memory (the 2E-A contract the operator door builds on); healthy writes and a
// blocker with no path report nil.
func TestErrMutators_ReportFailedWriteKeepApplied(t *testing.T) {
	broken := NewBlocker()
	broken.SetPath(filepath.Join(t.TempDir(), "missing-subdir", "fileblock.json"))
	if err := broken.AddErr(".xyz"); err == nil {
		t.Fatal("AddErr = nil over a write that cannot land")
	}
	if broken.CheckExt(".xyz") == "" {
		t.Error("the extension is not blocked after the failed save")
	}
	if err := broken.RemoveErr(".xyz"); err == nil {
		t.Fatal("RemoveErr = nil over a write that cannot land")
	}
	if broken.CheckExt(".xyz") != "" {
		t.Error("the extension is still blocked after the failed removal")
	}

	path := filepath.Join(t.TempDir(), "fileblock.json")
	healthy := NewBlocker()
	healthy.SetPath(path)
	if err := healthy.AddErr(".xyz"); err != nil {
		t.Fatalf("healthy AddErr = %v", err)
	}
	fresh := NewBlocker()
	fresh.SetPath(path)
	if !slices.Contains(fresh.List(), ".xyz") {
		t.Fatalf("reload = %v, want .xyz on disk", fresh.List())
	}
	if err := healthy.RemoveErr(".xyz"); err != nil {
		t.Fatalf("healthy RemoveErr = %v", err)
	}

	if err := NewBlocker().AddErr(".xyz"); err != nil {
		t.Errorf("no-path AddErr = %v, want nil", err)
	}
}
