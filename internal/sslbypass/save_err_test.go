package sslbypass

import (
	"path/filepath"
	"slices"
	"testing"
)

// SaveErr reports a failed write while the patterns stay live (the 2E-A
// contract the operator door builds on); a healthy write and a matcher with no
// path report nil.
func TestSaveErr_ReportsFailedWriteKeepsMemory(t *testing.T) {
	m := &Matcher{}
	m.SetPathForTest(filepath.Join(t.TempDir(), "missing-subdir", "ssl_bypass.json"))
	if err := m.Add("*.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := m.SaveErr(); err == nil {
		t.Fatal("SaveErr = nil over a write that cannot land")
	}
	if !slices.Contains(m.List(), "*.example.com") {
		t.Error("the pattern is not live after the failed save")
	}

	healthy := &Matcher{}
	path := filepath.Join(t.TempDir(), "ssl_bypass.json")
	healthy.SetPathForTest(path)
	_ = healthy.Add("*.example.com")
	if err := healthy.SaveErr(); err != nil {
		t.Fatalf("healthy SaveErr = %v", err)
	}
	fresh := &Matcher{}
	if err := fresh.Load(path); err != nil || !slices.Contains(fresh.List(), "*.example.com") {
		t.Fatalf("reload = %v %v, want the pattern on disk", fresh.List(), err)
	}

	if err := (&Matcher{}).SaveErr(); err != nil {
		t.Errorf("no-path SaveErr = %v, want nil", err)
	}
}
