package fileblock

import (
	"os"
	"path/filepath"
	"testing"
)

// LoadErr is set when the persistence file exists but cannot be read or
// parsed (memory keeps the seed), and cleared by a later successful SetPath.
func TestSetPath_LoadErr(t *testing.T) {
	dir := t.TempDir()
	fb := NewBlocker()
	fb.SetPath(filepath.Join(dir, "absent.json"))
	if err := fb.LoadErr(); err != nil {
		t.Errorf("missing file: LoadErr = %v, want nil", err)
	}
	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	fb.SetPath(corrupt)
	if fb.LoadErr() == nil {
		t.Error("corrupt file: LoadErr = nil")
	}
	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte(`[".exe"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	fb.SetPath(good)
	if err := fb.LoadErr(); err != nil {
		t.Errorf("valid file after a corrupt one: LoadErr = %v, want nil", err)
	}
	unreadable := filepath.Join(dir, "unreadable.json")
	if err := os.Mkdir(unreadable, 0o750); err != nil {
		t.Fatal(err)
	}
	fb2 := NewBlocker()
	fb2.SetPath(unreadable)
	if fb2.LoadErr() == nil {
		t.Error("unreadable file: LoadErr = nil")
	}
}
