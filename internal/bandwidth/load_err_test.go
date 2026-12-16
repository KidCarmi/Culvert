package bandwidth

import (
	"os"
	"path/filepath"
	"testing"
)

// LoadErr distinguishes a file that exists but cannot be used from one that
// does not exist: only the first leaves memory behind the file.
func TestNewManager_LoadErr(t *testing.T) {
	dir := t.TempDir()
	if err := NewManager(filepath.Join(dir, "absent.json")).LoadErr(); err != nil {
		t.Errorf("missing file: LoadErr = %v, want nil", err)
	}
	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewManager(good).LoadErr(); err != nil {
		t.Errorf("valid file: LoadErr = %v, want nil", err)
	}
	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if NewManager(corrupt).LoadErr() == nil {
		t.Error("corrupt file: LoadErr = nil")
	}
	unreadable := filepath.Join(dir, "unreadable.json")
	if err := os.Mkdir(unreadable, 0o750); err != nil { // a directory: ReadFile fails, not NotExist
		t.Fatal(err)
	}
	if NewManager(unreadable).LoadErr() == nil {
		t.Error("unreadable file: LoadErr = nil")
	}
}
