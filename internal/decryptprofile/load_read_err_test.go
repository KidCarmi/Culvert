package decryptprofile

import (
	"os"
	"path/filepath"
	"testing"
)

// Load returns an error for an existing file it cannot read; a missing file
// is still a first run.
func TestLoad_UnreadableFileIsAnError(t *testing.T) {
	dir := t.TempDir()
	if err := New().Load(filepath.Join(dir, "absent.json")); err != nil {
		t.Errorf("missing file: Load = %v, want nil", err)
	}
	unreadable := filepath.Join(dir, "unreadable.json")
	if err := os.Mkdir(unreadable, 0o750); err != nil {
		t.Fatal(err)
	}
	if New().Load(unreadable) == nil {
		t.Error("unreadable file: Load = nil, want an error")
	}
}
