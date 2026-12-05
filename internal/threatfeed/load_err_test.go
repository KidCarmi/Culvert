package threatfeed

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// LoadErr reports a persisted DB that exists but cannot be loaded.
func TestInit_LoadErr(t *testing.T) {
	dir := t.TempDir()
	tf := New()
	tf.Init(filepath.Join(dir, "absent.json"), time.Hour)
	if err := tf.LoadErr(); err != nil {
		t.Errorf("missing DB: LoadErr = %v, want nil", err)
	}
	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	tf2 := New()
	tf2.Init(corrupt, time.Hour)
	if tf2.LoadErr() == nil {
		t.Error("corrupt DB: LoadErr = nil")
	}
}
