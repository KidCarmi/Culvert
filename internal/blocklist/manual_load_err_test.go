package blocklist

import (
	"os"
	"path/filepath"
	"testing"
)

// ManualLoadErr reports an unreadable .manual sidecar; a missing one is fine.
func TestLoad_ManualLoadErr(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")
	b := New()
	_ = b.Load(path)
	if err := b.ManualLoadErr(); err != nil {
		t.Errorf("missing sidecar: ManualLoadErr = %v, want nil", err)
	}
	if err := os.Mkdir(path+".manual", 0o750); err != nil { // unreadable as a file
		t.Fatal(err)
	}
	b2 := New()
	_ = b2.Load(path) // main file absent
	if b2.ManualLoadErr() == nil {
		t.Error("unreadable sidecar, main file absent: ManualLoadErr = nil")
	}
	if err := os.WriteFile(path, []byte("example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b3 := New()
	if err := b3.Load(path); err != nil {
		t.Fatal(err)
	}
	if b3.ManualLoadErr() == nil {
		t.Error("unreadable sidecar, main file present: ManualLoadErr = nil")
	}
}
