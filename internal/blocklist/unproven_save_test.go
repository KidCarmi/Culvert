package blocklist

import (
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/storegen"
)

// A save withheld because the list is empty and unproven leaves nothing
// unsaved, so it must not leave the store reported as ahead of its disk.
func TestUnprovenEmptySave_IsNotReportedAhead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	b := New()
	g := storegen.New()
	b.SetGenerations(g)
	_ = b.Load(path)
	_ = b.RemoveErr("absent.example") // a no-op write still marks the file
	if err := b.SaveErr(); err != nil {
		t.Fatal(err)
	}
	if a := g.Ahead(); len(a) != 0 {
		t.Errorf("stores ahead of disk: %v", a)
	}
}
