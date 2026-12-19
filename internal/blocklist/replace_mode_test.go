package blocklist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ReplaceFeedEntriesAndMode installs the list and the mode together, keeps
// DP-local manual attribution without enforcing it under allow mode (where a
// listed host is an allowed host, so enforcing it would grant access the CP
// never granted; CFG-001 owner decision), persists the mode to the .mode sidecar Load reads,
// and refuses an unknown mode before changing anything.
func TestReplaceFeedEntriesAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	s := New()
	if err := s.Load(path); err != nil && !os.IsNotExist(err) {
		t.Fatalf("load: %v", err)
	}
	s.AddManual("manual.example")
	s.ReplaceFeedEntries([]string{"old.example"})
	fp0 := s.SyncedFingerprint()

	if err := s.ReplaceFeedEntriesAndMode([]string{"new.example"}, "ALLOW"); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
	if s.Mode() != "block" || s.SyncedFingerprint() != fp0 || !s.IsBlocked("old.example") {
		t.Fatal("a refused call changed the store")
	}

	if err := s.ReplaceFeedEntriesAndMode([]string{"new.example", "*.wild.example"}, "allow"); err != nil {
		t.Fatalf("ReplaceFeedEntriesAndMode: %v", err)
	}
	if s.Mode() != "allow" {
		t.Fatalf("mode = %q, want allow", s.Mode())
	}
	for host, blocked := range map[string]bool{
		"new.example": false, "a.wild.example": false, "manual.example": true,
		"old.example": true, "other.example": true,
	} {
		if got := s.IsBlocked(host); got != blocked {
			t.Errorf("IsBlocked(%q) = %v, want %v", host, got, blocked)
		}
	}
	if !s.manual["manual.example"] {
		t.Error("the manual attribution was dropped; it must be kept for a return to block mode")
	}
	if want := FeedSetFingerprint([]string{"new.example", "*.wild.example"}); s.SyncedFingerprint() != want {
		t.Errorf("synced fingerprint is not the CP list's")
	}
	data, err := os.ReadFile(path + ".mode") // #nosec G304 -- test temp file
	if err != nil || strings.TrimSpace(string(data)) != "allow" {
		t.Fatalf(".mode sidecar = %q, %v; want allow", data, err)
	}
	reloaded := New()
	if err := reloaded.Load(path); err != nil && !os.IsNotExist(err) {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Mode() != "allow" {
		t.Errorf("after reload mode = %q, want allow", reloaded.Mode())
	}
}
