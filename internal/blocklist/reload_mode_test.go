package blocklist

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// A reload (Load on a store that already runs) applies the .mode sidecar as a
// cold start does: "allow" is allowlist mode, anything else, or no sidecar,
// is block mode. Before, Load only ever SET allow, so reverting the sidecar
// from allow to block and sending SIGHUP left the store in allowlist mode
// (over-blocking every unlisted host) until a restart.
func TestLoad_ReloadAppliesTheModeSidecar(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(path, "listed.example\n")
	s := New()
	for _, step := range []struct {
		name    string
		sidecar *string // nil: remove it
		want    string
	}{
		{"allow", ptr("allow"), "allow"},
		{"reverted to block", ptr("block"), "block"},
		{"allow again", ptr("allow"), "allow"},
		{"sidecar removed", nil, "block"},
		{"allow again", ptr("allow"), "allow"},
		{"unrecognized value", ptr("ALLOW"), "block"},
		{"allow again", ptr("allow"), "allow"},
		{"empty sidecar", ptr(""), "block"},
	} {
		if step.sidecar == nil {
			if err := os.Remove(path + ".mode"); err != nil {
				t.Fatal(err)
			}
		} else {
			write(path+".mode", *step.sidecar)
		}
		if err := s.Load(path); err != nil {
			t.Fatalf("%s: Load: %v", step.name, err)
		}
		if got := s.Mode(); got != step.want {
			t.Errorf("%s: reloaded mode = %q, want %q (what a cold start reads)", step.name, got, step.want)
		}
		cold := New()
		if err := cold.Load(path); err != nil {
			t.Fatalf("%s: cold Load: %v", step.name, err)
		}
		if s.Mode() != cold.Mode() {
			t.Errorf("%s: reload runs %q, a restart would run %q", step.name, s.Mode(), cold.Mode())
		}
	}
}

// A sidecar that exists but cannot be read says nothing about the mode: the
// reload keeps the mode it runs (allowlist stays allowlist), as an unreadable
// .manual sidecar keeps memory. A regression guard for the new reading, not
// a failing-first test: main kept the mode here too.
func TestLoad_UnreadableModeSidecarKeepsTheRunningMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")
	if err := os.WriteFile(path, []byte("listed.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New()
	s.mode = "allow"
	if err := os.Mkdir(path+".mode", 0o700); err != nil { // reading a directory fails
		t.Fatal(err)
	}
	if err := s.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := s.Mode(); got != "allow" {
		t.Errorf("an unreadable sidecar changed the running mode to %q", got)
	}
}

// Load runs on SIGHUP while every proxied destination reads the mode through
// IsBlocked: the mode and path are written under the lock.
func TestLoad_ModeWriteIsRaceFree(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")
	if err := os.WriteFile(path, []byte("listed.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".mode", []byte("allow"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = s.IsBlocked("other.example")
				_ = s.Path()
			}
		}
	}()
	for range 50 {
		if err := s.Load(path); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	wg.Wait()
}

func ptr(s string) *string { return &s }

// An admin mode change (SetModeErr: set, then write the sidecar) and a reload
// (Load: read the sidecar, then set) are serialized. Otherwise a reload that
// read the old sidecar between the admin's set and write would put block
// mode back in memory, and the admin's write would then persist that, while
// the API answered "allow".
func TestLoad_AdminModeChangeIsNotLostToAConcurrentReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")
	if err := os.WriteFile(path, []byte("listed.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		_ = os.Remove(path + ".mode")
		s := New()
		if err := s.Load(path); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		var setErr error
		go func() { defer wg.Done(); setErr = s.SetModeErr("allow") }()
		go func() { defer wg.Done(); _ = s.Load(path) }()
		wg.Wait()
		if setErr != nil {
			t.Fatal(setErr)
		}
		disk, err := os.ReadFile(path + ".mode")
		if err != nil {
			t.Fatal(err)
		}
		if s.Mode() != "allow" || string(disk) != "allow" {
			t.Fatalf("iteration %d: the admin set allow and was told it landed; memory runs %q, the sidecar holds %q", i, s.Mode(), disk)
		}
	}
}

// Every persistence path reads the store's path under the lock Load writes it
// under.
func TestLoad_SavePathsAreRaceFreeAgainstAReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")
	if err := os.WriteFile(path, []byte("listed.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New()
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 20 {
			_ = s.Load(path)
		}
	}()
	for range 20 {
		_ = s.SaveErr()
		_ = s.saveManualErr()
		_ = s.saveExceptionsErr()
		_ = s.SetModeErr("block")
	}
	wg.Wait()
}
