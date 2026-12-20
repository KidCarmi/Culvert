package blocklist

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The exceptions are a CLU-010 owner list: published only while their
// contents are authoritative, so a node that restored nothing never sends []
// and clears the fleet's exceptions. The sidecar is written lazily (on the
// first exception change), so its absence beside a restored list is "no
// exceptions"; with both files missing, or the sidecar unreadable, the store
// restored nothing.
func TestExceptionsAuthority_LoadOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name               string
		main, exceptions   bool // write the main list / the sidecar
		unreadable         bool // the sidecar path is a directory
		wantAuth           bool
		wantExceptionCount int
	}{
		{name: "fresh node: nothing on disk", wantAuth: false},
		{name: "list restored, no sidecar: no exceptions", main: true, wantAuth: true},
		{name: "sidecar parsed", main: true, exceptions: true, wantAuth: true, wantExceptionCount: 1},
		// A node whose admin only ever excepted hosts has no list file.
		{name: "sidecar without a list", exceptions: true, wantAuth: true, wantExceptionCount: 1},
		{name: "sidecar unreadable", main: true, unreadable: true, wantAuth: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "blocklist.txt")
			if tc.main {
				must(t, os.WriteFile(path, []byte("listed.example\n"), 0o600))
			}
			if tc.exceptions {
				must(t, os.WriteFile(path+".exceptions", []byte("ex.example\n"), 0o600))
			}
			if tc.unreadable {
				must(t, os.Mkdir(path+".exceptions", 0o700))
			}
			s := New()
			_ = s.Load(path)
			got, auth := s.ExceptionsForPublish()
			if auth != tc.wantAuth || len(got) != tc.wantExceptionCount {
				t.Fatalf("ExceptionsForPublish = %v, authoritative=%v; want %d entries, authoritative=%v",
					got, auth, tc.wantExceptionCount, tc.wantAuth)
			}
		})
	}
}

// R1/R2 for the exceptions: a no-op write over an unproven set proves
// nothing; a real change does; and the control plane's set, an empty one over
// an unproven empty included, is authority that survives a restart.
func TestExceptionsAuthority_WritesAndPeerInstall(t *testing.T) {
	fresh := func(t *testing.T) (*Store, string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "blocklist.txt")
		s := New()
		_ = s.Load(path)
		if _, auth := s.ExceptionsForPublish(); auth {
			t.Fatal("control: a store that restored nothing has authoritative exceptions")
		}
		return s, path
	}

	s, _ := fresh(t)
	must(t, s.RemoveExceptionErr("absent.example"))
	if _, auth := s.ExceptionsForPublish(); auth {
		t.Error("R1: removing a host that was never excepted proved the empty set")
	}
	must(t, s.AddExceptionErr("ex.example"))
	if _, auth := s.ExceptionsForPublish(); !auth {
		t.Error("an admin's exception left the set unproven")
	}

	s, path := fresh(t)
	must(t, s.ApplyControlPlane(ControlPlaneState{ExceptionsSet: true}))
	if got, auth := s.ExceptionsForPublish(); !auth || len(got) != 0 {
		t.Errorf("a peer install of [] over an unproven [] = %v, authoritative=%v; want an authoritative empty set", got, auth)
	}
	must(t, s.SaveErr()) // applySnapshotBlocklist saves the list after the install
	restarted := New()
	_ = restarted.Load(path)
	if _, auth := restarted.ExceptionsForPublish(); !auth {
		t.Error("after a restart the control plane's empty set is unproven: a promoted standby would publish it as absent")
	}

	s, _ = fresh(t)
	must(t, s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"a.example"}, Mode: "allow"}))
	s.ApplyDelta([]string{"b.example"}, []string{"a.example"})
	if _, auth := s.ExceptionsForPublish(); auth {
		t.Error("a snapshot or delta without exceptions (absent) proved the node's own")
	}
}

// The exceptions belong to the blocklist policy: a control plane that changes
// its list or mode in this process asserts them too, so a CP that never had
// an exception publishes [] (and a data plane's own exceptions are cleared)
// without waiting for a restart. Not over an unreadable sidecar, which holds
// exceptions memory does not.
func TestExceptionsAuthority_PolicyChangeProvesThem(t *testing.T) {
	for name, change := range map[string]func(*Store){
		"list":     func(s *Store) { s.Add("listed.example") },
		"mode":     func(s *Store) { must(t, s.SetModeErr("allow")) },
		"clearAll": func(s *Store) { s.ClearAll() },
	} {
		t.Run(name, func(t *testing.T) {
			s := New()
			_ = s.Load(filepath.Join(t.TempDir(), "blocklist.txt"))
			change(s)
			if got, auth := s.ExceptionsForPublish(); !auth || len(got) != 0 {
				t.Errorf("after a %s change the exceptions are %v, authoritative=%v; want an authoritative empty set", name, got, auth)
			}

			path := filepath.Join(t.TempDir(), "blocklist.txt")
			must(t, os.WriteFile(path, []byte("listed.example\n"), 0o600))
			must(t, os.Mkdir(path+".exceptions", 0o700))
			s = New()
			_ = s.Load(path)
			change(s)
			if _, auth := s.ExceptionsForPublish(); auth {
				t.Errorf("a %s change over an unreadable exceptions sidecar proved an empty set", name)
			}
		})
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// A node that only ever excepted hosts has no list file. After a restart its
// exceptions are in memory, so a later list change publishes them, not an
// empty set that would clear the fleet's, and a later exception write keeps
// them on disk.
func TestExceptionsAuthority_ExceptionsWithoutAListSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	s := New()
	_ = s.Load(path)
	must(t, s.AddExceptionErr("kept.example"))
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("control: the list file exists (%v); the scenario needs none", err)
	}

	restarted := New()
	_ = restarted.Load(path)
	restarted.Add("new.example")
	if got, auth := restarted.ExceptionsForPublish(); !auth || len(got) != 1 || got[0] != "kept.example" {
		t.Errorf("after a restart and a list change the exceptions publish as %v (authoritative=%v), want [kept.example]", got, auth)
	}
	must(t, restarted.AddExceptionErr("second.example"))
	data, err := os.ReadFile(path + ".exceptions") // #nosec G304 -- test temp file
	if err != nil || !strings.Contains(string(data), "kept.example") {
		t.Errorf("an exception write after the restart dropped kept.example from the sidecar: %q, %v", data, err)
	}
}

// A data plane's reconstructed last-known-good list is the control plane's.
// In allow mode no manual entry is enforced, so a host the control plane
// allows that also carries a manual mark (block-mode history) is the control
// plane's entry and must be kept: dropping it blocks it after a restart
// without the control plane.
func TestControlPlaneEntries_AllowModeKeepsManualMarkedHosts(t *testing.T) {
	s := New()
	s.AddManual("shared.example")
	s.AddManual("local-only.example")
	must(t, s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"shared.example", "cp.example"}, Mode: "allow"}))
	got := map[string]bool{}
	for _, h := range s.ControlPlaneEntries() {
		got[h] = true
	}
	if !got["shared.example"] || !got["cp.example"] || got["local-only.example"] || len(got) != 2 {
		t.Errorf("ControlPlaneEntries in allow mode = %v, want exactly the control plane's [cp.example shared.example]", got)
	}
	must(t, s.ApplyControlPlane(ControlPlaneState{Hosts: []string{"shared.example", "cp.example"}, Mode: "block"}))
	for _, h := range s.ControlPlaneEntries() {
		if h == "local-only.example" {
			t.Error("block mode: a manual-only block is in the control plane's list")
		}
	}
}

// On a governed store an exception is never added locally; one is removed
// locally only until a control-plane install carried the exceptions.
func TestGoverned_ExceptionRemovalOnlyUntilTheControlPlaneAsserts(t *testing.T) {
	s := New()
	s.AddException("stale.example")
	s.AddException("stale2.example")
	s.SetControlPlaneGoverned(func() bool { return true })
	if err := s.AddExceptionErr("new.example"); !errors.Is(err, ErrControlPlaneGoverned) {
		t.Errorf("AddExceptionErr on a governed store: %v", err)
	}
	if err := s.RemoveExceptionErr("stale.example"); err != nil {
		t.Errorf("removing the node's own exception before any control-plane install: %v", err)
	}
	must(t, s.ApplyControlPlane(ControlPlaneState{Mode: "block", Exceptions: []string{"stale2.example"}, ExceptionsSet: true}))
	if err := s.RemoveExceptionErr("stale2.example"); !errors.Is(err, ErrControlPlaneGoverned) {
		t.Errorf("removing the control plane's exception: %v, want ErrControlPlaneGoverned", err)
	}
	if got := s.ListExceptions(); len(got) != 1 || got[0] != "stale2.example" {
		t.Errorf("exceptions = %v, want [stale2.example]", got)
	}
}
