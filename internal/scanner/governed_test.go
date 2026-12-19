package scanner

// governed_test.go — the DPI bypass hosts on a store a control plane governs
// (CFG-001 owner decision of 2026-12-19), the control-plane install that
// carries them, and their CLU-010 authority (published as [] only when
// proven; absent while unproven).

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func governedStore(t *testing.T) (*ContentScanner, *bool) {
	t.Helper()
	s := New(1 << 20)
	if err := s.Load(filepath.Join(t.TempDir(), "content_scan.json")); err != nil {
		t.Fatal(err)
	}
	governed := new(bool)
	s.SetControlPlaneGoverned(func() bool { return *governed })
	return s, governed
}

func bypassAuth(s *ContentScanner) bool {
	_, auth := s.BypassHostsForPublish()
	return auth
}

func TestGoverned_LocalBypassWritesNeverWiden(t *testing.T) {
	s, governed := governedStore(t)
	s.SetBypassHosts([]string{"a.example", "b.example"}) // ungoverned: the node's own list
	*governed = true
	if err := s.SetBypassHostsErr([]string{"a.example", "b.example", "c.example"}); !errors.Is(err, ErrControlPlaneGoverned) {
		t.Fatalf("a governed local addition returned %v, want ErrControlPlaneGoverned", err)
	}
	if err := s.SetBypassHostsErr([]string{"c.example"}); !errors.Is(err, ErrControlPlaneGoverned) {
		t.Fatalf("a governed replacement that adds a host returned %v, want ErrControlPlaneGoverned", err)
	}
	if got := s.BypassHosts(); !slices.Equal(got, []string{"a.example", "b.example"}) {
		t.Fatalf("a refused write changed the list: %v", got)
	}
	// A removal only narrows the bypass: allowed until the control plane asserts.
	if err := s.SetBypassHostsErr([]string{"A.example:443"}); err != nil {
		t.Fatalf("a governed removal before the control plane asserted: %v", err)
	}
	if err := s.ApplyControlPlane(ControlPlaneState{BypassHosts: []string{"cp.example", "cp2.example"}, BypassHostsSet: true}); err != nil {
		t.Fatal(err)
	}
	if !s.BypassHostsAsserted() {
		t.Fatal("a control-plane install carrying the bypass list did not assert it")
	}
	if err := s.SetBypassHostsErr([]string{"cp.example"}); !errors.Is(err, ErrControlPlaneGoverned) {
		t.Errorf("a governed removal after the control plane asserted returned %v, want ErrControlPlaneGoverned", err)
	}
	if err := s.SetBypassHostsErr([]string{"cp2.example", "CP.example"}); err != nil {
		t.Errorf("rewriting the control plane's own list unchanged is no change: %v", err)
	}
	if got := s.BypassHosts(); !slices.Equal(got, []string{"cp.example", "cp2.example"}) {
		t.Errorf("the control plane's list changed locally: %v", got)
	}
}

func TestGoverned_UngovernedStoreKeepsLocalWrites(t *testing.T) {
	s, _ := governedStore(t)
	if err := s.ApplyControlPlane(ControlPlaneState{BypassHosts: []string{"cp.example"}, BypassHostsSet: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBypassHostsErr([]string{"local.example"}); err != nil {
		t.Fatalf("an ungoverned store (standalone, control plane, HA pair) refused a local write: %v", err)
	}
	nilGov := New(1 << 20)
	nilGov.SetControlPlaneGoverned(nil)
	if err := nilGov.SetBypassHostsErr([]string{"x.example"}); err != nil {
		t.Fatalf("a nil predicate governs nothing: %v", err)
	}
}

func TestApplyControlPlane_BypassPresence(t *testing.T) {
	s, _ := governedStore(t)
	s.SetBypassHosts([]string{"kept.example"})
	if err := s.ApplyControlPlane(ControlPlaneState{Patterns: []string{"p-[0-9]+"}, PatternsSet: true}); err != nil {
		t.Fatal(err)
	}
	if got := s.BypassHosts(); !slices.Equal(got, []string{"kept.example"}) || s.BypassHostsAsserted() {
		t.Fatalf("an install without the bypass list changed or asserted it: %v asserted=%v", got, s.BypassHostsAsserted())
	}
	if err := s.ApplyControlPlane(ControlPlaneState{BypassHosts: []string{}, BypassHostsSet: true}); err != nil {
		t.Fatal(err)
	}
	if got := s.BypassHosts(); len(got) != 0 || !slices.Equal(s.List(), []string{"p-[0-9]+"}) {
		t.Fatalf("an explicit empty list did not clear the bypass list, or touched the patterns: %v %v", got, s.List())
	}
	// Installed together: an invalid pattern refuses the whole install.
	err := s.ApplyControlPlane(ControlPlaneState{Patterns: []string{"("}, PatternsSet: true, BypassHosts: []string{"new.example"}, BypassHostsSet: true})
	if err == nil {
		t.Fatal("an invalid pattern was accepted")
	}
	if len(s.BypassHosts()) != 0 || !slices.Equal(s.List(), []string{"p-[0-9]+"}) {
		t.Errorf("a refused install changed the store: bypass %v patterns %v", s.BypassHosts(), s.List())
	}
}

// The authority of the bypass list on load: the file holds the scanner's
// whole state, so a parsed file restores it; a missing or unreadable one, or
// an envelope written while the list was unproven (no bypass_hosts key),
// restores nothing.
func TestBypassAuthority_LoadOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		auth       bool
	}{
		{"missing file", "", false},
		{"corrupt file", "{not json", false},
		{"legacy array", `["x"]`, true},
		{"legacy empty array", `[]`, true},
		{"envelope with hosts", `{"patterns":["x"],"bypass_hosts":["a.example"]}`, true},
		{"envelope with an explicit empty list", `{"bypass_hosts":[]}`, true},
		{"envelope without the key", `{"patterns":["x"]}`, false},
		{"empty envelope", `{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "content_scan.json")
			if tc.body != "" {
				if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s := New(1 << 20)
			_ = s.Load(path)
			if got := bypassAuth(s); got != tc.auth {
				t.Errorf("bypass authority = %v, want %v", got, tc.auth)
			}
		})
	}
}

func TestBypassAuthority_WritesAndPeerInstall(t *testing.T) {
	fresh := func(t *testing.T) (*ContentScanner, string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "content_scan.json")
		s := New(1 << 20)
		if err := s.Load(path); err != nil {
			t.Fatal(err)
		}
		return s, path
	}
	t.Run("empty over unproven empty stays unproven, in memory and after a restart", func(t *testing.T) {
		s, path := fresh(t)
		s.SetBypassHosts(nil)
		if err := s.Seed([]string{"seed-[0-9]+"}); err != nil {
			t.Fatal(err)
		}
		if err := s.Save(); err != nil {
			t.Fatal(err)
		}
		if bypassAuth(s) {
			t.Error("R1: an empty write over an unproven empty list proved it")
		}
		again := New(1 << 20)
		if err := again.Load(path); err != nil {
			t.Fatal(err)
		}
		if bypassAuth(again) {
			data, _ := os.ReadFile(path)
			t.Errorf("R2: a restart reads the unproven list as authoritative; file: %s", data)
		}
	})
	t.Run("a change proves it and survives a restart", func(t *testing.T) {
		for _, hosts := range [][]string{{"a.example"}, nil} {
			s, path := fresh(t)
			s.SetBypassHosts([]string{"temp.example"})
			s.SetBypassHosts(hosts)
			if err := s.Save(); err != nil {
				t.Fatal(err)
			}
			again := New(1 << 20)
			if err := again.Load(path); err != nil {
				t.Fatal(err)
			}
			if !bypassAuth(s) || !bypassAuth(again) || len(again.BypassHosts()) != len(hosts) {
				data, _ := os.ReadFile(path)
				t.Errorf("%v: proven=%v, after restart proven=%v hosts=%v; file: %s", hosts, bypassAuth(s), bypassAuth(again), again.BypassHosts(), data)
			}
		}
	})
	t.Run("an operator pattern change proves the list it exempts from", func(t *testing.T) {
		s, _ := fresh(t)
		if err := s.Add("p-[0-9]+"); err != nil {
			t.Fatal(err)
		}
		if !bypassAuth(s) {
			t.Error("an operator who configured the patterns asserted no bypass, yet the list stays unproven")
		}
	})
	t.Run("a seed or a peer pattern install proves nothing about it", func(t *testing.T) {
		s, _ := fresh(t)
		if err := s.Seed([]string{"seed-[0-9]+"}); err != nil {
			t.Fatal(err)
		}
		if err := s.SetFromPeer([]string{"peer-[0-9]+"}); err != nil {
			t.Fatal(err)
		}
		if bypassAuth(s) {
			t.Error("a seed or a peer install without the bypass list proved it")
		}
	})
	t.Run("a peer install of an empty list over an unproven empty proves it", func(t *testing.T) {
		s, _ := fresh(t)
		if err := s.ApplyControlPlane(ControlPlaneState{BypassHosts: []string{}, BypassHostsSet: true}); err != nil {
			t.Fatal(err)
		}
		if !bypassAuth(s) {
			t.Error("the leader's empty bypass list, installed from its snapshot, stays unproven")
		}
	})
}
