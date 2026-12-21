package blocklist

import "testing"

// An admin's manual mark on a host the control plane also supplies records
// only the admin's attribution, in either mode (CFG-001 decision 3, merged
// with #2407's allow-mode publication). Removing the mark must leave the
// control plane's entry in force: in block mode that keeps a restriction, in
// allow mode it keeps a grant the control plane made. Without the overlap
// record (manualSynced computed before the allow-mode early return in
// installFeedEntriesLocked), the local removal would delete the control
// plane's allow grant, a local write to control-plane-owned policy.
func TestManualSynced_RemovingAdminMarkKeepsControlPlaneEntryInBothModes(t *testing.T) {
	for _, mode := range []string{"block", "allow"} {
		t.Run(mode+"/full apply", func(t *testing.T) {
			b := New()
			b.SetControlPlaneGoverned(func() bool { return true })
			b.AddManual("both.example.com")
			b.AddManual("*.wild.example.com")
			b.AddManual("mine.example.com")
			if err := b.ApplyControlPlane(ControlPlaneState{
				Hosts: []string{"both.example.com", "*.wild.example.com", "cp.example.com"},
				Mode:  mode,
			}); err != nil {
				t.Fatal(err)
			}
			assertListed(t, b, mode, "both.example.com", true)
			assertListed(t, b, mode, "x.wild.example.com", true)
			for _, h := range []string{"both.example.com", "*.wild.example.com"} {
				if err := b.RemoveErr(h); err != nil {
					t.Fatalf("RemoveErr(%q): %v", h, err)
				}
			}
			assertListed(t, b, mode, "both.example.com", true)
			assertListed(t, b, mode, "x.wild.example.com", true)
			assertListed(t, b, mode, "cp.example.com", true)
			if !b.HasNonManual("both.example.com") {
				t.Error("the kept entry is still attributed to the admin")
			}
		})
		t.Run(mode+"/delta add", func(t *testing.T) {
			b := New()
			b.SetControlPlaneGoverned(func() bool { return true })
			b.AddManual("both.example.com")
			if err := b.ApplyControlPlane(ControlPlaneState{Hosts: []string{"cp.example.com"}, Mode: mode}); err != nil {
				t.Fatal(err)
			}
			b.ApplyDelta([]string{"both.example.com"}, nil)
			if err := b.RemoveErr("both.example.com"); err != nil {
				t.Fatal(err)
			}
			assertListed(t, b, mode, "both.example.com", true)
		})
	}
}

// The other side: in allow mode a manual mark is not a grant. A host only
// the admin marked is not reachable, and once the control plane revokes a
// host it also listed, the mark does not keep it reachable (#2407).
func TestManualSynced_AllowModeManualMarkIsNotAGrant(t *testing.T) {
	b := New()
	b.SetControlPlaneGoverned(func() bool { return true })
	b.AddManual("both.example.com")
	b.AddManual("mine.example.com")
	if err := b.ApplyControlPlane(ControlPlaneState{
		Hosts: []string{"both.example.com", "cp.example.com"},
		Mode:  "allow",
	}); err != nil {
		t.Fatal(err)
	}
	assertListed(t, b, "allow", "mine.example.com", false)
	b.ApplyDelta(nil, []string{"both.example.com"})
	assertListed(t, b, "allow", "both.example.com", false)
	if err := b.ApplyControlPlane(ControlPlaneState{Hosts: []string{"cp.example.com"}, Mode: "allow"}); err != nil {
		t.Fatal(err)
	}
	assertListed(t, b, "allow", "both.example.com", false)
}

// assertListed checks list membership through the enforcement verdict, which
// flips with the mode: listed means blocked in block mode, reachable in allow
// mode.
func assertListed(t *testing.T, b *Store, mode, host string, want bool) {
	t.Helper()
	got := b.IsBlocked(host)
	if mode == "allow" {
		got = !got
	}
	if got != want {
		t.Errorf("%s mode: %q listed = %v, want %v", mode, host, got, want)
	}
}

// The overlap record names hosts the CONTROL PLANE supplies, not hosts a local
// feed re-injects into the same install (#2411 provenance). An admin mark on a
// host that only a local feed also lists is not a control-plane overlap:
// removing the mark must not leave the entry enforced without any attribution,
// where it would read as the control plane's (CFG-001 decision 3: provenance
// is never invented).
func TestManualSynced_LocalFeedOverlapIsNotTheControlPlanes(t *testing.T) {
	b := New()
	b.SetControlPlaneGoverned(func() bool { return true })
	if err := b.ApplyControlPlane(ControlPlaneState{Hosts: []string{"cp.example.com"}, Mode: "block"}); err != nil {
		t.Fatal(err)
	}
	b.MergeFromLines([]string{"both.example.com"}, "https://local.feed/list.txt")
	b.AddManual("both.example.com")
	if err := b.ApplyControlPlane(ControlPlaneState{Hosts: []string{"cp.example.com"}, Mode: "block"}); err != nil {
		t.Fatal(err)
	}
	if err := b.RemoveErr("both.example.com"); err != nil {
		t.Fatal(err)
	}
	for _, h := range b.ControlPlaneEntries() {
		if h == "both.example.com" {
			t.Fatal("a host only a local feed and the admin listed became a control-plane entry")
		}
	}
	if !slicesContains(b.ControlPlaneEntries(), "cp.example.com") {
		t.Error("control: the control plane's own entry must stay the control plane's")
	}
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
