package blocklist

import "testing"

// HasNonManual is the attribution question the managed-data-plane blocklist
// DELETE asks (CFG-001): an entry the control plane supplied (or a feed
// added) is listed but not manual; an admin's own block is manual; an absent
// host is neither. Normalisation must match Add/AddManual, or a mixed-case
// DELETE would slip a control-plane entry past the refusal.
func TestHasNonManual_DistinguishesSuppliedFromManual(t *testing.T) {
	b := New()
	b.ReplaceFeedEntries([]string{"cp.example.com", "*.cp-wild.example.com"})
	b.AddManual("mine.example.com")
	b.AddManual("*.mine-wild.example.com")
	// Listed by both: the admin's attribution wins (removing it is the
	// admin removing their own block; the snapshot re-supplies the CP copy).
	b.ReplaceFeedEntries([]string{"cp.example.com", "*.cp-wild.example.com", "both.example.com"})
	b.AddManual("both.example.com")

	cases := []struct {
		host string
		want bool
	}{
		{"cp.example.com", true},
		{"  CP.Example.COM ", true},
		{"*.cp-wild.example.com", true},
		{"*.CP-WILD.example.com", true},
		{"mine.example.com", false},
		{"*.mine-wild.example.com", false},
		{"both.example.com", false},
		{"absent.example.com", false},
		{"*.absent.example.com", false},
		// The exact and wildcard namespaces are distinct entries.
		{"cp-wild.example.com", false},
		{"*.cp.example.com", false},
	}
	for _, c := range cases {
		if got := b.HasNonManual(c.host); got != c.want {
			t.Errorf("HasNonManual(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

// Removing an admin's manual block of a host the control plane also supplies
// drops only the admin's attribution: the control plane's entry stays
// enforced, through a full apply or a delta, in either order (CFG-001). A
// host only the admin listed is still removed, and a standalone store (never
// fed by the control plane) removes as before.
func TestRemoveErr_ManualOverlapWithControlPlaneKeepsEnforcement(t *testing.T) {
	t.Run("manual first, full apply after", func(t *testing.T) {
		b := New()
		b.AddManual("both.example.com")
		b.AddManual("*.wild.example.com")
		b.AddManual("mine.example.com")
		b.ReplaceFeedEntries([]string{"both.example.com", "*.wild.example.com"})
		for _, h := range []string{"both.example.com", "*.wild.example.com", "mine.example.com"} {
			if err := b.RemoveErr(h); err != nil {
				t.Fatalf("RemoveErr(%q): %v", h, err)
			}
		}
		if !b.IsBlocked("both.example.com") || !b.IsBlocked("x.wild.example.com") {
			t.Error("removing the admin block dropped the control plane's entry")
		}
		if b.IsBlocked("mine.example.com") {
			t.Error("a host only the admin listed was not removed")
		}
		if !b.HasNonManual("both.example.com") {
			t.Error("the kept entry is still attributed to the admin")
		}
	})
	t.Run("manual first, delta after, then delta removes", func(t *testing.T) {
		b := New()
		b.AddManual("both.example.com")
		b.ApplyDelta([]string{"both.example.com"}, nil)
		b.ApplyDelta(nil, []string{"both.example.com"}) // CP stops supplying it
		if err := b.RemoveErr("both.example.com"); err != nil {
			t.Fatal(err)
		}
		if b.IsBlocked("both.example.com") {
			t.Error("a host the control plane no longer supplies stayed blocked after the admin removed it")
		}
	})
	t.Run("standalone store removes as before", func(t *testing.T) {
		b := New()
		b.Add("feed.example.com") // a local feed entry, not the control plane
		b.AddManual("feed.example.com")
		if err := b.RemoveErr("feed.example.com"); err != nil {
			t.Fatal(err)
		}
		if b.IsBlocked("feed.example.com") {
			t.Error("standalone removal behaviour changed")
		}
	})
}
