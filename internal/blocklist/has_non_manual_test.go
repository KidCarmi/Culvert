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
