package admission

import "testing"

func TestParseClientAddr(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1":        "10.0.0.1",
		"::ffff:10.0.0.1": "10.0.0.1",
		"2001:DB8::1":     "2001:db8::1",
		"fe80::1%eth0":    "fe80::1",
		"febf::1%3":       "febf::1",
		// Refused: not link-local, or not an address.
		"fec0::1%eth0": "", "2001:db8::1%eth0": "", "::1%lo": "",
		"::ffff:169.254.1.1%eth0": "", "fe80::1%": "", "10.0.0.1%eth0": "", "x": "", "": "",
	} {
		addr, ok := ParseClientAddr(in)
		if ok != (want != "") || (ok && addr.String() != want) {
			t.Errorf("ParseClientAddr(%q) = %v, %v; want %q", in, addr, ok, want)
		}
	}
}

// A blocklist denies, and an allowlist admits, a link-local peer the operator
// listed. The peer's address always arrives with a zone.
func TestIPFilter_LinkLocalPeer(t *testing.T) {
	const peer = "fe80::1%eth0"
	for _, c := range []struct {
		entry  string
		listed bool
	}{
		{"fe80::1", true}, {"fe80::/10", true}, {"::/0", true},
		{"fe80::2", false}, {"2001:db8::/32", false}, {"0.0.0.0/0", false},
	} {
		f := NewIPFilter()
		if err := f.Add(c.entry); err != nil {
			t.Fatal(err)
		}
		f.SetMode("block")
		if got := f.Allowed(peer); got == c.listed {
			t.Errorf("blocklist %s: Allowed(%s) = %v", c.entry, peer, got)
		}
		f.SetMode("allow")
		if got := f.Allowed(peer); got != c.listed {
			t.Errorf("allowlist %s: Allowed(%s) = %v", c.entry, peer, got)
		}
	}
}

// Widening the filter must not widen the rate-limit exemption.
func TestRateLimiter_LinkLocalPeerIsNotExempted(t *testing.T) {
	r := &RateLimiter{}
	if err := r.AddExemptions([]string{"fe80::1", "fe80::/10", "::/0"}); err != nil {
		t.Fatal(err)
	}
	if !r.IsExempt("fe80::1") {
		t.Fatal("control: the unzoned address is exempt")
	}
	if r.IsExempt("fe80::1%eth0") {
		t.Error("a zoned peer became exempt from the rate limit")
	}
}
