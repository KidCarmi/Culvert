package blocklist

import "testing"

// An IP-literal entry names an address; IsBlocked must answer for the address,
// not for the spelling the client chose (the dialer accepts all of them).
func TestIsBlocked_IPLiteralSpellingsAreOneAddress(t *testing.T) {
	b := New()
	b.Add("192.0.2.7")
	b.Add("2001:db8::1")
	for _, host := range []string{
		"192.0.2.7", "::ffff:192.0.2.7", "[::ffff:192.0.2.7]", "::FFFF:192.0.2.7", "::ffff:c000:207",
		"2001:db8::1", "[2001:db8::1]", "2001:DB8::1", "2001:db8:0:0:0:0:0:1", "2001:db8:0::1", "2001:0db8::0001", "[2001:db8:0::1].",
	} {
		if !b.IsBlocked(host) {
			t.Errorf("IsBlocked(%q) = false, want true (a spelling of a listed address)", host)
		}
	}
	// Negative controls: a different address, a zoned one and a hostname stay unlisted.
	for _, host := range []string{
		"192.0.2.8", "::ffff:192.0.2.8", "::192.0.2.7", "64:ff9b::192.0.2.7",
		"2001:db8::2", "[2001:db8::10]", "2001:db8::1%eth0", "example.com", "",
	} {
		if b.IsBlocked(host) {
			t.Errorf("IsBlocked(%q) = true, want false (not a listed address)", host)
		}
	}
}

// The entry the operator typed keeps matching its own spelling even when that
// spelling is not the canonical one — the canonical probe is additional.
func TestIsBlocked_IPLiteralVerbatimEntryStillMatches(t *testing.T) {
	b := New()
	b.Add("2001:db8:0:0:0:0:0:9")
	if !b.IsBlocked("2001:db8:0:0:0:0:0:9") {
		t.Error("an entry no longer matches the spelling it was entered with")
	}
}

// Exceptions and allow mode answer for the address too, so the three lists
// cannot disagree about one destination.
func TestIsBlocked_IPLiteralExceptionAndAllowMode(t *testing.T) {
	b := New()
	b.Add("192.0.2.7")
	b.AddException("192.0.2.7")
	if b.IsBlocked("::ffff:192.0.2.7") {
		t.Error("an excepted address is blocked under its 4-in-6 spelling")
	}

	a := New()
	a.SetMode("allow")
	a.Add("2001:db8::1")
	if a.IsBlocked("[2001:db8:0::1]") {
		t.Error("allow mode: a listed address is blocked under another spelling")
	}
	if !a.IsBlocked("2001:db8::2") {
		t.Error("allow mode: an unlisted address is not blocked")
	}
}
