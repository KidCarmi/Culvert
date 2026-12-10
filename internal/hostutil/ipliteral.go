package hostutil

import (
	"net/netip"
	"strings"
)

// CanonicalIPLiteral returns the one spelling an IP-literal destination is
// compared by, and returns every other host unchanged.
//
// An entry that is an IP literal names an ADDRESS, and the dialer connects to
// the address whatever its spelling: "::ffff:192.0.2.7" dials 192.0.2.7, and
// "2001:db8:0::1", "2001:0db8::0001" and the bracketed "[2001:db8::1]" that a
// port-less absolute-URI request carries all dial 2001:db8::1. A matcher that
// compares text therefore has to compare this form, or a client re-spells the
// destination past it.
//
// The canonical form is the bare netip text with a 4-in-6 address unmapped:
// the shape the common "[v6]:port" and dotted-quad paths already produce.
//
// Only a host containing ':' can be re-spelled: netip accepts exactly one IPv4
// text form, and NormalizeHost already folds case and the trailing dot. That
// makes the hostname path one byte scan and no allocation. A ZONED address is
// link-scoped and is left as it is.
func CanonicalIPLiteral(host string) string {
	if strings.IndexByte(host, ':') < 0 {
		return host
	}
	bare := strings.TrimSuffix(host, ".") // NormalizeHost drops it too
	if len(bare) >= 2 && bare[0] == '[' && bare[len(bare)-1] == ']' {
		bare = bare[1 : len(bare)-1]
	}
	addr, err := netip.ParseAddr(bare)
	if err != nil || addr.Zone() != "" {
		return host
	}
	return addr.Unmap().String()
}
