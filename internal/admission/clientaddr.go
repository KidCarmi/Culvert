package admission

import "net/netip"

// ParseClientAddr parses a client address the way the IP filter and the
// source conditions of policy rules compare it. ok=false means "matches
// nothing".
//
// Two spellings are folded, because they name the address an operator wrote:
//
//   - An IPv4-mapped IPv6 address is the IPv4 address (net.IPNet.Contains and
//     net.IP.String fold it too, through To4).
//   - A link-local IPv6 peer arrives as "fe80::1%eth0". The zone names the
//     interface of THIS host the peer is on, not a part of its address, and an
//     entry or a CIDR cannot carry one. Refusing the zoned form made every
//     blocklist entry and every Drop rule inert for such a client, "::/0"
//     included.
//
// Any other zoned address is refused: a zone has no meaning there and the
// kernel does not report one.
//
// RateLimiter.IsExempt deliberately does not use this: it would hand a client
// a rate-limit bypass it does not have.
func ParseClientAddr(s string) (addr netip.Addr, ok bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	if addr.Zone() != "" {
		if addr.Is4In6() || !addr.IsLinkLocalUnicast() {
			return netip.Addr{}, false
		}
		addr = addr.WithZone("")
	}
	return addr.Unmap(), true
}
