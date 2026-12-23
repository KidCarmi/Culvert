package realclientip

import "testing"

// Some trusted L7 proxies append the client they saw as "ip:port" rather than
// a bare IP (Azure Application Gateway does; so can a custom HAProxy/Envoy
// format). That appended hop is the only one the trusted proxy vouches for.
// Skipping it as "malformed" moves trust one hop to the LEFT — into the
// header the client wrote — so a remote attacker chooses the resolved IP: the
// admin-UI IP allowlist and the per-IP login/setup limiter then key on a value
// the attacker picked. The hop must resolve to the address the proxy appended.
func TestClientIP_PortSuffixedHopIsTheClient(t *testing.T) {
	var r Resolver
	mustSet(t, &r, "10.0.0.0/8")
	cases := []struct {
		name string
		xff  string
		want string
	}{
		// Attacker 45.33.22.11 sends "X-Forwarded-For: 192.0.2.10" (an
		// allowlisted admin IP); the proxy appends the real peer with a port.
		{"spoof left of an ipv4:port hop", "192.0.2.10, 45.33.22.11:51234", "45.33.22.11"},
		{"spoof left of an [ipv6]:port hop", "192.0.2.10, [2606:4700::1111]:51234", "2606:4700::1111"},
		// A client that sent no XFF: the only hop is the proxy-appended one.
		// Today this falls back to the proxy's own address, so every client
		// behind it shares one allowlist decision and one lockout bucket.
		{"single ipv4:port hop", "198.51.100.7:40000", "198.51.100.7"},
		{"bracketed ipv6 without port", "[2606:4700::1111]", "2606:4700::1111"},
		// A trusted hop with a port is still a trusted hop.
		{"trusted ipv4:port hop is skipped as trusted", "198.51.100.7:1, 10.0.0.7:443", "198.51.100.7"},
		// Bare forms keep their current meaning.
		{"bare ipv6 is not split on its colons", "2606:4700::1111", "2606:4700::1111"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := r.ClientIP(req("10.0.0.5:5", c.xff)); got != c.want {
				t.Errorf("ClientIP(xff=%q) = %q, want %q", c.xff, got, c.want)
			}
		})
	}
}
