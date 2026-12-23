package pac

import (
	"strings"
	"testing"
)

// TestCompileConfig_HostFallbackIPv6RequestHostIsBracketed pins that, in
// host-fallback mode (no proxyHost configured, the default), a PAC fetched
// through an IPv6 literal emits a bracketed PROXY directive. Before the fix
// net.SplitHostPort stripped the brackets from "[::1]:9090" and the compiler
// emitted "PROXY ::1:3128", which no PAC client can split into host and port,
// while the same address without a port ("[fd00::1]") already emitted
// "PROXY [fd00::1]:3128". Both forms must agree on the bracketed directive.
func TestCompileConfig_HostFallbackIPv6RequestHostIsBracketed(t *testing.T) {
	cases := []struct {
		reqHost string
		want    string
	}{
		{"[::1]:9090", "PROXY [::1]:3128"},
		{"[fd00::1]:8080", "PROXY [fd00::1]:3128"},
		{"[fd00::1]", "PROXY [fd00::1]:3128"},
		{"http://[2001:db8::5]:9090", "PROXY [2001:db8::5]:3128"},
		// Negative controls: IPv4 and hostnames are unchanged.
		{"10.0.0.5:9090", "PROXY 10.0.0.5:3128"},
		{"proxy.example", "PROXY proxy.example:3128"},
		{"proxy.example:9090", "PROXY proxy.example:3128"},
	}
	for _, tc := range cases {
		art := CompileConfig(Config{}, tc.reqHost, 3128)
		if !art.HostFallback {
			t.Fatalf("%q: expected host-fallback mode", tc.reqHost)
		}
		if len(art.ProxyChain) != 1 || art.ProxyChain[0] != tc.want {
			t.Errorf("request host %q: ProxyChain = %v, want [%s]", tc.reqHost, art.ProxyChain, tc.want)
		}
		if !strings.Contains(art.JS, `return "`+tc.want+`";`) {
			t.Errorf("request host %q: PAC body does not return %q", tc.reqHost, tc.want)
		}
	}
}
