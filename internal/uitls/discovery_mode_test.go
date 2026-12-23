package uitls

import (
	"net"
	"net/http"
	"testing"
)

func TestPublicIPDiscoveryMode(t *testing.T) {
	for raw, want := range map[string]string{
		"":         DiscoveryAuto, // unset: the behaviour before the switch existed
		"auto":     DiscoveryAuto,
		"Metadata": DiscoveryMetadata,
		"OFF":      DiscoveryOff,
		"of":       DiscoveryOff, // a typo must not widen the probe
		"none":     DiscoveryOff,
	} {
		if got := publicIPDiscoveryMode(raw); got != want {
			t.Errorf("mode(%q) = %q, want %q", raw, got, want)
		}
	}
}

// Which probes each mode may run, when every probe comes back empty (the
// case in which auto goes on to the third-party services).
func TestDiscoverPublicIPs_ModeDecidesWhoIsAsked(t *testing.T) {
	for _, tc := range []struct {
		mode                 string
		metadata, reflection int
	}{
		{DiscoveryAuto, 1, 1},
		{DiscoveryMetadata, 1, 0},
		{DiscoveryOff, 0, 0},
	} {
		var m, r int
		got := discoverPublicIPs(tc.mode,
			func(*http.Client) net.IP { m++; return nil },
			func(*http.Client) net.IP { r++; return nil })
		if got != nil || m != tc.metadata || r != tc.reflection {
			t.Errorf("%s: metadata asked %d times (want %d), third parties %d times (want %d), result %v",
				tc.mode, m, tc.metadata, r, tc.reflection, got)
		}
	}
}

func TestDiscoverPublicIPs_MetadataAnswerEndsTheSearch(t *testing.T) {
	want := net.ParseIP("203.0.113.7")
	for _, mode := range []string{DiscoveryAuto, DiscoveryMetadata} {
		got := discoverPublicIPs(mode,
			func(*http.Client) net.IP { return want },
			func(*http.Client) net.IP {
				t.Errorf("%s: third parties asked although metadata answered", mode)
				return nil
			})
		if len(got) != 1 || !got[0].Equal(want) {
			t.Errorf("%s: got %v, want %v", mode, got, want)
		}
	}
}

func TestDiscoverPublicIPs_AutoStillUsesTheFallback(t *testing.T) {
	want := net.ParseIP("203.0.113.9")
	got := discoverPublicIPs(DiscoveryAuto,
		func(*http.Client) net.IP { return nil },
		func(*http.Client) net.IP { return want })
	if len(got) != 1 || !got[0].Equal(want) {
		t.Fatalf("auto must keep its fallback: got %v", got)
	}
}
