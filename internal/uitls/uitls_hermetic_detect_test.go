package uitls

import (
	"net"
	"testing"
)

// stubCloudPublicIPs replaces the cloud public-IP probe for one test, so
// SelfSigned/collectSANs never reach the real instance metadata service
// (169.254.169.254) or a public IP-reflection host. Their answers vary by
// runner, which made the probe's branches covered on some runs and not others.
func stubCloudPublicIPs(t *testing.T, ips ...string) {
	t.Helper()
	prev := cloudPublicIPDetector
	t.Cleanup(func() { cloudPublicIPDetector = prev })
	cloudPublicIPDetector = func() []net.IP {
		out := make([]net.IP, 0, len(ips))
		for _, s := range ips {
			out = append(out, net.ParseIP(s))
		}
		return out
	}
}

// TestCollectSANs_CloudDetectedIPsAreIncludedOnce pins the branch that adds a
// detected cloud public IP to the certificate's SANs. It used to run only when
// the runner's real metadata service answered. A detected IP that is also an
// operator extra must appear once.
func TestCollectSANs_CloudDetectedIPsAreIncludedOnce(t *testing.T) {
	t.Setenv("CULVERT_PUBLIC_IP", "")
	stubCloudPublicIPs(t, "203.0.113.7", "198.51.100.9")
	ips, _ := collectSANs([]string{"198.51.100.9"})

	count := func(want string) (n int) {
		for _, ip := range ips {
			if ip.Equal(net.ParseIP(want)) {
				n++
			}
		}
		return n
	}
	if count("203.0.113.7") != 1 {
		t.Errorf("detected cloud IP must be a SAN exactly once: %v", ips)
	}
	if count("198.51.100.9") != 1 {
		t.Errorf("an IP both detected and supplied as an extra must appear once: %v", ips)
	}
}

// TestCollectSANs_NoCloudIPAddsNothing is the control: an empty detection adds
// no SAN beyond the baseline, interfaces and extras.
func TestCollectSANs_NoCloudIPAddsNothing(t *testing.T) {
	t.Setenv("CULVERT_PUBLIC_IP", "")
	stubCloudPublicIPs(t)
	ips, _ := collectSANs(nil)
	for _, ip := range ips {
		if ip.Equal(net.ParseIP("203.0.113.7")) {
			t.Fatalf("no cloud IP was detected, yet one is a SAN: %v", ips)
		}
	}
}
