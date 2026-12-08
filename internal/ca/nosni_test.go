package ca

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
)

// TestGetCertFor_NoSNI pins which name a forged leaf carries: the client's SNI
// when there is one, the caller's fallback when there is not, and an iPAddress
// SAN (never a dNSName spelling the address) when that name is an IP.
func TestGetCertFor_NoSNI(t *testing.T) {
	cm := New()
	if err := cm.InitCA(); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cm.CACertForTest())

	cases := []struct {
		name, sni, fallback, verifyAs string
		wantDNS                       int
		wantIP                        string
	}{
		{name: "sni wins over fallback", sni: "sni.example", fallback: "tunnel.example", verifyAs: "sni.example", wantDNS: 1},
		{name: "no sni uses fallback name", fallback: "tunnel.example", verifyAs: "tunnel.example", wantDNS: 1},
		{name: "no sni, IPv4 fallback", fallback: "192.0.2.7", verifyAs: "192.0.2.7", wantIP: "192.0.2.7"},
		{name: "no sni, IPv6 fallback", fallback: "2001:db8::1", verifyAs: "2001:db8::1", wantIP: "2001:db8::1"},
		{name: "neither keeps the placeholder", verifyAs: "unknown", wantDNS: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, err := cm.GetCertFor(&tls.ClientHelloInfo{ServerName: tc.sni}, tc.fallback)
			if err != nil {
				t.Fatalf("GetCertFor: %v", err)
			}
			leaf := cert.Leaf
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: tc.verifyAs}); err != nil {
				t.Fatalf("leaf does not verify as %q: %v (DNSNames=%v IPAddresses=%v)", tc.verifyAs, err, leaf.DNSNames, leaf.IPAddresses)
			}
			if len(leaf.DNSNames) != tc.wantDNS {
				t.Errorf("DNSNames = %v, want %d entries", leaf.DNSNames, tc.wantDNS)
			}
			if tc.wantIP == "" {
				if len(leaf.IPAddresses) != 0 {
					t.Errorf("IPAddresses = %v, want none", leaf.IPAddresses)
				}
			} else if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.ParseIP(tc.wantIP)) {
				t.Errorf("IPAddresses = %v, want exactly [%s]", leaf.IPAddresses, tc.wantIP)
			}
		})
	}
}
