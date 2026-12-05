package main

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// socks5IPv6Connect performs the no-auth greeting and an ATYP 0x04 CONNECT and
// returns the reply code (0xff when the server answered nothing).
func socks5IPv6Connect(t *testing.T, addr string, ip net.IP, port uint16) byte {
	t.Helper()
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck // test cleanup
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	req := append([]byte{0x05, 0x01, 0x00, 0x04}, ip.To16()...)
	if _, err := c.Write(append(req, byte(port>>8), byte(port&0xff))); err != nil {
		t.Fatal(err)
	}
	r := make([]byte, 10)
	if _, err := io.ReadFull(c, r); err != nil {
		return 0xff
	}
	return r[1]
}

// TestSOCKS5IPv6_BlocklistMatchesTheBareAddress: an operator blocklists
// "2001:db8::1" (the form CONNECT and the admin UI use). A SOCKS5 client
// sending that address as ATYP 0x04 must be refused by the BLOCKLIST, as HTTP
// CONNECT [2001:db8::1]:443 is. Before the fix the blocklist was asked about
// "[2001:db8::1]", missed, and the request only failed later, at the SSRF
// guard, because the dial target was double-bracketed.
func TestSOCKS5IPv6_BlocklistMatchesTheBareAddress(t *testing.T) {
	setupProxyTest(t)
	prev := bl
	t.Cleanup(func() { bl = prev })
	bl = blocklist.New()
	bl.Add("2001:db8::1")
	if !bl.IsBlocked("2001:db8::1") {
		t.Fatal("fixture: the blocklist does not hold the bare address")
	}
	sink := captureLoggerForTest(t) // before the listener: restored after its handlers drain
	ln := startSOCKS5Listener(t)
	reply := socks5IPv6Connect(t, ln.Addr().String(), net.ParseIP("2001:db8::1"), 443)
	out := waitSOCKS5Log(sink, "SOCKS5 BLOCKED", "SSRF block")
	if reply != 0x02 {
		t.Fatalf("reply 0x%02x, want 0x02 (not allowed by ruleset)", reply)
	}
	if !strings.Contains(out, "SOCKS5 BLOCKED") || strings.Contains(out, "SSRF block") {
		t.Fatalf("the blocklist did not refuse the blocklisted IPv6 destination; log:\n%s", out)
	}
}

// TestSOCKS5IPv6_DialTargetIsBracketedOnce: the dial target for an ATYP 0x04
// address is "[addr]:port". Observed through the SSRF guard, which refuses a
// loopback destination and names the target it was given: before the fix it
// was "[[::1]]:443", an unresolvable name, so no IPv6 SOCKS5 CONNECT could ever
// succeed and every refusal read as a DNS failure.
func TestSOCKS5IPv6_DialTargetIsBracketedOnce(t *testing.T) {
	setupProxyTest(t)
	installPolicyForTest(t, nil, "allow") // transport test: SOCKS5 is policy-enforced, so admit the destination
	sink := captureLoggerForTest(t)
	ln := startSOCKS5Listener(t)
	_ = socks5IPv6Connect(t, ln.Addr().String(), net.ParseIP("::1"), 443)
	out := waitSOCKS5Log(sink, "SSRF block")
	if strings.Contains(out, "[[") {
		t.Fatalf("the dial target was bracketed twice; log:\n%s", out)
	}
	if !strings.Contains(out, "[::1]:443") {
		t.Fatalf("the SSRF guard did not report the target [::1]:443; log:\n%s", out)
	}
}

// waitSOCKS5Log returns the captured log once it holds any of the markers (the
// handler logs after it has replied), or after 3 s.
func waitSOCKS5Log(sink *syncBuf, markers ...string) string {
	deadline := time.Now().Add(3 * time.Second)
	for {
		out := sink.String()
		for _, m := range markers {
			if strings.Contains(out, m) {
				return out
			}
		}
		if time.Now().After(deadline) {
			return out
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSOCKS5BareHost(t *testing.T) {
	for in, want := range map[string]string{
		"[2001:db8::1]": "2001:db8::1", "[::1]": "::1", "example.com": "example.com",
		"192.0.2.1": "192.0.2.1", "": "", "[]": "[]", "[x": "[x",
	} {
		if got := socks5BareHost(in); got != want {
			t.Errorf("socks5BareHost(%q) = %q, want %q", in, got, want)
		}
	}
}
