package main

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A blocklist entry that is an IP literal names an ADDRESS. The proxy dials
// the address, not the spelling, so every spelling the dialer accepts for it
// has to be refused — the property TestPolicyDestLiteral_SpellingsReachTheSameRule
// pins for policy rules, which the blocklist gate ahead of policy did not have.

// TestBlocklistDestLiteral_BackendIsNeverReached is the acceptance test: an
// operator blocklists 127.0.0.1 under default allow; the 4-in-6 spellings of
// that address must be refused on plain HTTP and CONNECT, and the backend must
// see nothing.
func TestBlocklistDestLiteral_BackendIsNeverReached(t *testing.T) {
	ln, err := ctxListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var backendHits int64
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&backendHits, 1)
		_, _ = w.Write([]byte("ok"))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	sink := captureLoggerForTest(t) // before the proxy: restored after its handlers drain
	proxyURL := startTestProxy(t)   // default allow, no rules, fresh blocklist
	bl.Add("127.0.0.1")
	refusedByBlocklist := func() int { return strings.Count(sink.String(), "source=blocklist") }

	// Fixture: the entry blocks the spelling the operator typed.
	if code := zoneWire(t, proxyURL.Host, http.MethodGet, "127.0.0.1:"+port); code != http.StatusForbidden {
		t.Fatalf("fixture: blocklisted 127.0.0.1 answered %d, want 403", code)
	}

	for _, host := range []string{"[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[0:0:0:0:0:ffff:127.0.0.1]"} {
		for _, method := range []string{http.MethodGet, http.MethodConnect} {
			rl = newRateLimiter()
			before := refusedByBlocklist()
			if code := zoneWire(t, proxyURL.Host, method, host+":"+port); code != http.StatusForbidden {
				t.Errorf("%s %s: status %d, want 403 (same address as the blocklisted 127.0.0.1)", method, host, code)
			}
			// The status alone does not prove it for CONNECT: the tunnel's SSRF
			// guard also answers 403 for loopback, after the blocklist let it by.
			if refusedByBlocklist() != before+1 {
				t.Errorf("%s %s: not refused by the blocklist", method, host)
			}
		}
	}
	time.Sleep(50 * time.Millisecond)
	if n := atomic.LoadInt64(&backendHits); n != 0 {
		t.Errorf("backend was reached %d time(s) through a re-spelling of a blocklisted address", n)
	}

	// Not-vacuous control: with the entry gone the same spelling is served, so
	// the refusals above came from the blocklist and not from the dial.
	bl.Remove("127.0.0.1")
	rl = newRateLimiter()
	if code := zoneWire(t, proxyURL.Host, http.MethodGet, "[::ffff:127.0.0.1]:"+port); code != http.StatusOK {
		t.Errorf("control: unblocked 4-in-6 loopback answered %d, want 200", code)
	}
}

// TestBlocklistDestLiteral_SOCKS5DomainForm: ATYP 0x01/0x04 carry raw address
// bytes, but the DOMAIN form is free text, so a SOCKS5 client can re-spell a
// blocklisted address there. It must be refused by the BLOCKLIST, not left to
// whatever a later gate happens to do with it.
func TestBlocklistDestLiteral_SOCKS5DomainForm(t *testing.T) {
	setupProxyTest(t)
	installPolicyForTest(t, nil, "allow")
	bl.Add("192.0.2.7")
	bl.Add("2001:db8::1")
	sink := captureLoggerForTest(t) // before the listener: restored after its handlers drain
	ln := startSOCKS5Listener(t)
	for _, host := range []string{"::ffff:192.0.2.7", "::ffff:c000:207", "2001:db8:0:0:0:0:0:1", "2001:0db8::0001"} {
		before := strings.Count(sink.String(), "SOCKS5 BLOCKED")
		reply, conn := socks5ConnectATYP(t, ln.Addr().String(), 0x03, host, 443)
		if conn != nil {
			_ = conn.Close()
		}
		if reply != 0x02 {
			t.Errorf("%q: reply 0x%02x, want 0x02 (not allowed by ruleset)", host, reply)
		}
		out := waitSOCKS5Log(sink, "SOCKS5 BLOCKED "+"127.0.0.1 -> "+strconv.Quote(host), "SSRF block", "dial error")
		if strings.Count(out, "SOCKS5 BLOCKED") != before+1 {
			t.Errorf("%q: not refused by the blocklist; log:\n%s", host, out)
		}
	}
}
