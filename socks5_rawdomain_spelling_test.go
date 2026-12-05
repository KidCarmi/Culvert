package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// TestSOCKS5RawDomainSpelling_NeverReachesABlockedDestination: a SOCKS5 DOMAIN
// is free text, so a hand-built client can send URL syntax or other spellings
// of a blocked destination ("u@localhost", "localhost/x", numeric IPv4 forms)
// that a Deny rule for the name does not match. That is safe only while no such
// spelling can connect to the destination the rule blocks. Found while adding
// SOCKS5 to the cross-path differential (policy_pathdiff_socks5_test.go), which
// compares the host a URL-parsing client would send, and so cannot see this.
//
// Default allow, enforce mode, rules denying the name AND its address: every
// spelling must be refused and the reachable origin never contacted. The
// control shows the fixture reaches the origin when nothing denies it.
func TestSOCKS5RawDomainSpelling_NeverReachesABlockedDestination(t *testing.T) {
	var hits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(origin.Close)
	_, ps, _ := net.SplitHostPort(origin.Listener.Addr().String())
	pn, _ := strconv.Atoi(ps)
	port := uint16(pn) // #nosec G115 -- a listener port fits in 16 bits

	allowLoopbackTunnel(t)
	_ = startTestProxy(t) // default allow; resets rules on cleanup
	prev := loadSOCKS5PolicyMode()
	setSOCKS5PolicyMode(socks5PolicyEnforce)
	t.Cleanup(func() { setSOCKS5PolicyMode(prev) })
	ln := startSOCKS5Listener(t)

	// connect returns whether the CONNECT succeeded and carried a request to
	// the origin.
	connect := func(host string) (reply byte, reachedOrigin bool) {
		t.Helper()
		before := hits.Load()
		conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close() //nolint:errcheck // test cleanup
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(socks5RequestFrame(t, socks5ATYPDomain, host, port)); err != nil {
			t.Fatal(err)
		}
		r := make([]byte, 10)
		if _, err := io.ReadFull(conn, r); err != nil {
			return 0xff, hits.Load() != before
		}
		if r[1] == 0x00 {
			_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
			_, _ = io.ReadFull(conn, make([]byte, 12))
		}
		return r[1], hits.Load() != before
	}

	policyStore.ReplaceAll(nil)
	if reply, reached := connect("localhost"); reply != 0x00 || !reached {
		t.Fatalf("control: with no rule, DOMAIN localhost replied 0x%02x reached=%v; the fixture cannot observe a bypass", reply, reached)
	}

	policyStore.ReplaceAll([]PolicyRule{
		{Priority: 10, Name: "deny-name", DestFQDN: "localhost", Action: ActionBlockPage},
		{Priority: 20, Name: "deny-addr", DestFQDN: "127.0.0.1", Action: ActionBlockPage},
	})
	for _, h := range []string{
		"localhost", "LOCALHOST", "localhost.", "LOCALHOST.",
		"localhost/x", "localhost?x", "localhost#f", "u@localhost", "u:p@localhost",
		"localhost ", " localhost", "localhost\t", "localhost%2f", "localhost\\x",
		"127.0.0.1", "127.1", "2130706433", "0x7f.0.0.1", "0177.0.0.1", "127.000.000.001",
	} {
		if reply, reached := connect(h); reply == 0x00 || reached {
			t.Errorf("DOMAIN %q: reply 0x%02x, origin reached=%v: a spelling of a denied destination connected", h, reply, reached)
		}
	}
}
