package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A TLS client sends no server_name extension when the URL names an IP address
// (RFC 6066 §3 forbids a literal there) — and some non-browser clients omit it
// for names too. The forged leaf must then name the destination the CONNECT
// tunnel was authorized for; a leaf for anything else is one no client accepts,
// so the inspect rule turns that destination into a hard outage.

// TestMITM_InspectIPLiteralTargetPresentsVerifiableLeaf: `https://127.0.0.1:N/`
// through an inspect rule. The client verifies the leaf against the address it
// dialled, exactly as a browser does.
func TestMITM_InspectIPLiteralTargetPresentsVerifiableLeaf(t *testing.T) {
	allowLoopbackTunnel(t)
	_, proxyRoots := setupInspectCA(t)

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ip-literal-ok")) //nolint:errcheck // test I/O; error not actionable
	}))
	defer upstream.Close()
	target := upstream.Listener.Addr().String() // 127.0.0.1:N
	ip, _, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}

	proxyURL := startTestProxy(t)
	inspectRule(true) // skip-verify so the proxy accepts httptest's self-signed upstream

	// ServerName is an IP: crypto/tls sends no SNI for it and verifies the
	// leaf's IP SANs against it.
	tc, err := connectAndTLS(proxyURL.Host, target, ip, proxyRoots)
	if err != nil {
		t.Fatalf("inspected CONNECT to an IP literal must present a leaf valid for that address: %v", err)
	}
	defer tc.Close() //nolint:errcheck // test cleanup

	_, _ = fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatalf("read inspected response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "ip-literal-ok" {
		t.Fatalf("status=%d body=%q, want 200 ip-literal-ok", resp.StatusCode, body)
	}
}

// TestMITM_InspectSNIlessClientGetsLeafForTunnelHost: a named CONNECT target
// and a client that sends no SNI. The leaf must name the tunnel host.
func TestMITM_InspectSNIlessClientGetsLeafForTunnelHost(t *testing.T) {
	allowLoopbackTunnel(t)
	_, proxyRoots := setupInspectCA(t)

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer upstream.Close()
	_, port, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}

	proxyURL := startTestProxy(t)
	inspectRule(true)

	raw, err := dialTimeout(proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer raw.Close() //nolint:errcheck // test cleanup
	target := net.JoinHostPort("localhost", port)
	if _, err := fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	if err := readCONNECT200(raw); err != nil {
		t.Fatalf("CONNECT: %v", err)
	}
	// An empty ServerName sends no SNI; crypto/tls then requires
	// InsecureSkipVerify, so the chain is verified by hand below instead.
	tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- verified explicitly below
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	leaf := tc.ConnectionState().PeerCertificates[0]
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: proxyRoots, DNSName: "localhost"}); err != nil {
		t.Fatalf("forged leaf for an SNI-less client must name the CONNECT host: %v (leaf DNSNames=%v)", err, leaf.DNSNames)
	}
}
