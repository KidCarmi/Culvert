package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// ── Interim (1xx) responses on the inspected HTTP/1.1 tunnel ─────────────────
//
// The defect these gate: runH1InspectLoop pairs each decrypted inner request
// with ONE http.ReadResponse on the origin leg. http.ReadResponse returns an
// interim response (100 Continue, 103 Early Hints) like any other — skipping
// them is http.Transport's job, and this leg does not use a Transport. So the
// interim response was inspected and delivered as the request's FINAL response,
// and the real one stayed buffered on the origin leg, to be paired with the
// client's NEXT inner request: every later exchange on the tunnel was then
// scanned, file-blocked and logged against the wrong URL.
//
// A client only has to send `Expect: 100-continue` (curl for large uploads,
// .NET, the AWS SDKs) to an origin that honours it; an origin can also do it
// alone with an unsolicited 1xx.
//
// These drive the real loop over two real TLS pairs, because the defect lives
// in the H1 transport hook, not in the protocol-neutral runInspectExchange seam.

// interimTunnel starts runH1InspectLoop between a test client and a scripted
// origin. client is the browser's end of the forged-leaf leg; origin is the
// server's end of the upstream leg. done closes when the loop returns.
func interimTunnel(t *testing.T) (client, origin *tls.Conn, done <-chan struct{}) {
	t.Helper()
	pool := installBenchCA(t)
	proxyClientLeg, client := inspectTLSPair(t, pool)
	origin, proxyUpstreamLeg := inspectTLSPair(t, pool)
	deadline := time.Now().Add(10 * time.Second)
	for _, c := range []*tls.Conn{client, origin} {
		if err := c.SetDeadline(deadline); err != nil {
			t.Fatalf("set deadline: %v", err)
		}
	}
	t.Cleanup(func() {
		client.Close() //nolint:errcheck // test teardown
		origin.Close() //nolint:errcheck // test teardown
	})

	outer, err := http.NewRequestWithContext(context.Background(), http.MethodConnect, "http://bench.example.com:443", http.NoBody)
	if err != nil {
		t.Fatalf("outer request: %v", err)
	}
	outer.RemoteAddr = "198.51.100.7:40000"
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		runH1InspectLoop(outer, proxyClientLeg, proxyUpstreamLeg, "bench.example.com", nil, ProxyIdentity{}, nil)
	}()
	return client, origin, finished
}

// originAnswers reads one request off the origin leg and writes raw verbatim.
func originAnswers(t *testing.T, br *bufio.Reader, origin *tls.Conn, raw string) {
	t.Helper()
	req, err := http.ReadRequest(br)
	if err != nil {
		t.Errorf("origin: read request: %v", err)
		return
	}
	if _, err := io.Copy(io.Discard, req.Body); err != nil {
		t.Errorf("origin: read body: %v", err)
	}
	if _, err := io.WriteString(origin, raw); err != nil {
		t.Errorf("origin: write: %v", err)
	}
}

// clientExchange writes one raw inner request and returns the status and body
// of the response the tunnel delivers for it.
func clientExchange(t *testing.T, client *tls.Conn, br *bufio.Reader, raw string) (status int, body string) {
	t.Helper()
	if _, err := io.WriteString(client, raw); err != nil {
		t.Fatalf("client: write: %v", err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("client: read response: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("client: read body: %v", err)
	}
	return resp.StatusCode, string(b)
}

const (
	interimUpload = "POST /first HTTP/1.1\r\nHost: bench.example.com\r\n" +
		"Expect: 100-continue\r\nContent-Length: 5\r\n\r\nhello"
	interimSecond = "GET /second HTTP/1.1\r\nHost: bench.example.com\r\n\r\n"
	finalFirst    = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst"
	finalSecond   = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond"
)

// TestInspectH1_InterimResponseDoesNotShiftLaterResponses is the DEFECT GATE.
// Before the fix the client received "100 Continue" as the answer to /first and
// the body "first" as the answer to /second.
func TestInspectH1_InterimResponseDoesNotShiftLaterResponses(t *testing.T) {
	for _, tc := range []struct{ name, interim string }{
		{"100 Continue", "HTTP/1.1 100 Continue\r\n\r\n"},
		{"103 Early Hints", "HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, origin, _ := interimTunnel(t)
			go func() {
				obr := bufio.NewReader(origin)
				originAnswers(t, obr, origin, tc.interim+finalFirst)
				originAnswers(t, obr, origin, finalSecond)
			}()

			cbr := bufio.NewReader(client)
			if status, body := clientExchange(t, client, cbr, interimUpload); status != http.StatusOK || body != "first" {
				t.Errorf("/first got status %d body %q, want 200 %q — the interim response was delivered as the final one", status, body, "first")
			}
			if status, body := clientExchange(t, client, cbr, interimSecond); status != http.StatusOK || body != "second" {
				t.Errorf("/second got status %d body %q, want 200 %q — it was paired with an earlier request's response", status, body, "second")
			}
		})
	}
}

// TestInspectH1_NoInterimResponseStillFlows is the NEGATIVE CONTROL: the plain
// two-exchange keep-alive case is unchanged.
func TestInspectH1_NoInterimResponseStillFlows(t *testing.T) {
	client, origin, _ := interimTunnel(t)
	go func() {
		obr := bufio.NewReader(origin)
		originAnswers(t, obr, origin, finalFirst)
		originAnswers(t, obr, origin, finalSecond)
	}()
	cbr := bufio.NewReader(client)
	if status, body := clientExchange(t, client, cbr, interimUpload); status != http.StatusOK || body != "first" {
		t.Errorf("/first got status %d body %q, want 200 %q", status, body, "first")
	}
	if status, body := clientExchange(t, client, cbr, interimSecond); status != http.StatusOK || body != "second" {
		t.Errorf("/second got status %d body %q, want 200 %q", status, body, "second")
	}
}

// TestInspectH1_EndlessInterimResponsesEndTheTunnel pins the bound: an origin
// that never stops sending 1xx must not hold the exchange open, and none of it
// may reach the client as a response.
func TestInspectH1_EndlessInterimResponsesEndTheTunnel(t *testing.T) {
	client, origin, done := interimTunnel(t)
	go func() {
		flood := strings.Repeat("HTTP/1.1 102 Processing\r\n\r\n", maxInspectInterimResponses+1)
		originAnswers(t, bufio.NewReader(origin), origin, flood+finalFirst)
	}()
	if _, err := io.WriteString(client, interimSecond); err != nil {
		t.Fatalf("client: write: %v", err)
	}
	got, _ := io.ReadAll(client) //nolint:errcheck // a close alert or EOF both end the read; the bytes are the assertion
	if len(got) != 0 {
		t.Errorf("client received %q, want nothing — the exchange must fail, not deliver", got)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the inspect loop is still running after an over-long run of interim responses")
	}
}
