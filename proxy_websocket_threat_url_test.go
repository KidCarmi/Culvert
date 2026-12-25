package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A URL on the threat feed is refused before the proxy dials anything
// (preDispatchBlocked). Adding "Upgrade: websocket" + "Connection: Upgrade" to
// the SAME request must not change that.
//
// Pre-fix, isWebSocketUpgrade(r) exempted the request from the full-URL threat
// check, and handleWebSocket then dialled the listed origin and wrote the whole
// request to it, body included. relayDeclinedUpgrade re-ran the check only on
// the way BACK, and only when the origin declined the upgrade: the client saw a
// block page, but the listed server had already received the request, and a
// listed server that answered 101 was handed a raw two-way tunnel that nothing
// checked at all. The origin of a threat-listed URL is the adversary, so "the
// origin decides" is not a control.
//
// Each case runs the undressed request first as a control: if the plain path
// does not block, the case proves nothing about the dressed one.
func TestWebSocketUpgradeHeaders_DoNotBypassURLThreatBlock(t *testing.T) {
	const payload = "exfiltrated-request-body"
	const tunnelBytes = "bytes-from-the-listed-server"

	var mu sync.Mutex
	var received []string // "<path> <body>" for every request the origin saw
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, r.URL.Path+" "+string(body))
		mu.Unlock()
		if r.URL.Path != "/c2-upgrades" {
			_, _ = io.WriteString(w, "ok") // ignores Upgrade, as most servers do
			return
		}
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close() //nolint:errcheck // test cleanup
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n" + tunnelBytes)
		_ = buf.Flush()
	}))
	defer origin.Close()
	seen := func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(received, "; ")
	}

	allowLoopbackTunnel(t)
	proxyURL := startTestProxy(t) // default-allow, real listener
	// The feed keys a URL as scheme://host/path (no port) and never lists a
	// loopback literal, so the origin is addressed by name.
	withURLThreatFeed(t, map[string]string{
		"http://localhost/c2-declines": "urlhaus",
		"http://localhost/c2-upgrades": "urlhaus",
	})
	_, originPort, err := net.SplitHostPort(origin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	originURL := "http://" + net.JoinHostPort("localhost", originPort)

	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
	}
	post := func(t *testing.T, path string, dressed bool) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, originURL+path, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		if dressed {
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Connection", "Upgrade")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s (dressed=%v): %v", path, dressed, err)
		}
		defer resp.Body.Close() //nolint:errcheck // test cleanup
		// A 101 body is the tunnel itself; bound the read instead of waiting for EOF.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, int64(len(tunnelBytes))))
		return resp.StatusCode, string(body)
	}

	for _, path := range []string{"/c2-declines", "/c2-upgrades"} {
		t.Run(path, func(t *testing.T) {
			mu.Lock()
			received = nil
			mu.Unlock()
			if code, _ := post(t, path, false); code != http.StatusForbidden || seen() != "" {
				t.Fatalf("control: plain POST status = %d, origin saw %q — the case does not exercise a block", code, seen())
			}
			code, body := post(t, path, true)
			if got := seen(); got != "" {
				t.Errorf("Upgrade-dressed POST to a threat-listed URL reached the listed server: it received %q", got)
			}
			if code == http.StatusSwitchingProtocols || strings.Contains(body, tunnelBytes) {
				t.Errorf("Upgrade-dressed POST to a threat-listed URL was given a tunnel (status %d, read %q)", code, body)
			}
			if code != http.StatusForbidden {
				t.Errorf("Upgrade-dressed POST status = %d, want 403 block page", code)
			}
		})
	}
}
