package main

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileblock"
	"github.com/KidCarmi/Culvert/internal/secscan"
)

// An inspected HTTP/1.1 response the proxy stops wanting, because the client
// left or because Culvert blocked it, must release the origin at once. Closing
// a body parsed off a raw connection first reads the REST of it, so the proxy
// used to download everything nobody would receive, and on the block paths it
// did that before writing the block page.

// abandonedOriginRun is how long the origin streams when nobody stops it.
const abandonedOriginRun = 4 * time.Second

// startEndlessOrigin serves head, then keeps streaming until its client goes or
// abandonedOriginRun passes. stopped receives how long it was kept busy.
func startEndlessOrigin(t *testing.T, contentType, head string) (addr string, stopped <-chan time.Duration) {
	t.Helper()
	ch := make(chan time.Duration, 1)
	chunk := []byte(strings.Repeat("ordinary text ", 2048))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		begin := time.Now()
		defer func() { ch <- time.Since(begin) }()
		w.Header().Set("Content-Type", contentType)
		_, _ = io.WriteString(w, head)
		for time.Since(begin) < abandonedOriginRun && r.Context().Err() == nil {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(2 * time.Millisecond)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), ch
}

// setInspectScanner turns content scanning on with a 4 KiB window, or off.
func setInspectScanner(t *testing.T, on bool) {
	t.Helper()
	withScanLimit(t, 4096)
	if !on {
		globalSecScanner = secscan.New(secscan.Deps{}) // withScanLimit restores it
	}
	if bodyNeedsBuffering("text/plain") != on {
		t.Fatalf("fixture: scanner active = %v, want %v", !on, on)
	}
}

func blockExeForTest(t *testing.T, block bool) {
	t.Helper()
	if !block {
		return
	}
	prev := fileBlocker
	fileBlocker = fileblock.NewBlocker()
	t.Cleanup(func() { fileBlocker = prev })
	fileBlocker.Add(".exe")
}

func requireReleasedEarly(t *testing.T, answered, busy time.Duration) {
	t.Helper()
	if answered > abandonedOriginRun/2 {
		t.Errorf("the answer took %s: it waited for a body nobody would receive", answered)
	}
	if busy > abandonedOriginRun/2 {
		t.Errorf("the origin was kept streaming for %s after its response was abandoned", busy)
	}
}

func TestInspectH1_AbandonedResponseReleasesTheOrigin(t *testing.T) {
	for _, tc := range []struct {
		name, path, contentType, head string
		scanner                       bool
		wantStatus                    int
	}{
		{"client leaves, no scanner", "/stream", "text/plain", "", false, http.StatusOK},
		{"client leaves, scanner on", "/stream", "text/plain", "", true, http.StatusOK},
		{"file type blocked", "/setup.exe", "application/octet-stream", "", false, http.StatusForbidden},
		{"disguised program blocked", "/notes.txt", "text/plain", "MZ" + strings.Repeat("\x00", 6000), false, http.StatusForbidden},
		{"pattern blocked", "/stream", "text/plain", "abandoned-body-needle ", true, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allowLoopbackTunnel(t)
			_, roots := setupInspectCA(t)
			proxyURL := startTestProxy(t)
			inspectRule(true)
			setInspectScanner(t, tc.scanner)
			blockExeForTest(t, tc.path == "/setup.exe")
			if tc.wantStatus == http.StatusForbidden && tc.scanner {
				if err := dpiScanner.Add("abandoned-body-needle"); err != nil {
					t.Fatal(err)
				}
			}
			origin, stopped := startEndlessOrigin(t, tc.contentType, tc.head)

			var conn *tls.Conn
			conn, _ = connectTLSWithProto(t, proxyURL.Host, origin, "inspect.test", roots, []string{"http/1.1"})
			defer conn.Close()
			begin := time.Now()
			if _, err := io.WriteString(conn, "GET "+tc.path+" HTTP/1.1\r\nHost: "+origin+"\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil) //nolint:bodyclose // the connection is closed instead: that is the client leaving
			if err != nil {
				t.Fatalf("no answer after %s: %v", time.Since(begin), err)
			}
			answered := time.Since(begin)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			if tc.wantStatus == http.StatusOK {
				if _, err := io.CopyN(io.Discard, resp.Body, 64<<10); err != nil {
					t.Fatal(err)
				}
				_ = conn.Close()
			}
			requireReleasedEarly(t, answered, <-stopped)
		})
	}
}

// A response that IS delivered keeps the origin connection for the next one.
func TestInspectH1_DeliveredResponsesKeepTheOriginConnection(t *testing.T) {
	for _, scannerOn := range []bool{false, true} {
		allowLoopbackTunnel(t)
		_, roots := setupInspectCA(t)
		proxyURL := startTestProxy(t)
		inspectRule(true)
		setInspectScanner(t, scannerOn)
		body := strings.Repeat("ordinary text ", 4096) // past the scan window
		peers := make(chan string, 4)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			peers <- r.RemoteAddr
			w.Header().Set("Content-Type", "text/plain")
			if r.URL.Path == "/chunked" {
				w.(http.Flusher).Flush()
			}
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(srv.Close)
		origin := srv.Listener.Addr().String()
		conn, _ := connectTLSWithProto(t, proxyURL.Host, origin, "inspect.test", roots, []string{"http/1.1"})
		t.Cleanup(func() { _ = conn.Close() })
		br := bufio.NewReader(conn)
		first := ""
		for _, path := range []string{"/plain", "/chunked", "/plain", "/chunked"} {
			if _, err := io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: "+origin+"\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("scanner=%v %s: %v", scannerOn, path, err)
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || string(got) != body {
				t.Fatalf("scanner=%v %s: %d bytes, err %v; want %d intact", scannerOn, path, len(got), err, len(body))
			}
			if peer := <-peers; first == "" {
				first = peer
			} else if peer != first {
				t.Errorf("scanner=%v %s: a new origin connection was opened", scannerOn, path)
			}
		}
	}
}
