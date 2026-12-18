package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestScanSidecarWindowRows(t *testing.T) {
	if got := scanSidecarWindowRows(0, time.Minute, 5<<20); len(got) != 0 {
		t.Fatalf("no refusal: want no row, got %+v", got)
	}
	if got := scanSidecarWindowRows(4, scanSidecarWindowRecent+time.Minute, 5<<20); len(got) != 0 {
		t.Fatalf("refusal older than the window: want no row, got %+v", got)
	}

	got := scanSidecarWindowRows(4, 90*time.Second, 5<<20)
	if len(got) != 1 {
		t.Fatalf("recent refusal: want 1 row, got %d", len(got))
	}
	c := got[0]
	if c.Code != scanSidecarWindowCode || c.Status != diagWarn {
		t.Fatalf("unexpected row %+v", c)
	}
	for _, want := range []string{"4 response body(ies)", "UNSCANNED", "1m30s ago", "up to 5 MiB"} {
		if !strings.Contains(c.Message, want) {
			t.Errorf("message missing %q: %q", want, c.Message)
		}
	}
	for _, want := range []string{"security.max_scan_mb", "at least 5 MiB", "clears 24h"} {
		if !strings.Contains(c.OperatorAction, want) {
			t.Errorf("action missing %q: %q", want, c.OperatorAction)
		}
	}

	if got := scanSidecarWindowRows(1, time.Second, 1500); !strings.Contains(got[0].Message, "up to 1500 bytes") {
		t.Errorf("non-MiB window: got %q", got[0].Message)
	}
}

// End to end: outside sidecar mode the row never appears; in sidecar mode a 413
// from the sidecar puts it on the operator contract. Not parallel: swaps the
// remote-scanner global and restores it.
func TestCheckScanSidecarWindow_OperatorContract(t *testing.T) {
	orig := globalRemoteScanner
	t.Cleanup(func() { globalRemoteScanner = orig })

	globalRemoteScanner = &RemoteScanner{} // zero value: local mode
	if got := checkScanSidecarWindow(); len(got) != 0 {
		t.Fatalf("local mode: want no row, got %+v", got)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "scan body exceeds this scanner's window", http.StatusRequestEntityTooLarge)
	}))
	t.Cleanup(srv.Close)
	globalRemoteScanner = &RemoteScanner{}
	globalRemoteScanner.Init(srv.URL)
	if res := globalRemoteScanner.ScanBody([]byte("payload"), ""); res != nil {
		t.Fatalf("fail-open posture changed: got %+v", res)
	}
	found := false
	for _, c := range buildOperatorContract().Checks {
		if c.Code == scanSidecarWindowCode {
			found = true
			if c.Status != diagWarn || strings.Contains(c.Message, srv.URL) || strings.Contains(c.OperatorAction, srv.URL) {
				t.Fatalf("row must warn and never name the sidecar URL: %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("sidecar mode after a 413: operator contract lacks the " + scanSidecarWindowCode + " row")
	}
}
