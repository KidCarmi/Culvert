package main

// audit_pin_inspect_dpi_gate_test.go — pins the local DPI scan on the SSL
// inspection path (proxy_tunnel.go scanInspectBody, the safeDPIScan call under
// the `!remoteScan && ... && dpiScanner.Enabled() && isTextContentType(ct)`
// gate). No test drove that gate on purpose: every scanInspectBody fixture used
// a binary content type or a read error, so the scan ran only when some other
// call happened to reach it with a text body while a test had the DPI scanner
// enabled. One of three shuffled runs did, the other two did not, and the
// coverage-equivalence audit saw the block flip. The pin drives the gate
// directly with the scanners it owns.

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/KidCarmi/Culvert/internal/reqlog"
)

func inspectTextScan(t *testing.T, body string) (scanBodyOutcome, *spyResponder, []byte) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://docs.example.com/page.txt", http.NoBody)
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader([]byte(body))),
	}
	br := &spyResponder{}
	out := scanInspectBody(req, req, resp, br, nil, ProxyIdentity{ClientIP: "198.51.100.12"}, "docs.example.com", nil, nil)
	var delivered []byte
	if out == scanClean {
		var err error
		if delivered, err = io.ReadAll(resp.Body); err != nil {
			t.Fatalf("read the scanned body back: %v", err)
		}
		_ = resp.Body.Close()
	}
	return out, br, delivered
}

// TestAuditPin_InspectDPIScansTextBodies: with local DPI enabled (no remote
// scanner, host not bypassed) a text body that matches no pattern is scanned
// and delivered intact, and one that matches is blocked through the responder
// and counted as a DPI block.
func TestAuditPin_InspectDPIScansTextBodies(t *testing.T) {
	withScanLimit(t, 4096) // owns globalSecScanner and a fresh dpiScanner
	prevRemote := globalRemoteScanner
	globalRemoteScanner = &RemoteScanner{} // local path: remote scan disabled
	t.Cleanup(func() { globalRemoteScanner = prevRemote })
	t.Cleanup(reqlog.SwapRingForTest()) // the block is logged as a request entry
	if err := dpiScanner.Add(`auditpin-dpi-[0-9]+`); err != nil {
		t.Fatalf("enable dpi: %v", err)
	}

	const clean = "an ordinary text page"
	out, br, got := inspectTextScan(t, clean)
	if out != scanClean || br.calls != 0 || string(got) != clean {
		t.Fatalf("non-matching text body: outcome=%v responder calls=%d delivered=%q, want clean, 0, the body intact", out, br.calls, got)
	}

	before := atomic.LoadInt64(&statDPIBlocked)
	out, br, _ = inspectTextScan(t, "text carrying auditpin-dpi-42 in it")
	if out != scanBlocked || br.calls != 1 {
		t.Fatalf("matching text body: outcome=%v responder calls=%d, want blocked through the responder once", out, br.calls)
	}
	if n := atomic.LoadInt64(&statDPIBlocked); n != before+1 {
		t.Fatalf("statDPIBlocked moved %d -> %d, want exactly one DPI block counted", before, n)
	}
}
