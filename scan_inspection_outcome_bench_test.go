package main

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/KidCarmi/Culvert/internal/reqlog"
	"github.com/KidCarmi/Culvert/internal/scanner"
	"github.com/KidCarmi/Culvert/internal/secscan"
)

// F-018 puts one string constant on the request-log record and names the
// branch the scan stage already takes. These measure the two places that
// could have paid for it: the record build every logged request runs, and the
// inspect-path scan stage every buffered response runs.
//
// Run:
//
//	go test -run '^$' -bench 'BenchmarkRequestLogRecord|BenchmarkInspectScanStage|BenchmarkHTTPScanStage' -benchmem -count 6 .

func benchRequestLog(b *testing.B) {
	b.Helper()
	if logger == nil {
		logger = log.New(io.Discard, "", log.LstdFlags)
	}
	b.Cleanup(reqlog.SwapRingForTest())
}

// The record as every decision-time row builds it: no outcome.
func BenchmarkRequestLogRecord(b *testing.B) {
	benchRequestLog(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		persistLogEntry("203.0.113.7", "GET", "bench.example.com", "OK",
			"allow-corp-saas", "Allow", "alice@corp.example", 0, 0, 0, "", "", AuthLogFields{})
	}
}

// The record as a scan-stage row builds it: outcome set.
func BenchmarkRequestLogRecordInspection(b *testing.B) {
	benchRequestLog(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		persistLogEntry("203.0.113.7", "GET", "bench.example.com", "OK",
			"allow-corp-saas", "Allow", "alice@corp.example", 0, 0, 0, "inspect", "", AuthLogFields{Inspection: secscan.OutcomeScannedClean})
	}
}

// benchInspectStage is the one line that differs between the revision before
// the outcome existed and this one (the trailing tracker argument).
func benchInspectStage(req *http.Request, resp *http.Response, br blockResponder, id ProxyIdentity, track *inspectionTrack) scanBodyOutcome {
	return scanInspectBody(req, req, resp, br, nil, id, "bench.example.com", nil, track)
}

type benchResponder struct{}

func (benchResponder) blockBeforeResponse(string, string) {}

// One inspected response through the scan stage with a clean local engine:
// buffer, decompress check, magic checks, hash, verdict-cache hit, reassemble.
func BenchmarkInspectScanStage(b *testing.B) {
	if logger == nil {
		logger = log.New(io.Discard, "", log.LstdFlags)
	}
	origSec, origDPI, origRemote := globalSecScanner, dpiScanner, globalRemoteScanner
	sc := secscan.New(secscan.Deps{Clam: cleanClam{}})
	sc.Init("", 1<<20, nil)
	globalSecScanner, dpiScanner, globalRemoteScanner = sc, scanner.New(1<<20), &RemoteScanner{}
	b.Cleanup(func() {
		sc.WaitStatusProbe()
		globalSecScanner, dpiScanner, globalRemoteScanner = origSec, origDPI, origRemote
	})

	body := bytes.Repeat([]byte("ordinary response bytes "), 170) // ~4 KiB
	req := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "https://bench.example.com/a.bin", http.NoBody)
	id := ProxyIdentity{ClientIP: "198.51.100.30"}
	hdr := http.Header{"Content-Type": []string{"application/octet-stream"}}
	rd := bytes.NewReader(body)
	resp := &http.Response{StatusCode: http.StatusOK, Header: hdr, ContentLength: int64(len(body))}
	var track inspectionTrack

	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rd.Reset(body)
		resp.Body = io.NopCloser(rd)
		if benchInspectStage(req, resp, benchResponder{}, id, &track) != scanClean {
			b.Fatal("clean body not delivered")
		}
	}
}

// benchHTTPStage is the one line that differs between the revision before the
// follow-up row existed and this one (the trailing tracker argument, and the
// read of its final outcome that handleHTTP makes after the relay).
func benchHTTPStage(w http.ResponseWriter, r *http.Request, resp *http.Response, id ProxyIdentity) (handled, exception bool) {
	var track httpScanTrack
	handled, _ = scanHTTPResponseTracked(w, r, resp, id, &track)
	return handled, scanExceptionOutcome(track.final())
}

// One plain-HTTP response through the scan stage with a clean local engine —
// the ordinary scanned response, for which the follow-up row must cost
// nothing: no allocation for the tracker, no row.
func BenchmarkHTTPScanStage(b *testing.B) {
	if logger == nil {
		logger = log.New(io.Discard, "", log.LstdFlags)
	}
	origSec, origRemote := globalSecScanner, globalRemoteScanner
	sc := secscan.New(secscan.Deps{Clam: cleanClam{}})
	sc.Init("", 1<<20, nil)
	globalSecScanner, globalRemoteScanner = sc, &RemoteScanner{}
	b.Cleanup(func() {
		sc.WaitStatusProbe()
		globalSecScanner, globalRemoteScanner = origSec, origRemote
	})

	body := bytes.Repeat([]byte("ordinary response bytes "), 170) // ~4 KiB
	req := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "http://bench.example.com/a.bin", http.NoBody)
	id := ProxyIdentity{ClientIP: "198.51.100.31"}
	hdr := http.Header{"Content-Type": []string{"application/octet-stream"}}
	rd := bytes.NewReader(body)
	resp := &http.Response{StatusCode: http.StatusOK, Header: hdr, ContentLength: int64(len(body))}
	w := httptest.NewRecorder()

	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rd.Reset(body)
		resp.Body = io.NopCloser(rd)
		if handled, exception := benchHTTPStage(w, req, resp, id); handled || exception {
			b.Fatal("clean body not forwarded as an ordinary response")
		}
	}
}
