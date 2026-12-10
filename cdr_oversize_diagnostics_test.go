package main

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCDROversizeSkippedRows(t *testing.T) {
	recent := 5 * time.Minute
	on := CDRConfig{Enabled: true, FailMode: "closed", DefaultProfile: "default", MaxFileSizeMB: 20}

	none := []struct {
		name  string
		cfg   CDRConfig
		total int64
		ago   time.Duration
	}{
		{"disabled", CDRConfig{Enabled: false}, 3, recent},
		{"never skipped", on, 0, recent},
		{"older than window", on, 3, cdrOversizeRecentWindow + time.Minute},
	}
	for _, tc := range none {
		if got := cdrOversizeSkippedRows(tc.cfg, tc.total, tc.ago); len(got) != 0 {
			t.Errorf("%s: want no row, got %+v", tc.name, got)
		}
	}

	// An oversize skip is not a fail-mode event: fail_mode closed still warns.
	got := cdrOversizeSkippedRows(on, 3, recent)
	if len(got) != 1 {
		t.Fatalf("recent skip: want 1 row, got %d", len(got))
	}
	c := got[0]
	if c.Code != cdrOversizeRecentCode || c.Status != diagWarn {
		t.Fatalf("unexpected row %+v", c)
	}
	for _, want := range []string{"3 document(s)", "5m0s ago", "20 MB", "may still have blocked"} {
		if !strings.Contains(c.Message, want) {
			t.Errorf("message missing %q: %q", want, c.Message)
		}
	}
	if !strings.Contains(c.OperatorAction, "cdr.max_file_size_mb") || !strings.Contains(c.OperatorAction, "policy") {
		t.Errorf("action must name the cap setting and the policy alternative, got %q", c.OperatorAction)
	}

	// A configured cap above the client's hard 50 MB limit reports the limit
	// that actually applies.
	big := on
	big.MaxFileSizeMB = 200
	if got := cdrOversizeSkippedRows(big, 1, recent); len(got) != 1 || !strings.Contains(got[0].Message, "50 MB") {
		t.Errorf("effective cap: want 50 MB, got %+v", got)
	}
}

// The gate records the timestamp the row reads, the outcome is unchanged, and
// the operator contract carries the row. Not parallel: swaps package globals.
func TestCDRGateOversize_RecordsSkipForDiagnostics(t *testing.T) {
	prevTotal := atomic.LoadInt64(&statCDROversizeSkipped)
	prevLast := atomic.LoadInt64(&cdrOversizeLastMono)
	t.Cleanup(func() {
		atomic.StoreInt64(&statCDROversizeSkipped, prevTotal)
		atomic.StoreInt64(&cdrOversizeLastMono, prevLast)
	})
	atomic.StoreInt64(&cdrOversizeLastMono, 0)
	cfg := CDRConfig{Enabled: true, DefaultProfile: "default", MaxFileSizeMB: 1}
	withActiveCDRConfig(t, cfg)

	if got := checkCDROversizeSkipped(); len(got) != 0 {
		t.Fatalf("row present before any skip: %+v", got)
	}
	if res := cdrGateOversize(make([]byte, 10), cfg, 0, "example.test"); res != nil {
		t.Fatalf("small body gated: %+v", res)
	}
	if atomic.LoadInt64(&cdrOversizeLastMono) != 0 {
		t.Fatal("an in-cap document recorded a skip")
	}

	res := cdrGateOversize(make([]byte, 2<<20), cfg, 0, "example.test")
	if res == nil || res.Outcome != cdrPass || res.Status != "SKIPPED_OVERSIZE" {
		t.Fatalf("oversize outcome changed: %+v", res)
	}
	if c := findDiagnosticCheck(buildOperatorContract(), cdrOversizeRecentCode); c == nil || c.Status != diagWarn {
		t.Fatalf("operator contract missing the warn row after a skip: %+v", c)
	}
}

// Sluice answering file_too_large is the other oversize path; it records too
// and stays a pass, not a fail-mode outcome.
func TestCDRHandleCallError_FileTooLargeRecordsSkip(t *testing.T) {
	prevTotal := atomic.LoadInt64(&statCDROversizeSkipped)
	prevLast := atomic.LoadInt64(&cdrOversizeLastMono)
	t.Cleanup(func() {
		atomic.StoreInt64(&statCDROversizeSkipped, prevTotal)
		atomic.StoreInt64(&cdrOversizeLastMono, prevLast)
	})
	atomic.StoreInt64(&cdrOversizeLastMono, 0)
	cfg := CDRConfig{Enabled: true, FailMode: "closed", DefaultProfile: "default"}
	res := cdrHandleCallError(errFileTooLargeForTest{}, "default", "full", 1, cfg)
	if res.Outcome != cdrPass || res.Status != "SKIPPED_OVERSIZE" {
		t.Fatalf("file_too_large outcome changed: %+v", res)
	}
	if atomic.LoadInt64(&cdrOversizeLastMono) == 0 {
		t.Fatal("file_too_large did not record its timestamp")
	}
}

type errFileTooLargeForTest struct{}

func (errFileTooLargeForTest) Error() string { return "file_too_large: test" }
