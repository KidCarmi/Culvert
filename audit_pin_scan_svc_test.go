package main

// audit_pin_scan_svc_test.go — pins scanSvcOversizeLogAllowed's suppression
// branch (scan_svc.go). The throttle stamp is process-global, so a refusal was
// suppressed only when another oversize test had logged less than a minute
// earlier in the same binary; the coverage-equivalence audit saw the branch
// flip with test order and speed. This test sets the stamp itself.

import (
	"testing"
	"time"
)

// TestAuditPin_ScanSvcOversizeLogIsRateLimited: within the interval a refusal
// is not logged and the stamp is left alone; once the interval has passed (or
// nothing was ever logged) the next refusal is logged and re-stamps.
func TestAuditPin_ScanSvcOversizeLogIsRateLimited(t *testing.T) {
	prev := lastScanSvcOversizeLog.Load()
	t.Cleanup(func() { lastScanSvcOversizeLog.Store(prev) })

	recent := time.Now().UnixNano()
	lastScanSvcOversizeLog.Store(recent)
	if scanSvcOversizeLogAllowed() {
		t.Fatal("a refusal logged just now must suppress the next log line")
	}
	if got := lastScanSvcOversizeLog.Load(); got != recent {
		t.Fatalf("a suppressed refusal moved the stamp %d -> %d; the window would never close under load", recent, got)
	}

	stale := time.Now().Add(-2 * scanSvcOversizeLogInterval).UnixNano()
	lastScanSvcOversizeLog.Store(stale)
	if !scanSvcOversizeLogAllowed() {
		t.Fatal("a refusal after the interval has passed must be logged")
	}
	if got := lastScanSvcOversizeLog.Load(); got <= stale {
		t.Fatalf("an allowed log did not re-stamp the throttle (stamp %d, was %d)", got, stale)
	}

	lastScanSvcOversizeLog.Store(0)
	if !scanSvcOversizeLogAllowed() {
		t.Fatal("the first refusal ever must be logged")
	}
}
