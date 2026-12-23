package main

// audit_pin_support_status_test.go — pins apiSupportStatus's last-sweep
// rendering (ui_support.go). supportRetentionLastSweep is process-global and
// the age-retention tests set or zero it without restoring it, so whether the
// status endpoint saw a recorded sweep depended on which of those ran earlier
// in the same binary. This test sets the marker itself and restores it.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestAuditPin_SupportStatusRendersLastSweepAsRFC3339UTC asserts that a
// recorded age sweep is surfaced as an RFC 3339 UTC timestamp, and that the
// never-run marker (0) is surfaced as an empty string rather than the epoch.
func TestAuditPin_SupportStatusRendersLastSweepAsRFC3339UTC(t *testing.T) {
	prevDir := dataDir
	dataDir = t.TempDir()
	prevSweep := supportRetentionLastSweep.Load()
	t.Cleanup(func() {
		dataDir = prevDir
		supportRetentionLastSweep.Store(prevSweep)
	})

	sweep := time.Date(2027, 3, 4, 5, 6, 7, 0, time.UTC)
	supportRetentionLastSweep.Store(sweep.Unix())
	if got, want := auditPinSupportStatus(t).RetentionLastSweep, "2027-03-04T05:06:07Z"; got != want {
		t.Fatalf("retention_last_sweep = %q, want %q", got, want)
	}

	supportRetentionLastSweep.Store(0)
	if got := auditPinSupportStatus(t).RetentionLastSweep; got != "" {
		t.Fatalf("retention_last_sweep with no sweep recorded = %q, want empty", got)
	}
}

func auditPinSupportStatus(t *testing.T) supportStatus {
	t.Helper()
	rec := httptest.NewRecorder()
	apiSupportStatus(rec, roleReq(RoleViewer, http.MethodGet, "/api/support/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer GET code=%d want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	var st supportStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return st
}
