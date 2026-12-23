package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/autoexclude"
)

// surgeClock is a deterministic clock for the surge detector (no time.Sleep, so
// the tests are shuffle-safe under the determinism gate).
type surgeClock struct{ t time.Time }

func (c *surgeClock) now() time.Time { return c.t }

// swapAutoExcludeSurge isolates the process-wide surge detector for a test and
// restores it on cleanup (the swapAutoExclude fence-pollution discipline).
func swapAutoExcludeSurge(t *testing.T, now func() time.Time) {
	t.Helper()
	prev := autoExcludeSurge
	autoExcludeSurge = autoexclude.NewSurgeDetector(now)
	t.Cleanup(func() { autoExcludeSurge = prev })
}

// The detector's own contract tests (TestSurgeDetector_*) live beside the
// engine in internal/autoexclude/surge_test.go.

// TestRecordAutoExclude_SurgeAlertOnRateSpike pins the wiring: a burst of
// promotions within one window fires exactly one aggregate surge alert
// (counter + audit + /metrics), independent of the per-host learn alerts.
func TestRecordAutoExclude_SurgeAlertOnRateSpike(t *testing.T) {
	swapAutoExclude(t, autoexclude.Config{ConfirmN: 1})
	swapProfiles(t)
	clk := &surgeClock{t: time.Unix(1_700_000_000, 0)}
	swapAutoExcludeSurge(t, clk.now)

	before := autoExcludeSurge.Fired()
	baseline := time.Now().UnixMilli()
	fo, _ := bindFailOpenProfile(t, "fo", "fail-open")

	// Promote autoexclude.SurgeThreshold DISTINCT hosts within the (frozen) window.
	for i := 0; i < autoexclude.SurgeThreshold; i++ {
		host := fmt.Sprintf("h%d.surge.example", i)
		recordAutoExclude(fo, host, autoExReasonUnsupported, ProxyIdentity{ClientIP: "198.51.100.1", Identity: "u"})
	}

	if got := autoExcludeSurge.Fired(); got != before+1 {
		t.Fatalf("surge counter = %d, want %d (exactly one aggregate alert for the window)", got, before+1)
	}
	found := false
	for _, e := range auditGet() {
		if e.TS >= baseline && e.Action == "decryption.autoexclude.surge" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no decryption.autoexclude.surge audit entry after the rate spike")
	}
	rw := httptest.NewRecorder()
	handleMetrics(rw, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
	if !strings.Contains(rw.Body.String(), "culvert_decrypt_autoexclude_surge_total") {
		t.Fatal("/metrics missing culvert_decrypt_autoexclude_surge_total")
	}
}
