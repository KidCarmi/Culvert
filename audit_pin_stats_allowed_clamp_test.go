package main

// Equivalence-audit pin: the `allowed < 0 → allowed = 0` clamp in
// handleMetrics (metrics.go) and apiStats (ui_config.go). allowed is derived
// as total - blocked - authFail from three process-lifetime counters that no
// test resets. Many refusal paths bump statBlocked or statAuthFail without the
// statTotal increment recordStats makes (a 407, a pre-policy host refusal, a
// connection-limit refusal), so whether the derived value was negative when
// some test happened to scrape /metrics or /api/stats depended on which
// refusal tests the shuffle had run before it. The pin owns the three
// counters, drives both arms on both surfaces, and restores them.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// auditPinSetRequestCounters stores the three request counters and restores
// the previous values on cleanup.
func auditPinSetRequestCounters(t *testing.T, total, blocked, authFail int64) {
	t.Helper()
	prevTotal := atomic.SwapInt64(&statTotal, total)
	prevBlocked := atomic.SwapInt64(&statBlocked, blocked)
	prevAuthFail := atomic.SwapInt64(&statAuthFail, authFail)
	t.Cleanup(func() {
		atomic.StoreInt64(&statTotal, prevTotal)
		atomic.StoreInt64(&statBlocked, prevBlocked)
		atomic.StoreInt64(&statAuthFail, prevAuthFail)
	})
}

// auditPinMetricsRequestCounters scrapes /metrics and returns the four
// culvert_requests_* values it printed (total, allowed, blocked, auth_fail).
func auditPinMetricsRequestCounters(t *testing.T) (total, allowed, blocked, authFail int64) {
	t.Helper()
	prevTok := metricsToken
	metricsToken = ""
	defer func() { metricsToken = prevTok }()
	w := httptest.NewRecorder()
	handleMetrics(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", w.Code)
	}
	vals := map[string]int64{}
	for _, line := range strings.Split(w.Body.String(), "\n") {
		for _, name := range []string{"total", "allowed", "blocked", "auth_fail"} {
			if v, ok := strings.CutPrefix(line, "culvert_requests_"+name+" "); ok {
				n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
				if err != nil {
					t.Fatalf("unparseable culvert_requests_%s value %q", name, v)
				}
				if _, dup := vals[name]; dup {
					t.Fatalf("culvert_requests_%s emitted twice", name)
				}
				vals[name] = n
			}
		}
	}
	for _, name := range []string{"total", "allowed", "blocked", "auth_fail"} {
		if _, ok := vals[name]; !ok {
			t.Fatalf("/metrics is missing culvert_requests_%s", name)
		}
	}
	return vals["total"], vals["allowed"], vals["blocked"], vals["auth_fail"]
}

// auditPinAPIStatsRequestCounters calls GET /api/stats and returns the four
// request counters it reported.
func auditPinAPIStatsRequestCounters(t *testing.T) (total, allowed, blocked, authFail int64) {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/stats", http.NoBody)
	r.RemoteAddr = "127.0.0.1:9999"
	apiStats(w, adminCtx(r))
	if w.Code != http.StatusOK {
		t.Fatalf("/api/stats status = %d, want 200", w.Code)
	}
	var body struct {
		Total    *int64 `json:"total"`
		Allowed  *int64 `json:"allowed"`
		Blocked  *int64 `json:"blocked"`
		AuthFail *int64 `json:"authFail"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode /api/stats: %v", err)
	}
	if body.Total == nil || body.Allowed == nil || body.Blocked == nil || body.AuthFail == nil {
		t.Fatalf("/api/stats is missing a request counter: %s", w.Body.String())
	}
	return *body.Total, *body.Allowed, *body.Blocked, *body.AuthFail
}

// TestAuditPin_RequestsAllowedNeverNegative: when refusals counted outside
// statTotal outnumber it, both surfaces report allowed = 0, never a negative
// counter; otherwise allowed is exactly total - blocked - authFail. Each
// assertion uses the counters the same response printed (one load per
// counter), so a request a leaked listener counts mid-test cannot make it
// inconsistent.
func TestAuditPin_RequestsAllowedNeverNegative(t *testing.T) {
	surfaces := []struct {
		name   string
		scrape func(*testing.T) (int64, int64, int64, int64)
	}{
		{"metrics", auditPinMetricsRequestCounters},
		{"api_stats", auditPinAPIStatsRequestCounters},
	}
	for _, s := range surfaces {
		t.Run(s.name, func(t *testing.T) {
			// Clamp arm: blocked + authFail exceed total by a wide margin.
			auditPinSetRequestCounters(t, 3, 40, 40)
			total, allowed, blocked, authFail := s.scrape(t)
			if total-blocked-authFail >= 0 {
				t.Fatalf("precondition: printed total %d blocked %d authFail %d must derive a negative allowed",
					total, blocked, authFail)
			}
			if allowed != 0 {
				t.Fatalf("allowed = %d with total %d < blocked %d + authFail %d, want the clamp to 0",
					allowed, total, blocked, authFail)
			}

			// Control: a non-negative derivation is reported unclamped.
			auditPinSetRequestCounters(t, 1000, 300, 200)
			total, allowed, blocked, authFail = s.scrape(t)
			if want := total - blocked - authFail; want <= 0 || allowed != want {
				t.Fatalf("allowed = %d, want total %d - blocked %d - authFail %d = %d (> 0)",
					allowed, total, blocked, authFail, want)
			}
		})
	}
}
