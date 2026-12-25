package main

// geoip_memory_fault_chaos150_test.go — the package-main half of CHAOS-150.
//
// internal/geoip contains the fault and latches; these gates prove the latch
// reaches the two surfaces an operator actually watches, and that making
// geoip.Enabled() report false for a degraded reader did not take the signal
// down with the plane.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// withGeoMemFault installs a degraded engine state for the duration of the test
// and restores the seam afterwards, so no later test in this binary inherits it.
func withGeoMemFault(t *testing.T, faults uint64, degraded bool) {
	t.Helper()
	prevFaults, prevEnabled := geoMemFaultsFn, geoEnabledFn
	geoMemFaultsFn = func() (uint64, bool) { return faults, degraded }
	// A degraded engine reports NOT enabled — that is the production coupling
	// under test here, so the stub has to honour it.
	geoEnabledFn = func() bool { return !degraded }
	t.Cleanup(func() { geoMemFaultsFn, geoEnabledFn = prevFaults, prevEnabled })
}

// TestCheckGeoDatabaseForRules_DegradedNamesTheVolumeAndRefusesTheRetryPromise
// is the diagnostics gate. The pre-existing row had exactly two causes — never
// configured, and the load failed — and the second one's operator action
// promises an automatic retry every two minutes. A reader that loaded and then
// lost its mapping has neither cause: nothing retries it, and GEO-1 records why
// this engine has no reload at all. Inheriting the failed-load action would have
// told the operator to wait for something that never happens while the country
// half of policy quietly stops enforcing.
func TestCheckGeoDatabaseForRules_DegradedNamesTheVolumeAndRefusesTheRetryPromise(t *testing.T) {
	withGeoMemFault(t, 1, true)

	rows := checkGeoDatabaseForRules([]PolicyRule{{Name: "plain"}, {Name: "block-ru", DestCountry: []string{"RU"}}})
	if len(rows) != 1 {
		t.Fatalf("want exactly one row, got %+v", rows)
	}
	r := rows[0]
	if r.Code != "geoip_database_for_rules" || r.Status != diagWarn {
		t.Fatalf("unexpected row %+v", r)
	}
	if !strings.Contains(r.Message, "memory mapping faulted") || !strings.Contains(r.Message, "1 contained fault(s)") {
		t.Fatalf("message does not name the fault: %q", r.Message)
	}
	if !strings.Contains(r.Message, `"block-ru"`) {
		t.Fatalf("message must still name the silenced rules: %q", r.Message)
	}
	if !strings.Contains(r.OperatorAction, "restart") || !strings.Contains(r.OperatorAction, "volume") {
		t.Fatalf("action must point at the volume and the restart: %q", r.OperatorAction)
	}
	// The negative control that matters: the failed-LOAD action promises a
	// two-minute automatic retry. This cause must not inherit it.
	if strings.Contains(r.OperatorAction, "every two minutes") {
		t.Fatalf("a degraded mapping must not promise the deferred-load retry: %q", r.OperatorAction)
	}
}

// TestCheckGeoDatabaseForRules_DegradedWithoutCountryRulesStaysSilent is the
// negative control for the row's own contract. The row exists to name rules
// that have stopped matching; a node carrying a database and no country rule
// has nothing silenced, and a WARN there would be noise on every such
// appliance. The fault is still reported — by /metrics, unconditionally.
func TestCheckGeoDatabaseForRules_DegradedWithoutCountryRulesStaysSilent(t *testing.T) {
	withGeoMemFault(t, 1, true)
	if rows := checkGeoDatabaseForRules([]PolicyRule{{Name: "plain"}}); rows != nil {
		t.Fatalf("want no row without a country rule, got %+v", rows)
	}
}

// TestMetrics_GeoSeriesSurviveTheDegradation is the gate for the interaction
// that made this fix dangerous on its own. The whole `culvert_geo_*` block was
// gated on geoip.Enabled(), and a contained fault makes Enabled() false — so
// the first shape of this change deleted every geo series from /metrics at the
// exact moment the plane went dark. A series that disappears does not fire a
// `> 0` alert; it goes stale. The gate is "loaded OR degraded".
func TestMetrics_GeoSeriesSurviveTheDegradation(t *testing.T) {
	withGeoMemFault(t, 3, true)

	rec := httptest.NewRecorder()
	handleMetrics(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("handleMetrics status = %d", rec.Code)
	}
	body := rec.Body.String()

	for _, want := range []string{
		"culvert_geoip_memory_faults_total 3",
		"culvert_geoip_degraded 1",
		"culvert_geo_policy_unresolved_total",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lost %q while the GeoIP plane was degraded", want)
		}
	}
}

// TestMetrics_GeoSeriesAbsentOnANodeWithoutGeoIP is the other half of the same
// contract, and the reason the block is gated at all: a flat 0 from an
// appliance that never configured a .mmdb is indistinguishable from a node
// whose geo rules have stopped enforcing, and every paging rule here is `> 0`.
// The default appliance must emit none of these series.
func TestMetrics_GeoSeriesAbsentOnANodeWithoutGeoIP(t *testing.T) {
	withGeoMemFault(t, 0, false)
	prev := geoEnabledFn
	geoEnabledFn = func() bool { return false }
	t.Cleanup(func() { geoEnabledFn = prev })

	rec := httptest.NewRecorder()
	handleMetrics(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("handleMetrics status = %d", rec.Code)
	}
	body := rec.Body.String()

	for _, unwanted := range []string{
		"culvert_geoip_degraded",
		"culvert_geoip_memory_faults_total",
		"culvert_geo_policy_unresolved_total",
	} {
		if strings.Contains(body, unwanted) {
			t.Errorf("/metrics emitted %q on a node with no GeoIP database", unwanted)
		}
	}
}
