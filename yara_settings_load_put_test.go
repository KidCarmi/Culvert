package main

// Regression tests for the yara_* AdminSettings group (ADR-0066 T1 audit):
// the restart/restore load path must hold persisted values to the admin PUT's
// bounds, and a partial PUT must keep the fields it omits. Globals touched are
// restored via t.Cleanup.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// resetYARARefusedPersisted restores the load-refusal marker the diagnostics
// row reads.
func resetYARARefusedPersisted(t *testing.T) {
	t.Helper()
	prev := yaraRefusedPersisted.Load()
	t.Cleanup(func() { yaraRefusedPersisted.Store(prev) })
}

// TestYARASettings_LoadRefusesOutOfRangeValues: applyAdminYARA (the restart /
// restore path) used to install persisted values with only a `> 0` / `!= ""`
// check, while the admin PUT (validateYARASettings) rejects them. A restored
// backup or hand-edited admin_settings.json could therefore widen the in-flight
// cap past 500 (relaxing the fail-closed saturation control) or install a
// non-enum posture string that GET reports verbatim while the data path
// enforces fail_closed. Each such value must be refused individually, the field
// keeping its current (default) value, and the refusal surfaced in diagnostics.
func TestYARASettings_LoadRefusesOutOfRangeValues(t *testing.T) {
	resetYARASettings(t)
	resetYARARefusedPersisted(t)
	// Start from the init() defaults.
	yaraSetEnabled(true)
	yaraSetTimeoutSecs(5)
	yaraSetMaxInflight(50)
	yaraSetOnTimeout(yaraFailClosed)
	yaraSetOnSaturation(yaraFailOpenWithAlert)
	yaraSetAlertDegraded(false)

	s := AdminSettings{
		YARASettingsSaved: true,
		YARAEnabled:       true,
		YARATimeoutSecs:   3600,
		YARAMaxInflight:   1_000_000,
		YARAOnTimeout:     "FAIL_OPEN",
		YARAOnSaturation:  yaraFailClosed,
		YARAAlertDegraded: true,
	}
	// CONTROL: the admin API refuses exactly this posture.
	if err := validateYARASettings(s.YARATimeoutSecs, s.YARAMaxInflight, s.YARAOnTimeout, s.YARAOnSaturation); err == nil {
		t.Fatal("control: validateYARASettings accepted the out-of-range posture")
	}
	applyAdminYARA(&s)

	if got := yaraGetMaxInflight(); got < 1 || got > 500 {
		t.Errorf("load installed max_inflight=%d; the PUT contract is [1,500]", got)
	}
	if got := yaraGetTimeoutSecs(); got < 1 || got > 60 {
		t.Errorf("load installed timeout_secs=%d; the PUT contract is [1,60]", got)
	}
	if got := yaraGetOnTimeout(); got != yaraFailClosed && got != yaraFailOpenWithAlert {
		t.Errorf("load installed on_timeout=%q (GET/status report it verbatim; enforcement treats it as fail_closed)", got)
	}
	// Refused fields keep the current value exactly.
	if got := yaraGetMaxInflight(); got != 50 {
		t.Errorf("refused max_inflight: want the current 50 kept, got %d", got)
	}
	if got := yaraGetTimeoutSecs(); got != 5 {
		t.Errorf("refused timeout_secs: want the current 5 kept, got %d", got)
	}
	if got := yaraGetOnTimeout(); got != yaraFailClosed {
		t.Errorf("refused on_timeout: want the current %q kept, got %q", yaraFailClosed, got)
	}
	// In-range fields in the same file are still applied (per-field refusal,
	// not whole-group).
	if got := yaraGetOnSaturation(); got != yaraFailClosed {
		t.Errorf("valid on_saturation: want %q applied, got %q", yaraFailClosed, got)
	}
	if !yaraGetEnabled() || !yaraGetAlertDegraded() {
		t.Errorf("valid booleans: want enabled/alert_degraded true, got %v/%v", yaraGetEnabled(), yaraGetAlertDegraded())
	}

	// Diagnostics names the refused fields (never the raw file values).
	c := checkYARAEnginePosture()
	if c.Status != diagWarn {
		t.Errorf("diagnostics: want warn after a refused load, got %q (%s)", c.Status, c.Message)
	}
	for _, f := range []string{"timeout_secs", "max_inflight", "on_timeout"} {
		if !strings.Contains(c.Message, f) {
			t.Errorf("diagnostics message does not name refused field %s: %s", f, c.Message)
		}
	}
	if strings.Contains(c.Message, "on_saturation") || strings.Contains(c.Message, "FAIL_OPEN") {
		t.Errorf("diagnostics message names an accepted field or echoes a raw file value: %s", c.Message)
	}

	// A successful PUT clears the refusal marker.
	body := []byte(`{"timeout_secs":7}`)
	w := httptest.NewRecorder()
	apiSecYARASettings(w, newAdminRequest(http.MethodPut, "/api/security-scan/yara/settings", body))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT: want 200, got %d: %s", w.Code, w.Body.String())
	}
	if yaraRefusedPersisted.Load() != nil {
		t.Error("a successful settings PUT must clear the load-refusal marker")
	}
}

// TestYARASettings_LoadAcceptsBoundaryValues is the positive control: the
// inclusive bounds and both postures load unchanged, and an absent (zero /
// empty) field keeps the current value without being reported as refused.
func TestYARASettings_LoadAcceptsBoundaryValues(t *testing.T) {
	resetYARASettings(t)
	resetYARARefusedPersisted(t)
	yaraSetTimeoutSecs(5)
	yaraSetMaxInflight(50)
	yaraSetOnTimeout(yaraFailClosed)
	yaraSetOnSaturation(yaraFailClosed)

	applyAdminYARA(&AdminSettings{
		YARASettingsSaved: true, YARAEnabled: true,
		YARATimeoutSecs: yaraTimeoutSecsMax, YARAMaxInflight: yaraMaxInflightMax,
		YARAOnTimeout: yaraFailOpenWithAlert, YARAAlertDegraded: true,
	})
	if yaraGetTimeoutSecs() != 60 || yaraGetMaxInflight() != 500 || yaraGetOnTimeout() != yaraFailOpenWithAlert {
		t.Errorf("boundary values not applied: timeout=%d max_inflight=%d on_timeout=%q",
			yaraGetTimeoutSecs(), yaraGetMaxInflight(), yaraGetOnTimeout())
	}
	if yaraGetOnSaturation() != yaraFailClosed {
		t.Errorf("absent on_saturation must keep the current value, got %q", yaraGetOnSaturation())
	}
	if yaraRefusedPersisted.Load() != nil {
		t.Errorf("in-range load recorded a refusal: %q", *yaraRefusedPersisted.Load())
	}

	applyAdminYARA(&AdminSettings{YARASettingsSaved: true, YARATimeoutSecs: yaraTimeoutSecsMin, YARAMaxInflight: -1})
	if yaraGetTimeoutSecs() != 1 {
		t.Errorf("lower bound timeout not applied, got %d", yaraGetTimeoutSecs())
	}
	if yaraGetMaxInflight() != 500 {
		t.Errorf("negative max_inflight must be refused and the current value kept, got %d", yaraGetMaxInflight())
	}
	if p := yaraRefusedPersisted.Load(); p == nil || *p != "max_inflight" {
		t.Errorf("negative max_inflight must be recorded as refused, got %v", p)
	}
}

// TestYARASettings_PartialPUTKeepsOmittedFields: the published OpenAPI
// SetYARASettings schema marks no property required. A spec-valid body that
// omits the two booleans used to decode them as false, so "tune the timeout"
// also turned the YARA engine OFF and silenced degraded alerts — 200 OK, no
// error. Omitted fields must keep their current value.
func TestYARASettings_PartialPUTKeepsOmittedFields(t *testing.T) {
	resetYARASettings(t)
	resetYARARefusedPersisted(t)
	yaraSetEnabled(true)
	yaraSetAlertDegraded(true)

	body := []byte(`{"timeout_secs":10,"max_inflight":50,"on_timeout":"fail_closed","on_saturation":"fail_closed"}`)
	w := httptest.NewRecorder()
	apiSecYARASettings(w, newAdminRequest(http.MethodPut, "/api/security-scan/yara/settings", body))
	if w.Code != http.StatusOK && w.Code != http.StatusBadRequest {
		t.Fatalf("unexpected status %d: %s", w.Code, w.Body.String())
	}
	if w.Code == http.StatusOK && (!yaraGetEnabled() || !yaraGetAlertDegraded()) {
		t.Errorf("PUT omitting enabled/alert_degraded returned 200 and set enabled=%v alert_degraded=%v (want unchanged true/true, or a 400)",
			yaraGetEnabled(), yaraGetAlertDegraded())
	}
}

// TestYARASettings_PartialPUTMergesValidatesAndAudits pins the merge contract:
// a supplied field changes, every omitted field keeps its live value, the
// response and audit reflect the merged posture, and an invalid supplied
// field is still a 400 with nothing applied.
func TestYARASettings_PartialPUTMergesValidatesAndAudits(t *testing.T) {
	resetYARASettings(t)
	resetYARARefusedPersisted(t)
	yaraSetEnabled(true)
	yaraSetTimeoutSecs(5)
	yaraSetMaxInflight(41)
	yaraSetOnTimeout(yaraFailOpenWithAlert)
	yaraSetOnSaturation(yaraFailClosed)
	yaraSetAlertDegraded(false)

	put := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		apiSecYARASettings(w, newAdminRequest(http.MethodPut, "/api/security-scan/yara/settings", []byte(body)))
		return w
	}

	// Only the timeout is supplied (unique discriminator 37 for the audit lookup).
	if w := put(`{"timeout_secs":37}`); w.Code != http.StatusOK {
		t.Fatalf("partial PUT: want 200, got %d: %s", w.Code, w.Body.String())
	} else if !strings.Contains(w.Body.String(), `"max_inflight":41`) || !strings.Contains(w.Body.String(), `"enabled":true`) {
		t.Errorf("response must carry the merged posture, got %s", w.Body.String())
	}
	if yaraGetTimeoutSecs() != 37 || yaraGetMaxInflight() != 41 || !yaraGetEnabled() ||
		yaraGetOnTimeout() != yaraFailOpenWithAlert || yaraGetOnSaturation() != yaraFailClosed || yaraGetAlertDegraded() {
		t.Errorf("merge: got enabled=%v timeout=%d max=%d on_timeout=%q on_sat=%q alert=%v",
			yaraGetEnabled(), yaraGetTimeoutSecs(), yaraGetMaxInflight(), yaraGetOnTimeout(), yaraGetOnSaturation(), yaraGetAlertDegraded())
	}
	var found bool
	for _, e := range auditGet() {
		if e.Action == "security.yara_settings" && strings.Contains(e.After, `"timeout_secs":37`) {
			found = true
			if !strings.Contains(e.Before, `"timeout_secs":5`) || !strings.Contains(e.After, `"enabled":true`) ||
				!strings.Contains(e.After, `"max_inflight":41`) {
				t.Errorf("audit diff does not reflect the actual change: before=%s after=%s", e.Before, e.After)
			}
			break
		}
	}
	if !found {
		t.Error("no security.yara_settings audit entry for the partial PUT")
	}

	// Explicit false is honoured (omission ≠ false).
	if w := put(`{"enabled":false}`); w.Code != http.StatusOK || yaraGetEnabled() {
		t.Errorf("explicit enabled=false: code=%d enabled=%v", w.Code, yaraGetEnabled())
	}
	yaraSetEnabled(true)

	// An invalid supplied field is still refused with nothing applied.
	for _, body := range []string{`{"max_inflight":501}`, `{"on_saturation":"FAIL_OPEN"}`, `{"timeout_secs":0}`} {
		if w := put(body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d", body, w.Code)
		}
	}
	if yaraGetMaxInflight() != 41 || yaraGetOnSaturation() != yaraFailClosed || yaraGetTimeoutSecs() != 37 {
		t.Errorf("a refused PUT changed the posture: max=%d on_sat=%q timeout=%d",
			yaraGetMaxInflight(), yaraGetOnSaturation(), yaraGetTimeoutSecs())
	}

	// The merged result is validated too: a live value outside the bounds
	// (only reachable by a direct setter) is not laundered through a PUT that
	// omits it.
	yaraSetMaxInflight(9999)
	if w := put(`{"enabled":true}`); w.Code != http.StatusBadRequest {
		t.Errorf("merged-result validation: want 400 when the kept live value is out of range, got %d", w.Code)
	}
}
