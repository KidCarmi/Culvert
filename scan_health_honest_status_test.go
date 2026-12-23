package main

// Tests for the two honest-status additions: the remote_scan_service row
// (F-017) and engine readiness, as the scan_engines row and the engines_ready
// status key (F-019). Nothing here leaves loopback. None of these tests is
// parallel: they swap the scan globals and restore them.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/secscan"
)

// isolateScanGlobals gives the test a node with no scan engine at all and
// restores every global it replaces: the local scanner, the remote scanner,
// the YARA rule set and its switch, and the content-pattern engine.
func isolateScanGlobals(t *testing.T) {
	t.Helper()
	prevSec, prevRemote, prevYARA, prevDPI := globalSecScanner, globalRemoteScanner, globalYARA, dpiScanner
	prevSwitch := yaraGetEnabled()
	t.Cleanup(func() {
		globalSecScanner, globalRemoteScanner, globalYARA, dpiScanner = prevSec, prevRemote, prevYARA, prevDPI
		yaraSetEnabled(prevSwitch)
	})
	globalSecScanner = &SecurityScanner{}
	globalRemoteScanner = &RemoteScanner{}
	globalYARA = &YARARuleSet{}
	dpiScanner = &ContentScanner{}
	yaraSetEnabled(true)
}

// useLocalScanner installs an initialised local scanner over clam (nil = no
// ClamAV) and waits for its first status observation.
func useLocalScanner(t *testing.T, clam secscan.ClamScanner) {
	t.Helper()
	sc := secscan.New(secscan.Deps{Clam: clam, Cache: newHashCache(16, time.Minute)})
	sc.Init("", 0, nil)
	sc.WaitStatusProbe()
	globalSecScanner = sc
	t.Cleanup(sc.WaitStatusProbe)
}

// useYARARules loads n one-string rules into a fresh rule set with a rules
// directory configured (n may be 0: a configured, empty directory).
func useYARARules(t *testing.T, n int) {
	t.Helper()
	y := &YARARuleSet{}
	y.SetDir(t.TempDir())
	src := ""
	for i := 0; i < n; i++ {
		src += yaraRule("HonestStatus"+string(rune('A'+i)), `        $a = "HONEST_STATUS_MARKER"`, "any of them")
	}
	if n > 0 {
		if _, err := y.LoadSource(src); err != nil {
			t.Fatalf("LoadSource: %v", err)
		}
	}
	if got := y.Count(); got != n {
		t.Fatalf("precondition: %d rules loaded, want %d", got, n)
	}
	globalYARA = y
}

// useRemoteScanner points the node at a loopback scan service.
func useRemoteScanner(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	globalRemoteScanner = &RemoteScanner{}
	globalRemoteScanner.Init(srv.URL)
	return srv
}

func oneRow(t *testing.T, rows []OperatorContractCheck, code string) OperatorContractCheck {
	t.Helper()
	if len(rows) != 1 {
		t.Fatalf("want exactly one %s row, got %d: %+v", code, len(rows), rows)
	}
	if rows[0].Code != code {
		t.Fatalf("row code = %q, want %q", rows[0].Code, code)
	}
	return rows[0]
}

func enginesReadyOf(t *testing.T, m map[string]interface{}) (state, summary string, engines map[string]interface{}) {
	t.Helper()
	er, ok := m["engines_ready"].(map[string]interface{})
	if !ok {
		t.Fatalf("engines_ready missing or not an object: %#v", m["engines_ready"])
	}
	state, _ = er["state"].(string)
	summary, _ = er["summary"].(string)
	engines, _ = er["engines"].(map[string]interface{})
	if state == "" || summary == "" || engines == nil {
		t.Fatalf("engines_ready incomplete: %#v", er)
	}
	return state, summary, engines
}

// ── F-017: remote scan service ──────────────────────────────────────────────

func TestRemoteScanService_NoRowWhenScanningIsLocal(t *testing.T) {
	isolateScanGlobals(t)
	if rows := checkRemoteScanService(); len(rows) != 0 {
		t.Fatalf("a node that scans locally must add no remote row, got %+v", rows)
	}
}

func TestRemoteScanService_ReachableIsOK(t *testing.T) {
	isolateScanGlobals(t)
	useRemoteScanner(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	r := oneRow(t, checkRemoteScanService(), remoteScanServiceCode)
	if r.Status != diagOK {
		t.Fatalf("a reachable scan service must be ok, got %+v", r)
	}
	if !strings.Contains(r.Message, "is answering") {
		t.Fatalf("ok message must say the service answers: %q", r.Message)
	}
}

func TestRemoteScanService_UnreachableNamesTheConsequence(t *testing.T) {
	isolateScanGlobals(t)
	srv := useRemoteScanner(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	addr := strings.TrimPrefix(srv.URL, "http://")
	srv.Close() // loopback port now refuses connections

	r := oneRow(t, checkRemoteScanService(), remoteScanServiceCode)
	if r.Status == diagOK {
		t.Fatalf("an unreachable scan service must not be ok: %+v", r)
	}
	if r.OperatorAction == "" {
		t.Fatalf("a non-ok row needs an operator action: %+v", r)
	}
	for _, want := range []string{"not answering", "forwarded WITHOUT any malware or content scan", "fail-open"} {
		if !strings.Contains(r.Message, want) {
			t.Errorf("message must contain %q: %q", want, r.Message)
		}
	}
	// Viewer-readable row: bounded reason class only, never the address.
	if strings.Contains(r.Message, addr) || strings.Contains(r.OperatorAction, addr) || strings.Contains(r.Message, "127.0.0.1") {
		t.Fatalf("row must not carry the scan service address: %+v", r)
	}

	// The row is on the operator contract and degrades the verdict, and the
	// deliberate suppression of the local ClamAV row in this mode still holds.
	var found bool
	contract := buildOperatorContract()
	for _, c := range contract.Checks {
		if c.Code == clamAVScanCode || c.Code == scanEnginesCode {
			t.Errorf("delegated mode must not carry the local %s row", c.Code)
		}
		if c.Code == remoteScanServiceCode {
			found = c.Status != diagOK
		}
	}
	if !found {
		t.Fatal("operator contract must carry a non-ok remote_scan_service row")
	}
	if contract.Verdict == diagOK {
		t.Fatal("verdict must not be ok while the scan service is unreachable")
	}
}

func TestRemoteScanServiceRow_States(t *testing.T) {
	pending := remoteScanServiceRow("", false, 0, 0)
	if pending.Status != diagWarn || !strings.Contains(pending.Message, "has not answered a health check yet") {
		t.Errorf("unobserved: %+v", pending)
	}

	ok := remoteScanServiceRow("", true, 0, 0)
	if ok.Status != diagOK || ok.OperatorAction != "" {
		t.Errorf("reachable: %+v", ok)
	}
	// A reachable service does not erase what already happened.
	if got := remoteScanServiceRow("", true, 3, 0).Message; !strings.Contains(got, "3 body(ies) were forwarded without scanning") {
		t.Errorf("reachable with earlier failures: %q", got)
	}

	down := remoteScanServiceRow(secscan.ProbeReasonConnectFailed, true, 7, 2)
	for _, want := range []string{"reason: connect_failed", "fail-open", "7 body(ies) were forwarded without scanning", "2 scan(s) were blocked"} {
		if !strings.Contains(down.Message, want) {
			t.Errorf("unreachable message missing %q: %q", want, down.Message)
		}
	}

	// A service that hangs makes scans run out of time, which is the
	// fail-closed half of the existing posture. The row must say so rather
	// than claim content is flowing unscanned.
	slow := remoteScanServiceRow(secscan.ProbeReasonTimeout, true, 0, 0)
	if slow.Status != diagWarn || !strings.Contains(slow.Message, "being blocked") || !strings.Contains(slow.Message, "fail-closed") {
		t.Errorf("timeout: %+v", slow)
	}

	for _, r := range []OperatorContractCheck{pending, ok, down, slow} {
		if strings.Contains(r.Message, "—") || strings.Contains(r.OperatorAction, "—") {
			t.Errorf("no em dashes in operator text: %+v", r)
		}
	}
}

// One probe answers every caller inside the TTL, and a reconfigured scanner is
// never answered with the previous scanner's observation.
func TestRemoteScanHealth_CachedAndKeyedByScanner(t *testing.T) {
	isolateScanGlobals(t)
	hits := make(chan struct{}, 16)
	useRemoteScanner(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	for i := 0; i < 3; i++ {
		if reason, observed := readRemoteScanHealth(globalRemoteScanner); !observed || reason != "" {
			t.Fatalf("read %d: reason=%q observed=%v", i, reason, observed)
		}
	}
	if n := len(hits); n != 1 {
		t.Fatalf("three reads inside the TTL must cost one probe, got %d", n)
	}

	dead := useRemoteScanner(t, http.NotFoundHandler())
	dead.Close()
	if reason, observed := readRemoteScanHealth(globalRemoteScanner); !observed || reason == "" {
		t.Fatalf("a new scanner must be probed afresh, got reason=%q observed=%v", reason, observed)
	}
}

// ── F-019: engine readiness ─────────────────────────────────────────────────

func TestScanEngines_NoEngineActiveIsWarning(t *testing.T) {
	isolateScanGlobals(t)

	r := oneRow(t, checkScanEngines(), scanEnginesCode)
	if r.Status != diagWarn || r.OperatorAction == "" {
		t.Fatalf("no engine active must warn with an action, got %+v", r)
	}
	if !strings.Contains(r.Message, "No body scan engine is active") {
		t.Fatalf("message must say no engine is active: %q", r.Message)
	}

	// Same on an initialised scanner with nothing configured behind it.
	useLocalScanner(t, nil)
	if r := oneRow(t, checkScanEngines(), scanEnginesCode); r.Status != diagWarn {
		t.Fatalf("initialised scanner with no engine must warn, got %+v", r)
	}

	state, summary, engines := enginesReadyOf(t, secScanStatusMap())
	if state != engineReadyWarn || !strings.Contains(summary, "No body scan engine is active") {
		t.Fatalf("engines_ready = %q / %q", state, summary)
	}
	for _, name := range []string{engineClamAV, engineYARA, engineDPI} {
		if engines[name] != engineStateOff {
			t.Errorf("engines[%s] = %v, want off", name, engines[name])
		}
	}
}

func TestScanEngines_YARAWithZeroRulesIsWarning(t *testing.T) {
	isolateScanGlobals(t)
	useLocalScanner(t, stubClam{}) // ClamAV healthy: the warning is YARA's alone
	useYARARules(t, 0)

	r := oneRow(t, checkScanEngines(), scanEnginesCode)
	if r.Status != diagWarn {
		t.Fatalf("YARA with zero rules must warn, got %+v", r)
	}
	if !strings.Contains(r.Message, "no rules are loaded") || !strings.Contains(r.Message, "yara=no_rules") {
		t.Fatalf("message must name the empty rule set: %q", r.Message)
	}
	if !strings.Contains(r.OperatorAction, "YARA rules directory") {
		t.Fatalf("action must say how to add rules: %q", r.OperatorAction)
	}

	state, _, engines := enginesReadyOf(t, secScanStatusMap())
	if state != engineReadyWarn || engines[engineYARA] != engineStateNoRules || engines[engineClamAV] != engineStateReady {
		t.Fatalf("engines_ready = %q %v", state, engines)
	}

	// The existing posture row is untouched: it still describes the failure
	// policy, not the rule count.
	if got := checkYARAEngineLivePosture(); got.Code != "yara_engine_posture" {
		t.Fatalf("yara_engine_posture row changed: %+v", got)
	}
}

// A node that never configured a YARA rules directory did not ask for YARA, so
// its ClamAV-only posture must not carry a permanent warning.
func TestScanEngines_NoYARADirectoryIsNotAWarning(t *testing.T) {
	isolateScanGlobals(t)
	useLocalScanner(t, stubClam{})

	r := oneRow(t, checkScanEngines(), scanEnginesCode)
	if r.Status != diagOK {
		t.Fatalf("ClamAV-only node must be ok, got %+v", r)
	}
	if !strings.Contains(r.Message, "yara=off") {
		t.Fatalf("message must show YARA as off: %q", r.Message)
	}
}

func TestScanEngines_HealthyEngineSetIsOK(t *testing.T) {
	isolateScanGlobals(t)
	useLocalScanner(t, stubClam{})
	useYARARules(t, 2)

	r := oneRow(t, checkScanEngines(), scanEnginesCode)
	if r.Status != diagOK || r.OperatorAction != "" {
		t.Fatalf("healthy engines must be ok with no action, got %+v", r)
	}
	for _, want := range []string{"Body scanning is active", "ClamAV antivirus", "YARA rules", "clamav=ready", "yara=ready"} {
		if !strings.Contains(r.Message, want) {
			t.Errorf("message missing %q: %q", want, r.Message)
		}
	}

	state, _, engines := enginesReadyOf(t, secScanStatusMap())
	if state != engineReadyOK || engines[engineClamAV] != engineStateReady || engines[engineYARA] != engineStateReady {
		t.Fatalf("engines_ready = %q %v", state, engines)
	}
}

func TestScanEngines_UnreachableClamAVIsWarning(t *testing.T) {
	isolateScanGlobals(t)
	useLocalScanner(t, stubClam{pingErr: context.DeadlineExceeded})
	useYARARules(t, 1)

	r := oneRow(t, checkScanEngines(), scanEnginesCode)
	if r.Status != diagWarn || !strings.Contains(r.Message, "ClamAV antivirus is not answering") {
		t.Fatalf("unreachable ClamAV must warn, got %+v", r)
	}
	if !strings.Contains(r.Message, "Still working: YARA rules.") {
		t.Fatalf("message must say what still works: %q", r.Message)
	}
}

func TestSummarizeEngines_TextIsPlain(t *testing.T) {
	cases := []map[string]string{
		{engineClamAV: engineStateOff, engineYARA: engineStateOff, engineDPI: engineStateOff},
		{engineClamAV: engineStateUnreachable, engineYARA: engineStateNoRules, engineDPI: engineStateReady},
		{engineClamAV: engineStateStarting, engineYARA: engineStateDisabled, engineDPI: engineStateOff},
		{engineRemote: engineStateUnreachable},
		{engineRemote: engineStateReady, engineClamAV: engineStateReady, engineYARA: engineStateReady, engineDPI: engineStateOff},
	}
	for _, engines := range cases {
		r := summarizeEngines(engines)
		text := r.Summary + scanEnginesAction(engines)
		if strings.Contains(text, "—") || r.Summary == "" {
			t.Errorf("%v: summary must be non-empty with no em dash: %q", engines, text)
		}
	}
	// A switched-off YARA engine is not a second warning on its own (the
	// yara_engine_posture row owns that), but it is not an active engine.
	if got := summarizeEngines(map[string]string{engineClamAV: engineStateReady, engineYARA: engineStateDisabled}); got.State != engineReadyOK {
		t.Errorf("ClamAV ready + YARA switched off = %q, want ok", got.State)
	}
	if got := summarizeEngines(map[string]string{engineClamAV: engineStateOff, engineYARA: engineStateDisabled}); got.State != engineReadyWarn {
		t.Errorf("nothing ready = %q, want warn", got.State)
	}
}

// ── status response: additive only ──────────────────────────────────────────

// localStatusKeysBefore is the key set of the local-mode status response
// before engines_ready was added (clamav_version and threat_feed_sync_error
// are conditional and so not listed).
var localStatusKeysBefore = []string{
	"cache_hits", "cache_misses", "cache_size", "clamav_status",
	"dpi_abandoned_workers", "dpi_inflight", "dpi_inflight_max", "dpi_match_panics", "dpi_saturation_blocks",
	"enabled", "scan_inflight", "scan_svc_mode",
	"stat_clam_blocked", "stat_clam_saturated", "stat_clam_scan_error", "stat_decompress_bombs",
	"stat_feed_blocked", "stat_remote_scan_fail", "stat_scan_late_discard", "stat_scan_sigdb_invalidations",
	"stat_scan_skipped", "stat_scan_timeout", "stat_yara_blocked",
	"threat_feed_allowlist_masked", "threat_feed_entries", "threat_feed_interval", "threat_feed_last_success",
	"threat_feed_last_sync", "threat_feed_sync_ok",
	"yara_alert_degraded", "yara_enabled", "yara_inflight", "yara_inflight_max", "yara_inflight_underflows",
	"yara_match_panics", "yara_on_saturation", "yara_on_timeout", "yara_rules", "yara_saturation_skips",
	"yara_timeout_secs", "yara_timeouts", "yara_warnings",
}

func TestSecScanStatus_ExistingKeysUnchanged(t *testing.T) {
	isolateScanGlobals(t)
	useLocalScanner(t, nil)
	useYARARules(t, 2)

	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/security-scan/status", http.NoBody)
	r.RemoteAddr = "127.0.0.1:9999"
	apiSecScanStatus(w, adminCtx(r))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
	}
	var m map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode: %v", err)
	}

	for _, k := range localStatusKeysBefore {
		if _, ok := m[k]; !ok {
			t.Errorf("existing key %q is gone", k)
		}
	}
	// Exactly one key was added, and no other.
	// threat_feed_sources is not this change's: the per-list feed status
	// added it to the same response.
	known := map[string]bool{"engines_ready": true, "clamav_version": true, "threat_feed_sync_error": true, "threat_feed_sources": true}
	for _, k := range localStatusKeysBefore {
		known[k] = true
	}
	var extra []string
	for k := range m {
		if !known[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	if len(extra) != 0 {
		t.Errorf("unexpected new keys: %v", extra)
	}

	// Existing values keep their meaning and type.
	if m["enabled"] != true || m["scan_svc_mode"] != "local" || m["clamav_status"] != "disabled" {
		t.Errorf("enabled/scan_svc_mode/clamav_status = %v/%v/%v", m["enabled"], m["scan_svc_mode"], m["clamav_status"])
	}
	if m["yara_rules"] != float64(2) || m["yara_enabled"] != true {
		t.Errorf("yara_rules/yara_enabled = %v/%v", m["yara_rules"], m["yara_enabled"])
	}
	if state, _, _ := enginesReadyOf(t, m); state != engineReadyOK {
		t.Errorf("engines_ready.state = %q, want ok", state)
	}
}

// Remote mode: this node's engines_ready is its own statement. The scan
// service's reply is used for the per-engine states and never replaces it, and
// the keys this node has always owned keep their values.
func TestSecScanStatus_RemoteModeEnginesReady(t *testing.T) {
	isolateScanGlobals(t)
	reply := map[string]interface{}{
		"enabled": false, "scan_svc_mode": "local", "clamav_status": "connected", "yara_rules": 0, "yara_enabled": true,
		"engines_ready": map[string]interface{}{
			"state": "ok", "summary": "far end text that must not be shown",
			"engines": map[string]interface{}{"clamav": "ready", "yara": "no_rules", "dpi": "<script>"},
		},
	}
	useRemoteScanner(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(reply)
	}))

	m := secScanStatusMap()
	if m["enabled"] != true || m["scan_svc_mode"] != "remote" || m["scan_svc_degraded"] != false || m["clamav_status"] != "connected" {
		t.Fatalf("existing remote keys changed: %v", m)
	}
	state, summary, engines := enginesReadyOf(t, m)
	if state != engineReadyWarn || !strings.Contains(summary, "no rules are loaded") || strings.Contains(summary, "far end text") {
		t.Fatalf("engines_ready = %q / %q", state, summary)
	}
	if engines[engineRemote] != engineStateReady || engines[engineYARA] != engineStateNoRules || engines[engineDPI] != engineStateUnknown {
		t.Fatalf("engines = %v", engines)
	}

	// An older scan service that does not report engines_ready.
	delete(reply, "engines_ready")
	reply["yara_rules"] = 4
	state, _, engines = enginesReadyOf(t, secScanStatusMap())
	if state != engineReadyOK || engines[engineClamAV] != engineStateReady || engines[engineYARA] != engineStateReady || engines[engineDPI] != engineStateUnknown {
		t.Fatalf("older service: %q %v", state, engines)
	}

	// A scan service that answers but has nothing to scan with.
	reply["engines_ready"] = map[string]interface{}{
		"engines": map[string]interface{}{"clamav": "off", "yara": "off", "dpi": "off"},
	}
	state, summary, _ = enginesReadyOf(t, secScanStatusMap())
	if state != engineReadyWarn || !strings.Contains(summary, "reports no active scan engine") {
		t.Fatalf("empty service: %q / %q", state, summary)
	}
}

func TestSecScanStatus_RemoteModeUnreachable(t *testing.T) {
	isolateScanGlobals(t)
	srv := useRemoteScanner(t, http.NotFoundHandler())
	srv.Close()

	m := secScanStatusMap()
	if m["scan_svc_degraded"] != true || m["scan_svc_mode"] != "remote" {
		t.Fatalf("existing remote keys changed: %v", m)
	}
	state, summary, engines := enginesReadyOf(t, m)
	if state != engineReadyWarn || engines[engineRemote] != engineStateUnreachable {
		t.Fatalf("engines_ready = %q %v", state, engines)
	}
	if !strings.Contains(summary, "forwarded without scanning") || !strings.Contains(summary, "blocked") {
		t.Fatalf("summary must name the consequence: %q", summary)
	}
}

// The legacy dashboard tile reads engines_ready; it must no longer turn green
// merely because the block counters loaded.
func TestLegacyDashboardEnginesTileReadsEngineStatus(t *testing.T) {
	raw, err := os.ReadFile(staticIndexHTMLPath())
	if err != nil {
		t.Fatalf("read legacy UI: %v", err)
	}
	html := string(raw)
	if strings.Contains(html, "setPosture('engines', 'ok', 'Reporting')") {
		t.Fatal("the Engines tile must not be set green from the counters call")
	}
	i := strings.Index(html, "async function fetchEnginePosture()")
	if i < 0 {
		t.Fatal("fetchEnginePosture is missing")
	}
	body := html[i:]
	if j := strings.Index(body, "\n}\n"); j > 0 {
		body = body[:j]
	}
	for _, want := range []string{"/api/security-scan/status", "engines_ready", "er.state === 'ok' ? 'ok' : 'warn'"} {
		if !strings.Contains(body, want) {
			t.Errorf("fetchEnginePosture must use %q", want)
		}
	}
}
