package main

// dpi_bypass_governed_test.go — on a managed data plane the DPI bypass hosts
// are the control plane's (CFG-001 owner decision of 2026-12-19: blocklist
// mode, blocklist exceptions and DPI bypass hosts are control-plane owned, and
// local configuration must not neutralize centrally enforced security policy).
// A bypass host skips DPI entirely, so a data plane's own bypass list exempted
// hosts from the content patterns its control plane distributes.
//
// The snapshot field is set and read through JSON (dpi_bypass_hosts), the way
// a data plane receives it.

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/scanner"
)

const dbWire = "dpi_bypass_hosts"

// dbSwapDPI installs s as the process DPI scanner for the test.
func dbSwapDPI(t *testing.T, s *ContentScanner) *ContentScanner {
	t.Helper()
	orig := dpiScanner
	dpiScanner = s
	t.Cleanup(func() { dpiScanner = orig })
	return s
}

// dbFreshDPI is an ungoverned scanner persisting to a missing file under a
// temp dir (it restored nothing). Returns it and its path.
func dbFreshDPI(t *testing.T) (s *ContentScanner, path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "content_scan.json")
	s = scanner.New(1 << 20)
	ccpMust(t, s.Load(path))
	return s, path
}

// dbGovernedDataPlane installs the process DPI scanner (governed by the role
// predicate, as in production) persisting under a temp dir, holding the
// node's own bypass hosts, and makes this node a managed data plane.
func dbGovernedDataPlane(t *testing.T, local ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "content_scan.json")
	s := newProcessDPIScanner()
	ccpMust(t, s.Load(path))
	s.SetBypassHosts(local) // before enrollment: an ungoverned node's own list
	dbSwapDPI(t, s)
	snapshotConfigVersionsDir(t)
	ppSetRole(t, "data-plane")
	return path
}

// dbWithBypass returns snap with the bypass-host field set as the wire carries
// it (nil: no key, as an older control plane sends).
func dbWithBypass(t *testing.T, snap ConfigSnapshot, hosts []string) ConfigSnapshot {
	t.Helper()
	raw, err := json.Marshal(snap)
	ccpMust(t, err)
	var m map[string]any
	ccpMust(t, json.Unmarshal(raw, &m))
	delete(m, dbWire)
	if hosts != nil {
		m[dbWire] = hosts
	}
	raw, err = json.Marshal(m)
	ccpMust(t, err)
	var out ConfigSnapshot
	ccpMust(t, json.Unmarshal(raw, &out))
	return out
}

// dbWireOf is the bypass-host field of snap as it travels: "<absent>" when
// the key is missing or null.
func dbWireOf(t *testing.T, snap ConfigSnapshot) string {
	t.Helper()
	raw, err := json.Marshal(snap)
	ccpMust(t, err)
	var m map[string]json.RawMessage
	ccpMust(t, json.Unmarshal(raw, &m))
	if v, ok := m[dbWire]; ok && string(v) != "null" {
		return string(v)
	}
	return "<absent>"
}

// dbCapture is what a control plane holding s captures for its fleet.
func dbCapture(t *testing.T, s *ContentScanner) ConfigSnapshot {
	t.Helper()
	dbSwapDPI(t, s)
	return CurrentConfigSnapshot()
}

// dbApply runs a data plane's full snapshot apply.
func dbApply(t *testing.T, snap ConfigSnapshot) {
	t.Helper()
	bindFreshAdmissionOwners(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	if err := applyConfigSnapshot(snap); err != nil {
		t.Fatalf("apply v%d: %v", snap.Version, err)
	}
}

// dbScanned reports whether DPI would scan a response from host and block
// body: the tunnel's gate (proxy_tunnel.go: not a bypass host, patterns
// loaded) and the scan itself.
func dbScanned(host string, body string) bool {
	if dpiScanner.IsBypassHost(host) || !dpiScanner.Enabled() {
		return false
	}
	_, hit := dpiScanner.Scan([]byte(body))
	return hit
}

// dbCPWithPatternAndNoBypass is a control plane that distributes one pattern
// and deliberately bypasses nothing (its bypass list was emptied).
func dbCPWithPatternAndNoBypass(t *testing.T) ConfigSnapshot {
	t.Helper()
	cp, _ := dbFreshDPI(t)
	ccpMust(t, cp.Add(`secret-[0-9]+`))
	cp.SetBypassHosts([]string{"temp.example"})
	cp.SetBypassHosts(nil)
	snap := dbCapture(t, cp)
	snap.Version = 4
	return snap
}

// The defect: the control plane distributes a DPI pattern and bypasses
// nothing; a data plane's own bypass host still exempts its responses.
func TestGovernedDPIBypass_LocalBypassDoesNotExemptControlPlanePattern(t *testing.T) {
	snap := dbCPWithPatternAndNoBypass(t)
	dp, _ := dbFreshDPI(t)
	dp.SetBypassHosts([]string{"evil.example"})
	dbSwapDPI(t, dp)
	dbApply(t, snap)
	if !dbScanned("evil.example", "leak secret-42") {
		t.Fatalf("the data plane does not scan evil.example (bypass %v), whose response matches the control plane's pattern: "+
			"a local bypass host exempted it from centrally distributed DPI (snapshot %s=%s)",
			dpiScanner.BypassHosts(), dbWire, dbWireOf(t, snap))
	}
	if !dbScanned("other.example", "leak secret-42") {
		t.Error("control: the control plane's pattern must match")
	}
}

// The control plane's bypass list is part of its DPI policy: a host it
// bypasses is not scanned on the control plane and must not be on its fleet.
func TestGovernedDPIBypass_ControlPlaneBypassReachesDataPlane(t *testing.T) {
	cp, _ := dbFreshDPI(t)
	ccpMust(t, cp.Add(`secret-[0-9]+`))
	cp.SetBypassHosts([]string{"Mirror.Example:443"})
	snap := dbCapture(t, cp)
	snap.Version = 4
	if got := dbWireOf(t, snap); got != `["mirror.example"]` {
		t.Fatalf("the control plane captured %s=%s, want [\"mirror.example\"]", dbWire, got)
	}
	dp, _ := dbFreshDPI(t)
	dbSwapDPI(t, dp)
	dbApply(t, snap)
	if dbScanned("mirror.example", "secret-1") || !slices.Equal(dpiScanner.BypassHosts(), []string{"mirror.example"}) {
		t.Errorf("the control plane's bypass host never reached the data plane: %v", dpiScanner.BypassHosts())
	}
}

// Absent is no authoritative update (an older control plane, or one whose
// bypass list is unproven): the data plane keeps its last-known list. An
// explicit empty list clears it.
func TestGovernedDPIBypass_AbsentKeepsLastKnownExplicitEmptyClears(t *testing.T) {
	dp, _ := dbFreshDPI(t)
	dbSwapDPI(t, dp)
	dbApply(t, dbWithBypass(t, ConfigSnapshot{Version: 2, DPIPatterns: []string{`x-[0-9]+`}}, []string{"kept.example"}))
	dbApply(t, ConfigSnapshot{Version: 3, DPIPatterns: []string{`x-[0-9]+`}})
	if !slices.Equal(dpiScanner.BypassHosts(), []string{"kept.example"}) {
		t.Fatalf("a snapshot without the field changed the last-known bypass list: %v", dpiScanner.BypassHosts())
	}
	dbApply(t, dbWithBypass(t, ConfigSnapshot{Version: 4}, []string{}))
	if got := dpiScanner.BypassHosts(); len(got) != 0 {
		t.Errorf("an explicit empty bypass list did not clear the data plane's: %v", got)
	}
	if got := dpiScanner.List(); !slices.Equal(got, []string{`x-[0-9]+`}) {
		t.Errorf("a snapshot carrying only the bypass list changed the patterns: %v", got)
	}
}

// The capture is a CLU-010 owner list: absent while the control plane's
// bypass list is unproven (it restored nothing), [] once proven empty.
func TestGovernedDPIBypass_CaptureOnlyWhenAuthoritative(t *testing.T) {
	missing, _ := dbFreshDPI(t)
	if got := dbWireOf(t, dbCapture(t, missing)); got != "<absent>" {
		t.Errorf("a control plane that restored no DPI file captured %s=%s, want absent (an unproven empty never clears the fleet)", dbWire, got)
	}
	path := filepath.Join(t.TempDir(), "content_scan.json")
	ccpMust(t, os.WriteFile(path, []byte(`["secret-[0-9]+"]`), 0o600))
	parsed := scanner.New(1 << 20)
	ccpMust(t, parsed.Load(path))
	if got := dbWireOf(t, dbCapture(t, parsed)); got != "[]" {
		t.Errorf("a control plane whose DPI file parsed with no bypass hosts captured %s=%s, want []", dbWire, got)
	}
	// An unrelated pattern edit proves nothing about a bypass list that was
	// never restored: publishing it as [] would clear every data plane's
	// bypass hosts (the CLU-010 forbidden transition).
	changed, _ := dbFreshDPI(t)
	ccpMust(t, changed.Add(`secret-[0-9]+`))
	if got := dbWireOf(t, dbCapture(t, changed)); got != "<absent>" {
		t.Errorf("a control plane that restored no DPI file captured %s=%s after a pattern edit, want absent (an unrelated edit never clears the fleet's bypass hosts)", dbWire, got)
	}
}

// The GET carries the ownership signal the DPI patterns GET already carries,
// so the GUI shows the bypass list read-only where local writes are refused.
func TestGovernedDPIBypass_GetReportsEditable(t *testing.T) {
	editable := func(t *testing.T) any {
		t.Helper()
		w := ppDo(apiContentScanBypass, "GET", "/api/dpi/bypass", nil)
		var body map[string]any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatalf("GET /api/dpi/bypass answered %d %q", w.Code, w.Body.String())
		}
		return body["editable"]
	}
	t.Run("managed data plane", func(t *testing.T) {
		dbGovernedDataPlane(t)
		if got := editable(t); got != false {
			t.Errorf("a managed data plane's bypass GET reports editable=%v, want false", got)
		}
	})
	t.Run("standalone", func(t *testing.T) {
		s, _ := dbFreshDPI(t)
		dbSwapDPI(t, s)
		ppSetRole(t, "")
		if got := editable(t); got != true {
			t.Errorf("a standalone bypass GET reports editable=%v, want true", got)
		}
	})
}

func TestGovernedDPIBypass_ManagedDataPlaneRefusesLocalAddition(t *testing.T) {
	dbGovernedDataPlane(t)
	w := ppDo(apiContentScanBypass, "PUT", "/api/dpi/bypass", map[string]any{"hosts": []string{"local.example"}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "control-plane managed") {
		t.Errorf("a managed data plane's PUT /api/dpi/bypass adding a host answered %d %q, want 409", w.Code, w.Body.String())
	}
	// The store refuses it too (configuration import and rollback reach it
	// without the door).
	dpiScanner.SetBypassHosts([]string{"local.example"})
	if got := dpiScanner.BypassHosts(); len(got) != 0 {
		t.Errorf("a local write added a bypass host on a managed data plane: %v", got)
	}
}

// A removal only narrows the bypass, so the node's own list stays removable
// until the control plane has carried its list; after that no local change.
func TestGovernedDPIBypass_RemovalOnlyUntilControlPlaneAsserts(t *testing.T) {
	dbGovernedDataPlane(t, "stale-a.example", "stale-b.example")
	dbApply(t, ConfigSnapshot{Version: 2, DPIPatterns: []string{`secret-[0-9]+`}}) // an older CP: no bypass field
	w := ppDo(apiContentScanBypass, "PUT", "/api/dpi/bypass", map[string]any{"hosts": []string{"stale-a.example"}})
	if w.Code != http.StatusOK || !slices.Equal(dpiScanner.BypassHosts(), []string{"stale-a.example"}) {
		t.Fatalf("removing the node's own stale bypass host answered %d %q (list %v): it exempts hosts from the control plane's DPI and must stay removable",
			w.Code, w.Body.String(), dpiScanner.BypassHosts())
	}
	w = ppDo(apiContentScanBypass, "PUT", "/api/dpi/bypass", map[string]any{"hosts": []string{"stale-a.example", "new.example"}})
	if w.Code != http.StatusConflict || len(dpiScanner.BypassHosts()) != 1 {
		t.Errorf("adding a bypass host before the control plane asserted answered %d (list %v), want 409", w.Code, dpiScanner.BypassHosts())
	}

	dbApply(t, dbWithBypass(t, ConfigSnapshot{Version: 3, DPIPatterns: []string{`secret-[0-9]+`}}, []string{"cp.example", "cp2.example"}))
	w = ppDo(apiContentScanBypass, "PUT", "/api/dpi/bypass", map[string]any{"hosts": []string{"cp.example"}})
	if w.Code != http.StatusConflict {
		t.Errorf("removing the control plane's bypass host answered %d, want 409", w.Code)
	}
	// The door is closed once the control plane owns the list, even to a
	// write that would change nothing.
	w = ppDo(apiContentScanBypass, "PUT", "/api/dpi/bypass", map[string]any{"hosts": []string{"cp.example", "cp2.example"}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "control-plane managed") {
		t.Errorf("a PUT of the control plane's own list answered %d %q, want 409", w.Code, w.Body.String())
	}
	dpiScanner.SetBypassHosts(nil)
	if got := dpiScanner.BypassHosts(); !slices.Equal(got, []string{"cp.example", "cp2.example"}) {
		t.Errorf("the control plane's bypass list changed locally: %v", got)
	}
}

// Control: a standalone gateway keeps its local door.
func TestGovernedDPIBypass_StandaloneKeepsLocalDoor(t *testing.T) {
	s := newProcessDPIScanner()
	ccpMust(t, s.Load(filepath.Join(t.TempDir(), "content_scan.json")))
	dbSwapDPI(t, s)
	snapshotConfigVersionsDir(t)
	ppSetRole(t, "")
	w := ppDo(apiContentScanBypass, "PUT", "/api/dpi/bypass", map[string]any{"hosts": []string{"mirror.example"}})
	if w.Code != http.StatusOK || !slices.Equal(dpiScanner.BypassHosts(), []string{"mirror.example"}) {
		t.Fatalf("a standalone PUT /api/dpi/bypass answered %d %q (list %v)", w.Code, w.Body.String(), dpiScanner.BypassHosts())
	}
}

// On a control plane the door publishes: data planes are served the new list.
func TestGovernedDPIBypass_ControlPlaneDoorPublishes(t *testing.T) {
	cspControlPlane(t)
	s, _ := dbFreshDPI(t)
	dbSwapDPI(t, s)
	ccpMust(t, publishCurrentConfigSnapshot())
	v0 := globalConfigStore.Version()
	w := ppDo(apiContentScanBypass, "PUT", "/api/dpi/bypass", map[string]any{"hosts": []string{"mirror.example"}})
	if w.Code != http.StatusOK {
		t.Fatalf("PUT /api/dpi/bypass on a control plane answered %d %q", w.Code, w.Body.String())
	}
	if got := globalConfigStore.Version() - v0; got != 1 {
		t.Errorf("the committed version advanced by %d, want exactly 1", got)
	}
	if got := dbWireOf(t, cspServed(t)); got != `["mirror.example"]` {
		t.Errorf("the control plane bypasses mirror.example but data planes are served %s=%s", dbWire, got)
	}
}

// The data plane persists the control plane's list with the patterns: a
// restart without the control plane keeps it.
func TestGovernedDPIBypass_PersistsAcrossRestart(t *testing.T) {
	dp, path := dbFreshDPI(t)
	dp.SetBypassHosts([]string{"local.example"})
	dbSwapDPI(t, dp)
	dbApply(t, dbWithBypass(t, ConfigSnapshot{Version: 2, DPIPatterns: []string{`secret-[0-9]+`}}, []string{"cp.example"}))
	again := scanner.New(1 << 20)
	ccpMust(t, again.Load(path))
	if got := again.BypassHosts(); !slices.Equal(got, []string{"cp.example"}) {
		data, _ := os.ReadFile(path)
		t.Errorf("after a restart the data plane's bypass list is %v, want the control plane's [cp.example]; file: %s", got, data)
	}
	if got := again.List(); !slices.Equal(got, []string{`secret-[0-9]+`}) {
		t.Errorf("after a restart the patterns are %v", got)
	}
}

// A delta reply whose bypass list differs is declined before any mutation;
// the full path installs it with the patterns.
func TestGovernedDPIBypass_DeltaDeclinesBypassChange(t *testing.T) {
	bindFreshAdmissionOwners(t)
	bmsDataPlane(t, "block")
	dp, _ := dbFreshDPI(t)
	dbSwapDPI(t, dp)
	bl.ReplaceFeedEntries([]string{"evil.example"})
	fp0 := bl.SyncedFingerprint()
	target := []string{"evil.example", "more.example"}
	chain := []blocklistDelta{{Added: []string{"more.example"}}}
	base := ConfigSnapshot{Version: 5, BlocklistMode: "block", BlocklistAlwaysAllowed: []string{}}
	err := applyBlocklistDeltaSnapshot(dbWithBypass(t, base, []string{"Byp.Example"}), chain, blocklistSyncedFingerprint(target))
	if !errors.Is(err, errBlocklistModeNeedsFullSync) {
		t.Fatalf("a bypass-changing delta returned %v, want errBlocklistModeNeedsFullSync", err)
	}
	if bl.SyncedFingerprint() != fp0 || len(dpiScanner.BypassHosts()) != 0 {
		t.Error("the declined delta mutated the blocklist or the bypass list")
	}
	// Control: the same list (normalized) does not decline.
	dpiScanner.SetBypassHosts([]string{"byp.example"})
	if err := applyBlocklistDeltaSnapshot(dbWithBypass(t, base, []string{"BYP.example:443"}), chain, blocklistSyncedFingerprint(target)); errors.Is(err, errBlocklistModeNeedsFullSync) {
		t.Errorf("an unchanged bypass list declined the delta: %v", err)
	}
}

// A last-good written before the bypass list was synced cannot prove the node
// enforces the control plane's list: its version is not seeded.
func TestGovernedDPIBypass_LastGoodWithoutBypassResyncs(t *testing.T) {
	base := ConfigSnapshot{Version: 7, BlocklistMode: "block", BlocklistAlwaysAllowed: []string{}}
	c := &DataPlaneClient{}
	without := dbWithBypass(t, base, nil)
	c.seedAppliedFacts(&without)
	if c.lastVersion.Load() != 0 {
		t.Errorf("a last-good without the bypass list seeded version %d, want 0 (full fetch)", c.lastVersion.Load())
	}
	c2 := &DataPlaneClient{}
	with := dbWithBypass(t, base, []string{})
	c2.seedAppliedFacts(&with)
	if c2.lastVersion.Load() != 7 {
		t.Errorf("control: a complete last-good seeded %d, want 7", c2.lastVersion.Load())
	}
}

// The last-good replay after a restart with the control plane unreachable
// re-installs the control plane's bypass list.
func TestGovernedDPIBypass_LastGoodReplayRestoresBypass(t *testing.T) {
	withDPLastGoodConfigTestGlobals(t)
	persistDPLastGoodConfigSnapshot(dbWithBypass(t, ConfigSnapshot{Version: 9, DPIPatterns: []string{`secret-[0-9]+`}}, []string{"cp.example"}))
	lastGood, err := loadDPLastGoodConfigSnapshot()
	ccpMust(t, err)
	dp, _ := dbFreshDPI(t)
	dp.SetBypassHosts([]string{"stale-local.example"})
	dbSwapDPI(t, dp)
	dbApply(t, lastGood)
	if got := dpiScanner.BypassHosts(); !slices.Equal(got, []string{"cp.example"}) {
		t.Errorf("the last-good replay did not restore the control plane's bypass list: %v", got)
	}
}

// Configuration import and rollback reach the bypass list without the door:
// on a managed data plane they cannot change the control plane's list.
func TestGovernedDPIBypass_ImportAndRollbackCannotChangeControlPlaneList(t *testing.T) {
	dbGovernedDataPlane(t)
	dbApply(t, dbWithBypass(t, ConfigSnapshot{Version: 2, DPIPatterns: []string{`secret-[0-9]+`}}, []string{"cp.example"}))
	want := []string{"cp.example"}
	applyScanStoresFromBackup(&configBackup{ContentScanPatterns: []string{`secret-[0-9]+`}, ContentScanBypassHosts: []string{"rolled-back.example"}}, currentLocalAuthority())
	if got := dpiScanner.BypassHosts(); !slices.Equal(got, want) {
		t.Errorf("a configuration rollback changed the control plane's bypass list: %v", got)
	}
	// Backstop: a rollback whose ownership view wrongly lets the bypass hosts
	// through still cannot add one; the governed store refuses it.
	applyScanStoresFromBackup(&configBackup{ContentScanPatterns: []string{`secret-[0-9]+`}, ContentScanBypassHosts: []string{"rolled-back.example"}}, localAuthority{})
	if got := dpiScanner.BypassHosts(); !slices.Equal(got, want) {
		t.Errorf("the governed store let a rollback add a bypass host: %v", got)
	}
	for _, replace := range []bool{false, true} {
		err := importScanBypassHosts(&configBackup{ContentScanBypassHosts: []string{"imported.example"}}, replace)
		if !errors.Is(err, scanner.ErrControlPlaneGoverned) {
			t.Errorf("import (replace=%v) returned %v, want the control-plane-managed refusal", replace, err)
		}
	}
	if got := dpiScanner.BypassHosts(); !slices.Equal(got, want) {
		t.Errorf("a configuration import changed the control plane's bypass list: %v", got)
	}
}

// A PUT that changes nothing (the list was unrestored and stays empty) proves
// nothing: an unproven empty list is still published as absent, and a restart
// does not read it as a parsed empty one (CLU-010 R1/R2).
func TestGovernedDPIBypass_NoOpWriteDoesNotProve(t *testing.T) {
	cspControlPlane(t)
	s, path := dbFreshDPI(t)
	dbSwapDPI(t, s)
	if w := ppDo(apiContentScanBypass, "PUT", "/api/dpi/bypass", map[string]any{"hosts": []string{}}); w.Code != http.StatusOK {
		t.Fatalf("PUT answered %d %q", w.Code, w.Body.String())
	}
	if got := dbWireOf(t, cspServed(t)); got != "<absent>" {
		t.Errorf("a no-op write published the unrestored bypass list as %s", got)
	}
	if n, auth := cuwReload(t, dbWire, path); n == 0 && auth {
		t.Error("after a no-op write a restart loads the bypass list as a parsed, authoritative empty list")
	}
}
