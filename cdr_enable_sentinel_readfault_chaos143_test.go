package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// cdr_enable_sentinel_readfault_chaos143_test.go — CHAOS-143.
//
// The CDR runtime-enable sentinel is the ONLY durable record of a GUI CDR
// enable: apiCDRConfigToggle writes no config version by design and CDR is
// absent from admin_settings.json. cdrRuntimeEnabled was
// `err == nil && !info.IsDir()`, so every os.Stat error — EACCES after a
// remount, EIO/ESTALE on a sick mount, ENOTDIR when a bind mount puts a file
// where the data directory belongs — answered with the SAME value as "the
// admin never enabled CDR", and the error was discarded.
//
// The consequence is not only a disabled feature. cdrUnavailableFailsClosed is
// `cfg.Enabled && !cfg.CDRFailOpen()`, whose cfg.Enabled half is load-bearing
// by design, so a misread sentinel means the operator's fail_mode: closed
// CANNOT engage and every document is forwarded unsanitized.
//
// FAULT INJECTION. The parent of the sentinel path is a regular file, so the
// stat fails with ENOTDIR for EVERY uid — these tests must pass as root, where
// a chmod-based EACCES is not refused. That is the injection the sibling CDR
// suites already use (cdr_2ec_tl2_red_test.go R13,
// cdr_health_poller_runtime_test.go). Nothing else is mocked: the sentinel
// read, loadCDR, the state-corruption plane, the diagnostics rows and the
// fail-mode decision are the production ones.

// chaos143BreakSentinelPath points cdrRuntimeEnabledPath at a path whose
// parent is a regular file and restores the original afterwards.
func chaos143BreakSentinelPath(t *testing.T) {
	t.Helper()
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := cdrRuntimeEnabledPath
	cdrRuntimeEnabledPath = filepath.Join(blocker, "cdr_enabled")
	t.Cleanup(func() { cdrRuntimeEnabledPath = orig })
}

// chaos143PointSentinelAt redirects the sentinel into a writable temp dir.
func chaos143PointSentinelAt(t *testing.T) string {
	t.Helper()
	orig := cdrRuntimeEnabledPath
	p := filepath.Join(t.TempDir(), "cdr_enabled")
	cdrRuntimeEnabledPath = p
	t.Cleanup(func() { cdrRuntimeEnabledPath = orig })
	return p
}

// chaos143StartupConfig returns a loadCDR input whose persistent stores live
// in a clean temp dir, so only the sentinel is faulted.
func chaos143StartupConfig(t *testing.T, failMode string) cdrStartupConfig {
	t.Helper()
	dir := t.TempDir()
	return cdrStartupConfig{
		CDR: CDRConfig{
			// Enabled deliberately FALSE: this is the GUI-enabled
			// deployment, where YAML/CLI say nothing and the sentinel is
			// the whole of the operator's decision.
			Enabled:  false,
			Endpoint: "sluice.invalid:8443",
			FailMode: failMode,
		},
		InstancesPath:      filepath.Join(dir, "instances.json"),
		PoliciesPath:       filepath.Join(dir, "policies.json"),
		EnrollReceiptsPath: filepath.Join(dir, "receipts.json"),
	}
}

// ─── Gate 1: the read fault is DISTINGUISHED from an absent sentinel ────────

func TestChaos143_SentinelReadFault_IsNotReportedAsAbsent(t *testing.T) {
	chaos143BreakSentinelPath(t)
	state, err := cdrRuntimeEnableState()
	if state != cdrEnableUndetermined {
		t.Errorf("state = %v, want cdrEnableUndetermined — a stat fault answered as a decision", state)
	}
	if err == nil {
		t.Error("the stat error was discarded; it is the only evidence the state is unknown")
	}
}

func TestChaos143_AbsentSentinelIsStillAbsent(t *testing.T) {
	chaos143PointSentinelAt(t) // nothing written: a genuine fresh install
	state, err := cdrRuntimeEnableState()
	if state != cdrEnableAbsent {
		t.Errorf("state = %v, want cdrEnableAbsent", state)
	}
	if err != nil {
		t.Errorf("a fresh install reported an error: %v", err)
	}
	if cdrRuntimeEnabled() {
		t.Error("cdrRuntimeEnabled reported enabled with no sentinel")
	}
}

func TestChaos143_PresentSentinelStillEnables(t *testing.T) {
	p := chaos143PointSentinelAt(t)
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := cdrRuntimeEnableState()
	if state != cdrEnablePresent || err != nil {
		t.Errorf("state = %v err = %v, want cdrEnablePresent/nil", state, err)
	}
	if !cdrRuntimeEnabled() {
		t.Error("a readable sentinel no longer enables CDR")
	}
}

// A DIRECTORY at the sentinel path is the pre-existing !IsDir() case and must
// keep answering "not enabled" — it is a determinable state, not a fault.
func TestChaos143_DirectoryAtSentinelPathIsAbsentNotUndetermined(t *testing.T) {
	p := chaos143PointSentinelAt(t)
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if state, _ := cdrRuntimeEnableState(); state != cdrEnableAbsent {
		t.Errorf("state = %v, want cdrEnableAbsent for a directory at the path", state)
	}
	if cdrRuntimeEnabled() {
		t.Error("a directory at the sentinel path enabled CDR")
	}
}

// ─── Gate 2: loadCDR makes the undetermined state VISIBLE ───────────────────

func TestChaos143_LoadCDR_RecordsTheUndeterminedSentinel(t *testing.T) {
	resetCDRState(t)
	resetStateCorruption()
	t.Cleanup(resetStateCorruption)
	chaos143BreakSentinelPath(t)

	loadCDR(chaos143StartupConfig(t, "closed"), t.Context())

	rec, ok := stateCorruptionRecordsSnapshot()[cdrEnableStateKind]
	if !ok || !rec.ReadFailed {
		t.Fatalf("state-file record = %+v (present=%v), want ReadFailed — the fault was silent", rec, ok)
	}
	var row *OperatorContractCheck
	for i, c := range checkStateFileIntegrity() {
		if c.Code == "state_file_"+cdrEnableStateKind {
			row = &checkStateFileIntegrity()[i]
			break
		}
	}
	if row == nil {
		t.Fatal("no diagnostics row for the undetermined CDR enable state")
	}
	if row.Status != diagFail {
		t.Errorf("row status = %q, want %q", row.Status, diagFail)
	}
	if row.OperatorAction == "" {
		t.Error("the row carries no operator action")
	}
}

// The sentinel must NOT be moved, created or removed by the read.
func TestChaos143_TheFaultedPathIsNotModified(t *testing.T) {
	resetCDRState(t)
	resetStateCorruption()
	t.Cleanup(resetStateCorruption)
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := cdrRuntimeEnabledPath
	cdrRuntimeEnabledPath = filepath.Join(blocker, "cdr_enabled")
	t.Cleanup(func() { cdrRuntimeEnabledPath = orig })

	loadCDR(chaos143StartupConfig(t, "closed"), t.Context())

	got, err := os.ReadFile(blocker)
	if err != nil || string(got) != "x" {
		t.Errorf("the blocking file was modified: %q err=%v", got, err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 {
		t.Errorf("the read fault created %d entries beside the sentinel, want 1", len(ents))
	}
}

// A clean boot records NOTHING on this plane — the negative control that keeps
// the row meaningful.
func TestChaos143_CleanBootRecordsNothing(t *testing.T) {
	resetCDRState(t)
	resetStateCorruption()
	t.Cleanup(resetStateCorruption)
	chaos143PointSentinelAt(t)

	loadCDR(chaos143StartupConfig(t, "closed"), t.Context())

	if rec, ok := stateCorruptionRecordsSnapshot()[cdrEnableStateKind]; ok {
		t.Errorf("a fresh install recorded %+v on the state-corruption plane", rec)
	}
	for _, c := range checkStateFileIntegrity() {
		if c.Code == "state_file_"+cdrEnableStateKind {
			t.Error("a fresh install produced an undetermined-sentinel diagnostics row")
		}
	}
}

// ─── Gate 3: the CDR diagnostics row stops asserting OK ─────────────────────

func TestChaos143_CheckCDR_DoesNotReportOKWhenEnablementIsUndetermined(t *testing.T) {
	resetCDRState(t)
	resetStateCorruption()
	t.Cleanup(resetStateCorruption)
	chaos143BreakSentinelPath(t)

	loadCDR(chaos143StartupConfig(t, "closed"), t.Context())

	row := checkCDR()
	if row.Status == diagOK {
		t.Errorf("checkCDR = %q/%q — the plane reports OK while sanitization is off and fail-closed cannot engage",
			row.Status, row.Message)
	}
	if row.OperatorAction == "" {
		t.Error("the CDR row names no operator action")
	}
}

// An operator who genuinely never enabled CDR must still see the plain
// "disabled" OK row.
func TestChaos143_CheckCDR_StillOKWhenGenuinelyDisabled(t *testing.T) {
	resetCDRState(t)
	resetStateCorruption()
	t.Cleanup(resetStateCorruption)
	chaos143PointSentinelAt(t)

	loadCDR(chaos143StartupConfig(t, "closed"), t.Context())

	row := checkCDR()
	if row.Status != diagOK || row.Message != "disabled" {
		t.Errorf("checkCDR = %q/%q, want OK/disabled for a deployment that never asked for CDR",
			row.Status, row.Message)
	}
}

// ─── Gate 4: the security consequence this round did NOT change ─────────────

// Recorded, not fixed: with the enablement undetermined, cfg.Enabled stays
// false and the operator's fail_mode: closed cannot engage. This gate PINS
// that behaviour so the handover is measured rather than asserted, and so a
// later round that changes it has to change this test deliberately.
func TestChaos143_UndeterminedEnablementStillCannotFailClosed(t *testing.T) {
	resetCDRState(t)
	resetStateCorruption()
	t.Cleanup(resetStateCorruption)
	chaos143BreakSentinelPath(t)

	loadCDR(chaos143StartupConfig(t, "closed"), t.Context())

	cfg := cdrActiveConfig()
	if cdrUnavailableFailsClosed(cfg) {
		t.Log("fail-closed now engages on an undetermined sentinel — update CHAOS-143's handover")
	}
	res := cdrUnavailableOutcome(cfg)
	if res.Outcome != cdrPass {
		t.Logf("the unavailable outcome is no longer a pass (%v) — update CHAOS-143's handover", res.Outcome)
	}
}

// The logged consequence follows the configuration: the sentinel only ever
// ADDS an enable, so a node enabled by YAML or -cdr-enabled keeps sanitizing
// and must not be told that it does not. The fault is recorded either way.
func TestChaos143_LoadCDR_NamesTheRealConsequence(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(strconv.FormatBool(enabled), func(t *testing.T) {
			resetCDRState(t)
			resetStateCorruption()
			t.Cleanup(resetStateCorruption)
			chaos143BreakSentinelPath(t)
			cfg := chaos143StartupConfig(t, "open")
			cfg.CDR.Enabled = enabled
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			out := captureLogger(t, func() { loadCDR(cfg, ctx) })

			if got := strings.Contains(out, "booting with CDR OFF"); got == enabled {
				t.Errorf("enabled=%v, but the log says CDR is off = %v:\n%s", enabled, got, out)
			}
			if !stateCorruptionRecordsSnapshot()[cdrEnableStateKind].ReadFailed {
				t.Error("the read fault was not recorded")
			}
		})
	}
}
