package main

// dp_durability_telemetry_test.go — durability PR6: a data plane reports what
// it would restart on (last_good_version) and whether its store files hold
// what it enforces (stores_durable); the CP shows both per node on
// /api/cluster/convergence; a DP apply never writes admin_settings.json; a
// failed DPI persist during an apply is logged instead of ignored.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/KidCarmi/Culvert/internal/fileutil"
)

// isolateDPLastGood points dataDir at a temp dir and restores the last-good
// status after the test.
func isolateDPLastGood(t *testing.T) {
	t.Helper()
	origDataDir := dataDir
	origState, _ := dpLastGoodConfigSnapshotState.Load().(dpLastGoodConfigSnapshotStatus)
	dataDir = t.TempDir()
	dpLastGoodConfigSnapshotState.Store(dpLastGoodConfigSnapshotStatus{})
	t.Cleanup(func() {
		dataDir = origDataDir
		dpLastGoodConfigSnapshotState.Store(origState)
	})
}

// A failed last-good write leaves the older file in place (atomic write), so
// the durable version must stay at the last write that landed, while
// SavedVersion records the attempt for the existing diagnostics row.
func TestDPLastGoodDurableVersion_SurvivesAFailedPersist(t *testing.T) {
	isolateDPLastGood(t)
	if v := dpLastGoodDurableVersion(); v != 0 {
		t.Fatalf("no last-good yet: durable version = %d, want 0", v)
	}
	persistDPLastGoodConfigSnapshot(ConfigSnapshot{Version: 4})
	if v := dpLastGoodDurableVersion(); v != 4 {
		t.Fatalf("after a persisted v4: durable version = %d, want 4", v)
	}

	// Break the write: dataDir becomes a regular file, so MkdirAll fails.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	good := dataDir
	dataDir = blocker
	persistDPLastGoodConfigSnapshot(ConfigSnapshot{Version: 5})
	st, _ := dpLastGoodConfigSnapshotState.Load().(dpLastGoodConfigSnapshotStatus)
	if st.SaveError == "" || st.SavedVersion != 5 {
		t.Fatalf("failed persist not recorded: %+v", st)
	}
	if v := dpLastGoodDurableVersion(); v != 4 {
		t.Fatalf("after a failed v5 persist: durable version = %d, want 4 (the file on disk)", v)
	}

	// A failure AFTER the rename: the file already holds v6, so a restart
	// re-applies v6; the error is still recorded.
	dataDir = good
	origWrite := dpLastGoodWrite
	t.Cleanup(func() { dpLastGoodWrite = origWrite })
	dpLastGoodWrite = func(path string, data []byte, perm os.FileMode) error {
		if err := origWrite(path, data, perm); err != nil {
			return err
		}
		return fmt.Errorf("atomic write %q: parent dir fsync: %w: %w", path, syscall.EIO, fileutil.ErrReplacedNotSynced)
	}
	persistDPLastGoodConfigSnapshot(ConfigSnapshot{Version: 6})
	dpLastGoodWrite = origWrite
	st, _ = dpLastGoodConfigSnapshotState.Load().(dpLastGoodConfigSnapshotStatus)
	if st.SaveError == "" || st.SavedVersion != 6 {
		t.Fatalf("post-rename failure not recorded: %+v", st)
	}
	if v := dpLastGoodDurableVersion(); v != 6 {
		t.Fatalf("after a post-rename failure: durable version = %d, want 6 (the file on disk)", v)
	}

	// A restart loads what is on disk: the durable version is that file's.
	dpLastGoodConfigSnapshotState.Store(dpLastGoodConfigSnapshotStatus{})
	if _, err := loadDPLastGoodConfigSnapshot(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if v := dpLastGoodDurableVersion(); v != 6 {
		t.Fatalf("after loading the v6 file: durable version = %d, want 6", v)
	}
}

func TestBuildMetricsReport_ReportsConfigDurability(t *testing.T) {
	ledgerTestSetup(t)
	isolateDPLastGood(t)
	withFreshAdminSaveTickets(t)
	storageWrites.mu.Lock()
	storageWrites.ledgerTargets = map[string]string{}
	storageWrites.mu.Unlock()
	persistDPLastGoodConfigSnapshot(ConfigSnapshot{Version: 7})

	c := &DataPlaneClient{nodeID: "dp-1"}
	r := c.buildMetricsReport()
	if !r.ConfigDurabilityReported || r.LastGoodVersion != 7 {
		t.Fatalf("report = reported:%v last_good:%d, want true/7", r.ConfigDurabilityReported, r.LastGoodVersion)
	}
	// Nothing registered: an empty ledger is no evidence, so not durable.
	if r.StoresDurable {
		t.Fatal("stores_durable with no registered store files, want false (fail closed)")
	}

	path, heal := ledgerBrokenTarget(t, "policy.json")
	registerConfigLedgerPath(path)
	if err := ledgerWrite(path); err == nil {
		t.Fatal("broken target accepted the write")
	}
	if c.buildMetricsReport().StoresDurable {
		t.Fatal("stores_durable after a failed store write, want false")
	}
	heal()
	if err := ledgerWrite(path); err != nil {
		t.Fatal(err)
	}
	if !c.buildMetricsReport().StoresDurable {
		t.Fatalf("stores_durable after the write landed = false, ledger %+v", storageLedgerSnapshot())
	}

	// The fields survive the heartbeat's wire encoding.
	raw, err := json.Marshal(c.buildMetricsReport())
	if err != nil {
		t.Fatal(err)
	}
	var back MetricsReport
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !back.ConfigDurabilityReported || !back.StoresDurable || back.LastGoodVersion != 7 {
		t.Fatalf("wire round trip lost the durability fields: %s", raw)
	}
}

// The CP shows each node's durability beside its convergence, keeps a legacy
// build's fields distinguishable from "not durable", and does not let
// durability change what converged means.
func TestApiClusterConvergence_ShowsNodeDurability(t *testing.T) {
	orig := globalConfigStore
	t.Cleanup(func() { globalConfigStore = orig; gcMarshalCache.reset(); gcDeltaRemainderCache.reset() })
	globalConfigStore = &ConfigStore{}
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"a.example"}}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	setConvergenceNodes(t,
		MetricsReport{NodeID: "durable", ConfigVersion: 1, ConfigDurabilityReported: true, LastGoodVersion: 1, StoresDurable: true},
		MetricsReport{NodeID: "lagging-disk", ConfigVersion: 1, ConfigDurabilityReported: true, LastGoodVersion: 0},
		MetricsReport{NodeID: "legacy", ConfigVersion: 1},
	)

	rec := httptest.NewRecorder()
	apiClusterConvergence(rec, viewerReqM(http.MethodGet, "/api/cluster/convergence"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: %d", rec.Code)
	}
	if err := loadContract(t).ValidateJSONResponse("GET", "/api/cluster/convergence", rec.Code, rec.Body.Bytes()); err != nil {
		t.Fatalf("response does not match the OpenAPI contract: %v", err)
	}
	var fc fleetConvergence
	if err := json.Unmarshal(rec.Body.Bytes(), &fc); err != nil {
		t.Fatal(err)
	}
	if fc.Converged != 3 {
		t.Fatalf("converged = %d, want 3: durability must not change convergence", fc.Converged)
	}
	got := map[string]nodeConvergence{}
	for _, n := range fc.Nodes {
		got[n.NodeID] = n
	}
	if n := got["durable"]; !n.DurabilityReported || !n.StoresDurable || n.LastGoodVersion != 1 {
		t.Errorf("durable node = %+v", n)
	}
	if n := got["lagging-disk"]; !n.DurabilityReported || n.StoresDurable || n.LastGoodVersion != 0 {
		t.Errorf("lagging-disk node = %+v", n)
	}
	if n := got["legacy"]; n.DurabilityReported {
		t.Errorf("legacy node claims durability reporting: %+v", n)
	}
	if !strings.Contains(rec.Body.String(), `"durability_reported":false`) {
		t.Errorf("legacy node's capability bit must be on the wire as false: %s", rec.Body.String())
	}
}

// Negative control: the data plane's real poll-and-apply path never requests
// an admin_settings.json save. A DP's node-local settings are its own; the
// snapshot only replaces cluster-synced state. The ticket counter catches any
// save attempt, including one that would fail or has no path bound.
func TestDPApply_WritesNoAdminSettings(t *testing.T) {
	bindFreshAdmissionOwners(t)
	resetConfigSnapshotApplyHealth(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	restoreBlAndIPF(t)
	csrIsolateRollbackStores(t)
	isolateDPLastGood(t)
	snapshotAdminSettingsPath(t)
	withFreshAdminSaveTickets(t)
	settings := filepath.Join(t.TempDir(), "admin_settings.json")
	adminSettingsMu.Lock()
	adminSettingsPath = settings
	adminSettingsMu.Unlock()
	adminSaveTickets.mu.Lock()
	before := adminSaveTickets.next
	adminSaveTickets.mu.Unlock()

	c := &DataPlaneClient{}
	c.callForTest = func(_ context.Context, _ string, _ json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(`{"version":9,"default_action":"allow","rate_limit_rpm":321,` +
			`"blocked_hosts":["dp-apply.example"],"dpi_patterns":["dp-apply-secret"]}`), nil
	}
	c.fetchAndApply(context.Background())
	adminSettingsSaveWG.Wait()

	// Positive control: the apply really ran and persisted its own state.
	if c.lastVersion.Load() != 9 || rl.Limit() != 321 {
		t.Fatalf("snapshot not applied: lastVersion=%d rpm=%d", c.lastVersion.Load(), rl.Limit())
	}
	if v := dpLastGoodDurableVersion(); v != 9 {
		t.Fatalf("last-good not persisted: durable version %d, want 9", v)
	}
	adminSaveTickets.mu.Lock()
	after := adminSaveTickets.next
	adminSaveTickets.mu.Unlock()
	if after != before {
		t.Errorf("a DP apply requested %d admin_settings save(s)", after-before)
	}
	if _, err := os.Stat(settings); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a DP apply wrote admin_settings.json (stat err %v)", err)
	}
}

// A DPI persist failure during an apply is logged; the patterns stay enforced.
func TestApplySnapshot_LogsDPIPersistFailure(t *testing.T) {
	bindFreshAdmissionOwners(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	restoreBlAndIPF(t)
	csrIsolateRollbackStores(t)
	// Point the scanner at a directory that does not exist, so Save fails.
	if err := dpiScanner.Load(filepath.Join(t.TempDir(), "missing", "content_scan.json")); err != nil &&
		!errors.Is(err, os.ErrNotExist) {
		t.Fatalf("load: %v", err)
	}

	var applyErr error
	out := captureLogger(t, func() {
		applyErr = applyConfigSnapshot(ConfigSnapshot{Version: 3, DefaultAction: "allow", DPIPatterns: []string{"dpi-persist-probe"}})
	})
	if applyErr != nil {
		t.Fatalf("apply: %v", applyErr)
	}
	if !strings.Contains(out, "DPI patterns persist failed") {
		t.Fatalf("DPI persist failure not logged; log:\n%s", out)
	}
	if got := dpiScanner.List(); len(got) != 1 || got[0] != "dpi-persist-probe" {
		t.Fatalf("patterns not enforced after a failed persist: %v", got)
	}
}
