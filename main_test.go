package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/KidCarmi/Culvert/internal/ca"
	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/KidCarmi/Culvert/internal/threatfeed"
)

// TestMain initializes globals that proxy code expects before any test runs.
func TestMain(m *testing.M) {
	logger = log.New(os.Stderr, "[test] ", 0)
	// Route internal/* package logs (obs facade) into the same package-level
	// logger, mirroring production wiring (initLogger, ADR-0003 seam). The
	// closure reads `logger` at call time, so helpers that swap the logger
	// (e.g. captureLogger) capture obs-emitted lines too — without this the
	// obs default sink writes straight to stderr and observability tests for
	// extracted leaves (internal/bandwidth, internal/nodegroup, ...) see "".
	obs.SetSink(func(line string) { logger.Print(line) })
	// No test in this binary may send a request to a threat-list supplier:
	// their terms restrict use by a commercial developer, and several tests
	// run a real feed sync (compliance finding F-042). Loopback test servers
	// still work.
	threatfeed.RefuseSupplierRequestsForTest()
	// Hash credentials at bcrypt.MinCost in this test binary. Production cost
	// was 23 % of this package's test CPU; production code never lowers it
	// (TestBcryptCost_ProductionNeverLowersTheCost), and the tests whose
	// contract is the cost restore it with withProductionBcryptCost.
	// CULVERT_TEST_BCRYPT_COST=production keeps the whole binary at production
	// cost: the release gate's full race run (security-release-gate.yml, on
	// tags, weekly and on dispatch) sets it, so a regression only production
	// cost exposes is still caught before a release.
	//
	// The CA bundle's PBKDF2 (600k iterations) was 23 % of what remained. Seal
	// at the floor DecryptBundle already enforces, through the seam the MCP
	// packages use; no root test is about key-derivation cost, the envelope is
	// unchanged, and internal/ca and internal/secret keep testing 600k. The
	// same switch keeps the release gate's run at production cost.
	if !bcryptProductionCostRun() {
		credentialBcryptCostOverride.Store(int32(bcrypt.MinCost))
		ca.UseTestEncryptIterations(ca.MinBundleIterations)
	}
	// Give the test binary a writable default dataDir so components that now persist
	// node-local state (e.g. the durable MCP rollout state, mcp_rollout_persist.go)
	// do not fail against the production "/data" default. Tests that need a specific
	// dataDir still override it via withTempDataDir (which saves/restores this value).
	if td, err := os.MkdirTemp("", "culvert-test-datadir-"); err == nil {
		dataDir = td
		// Bind the /data-rooted package defaults that are NOT derived from
		// dataDir at their own startup (config-version store, registry
		// settings, CDR certs root and runtime marker, alert retry queue) to
		// the same root, exactly as production applyDataDirFromEnv does.
		// Setting dataDir alone left them at the literal "/data/...": a host
		// with a writable /data accumulated test state (v50.json…v106.json in
		// an agent container), and on a CI runner, where /data does not exist,
		// every such write failed. A failed write feeds any OPEN storage-write
		// scope, which is time-based (storage_health.go), so a webhook delivery
		// an earlier test left in flight saved its retry queue inside an
		// unrelated rollback's scope and turned it into rolled_back_not_durable
		// (TestDCFin5_HistoricalRollbackIdentitySurvivesRestart, seed
		// 1792171671618181963). Pinned by
		// TestTestMain_BindsPersistedStateDefaultsToTestDataDir.
		//
		// Then Init the rebound config-version store, as production startup
		// does (loadPersistentAdminState → initConfigVersioning, after
		// applyDataDirFromEnv). configver.New does not create its directory,
		// so without Init every unisolated saveConfigVersion still failed with
		// ENOENT and fed the same storage-failure observer (Codex review on
		// #1634).
		rebindDataDirPaths()
		// The cluster state path roots the cluster CA, the provenance
		// keyring and ha_config.json. Left empty it resolved to the package
		// directory, so every HA genesis or promotion test wrote live key
		// material and HA configuration into the source tree.
		clusterDBPathGlobal = filepath.Join(td, "cluster.json")
		initConfigVersioning()
		code := guardLeakedTestGoroutines(m.Run())
		os.RemoveAll(td)
		os.Exit(code)
	}
	os.Exit(guardLeakedTestGoroutines(m.Run()))
}

// guardLeakedTestGoroutines fails the package run when a test left behind a
// background loop that later tests are known to race with. A leaked IdP
// metadata degradation watchdog stays silent for idpMetadataWatchdogInterval
// and then races whatever test is running, so only a run long enough (and
// ordered unluckily enough) reported it, against an innocent test. This check
// is deterministic and names the cause. See idp_metadata_watchdog_leak_test.go.
func guardLeakedTestGoroutines(code int) int {
	if err := checkNoLeakedIdPMetadataWatchdog(); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}
