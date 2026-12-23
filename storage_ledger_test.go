package main

// storage_ledger_test.go — durability PR2: the config durability ledger
// (storage_health.go) and its registered targets (storage_ledger_targets.go).
//
// Writes go through the REAL fileutil.AtomicWrite and the production observers
// wherever the filesystem can produce the outcome (a missing parent directory
// fails for every uid, root included). The two outcomes it cannot produce on
// demand — a parent-directory fsync failure after the rename, and a filesystem
// without directory fsync — are delivered to the production observer exactly
// as fileutil delivers them; internal/fileutil's syncparent_test.go pins that
// delivery (TestAtomicWrite_FailedDirFsyncIsStillNotSynced,
// TestAtomicWrite_DirSyncUnsupportedIsSuccess).

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/pac"
)

// withConfigLedgerTargetsForTest snapshots the registered ledger targets and
// restores them at cleanup, so a test that registers paths leaves the
// process-global registry as it found it (shuffle-safe).
func withConfigLedgerTargetsForTest(t *testing.T) {
	t.Helper()
	storageWrites.mu.Lock()
	orig := make(map[string]string, len(storageWrites.ledgerTargets))
	for k, v := range storageWrites.ledgerTargets {
		orig[k] = v
	}
	storageWrites.mu.Unlock()
	t.Cleanup(func() {
		storageWrites.mu.Lock()
		storageWrites.ledgerTargets = orig
		storageWrites.mu.Unlock()
	})
}

// ledgerTestSetup isolates the failure record, the alert seam and the target
// registry.
func ledgerTestSetup(t *testing.T) {
	t.Helper()
	withCleanStorageWriteHealth(t)
	captureStorageWriteAlerts(t)
	withConfigLedgerTargetsForTest(t)
}

// ledgerBrokenTarget returns a target path whose directory does not exist yet
// (so AtomicWrite fails) and a func that creates it (so the next write lands).
func ledgerBrokenTarget(t *testing.T, name string) (path string, heal func()) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "not-yet")
	return filepath.Join(dir, name), func() {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
}

func ledgerWrite(path string) error { return fileutil.AtomicWrite(path, []byte("{}"), 0o600) }

// notSyncedErr is the error AtomicWrite hands the failure observer when the
// rename landed and the parent-directory fsync failed (fileutil.go
// syncParentAfterRename).
func notSyncedErr(path string) error {
	return fmt.Errorf("atomic write %q: parent dir fsync: %w: %w", path, syscall.EIO, fileutil.ErrReplacedNotSynced)
}

// TestStorageLedger_FailureMarksAndSameTargetSuccessClears: a failed write to
// registered P names P; a later successful write to P clears it.
func TestStorageLedger_FailureMarksAndSameTargetSuccessClears(t *testing.T) {
	ledgerTestSetup(t)
	p, heal := ledgerBrokenTarget(t, "ledger_p.json")
	registerConfigLedgerPath(p)

	if !storageLedgerClean() {
		t.Fatalf("ledger not clean before any write: %+v", storageLedgerSnapshot())
	}
	if err := ledgerWrite(p); err == nil {
		t.Fatal("write into a missing directory succeeded")
	}
	if got := storageLedgerDirty(); !slices.Equal(got, []string{"ledger_p.json"}) {
		t.Fatalf("dirty after the failed write = %v, want [ledger_p.json]", got)
	}
	if storageLedgerClean() {
		t.Fatal("storageLedgerClean() = true with a failed target")
	}
	if st := storageLedgerSnapshot(); st.Since.IsZero() || len(st.Unsynced) != 0 {
		t.Errorf("snapshot = %+v, want a failure time and no unsynced entry", st)
	}

	heal()
	if err := ledgerWrite(p); err != nil {
		t.Fatalf("healed write: %v", err)
	}
	if !storageLedgerClean() {
		t.Errorf("ledger after a successful write to the SAME target = %+v, want clean", storageLedgerSnapshot())
	}
}

// TestStorageLedger_SuccessOnOtherPathDoesNotClear: success on Q proves
// nothing about P. This is exactly where the process-wide flag recovers.
func TestStorageLedger_SuccessOnOtherPathDoesNotClear(t *testing.T) {
	ledgerTestSetup(t)
	p, _ := ledgerBrokenTarget(t, "ledger_p.json")
	q := filepath.Join(t.TempDir(), "ledger_q.json")
	registerConfigLedgerPath(p)
	registerConfigLedgerPath(q)

	if err := ledgerWrite(p); err == nil {
		t.Fatal("write into a missing directory succeeded")
	}
	if err := ledgerWrite(q); err != nil {
		t.Fatalf("write to Q: %v", err)
	}
	if storageDegraded() {
		t.Error("storageDegraded() = true after Q landed; the process-wide flag recovers on any success")
	}
	if got := storageLedgerDirty(); !slices.Equal(got, []string{"ledger_p.json"}) {
		t.Errorf("dirty after Q succeeded = %v, want P still named", got)
	}
}

// TestStorageLedger_UnregisteredPathDoesNotMark: the ledger is an allowlist.
// The observer still sees the failure (the storage_path row is unaffected).
func TestStorageLedger_UnregisteredPathDoesNotMark(t *testing.T) {
	ledgerTestSetup(t)
	u, _ := ledgerBrokenTarget(t, "ledger_unregistered.json")
	registerConfigLedgerPath(filepath.Join(t.TempDir(), "ledger_other.json"))

	if err := ledgerWrite(u); err == nil {
		t.Fatal("write into a missing directory succeeded")
	}
	if s := storageWriteFailures(); s.Total == 0 || s.Path != "ledger_unregistered.json" {
		t.Fatalf("observer did not record the failure: %+v", s)
	}
	if !storageLedgerClean() {
		t.Errorf("ledger = %+v after a failure on an UNREGISTERED path, want clean", storageLedgerSnapshot())
	}
	// Registration of "" (a store without persistence) is ignored.
	registerConfigLedgerPath("")
	storageWrites.mu.Lock()
	_, hasEmpty := storageWrites.ledgerTargets["."]
	storageWrites.mu.Unlock()
	if hasEmpty {
		t.Error(`registerConfigLedgerPath("") registered a target`)
	}
}

// TestStorageLedger_ReplacedNotSyncedClassifiedSeparately: content that landed
// without a directory sync is "unsynced", never "failed"; a later failure
// reclassifies it, and a later success clears it.
func TestStorageLedger_ReplacedNotSyncedClassifiedSeparately(t *testing.T) {
	ledgerTestSetup(t)
	p := filepath.Join(t.TempDir(), "ledger_ns.json")
	registerConfigLedgerPath(p)

	noteStorageWriteFailure(p, notSyncedErr(p))
	st := storageLedgerSnapshot()
	if !slices.Equal(st.Unsynced, []string{"ledger_ns.json"}) || len(st.Failed) != 0 {
		t.Fatalf("after ErrReplacedNotSynced: %+v, want unsynced=[ledger_ns.json], failed=[]", st)
	}
	if len(storageLedgerDirty()) != 0 || !slices.Equal(storageLedgerUnsynced(), []string{"ledger_ns.json"}) {
		t.Errorf("Dirty()=%v Unsynced()=%v", storageLedgerDirty(), storageLedgerUnsynced())
	}
	if storageLedgerClean() {
		t.Error("storageLedgerClean() = true with an unsynced target; Clean is the strict reading")
	}

	noteStorageWriteFailure(p, fmt.Errorf("atomic write %q: create temp: %w", p, syscall.ENOSPC))
	if st := storageLedgerSnapshot(); !slices.Equal(st.Failed, []string{"ledger_ns.json"}) || len(st.Unsynced) != 0 {
		t.Errorf("after a later plain failure: %+v, want failed", st)
	}

	noteStorageWriteSuccess(p)
	if !storageLedgerClean() {
		t.Errorf("after success: %+v, want clean", storageLedgerSnapshot())
	}
}

// TestStorageLedger_DirSyncUnsupportedIsClean: AtomicWrite reports a
// filesystem without directory fsync (fileutil.DirSyncUnsupported) as a
// SUCCESS notification — pinned on the fileutil side by
// TestAtomicWrite_DirSyncUnsupportedIsSuccess — so such a write clears a
// failed target and never produces an unsynced entry.
func TestStorageLedger_DirSyncUnsupportedIsClean(t *testing.T) {
	ledgerTestSetup(t)
	p, _ := ledgerBrokenTarget(t, "ledger_unsupported.json")
	registerConfigLedgerPath(p)
	if err := ledgerWrite(p); err == nil {
		t.Fatal("write into a missing directory succeeded")
	}
	if storageLedgerClean() {
		t.Fatal("precondition: failed write did not mark the ledger")
	}
	// What syncParentAfterRename delivers when DirSyncUnsupported(syncErr).
	noteStorageWriteSuccess(p)
	if st := storageLedgerSnapshot(); !storageLedgerClean() || len(st.Unsynced) != 0 {
		t.Errorf("after a dir-sync-unsupported write: %+v, want clean", st)
	}
}

// TestStorageLedger_ResetClearsEntriesKeepsTargets: the test reset clears the
// failure history (entries) but not startup wiring (targets).
func TestStorageLedger_ResetClearsEntriesKeepsTargets(t *testing.T) {
	ledgerTestSetup(t)
	p, _ := ledgerBrokenTarget(t, "ledger_reset.json")
	registerConfigLedgerPath(p)
	_ = ledgerWrite(p)
	resetStorageWriteHealthForTest()
	if !storageLedgerClean() {
		t.Error("reset left ledger entries")
	}
	_ = ledgerWrite(p)
	if !slices.Contains(storageLedgerDirty(), "ledger_reset.json") {
		t.Error("reset dropped the registered target")
	}
}

// ── Coverage guard ───────────────────────────────────────────────────────────

// configLedgerMetaExempt lists the configSurfaces rows that bind a
// ConfigSnapshot field but are NOT backed by a configuration-store file the
// leader rewrites, with the reason. A new non-config snapshot row must be
// classified here (or given a ledger target).
var configLedgerMetaExempt = map[string]string{
	"snapshot_version":        "commit metadata; its floor is cp_config_version.json, which the commit writes itself",
	"snapshot_epoch":          "HA fencing epoch, owned by the HA lease, not a configuration store",
	"snapshot_updated_at":     "commit timestamp",
	"policy_version":          "derived from the policy store, whose file (policy_rules.json) is a target",
	"cp_addresses":            "derived from HA topology at publish time",
	"ca_fingerprint":          "derived from the cluster CA certificate, which has its own fail-closed persistence",
	"auth_enabled":            "derived from the credential roster (durable-or-nothing, own diagnostics row); informational on the DP",
	"default_auth_outcome":    "credential roster (durable-or-nothing, own diagnostics row); informational on the DP",
	"proxy_auth_established":  "monotonic posture ratchet (ADR-0063): its marker file is written once, write-ahead (failure rejects the change) or fail-closed with its own proxy_auth_posture row reporting not_durable",
	"mcp_gateway_snapshot":    "signed envelope held in memory by the MCP publication coordinator; not a config-store file",
	"mcp_management_snapshot": "signed envelope held in memory by the MCP publication coordinator; not a config-store file",
	"snapshot_lineage":        "ADR-0064 activation lineage, stamped on commit; its durability is the ancestry record (ha_ancestry.json), not a config store",
	"snapshot_digest":         "ADR-0064 digest of the committed bytes; set on served copies only, never stored in a config store",
	"snapshot_provenance_tag": "ADR-0064 provenance tag; set on served copies only, derived from the keyring (its own file and diagnostics row)",
	"presence_explicit":       "CLU-010 wire capability marker stamped on every capture by the binary itself; describes the snapshot's encoding, not a config store",
}

// TestConfigLedgerTargets_CoverEveryCapturedStore: every store
// CurrentConfigSnapshot captures has a ledger target, plus admin_settings.json
// and cluster.json.
func TestConfigLedgerTargets_CoverEveryCapturedStore(t *testing.T) {
	owners := map[string]bool{}
	for _, tg := range configLedgerTargets() {
		if tg.paths == nil {
			t.Errorf("ledger target %q has no paths func", tg.owner)
		}
		owners[tg.owner] = true
	}
	for _, must := range []string{ledgerOwnerAdminSettings, ledgerOwnerClusterStore} {
		if !owners[must] {
			t.Errorf("no ledger target for %s", must)
		}
	}
	seenExempt := map[string]bool{}
	for i := range configSurfaces {
		row := &configSurfaces[i]
		captured := slices.ContainsFunc(row.Bindings, func(b surfaceBinding) bool { return b.Struct == "ConfigSnapshot" })
		if !captured {
			continue
		}
		if row.Kind != kindConfig {
			if _, ok := configLedgerMetaExempt[row.ID]; !ok {
				t.Errorf("snapshot row %q (kind %d) is neither a ledger target nor in configLedgerMetaExempt", row.ID, row.Kind)
			}
			seenExempt[row.ID] = true
			continue
		}
		want := row.Owner
		if row.AdminDurable {
			want = ledgerOwnerAdminSettings
		}
		if !owners[want] {
			t.Errorf("captured store %q (owner %q) has no config durability ledger target in configLedgerTargets()", row.ID, want)
		}
	}
	for id := range configLedgerMetaExempt {
		if !seenExempt[id] {
			t.Errorf("configLedgerMetaExempt lists %q, which is no longer a non-config snapshot row", id)
		}
	}
}

// TestConfigLedgerTargets_RegisterReadsTheBoundOwners binds every target's
// owner to a fresh temp file and checks that the production registration step
// registers exactly those files — the accessors read the LIVE owners, so a
// target whose accessor reads the wrong field or nothing fails here.
func TestConfigLedgerTargets_RegisterReadsTheBoundOwners(t *testing.T) {
	ledgerTestSetup(t)
	durIsolateCommon(t)
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }

	want := map[string][]string{}
	bindStore := func(owner string, s durStore) {
		s.bind(t, at(s.file))
		want[owner] = []string{at(s.file)}
	}
	bindStore("policyStore", durStorePolicy())
	bindStore("sslBypass", durStoreSSLBypass())
	bindStore("dpiScanner", durStoreDPI())
	bindStore("fileBlocker", durStoreFileBlock())
	bindStore("pacStore", durStorePACExclusions())
	bindStore("globalCategoryGroups", durStoreCategoryGroups())
	bindStore("globalDecryptionProfiles", durStoreDecryptProfiles())
	bindStore("catStore", durStoreURLCategories())
	bindStore("globalCategoryOverrides", durStoreCategoryOverrides())
	bindStore("globalProfileStore", durStoreFileProfiles())
	bindStore("globalThreatFeed", durStoreThreatAllowlist())
	bindStore("idpRegistry", durStoreIdP())
	bindStore("globalBandwidth", durStoreBandwidth())
	bindStore("globalNodeGroups", durStoreNodeGroups())
	bindStore(ledgerOwnerClusterStore, durStoreClusterState())

	origBL := bl
	bl = blocklist.New()
	_ = bl.Load(at("blocklist.txt"))
	t.Cleanup(func() { bl = origBL })
	want["bl"] = []string{at("blocklist.txt"), at("blocklist.txt.manual")}

	origPP := pacProfiles
	pacProfiles = &pac.ProfileStore{}
	_ = pacProfiles.Load(at("pac_profiles.json"))
	t.Cleanup(func() { pacProfiles = origPP })
	want["pacProfiles"] = []string{at("pac_profiles.json")}

	swapAdminSettingsPath(t, at("admin_settings.json"))
	want[ledgerOwnerAdminSettings] = []string{at("admin_settings.json")}

	prevData := dataDir
	dataDir = dir
	t.Cleanup(func() { dataDir = prevData })
	want["session"] = []string{at(sessionSecretFileName)}

	for _, tg := range configLedgerTargets() {
		got := tg.paths()
		if !slices.Equal(got, want[tg.owner]) {
			t.Errorf("target %q paths() = %v, want %v", tg.owner, got, want[tg.owner])
		}
		delete(want, tg.owner)
	}
	for owner := range want {
		t.Errorf("test binds %q but configLedgerTargets() has no such target", owner)
	}

	registerConfigLedgerTargets()
	storageWrites.mu.Lock()
	registered := make([]string, 0, len(storageWrites.ledgerTargets))
	for k := range storageWrites.ledgerTargets {
		registered = append(registered, k)
	}
	storageWrites.mu.Unlock()
	for _, tg := range configLedgerTargets() {
		for _, p := range tg.paths() {
			if !slices.Contains(registered, filepath.Clean(p)) {
				t.Errorf("registerConfigLedgerTargets did not register %s (%s)", p, tg.owner)
			}
		}
	}
}

// TestConfigLedgerTargets_UnboundStoresRegisterNothing: a store without
// persistence (path "") contributes no target.
func TestConfigLedgerTargets_UnboundStoresRegisterNothing(t *testing.T) {
	ledgerTestSetup(t)
	durIsolateCommon(t) // bl path-less, admin settings path ""
	for _, tg := range configLedgerTargets() {
		if tg.owner != "bl" && tg.owner != ledgerOwnerAdminSettings {
			continue
		}
		for _, p := range tg.paths() {
			if p != "" {
				t.Errorf("unbound %s paths() contains %q, want no non-empty path", tg.owner, p)
			}
		}
	}
	// And the registration step skips them: nothing new is registered for an
	// empty path (filepath.Clean("") would be ".").
	registerConfigLedgerTargets()
	storageWrites.mu.Lock()
	_, dot := storageWrites.ledgerTargets["."]
	storageWrites.mu.Unlock()
	if dot {
		t.Error(`an unbound store registered the target "."`)
	}
}

// ── Diagnostics row ──────────────────────────────────────────────────────────

// TestConfigStoreDurabilityRow: no row while clean; one WARN row naming base
// names only once a registered target fails (with the process-wide flag
// already recovered), and it clears with the target.
func TestConfigStoreDurabilityRow(t *testing.T) {
	ledgerTestSetup(t)
	p, heal := ledgerBrokenTarget(t, "blocklist.txt")
	n := filepath.Join(t.TempDir(), "policy_rules.json")
	registerConfigLedgerPath(p)
	registerConfigLedgerPath(n)

	if rows := checkConfigStoreDurability(); len(rows) != 0 {
		t.Fatalf("clean ledger produced rows: %+v", rows)
	}
	_ = ledgerWrite(p)
	noteStorageWriteFailure(n, notSyncedErr(n))
	_ = ledgerWrite(filepath.Join(t.TempDir(), "unrelated.json")) // process-wide recovery
	if storageDegraded() {
		t.Fatal("precondition: storageDegraded() should be masked by the unrelated success")
	}
	rows := checkConfigStoreDurability()
	if len(rows) != 1 || rows[0].Code != "config_store_durability" || rows[0].Status != diagWarn || rows[0].OperatorAction == "" {
		t.Fatalf("rows = %+v, want one config_store_durability WARN row", rows)
	}
	msg := rows[0].Message
	if !strings.Contains(msg, "blocklist.txt") || !strings.Contains(msg, "policy_rules.json") {
		t.Errorf("message does not name both files: %q", msg)
	}
	if strings.Contains(msg, string(filepath.Separator)+"not-yet") || strings.Contains(msg, os.TempDir()) {
		t.Errorf("message leaks a filesystem path: %q", msg)
	}
	found := false
	for _, c := range buildOperatorContract().Checks {
		if c.Code == "config_store_durability" {
			found = true
		}
	}
	if !found {
		t.Error("buildOperatorContract does not carry the config_store_durability row")
	}

	heal()
	_ = ledgerWrite(p)
	noteStorageWriteSuccess(n)
	if rows := checkConfigStoreDurability(); len(rows) != 0 {
		t.Errorf("rows after both files landed: %+v", rows)
	}
}

// TestConfigStoreDurabilityRow_BoundsTheList: a long list is truncated.
func TestConfigStoreDurabilityRow_BoundsTheList(t *testing.T) {
	var names []string
	for i := range maxConfigStoreDurabilityListed + 3 {
		names = append(names, fmt.Sprintf("f%02d.json", i))
	}
	rows := configStoreDurabilityRows(storageLedgerState{Failed: names})
	if len(rows) != 1 || !strings.Contains(rows[0].Message, "and 3 more") || strings.Contains(rows[0].Message, names[len(names)-1]) {
		t.Errorf("rows = %+v, want the list truncated with \"and 3 more\"", rows)
	}
}

// TestConfigLedgerTargets_HotReloadRebindFollowsTheStore (Codex, PR #2200):
// a SIGHUP that rebinds proxy.blocklist to another file moves the ledger with
// it. The old file is retired with its failure entry (a restart reads the new
// file), and a failed save to the NEW file is recorded — before the refresh
// it was an unregistered path and silently ignored.
func TestConfigLedgerTargets_HotReloadRebindFollowsTheStore(t *testing.T) {
	ledgerTestSetup(t)
	oldDir, newDir := t.TempDir(), t.TempDir()
	oldPath, newPath := filepath.Join(oldDir, "bl_old.txt"), filepath.Join(newDir, "bl_new.txt")

	for _, p := range []string{oldPath, newPath} {
		if err := os.WriteFile(p, []byte("example.test\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	origBL := bl
	bl = blocklist.New()
	t.Cleanup(func() { bl = origBL })
	if err := bl.Load(oldPath); err != nil {
		t.Fatalf("bind old blocklist: %v", err)
	}
	registerConfigLedgerTargets()

	// The old file's directory disappears: its save fails and is recorded.
	if err := os.RemoveAll(oldDir); err != nil {
		t.Fatal(err)
	}
	if err := ledgerWrite(oldPath); err == nil {
		t.Fatal("write into a removed directory succeeded")
	}
	if got := storageLedgerDirty(); !slices.Contains(got, "bl_old.txt") {
		t.Fatalf("dirty before the reload = %v, want bl_old.txt", got)
	}

	fc := &FileConfig{}
	fc.Proxy.Blocklist = newPath
	applyHotReload(fc)
	if bl.Path() != newPath {
		t.Fatalf("test setup: hot reload bound %q, want %q", bl.Path(), newPath)
	}
	if got := storageLedgerDirty(); slices.Contains(got, "bl_old.txt") {
		t.Errorf("dirty after the rebind = %v: the retired file's entry was kept", got)
	}

	if err := os.RemoveAll(newDir); err != nil {
		t.Fatal(err)
	}
	if err := ledgerWrite(newPath); err == nil {
		t.Fatal("write into a removed directory succeeded")
	}
	if got := storageLedgerDirty(); !slices.Contains(got, "bl_new.txt") {
		t.Errorf("dirty after a failed save to the rebound file = %v, want bl_new.txt", got)
	}
}

// TestConfigLedgerTargets_RefreshBeforeStartupRegistrationIsNoop: a hot
// reload before the startup registration registers nothing, so boot-time
// writes stay outside the ledger as documented.
func TestConfigLedgerTargets_RefreshBeforeStartupRegistrationIsNoop(t *testing.T) {
	ledgerTestSetup(t)
	storageWrites.mu.Lock()
	storageWrites.ledgerTargets = nil
	storageWrites.mu.Unlock()

	refreshConfigLedgerTargets()
	if configLedgerRegistered() {
		t.Errorf("refresh before the startup registration tracked %d target(s)", storageLedgerSnapshot().Registered)
	}
}
