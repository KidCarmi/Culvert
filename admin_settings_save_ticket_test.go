package main

// Durability PR5b: admin-settings save tickets, the bounded publish await, and
// the rollback runtime-only ledger mark.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// withFreshAdminSaveTickets drains detached saves other tests started, then
// gives this test an empty ticket registry and restores the old one after.
func withFreshAdminSaveTickets(t *testing.T) {
	t.Helper()
	adminSettingsSaveWG.Wait()
	adminSaveTickets.mu.Lock()
	prevNext, prevPending := adminSaveTickets.next, adminSaveTickets.pending
	adminSaveTickets.pending = map[uint64]struct{}{}
	adminSaveTickets.mu.Unlock()
	t.Cleanup(func() {
		adminSaveTickets.mu.Lock()
		adminSaveTickets.next, adminSaveTickets.pending = prevNext, prevPending
		adminSaveTickets.mu.Unlock()
	})
}

// withArmedGlobalConfigStore swaps in a fresh ConfigStore whose commit record
// is written to a temp file, and returns that file.
func withArmedGlobalConfigStore(t *testing.T) string {
	t.Helper()
	orig := globalConfigStore
	t.Cleanup(func() { globalConfigStore = orig })
	floor := filepath.Join(t.TempDir(), cpConfigVersionFile)
	globalConfigStore = &ConfigStore{}
	globalConfigStore.armVersionPersistence(floor)
	return floor
}

func storesDurable(st cpConfigVersionState) bool { return st.StoresDurable != nil && *st.StoresDurable }

// The await covers exactly the saves requested before it: it returns once
// those return, it times out while one is outstanding, and a save requested
// after the call is not waited for.
func TestAwaitAdminSettingsSaves_CoversEarlierSavesOnly(t *testing.T) {
	withFreshAdminSaveTickets(t)
	if !awaitAdminSettingsSaves(time.Millisecond) {
		t.Fatal("await with no outstanding save did not return settled")
	}

	early := issueAdminSaveTicket()
	if awaitAdminSettingsSaves(30 * time.Millisecond) {
		t.Fatal("await returned settled while an earlier save was outstanding")
	}

	var late uint64
	go func() {
		time.Sleep(20 * time.Millisecond)
		late = issueAdminSaveTicket() // requested after the await began
		time.Sleep(20 * time.Millisecond)
		completeAdminSaveTicket(early)
	}()
	if !awaitAdminSettingsSaves(5 * time.Second) {
		t.Fatal("await did not settle after the earlier save returned (a later save must not hold it)")
	}
	if !adminSettingsSavesInFlight() {
		t.Error("the later save is not reported in flight")
	}
	completeAdminSaveTicket(late)
	if adminSettingsSavesInFlight() {
		t.Error("a save is reported in flight after every ticket completed")
	}
	completeAdminSaveTicket(late) // completing twice is harmless
}

// adminSettingsSave holds its ticket from the request until the detached save
// returns, so the save is outstanding before its goroutine has run.
func TestAdminSettingsSave_HoldsTicketUntilSaveReturns(t *testing.T) {
	withFreshAdminSaveTickets(t)
	snapshotAdminSettingsPath(t)
	adminSettingsMu.Lock() // the detached save blocks here
	adminSettingsSave()
	if !adminSettingsSavesInFlight() {
		adminSettingsMu.Unlock()
		t.Fatal("a requested detached save is not outstanding")
	}
	adminSettingsMu.Unlock()
	adminSettingsSaveWG.Wait()
	if adminSettingsSavesInFlight() {
		t.Error("the detached save returned but its ticket is still outstanding")
	}
}

// A commit made while an admin-settings save is outstanding is not durable,
// whatever the ledger says; once the save returns, the next commit is.
func TestCommitRecord_OutstandingAdminSaveIsNotDurable(t *testing.T) {
	ledgerTestSetup(t)
	withFreshAdminSaveTickets(t)
	floor := filepath.Join(t.TempDir(), cpConfigVersionFile)
	cp := &ConfigStore{}
	cp.armVersionPersistence(floor)

	ticket := issueAdminSaveTicket()
	cp.Update(ConfigSnapshot{})
	if st := readCommitRecord(t, floor); storesDurable(st) || st.DurableThrough != 0 {
		t.Fatalf("commit with a save outstanding = %+v, want stores_durable=false durable_through=0", st)
	}
	completeAdminSaveTicket(ticket)
	cp.Update(ConfigSnapshot{})
	if st := readCommitRecord(t, floor); !storesDurable(st) || st.DurableThrough != cp.Get().Version {
		t.Fatalf("commit after the save returned = %+v, want durable through itself", st)
	}
}

// A publish waits for the save requested before it, so its commit is recorded
// against that save's outcome instead of racing it.
func TestPublish_WaitsForEarlierAdminSave(t *testing.T) {
	ledgerTestSetup(t)
	withFreshAdminSaveTickets(t)
	floor := withArmedGlobalConfigStore(t)

	ticket := issueAdminSaveTicket()
	const saveTakes = 100 * time.Millisecond
	go func() {
		time.Sleep(saveTakes)
		completeAdminSaveTicket(ticket)
	}()
	start := time.Now()
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if took := time.Since(start); took < saveTakes/2 {
		t.Errorf("publish returned after %s, before the earlier save returned", took)
	}
	if st := readCommitRecord(t, floor); !storesDurable(st) {
		t.Errorf("commit after waiting for a successful save = %+v, want stores_durable=true", st)
	}
}

// A save that does not return within the bound does not block the publish;
// the commit is recorded not durable.
func TestPublish_StalledAdminSaveIsRecordedNotDurable(t *testing.T) {
	ledgerTestSetup(t)
	withFreshAdminSaveTickets(t)
	floor := withArmedGlobalConfigStore(t)
	prevBound := adminSaveAwaitBound
	adminSaveAwaitBound = 50 * time.Millisecond
	t.Cleanup(func() { adminSaveAwaitBound = prevBound })

	ticket := issueAdminSaveTicket()
	t.Cleanup(func() { completeAdminSaveTicket(ticket) })
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish with a stalled save: %v", err)
	}
	if st := readCommitRecord(t, floor); storesDurable(st) {
		t.Errorf("commit over a stalled save = %+v, want stores_durable=false", st)
	}
}

// The runtime-only mark: registered targets only, never downgrades a failed
// entry, makes the ledger unclean, and a landed write clears it.
func TestStorageLedger_RuntimeOnlyMark(t *testing.T) {
	ledgerTestSetup(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "admin_settings.json")
	registerConfigLedgerPath(p)

	markConfigLedgerRuntimeOnly(filepath.Join(dir, "unregistered.json"))
	markConfigLedgerRuntimeOnly("")
	if !storageLedgerClean() {
		t.Fatal("an unregistered or empty path was marked")
	}

	markConfigLedgerRuntimeOnly(p)
	st := storageLedgerSnapshot()
	if !slices.Equal(st.RuntimeOnly, []string{"admin_settings.json"}) || len(st.Failed) != 0 || len(st.Unsynced) != 0 {
		t.Fatalf("ledger after the mark = %+v, want admin_settings.json runtime-only", st)
	}
	if storageLedgerClean() {
		t.Fatal("a runtime-only entry left the ledger clean")
	}
	if err := ledgerWrite(p); err != nil {
		t.Fatal(err)
	}
	if !storageLedgerClean() {
		t.Fatal("a landed write did not clear the runtime-only entry")
	}

	broken, _ := ledgerBrokenTarget(t, "broken.json")
	registerConfigLedgerPath(broken)
	if err := ledgerWrite(broken); err == nil {
		t.Fatal("setup: write into a missing directory succeeded")
	}
	markConfigLedgerRuntimeOnly(broken)
	if st := storageLedgerSnapshot(); !slices.Equal(st.Failed, []string{"broken.json"}) || len(st.RuntimeOnly) != 0 {
		t.Errorf("mark over a failed entry = %+v, want it to stay failed", st)
	}
}

// The diagnostics row names a runtime-only file and asks for a save, not a
// volume fix, when nothing actually failed.
func TestConfigStoreDurabilityRows_RuntimeOnly(t *testing.T) {
	rows := configStoreDurabilityRows(storageLedgerState{RuntimeOnly: []string{"admin_settings.json"}, Since: time.Now()})
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	r := rows[0]
	if r.Status != diagWarn || !strings.Contains(r.Message, "admin_settings.json") || !strings.Contains(r.Message, "rollback") {
		t.Errorf("row = %+v, want a warn naming admin_settings.json and the rollback", r)
	}
	if strings.Contains(r.OperatorAction, "data volume") || !strings.Contains(r.OperatorAction, "Save any admin setting") {
		t.Errorf("action = %q, want a save remedy, not a volume fix", r.OperatorAction)
	}
	failed := configStoreDurabilityRows(storageLedgerState{Failed: []string{"policy.json"}, RuntimeOnly: []string{"admin_settings.json"}, Since: time.Now()})
	if len(failed) != 1 || !strings.Contains(failed[0].OperatorAction, "data volume") {
		t.Errorf("with a failed file the action must still send the operator to the volume: %+v", failed)
	}
}

// A rollback leaves admin_settings.json behind memory (CHAOS-46): the ledger
// says so after applyConfigBackup, and the next admin-settings save clears it.
func TestApplyConfigBackup_MarksAdminSettingsRuntimeOnly(t *testing.T) {
	ledgerTestSetup(t)
	withFreshAdminSaveTickets(t)
	// applyConfigBackup restores every store it covers (IP filter, rate
	// limiter, blocklist, ...); isolate them all and restore them after.
	csrIsolateRollbackStores(t)
	snapshotAdminSettingsPath(t)
	policyStore.path = filepath.Join(t.TempDir(), "policy.json")
	settings := filepath.Join(t.TempDir(), "admin_settings.json")
	if err := os.WriteFile(settings, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	adminSettingsMu.Lock()
	adminSettingsPath = settings
	adminSettingsMu.Unlock()
	registerConfigLedgerPath(settings)
	registerConfigLedgerPath(policyStore.path)
	origDefault := defaultPolicyAction()
	t.Cleanup(func() { setDefaultPolicyAction(origDefault) })

	if err := applyConfigBackup(&configBackup{DefaultAction: "deny"}); err != nil {
		t.Fatalf("applyConfigBackup: %v", err)
	}
	if st := storageLedgerSnapshot(); !slices.Equal(st.RuntimeOnly, []string{"admin_settings.json"}) {
		t.Fatalf("ledger after a rollback = %+v, want admin_settings.json runtime-only", st)
	}
	if err := SaveAdminSettings(); err != nil {
		t.Fatalf("SaveAdminSettings: %v", err)
	}
	if !storageLedgerClean() {
		t.Errorf("ledger after the next admin save = %+v, want clean", storageLedgerSnapshot())
	}
}
