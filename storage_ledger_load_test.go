package main

// Durability PR5b-2: a configuration store whose load failed at startup is
// carried as load-diverged until a write of its file lands.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/decryptprofile"
)

// A note made before registration (the startup order) becomes an entry when
// its path is registered; a note for a path that is never registered is
// dropped when the complete set is registered; a landed write clears it.
func TestStorageLedger_LoadDivergedNoteAppliesAtRegistration(t *testing.T) {
	ledgerTestSetup(t)
	dir := t.TempDir()
	store := filepath.Join(dir, "bandwidth.json")
	other := filepath.Join(dir, "not-a-store.json")

	noteConfigStoreLoadDiverged(store)
	noteConfigStoreLoadDiverged(other)
	noteConfigStoreLoadDiverged("")
	if !storageLedgerClean() {
		t.Fatal("a note before registration already made the ledger unclean")
	}
	replaceConfigLedgerTargets([]string{store})
	st := storageLedgerSnapshot()
	if !slices.Equal(st.LoadDiverged, []string{"bandwidth.json"}) || len(st.Failed)+len(st.Unsynced)+len(st.RuntimeOnly) != 0 {
		t.Fatalf("ledger after registration = %+v, want bandwidth.json load-diverged only", st)
	}
	// The unregistered note was dropped, not held: registering that path
	// later must not resurrect it.
	registerConfigLedgerPath(other)
	if st := storageLedgerSnapshot(); slices.Contains(st.LoadDiverged, "not-a-store.json") {
		t.Fatalf("a note dropped at registration came back: %+v", st)
	}
	if err := ledgerWrite(store); err != nil {
		t.Fatal(err)
	}
	if !storageLedgerClean() {
		t.Fatalf("a landed write did not clear the load-diverged entry: %+v", storageLedgerSnapshot())
	}
}

// After registration a note applies at once, and it never downgrades an
// entry a failed write already made.
func TestStorageLedger_LoadDivergedAfterRegistration(t *testing.T) {
	ledgerTestSetup(t)
	p := filepath.Join(t.TempDir(), "nodegroups.json")
	registerConfigLedgerPath(p)
	noteConfigStoreLoadDiverged(p)
	if st := storageLedgerSnapshot(); !slices.Equal(st.LoadDiverged, []string{"nodegroups.json"}) {
		t.Fatalf("ledger = %+v, want nodegroups.json load-diverged", st)
	}

	broken, _ := ledgerBrokenTarget(t, "broken.json")
	registerConfigLedgerPath(broken)
	if err := ledgerWrite(broken); err == nil {
		t.Fatal("setup: write into a missing directory succeeded")
	}
	noteConfigStoreLoadDiverged(broken)
	if st := storageLedgerSnapshot(); !slices.Equal(st.Failed, []string{"broken.json"}) || slices.Contains(st.LoadDiverged, "broken.json") {
		t.Errorf("note over a failed entry = %+v, want it to stay failed", st)
	}
}

// noteStoreLoadFailed notes only an error on a file that is still there.
func TestNoteStoreLoadFailed_OnlyExistingFileWithError(t *testing.T) {
	ledgerTestSetup(t)
	dir := t.TempDir()
	present := filepath.Join(dir, "present.json")
	if err := os.WriteFile(present, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(dir, "absent.json")
	quiet := filepath.Join(dir, "quiet.json")
	if err := os.WriteFile(quiet, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	replaceConfigLedgerTargets([]string{present, absent, quiet})

	noteStoreLoadFailed(present, os.ErrInvalid)
	noteStoreLoadFailed(absent, os.ErrInvalid) // gone: a restart starts from the same defaults
	noteStoreLoadFailed(quiet, nil)
	noteStoreLoadFailed("", os.ErrInvalid)
	if st := storageLedgerSnapshot(); !slices.Equal(st.LoadDiverged, []string{"present.json"}) {
		t.Errorf("ledger = %+v, want present.json only", st)
	}
}

// End to end through a real startup hook: a corrupt fileblock.json leaves the
// seed in memory, the ledger names the file once registered, and a commit is
// recorded not durable until a write of the file lands.
func TestFileBlockStartup_CorruptFileIsLoadDiverged(t *testing.T) {
	ledgerTestSetup(t)
	withFreshAdminSaveTickets(t)
	resetFileBlockingStores(t)
	dir := withTempDataDir(t)
	path := filepath.Join(dir, "fileblock.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	loadFileBlockerExtensions(nil)
	registerConfigLedgerPath(path)
	if st := storageLedgerSnapshot(); !slices.Equal(st.LoadDiverged, []string{"fileblock.json"}) {
		t.Fatalf("ledger after a corrupt load = %+v, want fileblock.json load-diverged", st)
	}

	floor := filepath.Join(t.TempDir(), cpConfigVersionFile)
	cp := &ConfigStore{}
	cp.armVersionPersistence(floor)
	cp.Update(ConfigSnapshot{})
	if st := readCommitRecord(t, floor); storesDurable(st) {
		t.Fatalf("commit while fileblock.json is load-diverged = %+v, want stores_durable=false", st)
	}
	if err := ledgerWrite(path); err != nil {
		t.Fatal(err)
	}
	cp.Update(ConfigSnapshot{})
	if st := readCommitRecord(t, floor); !storesDurable(st) {
		t.Fatalf("commit after fileblock.json was written = %+v, want stores_durable=true", st)
	}
}

// Negative control for the hook: a valid file is not load-diverged.
func TestFileBlockStartup_ValidFileIsNotLoadDiverged(t *testing.T) {
	ledgerTestSetup(t)
	resetFileBlockingStores(t)
	dir := withTempDataDir(t)
	path := filepath.Join(dir, "fileblock.json")
	if err := os.WriteFile(path, []byte(`[".exe"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	loadFileBlockerExtensions(nil)
	registerConfigLedgerPath(path)
	if !storageLedgerClean() {
		t.Errorf("ledger after a valid load = %+v, want clean", storageLedgerSnapshot())
	}
}

// The row names a load-diverged file and gives the keep-or-replace choice,
// without the volume remedy when nothing failed.
func TestConfigStoreDurabilityRows_LoadDiverged(t *testing.T) {
	rows := configStoreDurabilityRows(storageLedgerState{LoadDiverged: []string{"bandwidth.json"}, Since: time.Now()})
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	r := rows[0]
	if r.Status != diagWarn || !strings.Contains(r.Message, "bandwidth.json") || !strings.Contains(r.Message, "could not be loaded at startup") {
		t.Errorf("row = %+v, want a warn naming bandwidth.json as not loaded", r)
	}
	if strings.Contains(r.OperatorAction, "data volume") || !strings.Contains(r.OperatorAction, "older content is lost") {
		t.Errorf("action = %q, want the keep-or-replace choice and no volume fix", r.OperatorAction)
	}
	both := configStoreDurabilityRows(storageLedgerState{Failed: []string{"policy.json"}, LoadDiverged: []string{"bandwidth.json"}, Since: time.Now()})
	if len(both) != 1 || !strings.Contains(both[0].OperatorAction, "data volume") || !strings.Contains(both[0].OperatorAction, "older content is lost") {
		t.Errorf("with a failed and a load-diverged file the action must carry both remedies: %+v", both)
	}
}

// A write that lands before registration retires the held note: the file now
// holds what memory holds, so registration must not mark it.
func TestStorageLedger_WriteBeforeRegistrationRetiresNote(t *testing.T) {
	ledgerTestSetup(t)
	p := filepath.Join(t.TempDir(), "threatfeed.json")
	noteConfigStoreLoadDiverged(p)
	if err := ledgerWrite(p); err != nil {
		t.Fatal(err)
	}
	replaceConfigLedgerTargets([]string{p})
	if !storageLedgerClean() {
		t.Errorf("ledger after a write that landed before registration = %+v, want clean", storageLedgerSnapshot())
	}
}

// Only a confirmed missing file suppresses the note; a stat error that does
// not show the file is gone (here ENOTDIR through a regular file) records it.
func TestNoteStoreLoadFailed_StatErrorOtherThanNotExistRecords(t *testing.T) {
	ledgerTestSetup(t)
	parent := filepath.Join(t.TempDir(), "parent")
	if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(parent, "store.json") // Lstat: ENOTDIR, not ENOENT
	if _, err := os.Lstat(p); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("setup: Lstat = %v, want a non-NotExist error", err)
	}
	replaceConfigLedgerTargets([]string{p})
	noteStoreLoadFailed(p, os.ErrPermission)
	if st := storageLedgerSnapshot(); !slices.Equal(st.LoadDiverged, []string{"store.json"}) {
		t.Errorf("ledger = %+v, want store.json load-diverged", st)
	}
}

// A decryption-profile load that skipped entries is load-diverged, like a
// failed one; a clean load is not.
func TestNoteDecryptionProfilesLoad(t *testing.T) {
	ledgerTestSetup(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "decryption_profiles.json")
	if err := os.WriteFile(path, []byte(`[{"name":"Valid"},{"name":"bad!!"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	replaceConfigLedgerTargets([]string{path})

	store := decryptprofile.New()
	err := store.Load(path)
	noteDecryptionProfilesLoad(path, err, store.SkippedAtLoad())
	if st := storageLedgerSnapshot(); !slices.Equal(st.LoadDiverged, []string{"decryption_profiles.json"}) {
		t.Fatalf("ledger after a load that skipped an entry = %+v, want decryption_profiles.json load-diverged", st)
	}

	ledgerTestSetup(t)
	replaceConfigLedgerTargets([]string{path})
	if err := os.WriteFile(path, []byte(`[{"name":"Valid"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	clean := decryptprofile.New()
	err = clean.Load(path)
	noteDecryptionProfilesLoad(path, err, clean.SkippedAtLoad())
	if !storageLedgerClean() {
		t.Errorf("ledger after a clean load = %+v, want clean", storageLedgerSnapshot())
	}
}
