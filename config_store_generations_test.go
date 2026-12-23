package main

// config_store_generations_test.go — the generation-race PR (G1): a commit is
// recorded durable only when no tracked store's memory is ahead of its last
// landed write.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// armGenerationsForTest binds a fresh blocklist to a file in a temp dir,
// arms generation tracking, and restores the global store and an unarmed
// tracker at cleanup. It returns the blocklist's file.
func armGenerationsForTest(t *testing.T) string {
	t.Helper()
	// An earlier test's detached admin-settings save may still be outstanding
	// (adminSettingsSave returns before its write), and an outstanding save
	// makes configStoresDurableNow false on its own: drain them first, so the
	// durability these tests read is the generation tracking under test.
	adminSettingsSaveWG.Wait()
	ledgerTestSetup(t)
	origBL := bl
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	fresh := blocklist.New()
	if err := fresh.Load(path); err != nil && !os.IsNotExist(err) {
		t.Fatalf("load: %v", err)
	}
	bl = fresh
	t.Cleanup(func() {
		configStoreGens.Store(nil)
		for _, inject := range configStoreGenerationInjectors {
			inject(nil)
		}
		bl = origBL
	})
	armConfigStoreGenerations()
	return path
}

// Every ledger target says how its window is closed, and the tracked ones are
// exactly the stores the injector map arms: a new store, or a store moved to
// tracked without being armed, fails here.
func TestConfigStoreGenerations_EveryLedgerTargetIsClassified(t *testing.T) {
	var tracked []string
	for _, tg := range configLedgerTargets() {
		switch tg.gen {
		case genUnclassified:
			t.Errorf("ledger target %q has no generation coverage: track it (configStoreGenerationInjectors), "+
				"or name how its mutation-to-save window is closed", tg.owner)
		case genTracked:
			tracked = append(tracked, tg.owner)
		}
	}
	var armed []string
	for owner := range configStoreGenerationInjectors {
		armed = append(armed, owner)
	}
	slices.Sort(tracked)
	slices.Sort(armed)
	if !slices.Equal(tracked, armed) {
		t.Errorf("genTracked targets %v != armed stores %v", tracked, armed)
	}
}

// The race itself: memory changed and not yet written makes a commit not
// durable at once; the landed save makes the next one durable again.
func TestConfigStoreGenerations_UnsavedMutationMakesTheCommitNotDurable(t *testing.T) {
	path := armGenerationsForTest(t)
	registerConfigLedgerPath(path)
	floor := filepath.Join(t.TempDir(), cpConfigVersionFile)
	cp := &ConfigStore{}
	cp.armVersionPersistence(floor)

	bl.Add("ahead.example")
	if configStoresDurableNow() {
		t.Fatal("durable with the blocklist changed in memory and not written")
	}
	rows := checkConfigStoreDurability()
	if len(rows) != 1 || !strings.Contains(rows[0].Message, "blocklist.txt") ||
		!strings.Contains(rows[0].Message, "not been written") || strings.Contains(rows[0].Message, "since") {
		t.Fatalf("diagnostics row = %+v, want the ahead file named, with no since-time", rows)
	}
	cp.Update(ConfigSnapshot{})
	if st := readCommitRecord(t, floor); st.StoresDurable == nil || *st.StoresDurable {
		t.Fatalf("commit while ahead = %+v, want stores_durable=false", st)
	}

	if err := bl.SaveErr(); err != nil {
		t.Fatalf("save: %v", err)
	}
	if !configStoresDurableNow() || len(checkConfigStoreDurability()) != 0 {
		t.Fatal("still not durable after the save landed")
	}
	cp.Update(ConfigSnapshot{})
	if st := readCommitRecord(t, floor); st.StoresDurable == nil || !*st.StoresDurable {
		t.Fatalf("commit after the save = %+v, want durable", st)
	}
}

// A save that fails leaves the file ahead (and on the ledger) until one lands.
func TestConfigStoreGenerations_FailedSaveStaysAhead(t *testing.T) {
	armGenerationsForTest(t)
	broken, heal := ledgerBrokenTarget(t, "blocklist.txt")
	if err := bl.Load(broken); err != nil && !os.IsNotExist(err) {
		t.Fatalf("load: %v", err)
	}
	registerConfigLedgerPath(broken)
	bl.Add("ahead.example")
	if err := bl.SaveErr(); err == nil {
		t.Fatal("setup: the save landed")
	}
	if configStoresDurableNow() || !slices.Contains(configStoreFilesAhead(), "blocklist.txt") {
		t.Fatal("a failed save cleared the ahead state")
	}
	heal()
	if err := bl.SaveErr(); err != nil {
		t.Fatalf("healed save: %v", err)
	}
	if configStoreGenerationsAhead() {
		t.Fatal("ahead after a landed save")
	}
}

// Negative control: with tracking unarmed the same unsaved mutation is
// invisible, which is the race this PR closes.
func TestConfigStoreGenerations_UnarmedIsTheOldBehaviour(t *testing.T) {
	armGenerationsForTest(t)
	configStoreGens.Store(nil)
	bl.SetGenerations(nil)
	bl.Add("ahead.example")
	if !configStoresDurableNow() {
		t.Fatal("unarmed: an unsaved mutation was seen; this control no longer shows the gap")
	}
}

// A store rebound to another file (hot reload) leaves no stale generation:
// the ledger registration retires the old file's generations with its entry.
func TestConfigStoreGenerations_RegistrationRetiresARetiredFile(t *testing.T) {
	armGenerationsForTest(t)
	bl.Add("ahead.example")
	if !configStoreGenerationsAhead() {
		t.Fatal("setup: not ahead")
	}
	if err := bl.Load(filepath.Join(t.TempDir(), "rebound.txt")); err != nil && !os.IsNotExist(err) {
		t.Fatalf("rebind: %v", err)
	}
	registerConfigLedgerTargets()
	if got := configStoreFilesAhead(); len(got) != 0 {
		t.Fatalf("ahead after the rebind's registration = %v: a file no target names still holds the commit not durable", got)
	}
}

// Startup arms tracking as the first step of the store phase, before any
// store loads and before the background writers that phase starts (the
// threat feed syncer in initScanning, the blocklist feeds in
// initBackgroundServices): a change they made before arming would be
// uncounted. Source check: runStartupSequence needs the whole process to run,
// which no unit test does.
func TestConfigStoreGenerations_ArmedBeforeStoreLoadsAndFeedWriters(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	fn := cpFuncBody(t, string(src), "func runStartupSequence(")
	at := func(call string) int { return strings.Index(fn, "\t"+call) }
	phase, arm := at("enterStartupStoresPhase()"), at("armConfigStoreGenerations()")
	if phase < 0 || arm < 0 || arm < phase {
		t.Fatalf("runStartupSequence: store phase@%d arm@%d, want the arm inside the store phase", phase, arm)
	}
	for _, later := range []string{"initBlocklist(s)", "initSSLBypassAndDPI(s)", "initScanning(s)", "initBackgroundServices(s)", "registerConfigLedgerTargets()"} {
		if i := at(later); i < 0 || i < arm {
			t.Errorf("runStartupSequence: %s@%d runs before armConfigStoreGenerations@%d: a change it makes would go uncounted", later, i, arm)
		}
	}
}

// The test reset re-arms an armed tracker fresh, and leaves an unarmed one.
func TestConfigStoreGenerations_ResetForTest(t *testing.T) {
	armGenerationsForTest(t)
	bl.Add("ahead.example")
	resetStorageWriteHealthForTest()
	if configStoreGens.Load() == nil || configStoreGenerationsAhead() {
		t.Fatal("reset did not re-arm a fresh tracker")
	}
	configStoreGens.Store(nil)
	resetStorageWriteHealthForTest()
	if configStoreGens.Load() != nil {
		t.Fatal("reset armed an unarmed tracker")
	}
}

// An earlier test's detached admin-settings save can still be outstanding
// when a test here starts (adminSettingsSave returns before the write), and an
// outstanding save makes configStoresDurableNow false on its own. That made the
// unarmed control fail under shuffle with "an unsaved mutation was seen" when
// it ran right after a test that changed an admin setting. The leftover save is
// held here on adminSettingsMu and released shortly after, as a slow save is.
func TestConfigStoreGenerations_SetupWaitsOutAnEarlierTestsSave(t *testing.T) {
	adminSettingsMu.Lock()
	adminSettingsSave() // blocks on adminSettingsMu: outstanding, like a leftover save
	release := time.AfterFunc(200*time.Millisecond, adminSettingsMu.Unlock)
	t.Cleanup(func() {
		if release.Stop() { // the subtest finished first: release the held save here
			adminSettingsMu.Unlock()
		}
		adminSettingsSaveWG.Wait()
	})
	t.Run("unarmed control", TestConfigStoreGenerations_UnarmedIsTheOldBehaviour)
}
