package main

// Durability PR5a: the commit durability record and the restart trust verdict.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readCommitRecord(t *testing.T, path string) cpConfigVersionState {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read commit record: %v", err)
	}
	var st cpConfigVersionState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("parse commit record: %v", err)
	}
	return st
}

// restartTrustOf arms a fresh store over path, as a restarted CP does.
func restartTrustOf(path string) configRestartTrust {
	s := &ConfigStore{}
	s.armVersionPersistence(path)
	return s.RestartTrust()
}

// A failed registered store write marks the next commit not durable and keeps
// durable_through at the last durable version; a restart then reads the record
// as unverified. Healing the store makes the next commit durable again.
func TestCommitRecord_FailedStoreSaveIsRecordedAndHealed(t *testing.T) {
	ledgerTestSetup(t)
	floor := filepath.Join(t.TempDir(), cpConfigVersionFile)
	store, heal := ledgerBrokenTarget(t, "store.json")
	registerConfigLedgerPath(store)

	cp := &ConfigStore{}
	cp.armVersionPersistence(floor)

	// Negative control: a healthy commit is durable through itself.
	cp.Update(ConfigSnapshot{})
	durableV := cp.Get().Version
	if st := readCommitRecord(t, floor); st.StoresDurable == nil || !*st.StoresDurable || st.DurableThrough != durableV {
		t.Fatalf("healthy commit record = %+v, want stores_durable=true durable_through=%d", st, durableV)
	}
	if got := restartTrustOf(floor); got.State != restartTrustVerified {
		t.Fatalf("restart trust after a healthy commit = %+v, want verified", got)
	}

	if err := ledgerWrite(store); err == nil {
		t.Fatal("setup: the store write into a missing directory succeeded")
	}
	cp.Update(ConfigSnapshot{})
	failedV := cp.Get().Version
	st := readCommitRecord(t, floor)
	if st.Version != failedV || st.StoresDurable == nil || *st.StoresDurable || st.DurableThrough != durableV {
		t.Fatalf("commit over a failed store save = %+v, want version=%d stores_durable=false durable_through=%d", st, failedV, durableV)
	}
	got := restartTrustOf(floor)
	if got.State != restartTrustUnverified || got.DurableThrough != durableV ||
		!strings.Contains(got.Reason, "a save had failed") {
		t.Fatalf("restart trust over a failed save = %+v, want unverified naming durable_through %d", got, durableV)
	}

	heal()
	if err := ledgerWrite(store); err != nil {
		t.Fatalf("healed store write: %v", err)
	}
	cp.Update(ConfigSnapshot{})
	if st := readCommitRecord(t, floor); st.StoresDurable == nil || !*st.StoresDurable || st.DurableThrough != cp.Get().Version {
		t.Fatalf("commit after heal = %+v, want durable through itself", st)
	}
	if got := restartTrustOf(floor); got.State != restartTrustVerified {
		t.Errorf("restart trust after heal = %+v, want verified", got)
	}
}

// durable_through survives a restart: a non-durable commit made by the next
// incarnation still names the last durable version, not 0.
func TestCommitRecord_DurableThroughSurvivesRestart(t *testing.T) {
	ledgerTestSetup(t)
	floor := filepath.Join(t.TempDir(), cpConfigVersionFile)
	store, _ := ledgerBrokenTarget(t, "store.json")
	registerConfigLedgerPath(store)

	cp1 := &ConfigStore{}
	cp1.armVersionPersistence(floor)
	cp1.Update(ConfigSnapshot{})
	durableV := cp1.Get().Version

	cp2 := &ConfigStore{}
	cp2.armVersionPersistence(floor)
	if err := ledgerWrite(store); err == nil {
		t.Fatal("setup: the store write succeeded")
	}
	cp2.Update(ConfigSnapshot{})
	if st := readCommitRecord(t, floor); st.DurableThrough != durableV {
		t.Errorf("durable_through after restart = %d, want %d carried from the previous record", st.DurableThrough, durableV)
	}
}

// Only REGISTERED configuration stores count: a failed write to any other file
// (an audit or hit-counter file) does not mark a commit not durable.
func TestCommitRecord_UnregisteredWriteFailureDoesNotCount(t *testing.T) {
	ledgerTestSetup(t)
	floor := filepath.Join(t.TempDir(), cpConfigVersionFile)
	other, _ := ledgerBrokenTarget(t, "audit.json") // not registered
	if err := ledgerWrite(other); err == nil {
		t.Fatal("setup: the write succeeded")
	}
	cp := &ConfigStore{}
	cp.armVersionPersistence(floor)
	cp.Update(ConfigSnapshot{})
	if st := readCommitRecord(t, floor); st.StoresDurable == nil || !*st.StoresDurable {
		t.Errorf("commit record = %+v, want durable: an unregistered file is not a configuration store", st)
	}
}

func TestRestartTrust_RecordShapes(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), cpConfigVersionFile)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name   string
		path   func(t *testing.T) string
		state  restartTrustState
		reason string
	}{
		{"no record", func(t *testing.T) string { return filepath.Join(t.TempDir(), cpConfigVersionFile) }, restartTrustNoRecord, ""},
		{"older build (version only)", func(t *testing.T) string { return write(t, `{"version":42}`) }, restartTrustUnverified, restartTrustReasonOlderBuild},
		{"corrupt", func(t *testing.T) string { return write(t, `{"version":`) }, restartTrustUnverified, restartTrustReasonCorrupt},
		{"durable", func(t *testing.T) string {
			return write(t, `{"version":42,"stores_durable":true,"durable_through":42}`)
		}, restartTrustVerified, ""},
		{"not durable, earlier durable", func(t *testing.T) string {
			return write(t, `{"version":42,"stores_durable":false,"durable_through":40}`)
		}, restartTrustUnverified, "last version committed with every store durable is 40"},
		{"not durable, none earlier", func(t *testing.T) string { return write(t, `{"version":42,"stores_durable":false}`) }, restartTrustUnverified, "no earlier commit"},
		// Defensive: durable claimed for an older version than the floor.
		{"durable flag but behind", func(t *testing.T) string {
			return write(t, `{"version":42,"stores_durable":true,"durable_through":41}`)
		}, restartTrustUnverified, "last version committed with every store durable is 41"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := restartTrustOf(c.path(t))
			if got.State != c.state || !strings.Contains(got.Reason, c.reason) {
				t.Errorf("restart trust = %+v, want state %q with reason containing %q", got, c.state, c.reason)
			}
		})
	}
}

// An older build reads only version: the new fields must not break its decode.
func TestCommitRecord_OlderBuildStillReadsVersion(t *testing.T) {
	var old struct {
		Version int64 `json:"version"`
	}
	durable := true
	raw, err := json.Marshal(cpConfigVersionState{Version: 7, StoresDurable: &durable, DurableThrough: 7})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &old); err != nil || old.Version != 7 {
		t.Fatalf("older decode = %+v, %v; want version 7", old, err)
	}
}

func TestConfigRestartTrustRows(t *testing.T) {
	for _, c := range []struct {
		name string
		in   configRestartTrust
		rows int
	}{
		{"not armed", configRestartTrust{}, 0},
		{"no record", configRestartTrust{State: restartTrustNoRecord}, 0},
		{"verified", configRestartTrust{State: restartTrustVerified}, 0},
		{"unverified", configRestartTrust{State: restartTrustUnverified, Reason: restartTrustReasonOlderBuild}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			rows := configRestartTrustRows(c.in)
			if len(rows) != c.rows {
				t.Fatalf("rows = %+v, want %d", rows, c.rows)
			}
			if c.rows == 1 && (rows[0].Code != "config_restart_trust" || rows[0].Status != diagWarn ||
				!strings.Contains(rows[0].Message, c.in.Reason) || rows[0].OperatorAction == "") {
				t.Errorf("row = %+v, want a config_restart_trust WARN row carrying the reason", rows[0])
			}
		})
	}
}

// The operator contract carries the row for the armed global store, and the
// row counts toward the diagnostics verdict like every other warn row.
func TestConfigRestartTrust_InOperatorContract(t *testing.T) {
	orig := globalConfigStore
	t.Cleanup(func() { globalConfigStore = orig })
	p := filepath.Join(t.TempDir(), cpConfigVersionFile)
	if err := os.WriteFile(p, []byte(`{"version":42}`), 0o600); err != nil {
		t.Fatal(err)
	}
	globalConfigStore = &ConfigStore{}
	globalConfigStore.armVersionPersistence(p)
	for _, c := range buildOperatorContract().Checks {
		if c.Code != "config_restart_trust" {
			continue
		}
		// Documented (OPERATIONS.md): like every warn row it holds the
		// diagnostics verdict at warn; /ready is unaffected. Rolled up on its
		// own, because other rows in this process may already warn.
		if got := rollUpVerdict([]OperatorContractCheck{c}); got != diagWarn {
			t.Errorf("rollUpVerdict(config_restart_trust row) = %q, want %q", got, diagWarn)
		}
		return
	}
	t.Error("buildOperatorContract does not carry the config_restart_trust row")
}
