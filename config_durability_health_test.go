package main

// Durability PR5b-3: /healthz and HA status carry the configuration
// durability state.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// withArmedConfigStoreRecord swaps in a ConfigStore armed from a floor file
// holding record (no file when record is ""), so its restart trust is judged
// from that record.
func withArmedConfigStoreRecord(t *testing.T, record string) {
	t.Helper()
	orig := globalConfigStore
	t.Cleanup(func() { globalConfigStore = orig })
	floor := filepath.Join(t.TempDir(), cpConfigVersionFile)
	if record != "" {
		if err := os.WriteFile(floor, []byte(record), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	globalConfigStore = &ConfigStore{}
	globalConfigStore.armVersionPersistence(floor)
}

func withUnarmedConfigStore(t *testing.T) {
	t.Helper()
	orig := globalConfigStore
	t.Cleanup(func() { globalConfigStore = orig })
	globalConfigStore = &ConfigStore{}
}

func healthFields() map[string]any {
	resp := map[string]any{}
	addConfigDurabilityHealth(resp)
	return resp
}

// config_stores_durable follows the commit predicate: absent before
// registration, true when clean, false while a store write has failed or an
// admin-settings save is outstanding.
func TestConfigDurabilityHealth_StoresDurable(t *testing.T) {
	ledgerTestSetup(t)
	withFreshAdminSaveTickets(t)
	withUnarmedConfigStore(t)
	replaceConfigLedgerTargets(nil)

	if _, ok := healthFields()["config_stores_durable"]; ok {
		t.Error("config_stores_durable present before any store file was registered")
	}
	if _, ok := healthFields()["config_restart_trust"]; ok {
		t.Error("config_restart_trust present on an unarmed config store")
	}

	broken, heal := ledgerBrokenTarget(t, "policy.json")
	replaceConfigLedgerTargets([]string{broken})
	if got := healthFields()["config_stores_durable"]; got != true {
		t.Fatalf("config_stores_durable = %v on a clean ledger, want true", got)
	}
	if err := ledgerWrite(broken); err == nil {
		t.Fatal("setup: write into a missing directory succeeded")
	}
	if got := healthFields()["config_stores_durable"]; got != false {
		t.Errorf("config_stores_durable = %v after a failed store write, want false", got)
	}
	heal()
	if err := ledgerWrite(broken); err != nil {
		t.Fatal(err)
	}
	if got := healthFields()["config_stores_durable"]; got != true {
		t.Errorf("config_stores_durable = %v after the store was saved, want true", got)
	}

	ticket := issueAdminSaveTicket()
	if got := healthFields()["config_stores_durable"]; got != false {
		t.Errorf("config_stores_durable = %v while an admin settings save is outstanding, want false", got)
	}
	completeAdminSaveTicket(ticket)
	if got := healthFields()["config_stores_durable"]; got != true {
		t.Errorf("config_stores_durable = %v after the save returned, want true", got)
	}
}

// The public field carries the state only; the HA status adds the reason and
// the last durable version, and neither for a first activation.
func TestConfigDurabilityHealth_RestartTrust(t *testing.T) {
	cases := []struct {
		name, record, state string
		wantReason          bool
		wantThrough         any // nil: absent
	}{
		{"no record", "", "no_record", false, nil},
		{"older build", `{"version":5}`, "unverified", true, int64(0)},
		{"not durable", `{"version":7,"stores_durable":false,"durable_through":4}`, "unverified", true, int64(4)},
		{"verified", `{"version":7,"stores_durable":true,"durable_through":7}`, "verified", false, int64(7)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withArmedConfigStoreRecord(t, tc.record)
			pub := healthFields()
			if pub["config_restart_trust"] != tc.state {
				t.Errorf("healthz config_restart_trust = %v, want %s", pub["config_restart_trust"], tc.state)
			}
			for _, k := range []string{"config_restart_trust_reason", "config_restart_durable_through"} {
				if _, ok := pub[k]; ok {
					t.Errorf("unauthenticated /healthz carries %s", k)
				}
			}
			st := map[string]any{}
			addConfigDurabilityStatus(st)
			if st["config_restart_trust"] != tc.state {
				t.Errorf("status config_restart_trust = %v, want %s", st["config_restart_trust"], tc.state)
			}
			if _, ok := st["config_restart_trust_reason"]; ok != tc.wantReason {
				t.Errorf("status reason present = %v, want %v (%v)", ok, tc.wantReason, st)
			}
			if got := st["config_restart_durable_through"]; got != tc.wantThrough {
				t.Errorf("status durable_through = %v (%T), want %v", got, got, tc.wantThrough)
			}
		})
	}
}

// End to end on a standalone node: a not-durable, unverified node still
// answers 200 "ok", carries both fields, and the body satisfies the contract.
func TestHealthz_ConfigDurabilityNeverFailsTheProbe(t *testing.T) {
	ledgerTestSetup(t)
	withFreshAdminSaveTickets(t)
	withArmedConfigStoreRecord(t, `{"version":5}`)
	broken, _ := ledgerBrokenTarget(t, "policy.json")
	replaceConfigLedgerTargets([]string{broken})
	if err := ledgerWrite(broken); err == nil {
		t.Fatal("setup: write into a missing directory succeeded")
	}

	rec := httptest.NewRecorder()
	apiHealthz(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200: durability must not fail the probe", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "ok" || body["config_stores_durable"] != false || body["config_restart_trust"] != "unverified" {
		t.Errorf("body = %v, want status ok, config_stores_durable false, config_restart_trust unverified", body)
	}
	if err := loadContract(t).ValidateJSONResponse("GET", "/healthz", rec.Code, rec.Body.Bytes()); err != nil {
		t.Errorf("healthz body violates the contract: %v\nbody: %s", err, rec.Body.String())
	}
}

// The viewer-gated HA status carries the fields with their evidence.
func TestAPIClusterHA_ExposesConfigDurability(t *testing.T) {
	ledgerTestSetup(t)
	withFreshAdminSaveTickets(t)
	withArmedConfigStoreRecord(t, `{"version":7,"stores_durable":false,"durable_through":4}`)
	replaceConfigLedgerTargets([]string{filepath.Join(t.TempDir(), "policy.json")})

	rec := httptest.NewRecorder()
	apiClusterHA(rec, roleReq(RoleViewer, http.MethodGet, "/api/cluster/ha", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200", rec.Code)
	}
	var resp struct {
		StoresDurable  *bool  `json:"config_stores_durable"`
		Trust          string `json:"config_restart_trust"`
		Reason         string `json:"config_restart_trust_reason"`
		DurableThrough *int64 `json:"config_restart_durable_through"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.StoresDurable == nil || !*resp.StoresDurable || resp.Trust != "unverified" || resp.Reason == "" ||
		resp.DurableThrough == nil || *resp.DurableThrough != 4 {
		t.Errorf("HA status = %s, want stores durable, unverified with a reason, durable_through 4", rec.Body.String())
	}
}

// The health reads never wait on ConfigStore.mu: commitLocked holds it across
// the version-floor write and fsync, so a stalled disk would otherwise stall
// /healthz and drop the node from the load balancer.
func TestConfigDurabilityHealth_DoesNotWaitOnTheCommitLock(t *testing.T) {
	ledgerTestSetup(t)
	withFreshAdminSaveTickets(t)
	withArmedConfigStoreRecord(t, `{"version":7,"stores_durable":true,"durable_through":7}`)
	replaceConfigLedgerTargets([]string{filepath.Join(t.TempDir(), "policy.json")})

	globalConfigStore.mu.Lock() // a commit stalled in its fsync
	defer globalConfigStore.mu.Unlock()
	done := make(chan map[string]any, 1)
	go func() {
		resp := map[string]any{}
		addConfigDurabilityStatus(resp)
		done <- resp
	}()
	select {
	case resp := <-done:
		if resp["config_restart_trust"] != "verified" {
			t.Errorf("config_restart_trust = %v, want verified", resp["config_restart_trust"])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the durability health read blocked on ConfigStore.mu")
	}
}
