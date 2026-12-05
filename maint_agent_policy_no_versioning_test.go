package main

// maint_agent_policy_no_versioning_test.go — regression coverage for the
// configuration-versioning exclusion of the maintenance agent's recovery
// policy (docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md §3.2, recorded
// in config_surfaces.go offRegistryRollbackExclusions and
// roadmap/CONFIG-VERSIONING-TRIAGE.md). Modeled on
// auth_password_change_no_versioning_test.go.
//
// The policy lives on the agent host (<state_dir>/policy/overlay.json), not in
// the main app's configuration store. A configuration version would claim a
// rollback could restore it, and if the rollback surface were ever extended
// to it, restoring an old main-app version would silently rewrite the
// agent's recovery policy. PUT /api/maintenance-agent/policy therefore audits
// every attempt and must NOT call saveConfigVersion.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestMaintAgentPolicyPut_DoesNotCreateConfigVersion(t *testing.T) {
	tmp := snapshotConfigVersionsDir(t)
	agent := startFakePolicyAgent(t, agentStatusWithPolicy(false, ""))
	recordPolicyAlerts(t)

	code, resp := putMaintAgentPolicy(t, RoleAdmin, `{"expected_revision":0,"set":{"runtime_health_interval":"5m"},"confirm":true}`)
	if code != http.StatusOK {
		t.Fatalf("PUT = %d %v", code, resp)
	}
	// The mutation path ran to the end: the agent got the write and the
	// attempt is audited (so a saveConfigVersion call would have run).
	if n := len(agent.sent()); n != 1 {
		t.Fatalf("agent got %d writes, want 1", n)
	}
	reqID, _ := resp["request_id"].(string)
	if _, ok := policyAuditWith(t, "request_id="+reqID); !ok {
		t.Fatal("the write was not audited")
	}

	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(tmp, e.Name())) // #nosec G304 -- test-owned temp dir
		if err != nil {
			t.Fatal(err)
		}
		var env struct {
			Meta struct {
				Action string `json:"action"`
			} `json:"meta"`
		}
		_ = json.Unmarshal(data, &env)
		t.Errorf("config-version envelope %s (action %q) was created by a maintenance-agent policy write: the policy is agent host state and must never be versioned or restored by a main-app rollback", e.Name(), env.Meta.Action)
	}

	// And the exclusion is reported by the rollback scope.
	found := false
	for _, x := range rollbackExcludedConfigSurfaces() {
		if x.ID == "maint_agent_recovery_policy" {
			found = true
		}
	}
	if !found {
		t.Error("the rollback scope does not report maint_agent_recovery_policy as excluded")
	}
}
