package main

// cluster_unproven_empty_rollback_test.go — W-RC2b, Codex review of 98afc92
// (CLU-010): rolling back a FAILED mutation is not a mutation. A store that
// came up as an unproven empty (missing or unreadable file) must still be an
// unproven empty after an operator's first change fails to persist and is
// rolled back; otherwise the next unrelated publication sends the list as an
// authoritative [] and wipes every data plane on the strength of a write that
// never happened.

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// TestClusterUnprovenEmpty_FailedFirstRuleCreateDoesNotWipeDataPlaneRules:
// the control plane restarts with its policy file missing, the operator's
// first live rule create fails to persist and is rolled back, and an
// unrelated publication follows. The data plane must keep its rules.
func TestClusterUnprovenEmpty_FailedFirstRuleCreateDoesNotWipeDataPlaneRules(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(t.TempDir(), "policy.json")
	orig := policyStore
	t.Cleanup(func() { policyStore = orig })
	established := &PolicyStore{}
	ccpMust(t, established.Load(path))
	policyStore = established
	ppCreate(t, "cup-rollback-rule")
	dp, poll := cspDataPlane(t)
	poll()
	saved := policyStore.List()
	if len(saved) != 1 {
		t.Fatalf("control: the established control plane runs %d rules, want 1", len(saved))
	}

	ccpMust(t, os.Remove(path))
	restarted := &PolicyStore{}
	ccpMust(t, restarted.Load(path))
	policyStore = restarted
	if policyStore.EmptyAuthoritative() {
		t.Fatal("control: a missing policy file loaded as an authoritative empty rulebase")
	}

	prev := blockPath(t, path)
	if w := ppDo(apiPolicyCreate, "POST", "/api/policy", ppRule("cup-doomed")); w.Code != http.StatusInternalServerError {
		t.Fatalf("control: a blocked persist must fail the create, got %d (%s)", w.Code, w.Body.String())
	}
	unblockPath(t, path, prev)
	if n := len(policyStore.List()); n != 0 {
		t.Fatalf("control: the failed create left %d rules in memory", n)
	}
	if policyStore.EmptyAuthoritative() {
		t.Error("rolling back a failed create made the unrestored empty rulebase authoritative")
	}

	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("unrelated publish: %v", err)
	}
	policyStore.ReplaceAll(saved) // the separate data plane's own rules
	cupWantDataPlaneKeeps(t, dp, poll, "policy_rules", func() int { return len(policyStore.List()) }, 1)
}

// TestClusterUnprovenEmpty_FailedDraftActivationKeepsEmptyUnproven: the same
// rule for the draft path. Activating a staged rule onto an unrestored empty
// running rulebase fails to persist; the activation is reverted, and the
// revert must not prove the empty rulebase.
func TestClusterUnprovenEmpty_FailedDraftActivationKeepsEmptyUnproven(t *testing.T) {
	plDurableDraftHarness(t)
	path := filepath.Join(t.TempDir(), "policy_rules.json")
	orig := policyStore
	t.Cleanup(func() { policyStore = orig })
	restarted := &PolicyStore{}
	ccpMust(t, restarted.Load(path)) // missing file: an unrestored empty rulebase
	policyStore = restarted
	setRequireCommit(true)

	disabled := false
	// No DestCategory: a draft commit validates every category reference
	// against the current authorities (policy_ref_validation.go, POL-005), and
	// this test is about the failed persist, not a dangling reference.
	rule := PolicyRule{
		ID: newRuleID(), Name: "cup-draft", SourceGroup: "g",
		Action: ActionAllow, SSLAction: SSLInspect, Enabled: &disabled,
	}
	stampRuleMetadataForWrite(&rule, nil, "cup")
	ver, _ := effectivePolicyVersion()
	if _, err := policyDraft.stageDurableAppend("cup", ver, rule); err != nil {
		t.Fatalf("stageDurableAppend: %v", err)
	}
	if policyStore.EmptyAuthoritative() {
		t.Fatal("control: staging a draft rule proved the running rulebase")
	}

	prev := blockPath(t, path)
	if _, err := policyDraft.commitActivate(nil); !errors.Is(err, errDraftPersistFailed) {
		t.Fatalf("control: a blocked persist must refuse the commit (err=%v)", err)
	}
	unblockPath(t, path, prev)
	if n := len(policyStore.List()); n != 0 {
		t.Fatalf("control: the failed activation left %d running rules", n)
	}
	if policyStore.EmptyAuthoritative() {
		t.Error("reverting a failed activation made the unrestored empty rulebase authoritative")
	}
}

// TestClusterUnprovenEmpty_FailedUnfencedOverridePutKeepsEmptyUnproven: the
// category-override store never restored anything, and a full-set PUT without
// ifRevision fails to persist. The rollback must leave the empty set
// unproven, as the fenced path already does.
func TestClusterUnprovenEmpty_FailedUnfencedOverridePutKeepsEmptyUnproven(t *testing.T) {
	f3a2ResetFeedDurable(t)
	s := f3a2SwapOverrides(t)
	swapAdminSettingsPath(t, filepath.Join(t.TempDir(), "admin_settings.json"))
	f3a2IsolateConfigWriters(t)
	f3a2SwapRole(t, "standalone")
	if s.EmptyAuthoritative() {
		t.Fatal("control: an unloaded override store is an authoritative empty")
	}
	path := filepath.Join(t.TempDir(), "overrides.json")
	s.SetPathForTest(path)

	prev := blockPath(t, path)
	w := dispatchOverridesURL(RoleAdmin, http.MethodPut, "/api/saas-feed/overrides",
		`{"added":{"work.example.com":"business"}}`)
	unblockPath(t, path, prev)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("control: a blocked persist must fail the PUT, got %d (%s)", w.Code, w.Body.String())
	}
	if n := categoryOverrideHostCount(s.Get()); n != 0 {
		t.Fatalf("control: the failed PUT left %d overrides in memory", n)
	}
	if s.EmptyAuthoritative() {
		t.Error("rolling back a failed unfenced PUT made the unrestored empty override set authoritative")
	}
}
