package main

// policy_peer_authority_test.go — CLU-010 peer installs, policy owner. A
// non-nil policy_rules list in a peer's configuration snapshot is the
// leader's authority, so replaceAllFromPeerDurably proves the rulebase even
// when it installs an empty list over an empty, unproven one, and persists it
// so a restart restores the authority. The operator path keeps R1, and a
// ruleset this build cannot enforce still installs and proves nothing.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestClusterPeerAuthority_PolicyRules is the policy owner's unit check: a
// peer's empty rule list over an unproven empty rulebase proves it and writes
// the parsed-empty file a restart restores as authoritative.
func TestClusterPeerAuthority_PolicyRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	s := &PolicyStore{}
	ccpMust(t, s.Load(path))
	if s.EmptyAuthoritative() {
		t.Fatal("precondition: a missing policy file made the empty rulebase authoritative")
	}
	ccpMust(t, s.replaceAllFromPeerDurably([]PolicyRule{}))
	if _, auth := s.SnapshotForPublish(); !auth {
		t.Fatal("a peer's empty rule list installed over an unproven empty rulebase stayed unproven: a promoted standby would publish policy_rules as absent")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the proven empty rulebase was not written, so a restart loses its authority: %v", err)
	}
	var onDisk []PolicyRule
	if err := json.Unmarshal(data, &onDisk); err != nil || len(onDisk) != 0 {
		t.Fatalf("policy file holds %q (%v), want an empty list", data, err)
	}
	r := &PolicyStore{}
	ccpMust(t, r.Load(path))
	if !r.EmptyAuthoritative() {
		t.Fatal("after a restart the peer-installed empty rulebase is unproven")
	}
}

// TestClusterPeerAuthority_PolicyRulesOperatorPathUnchanged is the negative
// control (CLU-010 R1): the operator's durable bulk replace of an empty
// rulebase over an unproven empty one still proves and writes nothing.
func TestClusterPeerAuthority_PolicyRulesOperatorPathUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	s := &PolicyStore{}
	ccpMust(t, s.Load(path))
	ccpMust(t, s.replaceAllDurably([]PolicyRule{}))
	if s.EmptyAuthoritative() {
		t.Fatal("R1: an operator empty-over-empty replace proved the rulebase")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("R2: an unproven empty rulebase was written")
	}
}

// TestClusterPeerAuthority_RefusedPolicyRulesetProvesNothing: a peer ruleset
// this build cannot enforce is refused whole (POL-005); the refusal installs
// nothing and asserts nothing, so the unproven rulebase stays unproven.
func TestClusterPeerAuthority_RefusedPolicyRulesetProvesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	s := &PolicyStore{}
	ccpMust(t, s.Load(path))
	refused := []PolicyRule{{Priority: 1, Name: "cpa-future", RuleType: futureRuleType, DestFQDN: "cpa.example", Action: ActionBlockPage}}
	_ = s.replaceAllFromPeerDurably(refused)
	if n := len(s.List()); n != 0 {
		t.Fatalf("a refused peer ruleset installed %d rule(s)", n)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a refused peer ruleset proved the unproven empty rulebase")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a refused peer ruleset wrote the policy file")
	}
}
