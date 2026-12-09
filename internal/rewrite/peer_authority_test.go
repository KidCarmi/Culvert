package rewrite

// peer_authority_test.go — CLU-010 peer installs. A non-nil rule list in a
// peer's configuration snapshot is the leader's authority (the leader
// publishes only a proven list and sends an unproven one as absent), so
// installing it proves the set even when it is empty over an empty, unproven
// one. The operator bulk install keeps "only a change proves" (R1).

import "testing"

func TestSetRulesFromPeer_EmptyOverUnprovenEmptyProves(t *testing.T) {
	rw := NewRewriter()
	if rw.EmptyAuthoritative() {
		t.Fatal("precondition: a new rewriter is authoritative")
	}
	rw.SetRulesFromPeer([]Rule{})
	if _, auth := rw.ListForPublish(); !auth {
		t.Fatal("a peer's empty rule list installed over an unproven empty one stayed unproven: a promoted standby would publish rewrite_rules as absent")
	}
}

// The operator path is unchanged (negative control, CLU-010 R1).
func TestSetRules_EmptyOverUnprovenEmptyStaysUnproven(t *testing.T) {
	rw := NewRewriter()
	rw.SetRules([]Rule{})
	if rw.EmptyAuthoritative() {
		t.Fatal("R1: an operator empty-over-empty install proved the rule set")
	}
}
