package main

// ha_promote_after_category_drift_test.go — POL-902 owner decision 4, end to
// end on the fenced path: a standby whose committed snapshot names a category
// that a later feed generation dropped still promotes. The promote's epoch
// commit (commitGrant → RestampFenceEpoch) carries the committed content
// unchanged, so the object-reference graph, which judges names against this
// node's CURRENT authorities, does not refuse it. Before the decision it did:
// commitGrant abandoned the grant, paged config_snapshot_rejected, and the
// node stayed standby on every attempt. Mutation check: routing publishEpoch
// back through validateConfigSnapshot (validatePublishCandidate) fails this.

import (
	"strings"
	"testing"
)

func TestPOL902_FencedPromotionSurvivesCategoryDrift(t *testing.T) {
	const myAddr = "10.0.0.2:50051"
	h, f, pages := cpEpochHarness(t, myAddr)
	bulkCanonSetup(t)
	cpEnterStandby(t, h, myAddr)

	driftViewBefore(t)
	snap := globalConfigStore.Get()
	snap.PolicyRules = []PolicyRule{{Priority: 1, Name: "drop-drift", DestCategory: driftClass, Action: ActionDrop}}
	snap.URLCategories = []CategoryEntry{}
	if err := globalConfigStore.Update(snap); err != nil {
		t.Fatalf("precondition: before drift the publish is accepted: %v", err)
	}
	committed := globalConfigStore.Get()

	driftViewAfter(t)
	if err := validateConfigSnapshot(committed); err == nil || !strings.Contains(err.Error(), driftClass) {
		t.Fatalf("precondition: after drift the committed snapshot fails the reference graph, got %v", err)
	}
	want := cpNextGrantEpoch(t, f)
	if err := h.PromoteManually(); err != nil {
		t.Fatalf("fenced promotion failed after category drift: %v — a feed generation blocked HA failover", err)
	}
	if st := h.Status(); st.Role != "leader" {
		t.Fatalf("role after the promotion = %q, want leader", st.Role)
	}
	cpAssertEpochServable(t, h, want)
	got := globalConfigStore.Get()
	if got.Version <= committed.Version || len(got.PolicyRules) != 1 || got.PolicyRules[0].DestCategory != driftClass {
		t.Errorf("the epoch commit changed the committed content: v%d→v%d rules %+v", committed.Version, got.Version, got.PolicyRules)
	}
	if p := pages(); len(p) != 0 {
		t.Errorf("a promote whose epoch commit is exempt from the reference graph paged: %+v", p)
	}
}
