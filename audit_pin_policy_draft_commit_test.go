package main

import (
	"reflect"
	"testing"
)

// TestAuditPin_CommitActivateWithNoDraftActivatesNothing pins the locked
// re-check at the top of commitActivate: with no active draft, a commit
// (with or without a reviewed version) is refused with "no draft to commit"
// and leaves the running policy and its version exactly as they were.
//
// The handler checks for a draft before calling commitActivate, so this branch
// was reached only when a concurrent commit in
// TestCodexFix_CommitAppendNeverVanishesRule happened to find the draft already
// cleared, and the same-SHA equivalence audit saw it covered in one run and not
// the other.
func TestAuditPin_CommitActivateWithNoDraftActivatesNothing(t *testing.T) {
	plDraftHarness(t)
	if policyDraft.active() {
		t.Fatal("precondition: the harness must leave no active draft")
	}
	runningBefore := policyStore.List()
	versionBefore, _ := effectivePolicyVersion()

	reviewed := versionBefore
	for _, tc := range []struct {
		name      string
		ifVersion *int64
	}{
		{name: "no reviewed version", ifVersion: nil},
		{name: "reviewed version", ifVersion: &reviewed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diff, err := policyDraft.commitActivate(tc.ifVersion)
			if err == nil || err.Error() != "no draft to commit" {
				t.Fatalf("commitActivate with no draft: err = %v, want \"no draft to commit\"", err)
			}
			if !reflect.DeepEqual(diff, policyDraftDiff{}) {
				t.Fatalf("a refused commit returned a diff: %+v", diff)
			}
			if policyDraft.active() {
				t.Fatal("a refused commit opened a draft")
			}
			if v, _ := effectivePolicyVersion(); v != versionBefore {
				t.Fatalf("policy version moved from %d to %d on a refused commit", versionBefore, v)
			}
			if !reflect.DeepEqual(policyStore.List(), runningBefore) {
				t.Fatal("a refused commit changed the running policy")
			}
		})
	}
}
