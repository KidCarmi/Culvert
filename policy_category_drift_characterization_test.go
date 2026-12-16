package main

// policy_category_drift_characterization_test.go — POL-902 (open): what the
// product does TODAY when a stored rule's category reference stops resolving
// after it was written (category drift).
//
// These are characterization tests, not approvals. POL-902 is undecided; each
// test pins current behaviour so that the owner's decision changes it
// deliberately, with a red test, instead of by accident. The drift used
// throughout is the realistic runtime one: a signed-feed activation installs a
// view generation that no longer carries a class a rule (or a group member)
// names. Proposal: roadmap/POL-902-CATEGORY-DRIFT-PROPOSAL.md.

import (
	"strings"
	"testing"
)

const (
	driftClass = "Drift-Class"
	driftHost  = "drift.example.com"
)

// driftViewBefore / driftViewAfter: the same feed before and after a
// generation that drops driftClass.
func driftViewBefore(t *testing.T) {
	installDownloadedView(t, map[string]string{driftHost: driftClass, "keep.example.com": "Keep-Class"})
}
func driftViewAfter(t *testing.T) {
	installDownloadedView(t, map[string]string{"keep.example.com": "Keep-Class"})
}

func driftDecide(ps *PolicyStore, host string) string {
	if m := ps.Evaluate("203.0.113.7", "", "unauth", host, nil); m != nil && m.Rule != nil {
		return m.Rule.Name
	}
	return "default-action"
}

// TestPOL902_DriftedRuleMatchesNothing: a rule whose category drifted matches
// no host. The condition is not skipped and does not become a wildcard; the
// scan falls through. So a drifted Drop rule fails OPEN to the next rule or a
// default allow, and a drifted Allow rule fails CLOSED to a default deny.
// The rule is reported (log line, gauge, diagnostics row) — POL-008.
func TestPOL902_DriftedRuleMatchesNothing(t *testing.T) {
	bulkCanonSetup(t)
	drop := &PolicyStore{}
	drop.ReplaceAll([]PolicyRule{
		{Priority: 10, Name: "drop-drift", DestCategory: driftClass, Action: ActionDrop},
		{Priority: 20, Name: "allow-all", DestFQDN: "*", Action: ActionAllow},
	})
	allow := &PolicyStore{}
	allow.ReplaceAll([]PolicyRule{{Priority: 10, Name: "allow-drift", DestCategory: driftClass, Action: ActionAllow}})

	driftViewBefore(t)
	if got := driftDecide(drop, driftHost); got != "drop-drift" {
		t.Fatalf("precondition: before drift the Drop rule decided %q", got)
	}
	if got := driftDecide(allow, driftHost); got != "allow-drift" {
		t.Fatalf("precondition: before drift the Allow rule decided %q", got)
	}

	driftViewAfter(t)
	if got := driftDecide(drop, driftHost); got != "allow-all" {
		t.Errorf("drifted Drop rule: decided %q; today it matches nothing and the next rule decides (fail-open)", got)
	}
	if got := driftDecide(allow, driftHost); got != "default-action" {
		t.Errorf("drifted Allow rule: decided %q; today it matches nothing and the default action decides", got)
	}
	refs := unresolvedCategoryRefs(drop.List())
	if len(refs) != 1 || refs[0].Name != driftClass {
		t.Errorf("unresolved refs = %+v; want the drifted Drop rule reported once", refs)
	}
}

// TestPOL902_GroupMemberDriftIsUnreportedButRefusesBulkDoors: a category
// group that still exists but lost one member keeps matching through its
// surviving members. The stored-rule reporter checks only that the group
// exists, so it reports NOTHING, while the snapshot gate judges every member
// of every carried group and refuses the whole candidate. An operator sees
// zero unresolved references while every cluster publish is refused.
func TestPOL902_GroupMemberDriftIsUnreportedButRefusesBulkDoors(t *testing.T) {
	bulkCanonSetup(t)
	const grp = "drift-grp"
	globalCategoryGroups.ReplaceAll([]CategoryGroup{{Name: grp, Categories: []string{"Keep-Class", driftClass}}})
	rules := []PolicyRule{
		{Priority: 10, Name: "drop-grp", DestCategoryGroup: grp, Action: ActionDrop},
		{Priority: 20, Name: "allow-all", DestFQDN: "*", Action: ActionAllow},
	}
	ps := &PolicyStore{}
	ps.ReplaceAll(rules)
	snap := ConfigSnapshot{Version: 3, PolicyRules: rules, CategoryGroups: globalCategoryGroups.List(), URLCategories: []CategoryEntry{}}

	driftViewBefore(t)
	if err := validateConfigSnapshot(snap); err != nil {
		t.Fatalf("precondition: before drift the snapshot is valid: %v", err)
	}

	driftViewAfter(t)
	if got := driftDecide(ps, "keep.example.com"); got != "drop-grp" {
		t.Errorf("surviving member: decided %q; the group still matches through it", got)
	}
	if got := driftDecide(ps, driftHost); got != "allow-all" {
		t.Errorf("dropped member: decided %q; today the group no longer covers it", got)
	}
	if refs := unresolvedCategoryRefs(ps.List()); len(refs) != 0 {
		t.Errorf("unresolved refs = %+v; today the reporter does not look inside a resolving group (the gap)", refs)
	}
	err := validateConfigSnapshot(snap)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(driftClass)) {
		t.Errorf("snapshot gate after drift = %v; today it refuses the whole candidate naming %q", err, driftClass)
	}
}

// TestPOL902_DriftDoesNotRefuseTheEpochRestamp: the commit every fenced HA
// transition makes before advertising a new epoch (RestampFenceEpoch, called
// by commitGrant) carries the COMMITTED content unchanged. Owner decision 4:
// it is exempt from the object-reference graph, so a feed generation that
// drops a class one of its rules names no longer refuses it (before the
// decision it did, and commitGrant abandoned the grant: drift blocked HA
// promotion). A FULL publish of the same content is still refused.
func TestPOL902_DriftDoesNotRefuseTheEpochRestamp(t *testing.T) {
	bulkCanonSetup(t)
	epoch := int64(0)
	prevEpoch := publishFenceEpoch
	publishFenceEpoch = func() int64 { return epoch }
	t.Cleanup(func() { publishFenceEpoch = prevEpoch })

	driftViewBefore(t)
	s := &ConfigStore{}
	snap := ConfigSnapshot{
		PolicyRules:   []PolicyRule{{Priority: 1, Name: "drop-drift", DestCategory: driftClass, Action: ActionDrop}},
		URLCategories: []CategoryEntry{},
	}
	if err := s.Update(snap); err != nil {
		t.Fatalf("precondition: before drift the publish is accepted: %v", err)
	}
	committed := s.Get()

	driftViewAfter(t)
	epoch = 42
	if err := s.RestampFenceEpoch(); err != nil {
		t.Fatalf("restamp after drift = %v; the content-unchanged epoch commit must not take the reference graph", err)
	}
	got := s.Get()
	if got.Epoch != 42 {
		t.Errorf("committed epoch = %d, want 42", got.Epoch)
	}
	if len(got.PolicyRules) != 1 || got.PolicyRules[0].Name != "drop-drift" || got.PolicyRules[0].DestCategory != driftClass {
		t.Errorf("the restamp changed the committed rules: %+v (was %+v)", got.PolicyRules, committed.PolicyRules)
	}
	err := s.Update(snap)
	if err == nil || !strings.Contains(err.Error(), "reference graph") {
		t.Errorf("full publish after drift = %v; the exemption is the restamp's alone", err)
	}
}

// TestPOL902_DataPlaneJudgesAgainstItsOwnAuthorities: POL-902 question (2),
// reproduced. The snapshot gate resolves category names against the APPLYING
// node's own view (and community DB); the snapshot carries no statement of
// the publisher's resolvable set. A snapshot the Control Plane accepts is
// refused whole by a Data Plane on another view generation, which keeps
// enforcing its previous configuration.
func TestPOL902_DataPlaneJudgesAgainstItsOwnAuthorities(t *testing.T) {
	bulkCanonSetup(t)
	bindFreshAdmissionOwners(t)
	snap := ConfigSnapshot{
		Version:       9,
		PolicyRules:   []PolicyRule{{Priority: 1, Name: "cp-drop", DestCategory: driftClass, Action: ActionDrop}},
		URLCategories: []CategoryEntry{},
	}

	driftViewBefore(t) // the Control Plane's view generation
	if err := validateConfigSnapshot(snap); err != nil {
		t.Fatalf("precondition: the CP's gate accepts the snapshot: %v", err)
	}

	driftViewAfter(t) // a Data Plane still (or already) on a generation without the class
	before := policyStore.List()
	err := applyConfigSnapshot(snap)
	if err == nil || !strings.Contains(err.Error(), driftClass) {
		t.Fatalf("DP apply = %v; today the DP refuses the whole snapshot naming %q", err, driftClass)
	}
	after := policyStore.List()
	if len(after) != len(before) {
		t.Errorf("DP rules changed from %d to %d; a refused snapshot applies nothing", len(before), len(after))
	}
	for i := range after {
		if after[i].Name == "cp-drop" {
			t.Error("the refused snapshot's rule was installed")
		}
	}
}
