package compliance

import (
	"strings"
	"testing"
	"time"
)

const fixtureDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// qualFixture is a sound register: the fixture's feed supplier as incumbent,
// and one candidate that reached QUALIFIED with everything that state needs.
func qualFixture() *Registry {
	r := fixtureRegistry()
	inc := Qualification{
		ID: "Q-INC", Role: "incumbent", Supplier: "SUP-FEED", Component: "feed list", Version: "v1",
		Channel: "container", Mode: "customer-direct-download", Profile: "commercial-container",
		Decision: "KEEP", State: "RESEARCHED",
		Security: "not-assessed", Functional: "not-assessed", Performance: "not-assessed",
		Operational: "not-assessed", Distribution: "not-assessed",
		Evidence: []string{"terms read"}, Date: "2026-12-23", Requalify: []string{"terms change"}, Summary: "keep",
	}
	cand := Qualification{
		ID: "Q-CAND", Role: "candidate", Against: "Q-INC", SupplierName: "Other Vendor", Component: "other list", Version: "v2",
		Channel: "container", Mode: "customer-direct-download", Profile: "commercial-container",
		Decision: "REPLACE_AFTER_APPROVAL", State: "QUALIFIED", Legal: "eligible",
		Security: "pass", Functional: "pass", Performance: "pass", Operational: "pass", Distribution: "pass",
		Evidence: []string{"comparison run"}, Benchmark: "bench/2026-12-23.md", ArtifactDigest: fixtureDigest,
		Date: "2026-12-23", Requalify: []string{"version change"}, Summary: "qualified",
	}
	r.Qualifications = Qualifications{Version: 1, Records: []Qualification{inc, cand}}
	return r
}

func qualProblems(r *Registry) []string {
	return Validate(r, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
}

func candidate(r *Registry) *Qualification { return &r.Qualifications.Records[1] }

func TestQualification_SoundFixturePasses(t *testing.T) {
	if p := qualProblems(qualFixture()); len(p) != 0 {
		t.Fatalf("a sound register must pass; got:\n  %s", strings.Join(p, "\n  "))
	}
}

// Each case is one edit that would make a record claim more than it has.
func TestQualification_OverclaimsAreRefused(t *testing.T) {
	cases := []struct {
		name string
		edit func(q *Qualification)
		want string
	}{
		{"qualified without a built artifact", func(q *Qualification) { q.ArtifactDigest = "" }, "artifact_digest must be its sha256"},
		{"a tag is not a digest", func(q *Qualification) { q.ArtifactDigest = "culvert:latest" }, "artifact_digest must be its sha256"},
		{"qualified without a measured comparison", func(q *Qualification) { q.Benchmark = "" }, "benchmark must point at it"},
		{"qualified with a failing dimension", func(q *Qualification) { q.Operational = "fail" }, "requires every dimension to pass"},
		{"qualified with an unassessed dimension", func(q *Qualification) { q.Security = "not-assessed" }, "requires every dimension to pass"},
		{"qualified with an open blocker", func(q *Qualification) { q.Blockers = []string{"arm64 not run"} }, "contradicts its open blockers"},
		{"a pass before anything was tested", func(q *Qualification) {
			q.State, q.Decision = "RESEARCHED", "QUALIFY_ALTERNATIVE"
		}, "nothing was tested"},
		{"replacement recommended on research alone", func(q *Qualification) {
			q.State = "IMPLEMENTED_AS_POC"
			q.Security, q.Functional, q.Performance, q.Operational, q.Distribution = "not-assessed", "not-assessed", "not-assessed", "not-assessed", "not-assessed"
		}, "REPLACE_AFTER_APPROVAL needs state QUALIFIED"},
		{"adoption without the owner", func(q *Qualification) { q.State = "APPROVED_FOR_ADOPTION" }, "needs approved_by"},
		{"adoption without the right to use it", func(q *Qualification) {
			q.State, q.ApprovedBy = "APPROVED_FOR_ADOPTION", "owner, 2026-12-24"
		}, "engineering qualification does not establish the right to use it"},
		{"done is not a state", func(q *Qualification) { q.State = "DONE" }, "is not one of RESEARCHED"},
		{"two recommendations", func(q *Qualification) { q.Decision = "KEEP or REPLACE" }, "decision"},
		{"no evidence", func(q *Qualification) { q.Evidence = nil }, "no evidence"},
		{"nothing voids it", func(q *Qualification) { q.Requalify = nil }, "requalify_on is empty"},
		{"an invented price", func(q *Qualification) { q.Price = "$12,000 per year" }, "an unpublished price is QUOTE_REQUIRED"},
		{"measured against nothing", func(q *Qualification) { q.Against = "" }, "is not an incumbent record"},
		{"hold without a reason", func(q *Qualification) { q.Decision = "HOLD" }, "needs its blockers"},
		{"an unknown profile", func(q *Qualification) { q.Profile = "anything-goes" }, "is not defined in"},
		{"legal reading left out", func(q *Qualification) { q.Legal = "" }, "legal"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := qualFixture()
			tc.edit(candidate(r))
			wantProblem(t, qualProblems(r), tc.want)
		})
	}
}

// Adoption needs both registers: a qualified candidate whose supplier use is
// still pending is refused, and the same record passes once the use is approved.
func TestQualification_AdoptionNeedsAnApprovedUse(t *testing.T) {
	r := qualFixture()
	q := candidate(r)
	q.Supplier, q.SupplierName = "SUP-FEED", ""
	q.State, q.ApprovedBy = "APPROVED_FOR_ADOPTION", "owner, 2026-12-24"
	wantProblem(t, qualProblems(r), "needs supplier_use")
	sup := &r.Suppliers.Suppliers[len(r.Suppliers.Suppliers)-1]
	q.SupplierUse = sup.Uses[0].Component
	if p := qualProblems(r); len(p) != 0 {
		t.Fatalf("an approved use and the owner's approval must pass; got:\n  %s", strings.Join(p, "\n  "))
	}
	u := &r.Suppliers.Suppliers[len(r.Suppliers.Suppliers)-1].Uses[0]
	if r.Suppliers.Suppliers[len(r.Suppliers.Suppliers)-1].ID != "SUP-FEED" {
		t.Fatal("fixture changed: SUP-FEED is expected last")
	}
	u.Approval, u.VerifiedBy = "pending", ""
	wantProblem(t, qualProblems(r), "legal eligibility and engineering qualification are separate requirements")

	// An approved use of something else from the same supplier, in the same
	// channel and mode, does not stand in for the use being adopted.
	other := *u
	other.Component, other.Approval, other.VerifiedBy = "an unrelated list from the same supplier", "approved", "owner, 2026-12-24"
	sup.Uses = append(sup.Uses, other)
	if p := Validate(r, fixtureDay); !hasProblem(p, "another approved use of the same supplier does not count") {
		t.Fatalf("an unrelated approved use must not authorize the adoption; got:\n  %s", strings.Join(p, "\n  "))
	}
}

func TestQualification_IncumbentRules(t *testing.T) {
	r := qualFixture()
	dup := r.Qualifications.Records[0]
	dup.ID = "Q-INC-2"
	r.Qualifications.Records = append(r.Qualifications.Records, dup)
	wantProblem(t, qualProblems(r), "one recommendation each")

	r = qualFixture()
	r.Qualifications.Records[0].Decision = "REJECT"
	wantProblem(t, qualProblems(r), "does not apply to an incumbent")

	r = qualFixture()
	r.Qualifications.Records[0].Legal = "eligible"
	wantProblem(t, qualProblems(r), "an incumbent's legal eligibility is its use record")
}

// The committed register: nothing in it may claim adoption, because no
// adoption has been approved, and every built artifact is identified.
func TestTree_QualificationRegisterClaimsNoAdoption(t *testing.T) {
	r := loadTree(t)
	if len(r.Qualifications.Records) == 0 {
		t.Fatal("the qualification register is empty")
	}
	for i := range r.Qualifications.Records {
		q := &r.Qualifications.Records[i]
		if qualRank(q.State) >= qualRank("APPROVED_FOR_ADOPTION") {
			t.Errorf("%s is %s: no adoption has been approved by the owner", q.ID, q.State)
		}
		if q.Role == "candidate" && q.Decision == "REPLACE_AFTER_APPROVAL" {
			t.Errorf("%s recommends replacement; no candidate is qualified yet", q.ID)
		}
	}
}

func hasProblem(problems []string, want string) bool {
	for _, p := range problems {
		if strings.Contains(p, want) {
			return true
		}
	}
	return false
}
