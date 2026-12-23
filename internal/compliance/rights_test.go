package compliance

import (
	"strings"
	"testing"
)

const strictProfile = "commercial-container"

func blockers(t *testing.T, r *Registry, profile string) []Blocker {
	t.Helper()
	b, err := ReleaseBlockers(r, profile)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixtureUse(r *Registry) *Use { return &r.Suppliers.Suppliers[0].Uses[0] }

// The fixture's single use is approved with evidence; the profile is eligible.
func TestRelease_ApprovedUseIsEligible(t *testing.T) {
	r := fixtureRegistry()
	if p := Validate(r, fixtureDay); len(p) != 0 {
		t.Fatalf("fixture must validate: %v", p)
	}
	if b := blockers(t, r, strictProfile); len(b) != 0 {
		t.Fatalf("an approved use must not block: %v", b)
	}
}

// Owner requirement: "A baseline is never authorization", and "changing an
// approval from approved to pending or baseline cannot preserve commercial
// eligibility accidentally". The rights fields stay perfect; only the
// approval moves. The record stays valid and the profile is refused.
func TestRelease_DowngradedApprovalLosesEligibility(t *testing.T) {
	for _, state := range []string{"baseline", "pending"} {
		r := fixtureRegistry()
		fixtureUse(r).Approval = state
		if p := Validate(r, fixtureDay); len(p) != 0 {
			t.Fatalf("%s: a tracked, undecided use is a valid record: %v", state, p)
		}
		b := blockers(t, r, strictProfile)
		if len(b) != 1 || b[0].Supplier != "SUP-FEED" || !strings.Contains(b[0].Reason, "approval is "+state) {
			t.Fatalf("%s with fully permitted rights must block; got %v", state, b)
		}
	}
}

// The old rule exempted a supplier that is off by default and not conveyed.
// No exemption remains: an undecided use blocks whether or not it is on.
func TestRelease_OffByDefaultIsNotAnExemption(t *testing.T) {
	r := fixtureRegistry()
	u := fixtureUse(r)
	u.Approval, u.DefaultEnabled = "baseline", false
	if b := blockers(t, r, strictProfile); len(b) != 1 {
		t.Fatalf("an undecided use must block when it is off by default too; got %v", b)
	}
}

func TestRelease_ExceptionCannotUnblock(t *testing.T) {
	r := fixtureRegistry()
	fixtureUse(r).Approval = "pending"
	r.Exceptions.Exceptions = []Exception{{
		ID: "EXC-1", Kind: "egress-host", Target: "feed.vendor.test", Reason: "r", Evidence: "e", Owner: "o",
		ApprovedBy: "a", Reviewed: "2026-12-01", Expires: "2027-03-01", Review: "q",
	}}
	if b := blockers(t, r, strictProfile); len(b) != 1 {
		t.Fatalf("an exception must not unblock a release; got %v", b)
	}
}

func TestRelease_UnknownProfileIsAnError(t *testing.T) {
	if _, err := ReleaseBlockers(fixtureRegistry(), "nope"); err == nil {
		t.Fatal("an unknown profile must be an error, not an empty verdict")
	}
}

// A channel nobody recorded a use for is unexamined, not clean.
func TestRelease_EmptyInventoryIsNotApproval(t *testing.T) {
	r := fixtureRegistry()
	b := blockers(t, r, "commercial-binary")
	if len(b) != 1 || !strings.Contains(b[0].Reason, "an empty inventory is not an approval") {
		t.Fatalf("a strict profile with no recorded use must be refused; got %v", b)
	}
	b = blockers(t, r, "managed-service")
	if len(b) != 1 {
		t.Fatalf("managed service with nothing recorded must be refused; got %v", b)
	}
}

// Owner requirement: "Do not let a valid customer-pull classification
// authorize embedded redistribution." The supplier has an APPROVED customer
// download in the container channel. Embedding the same material in the
// appliance is a second use; it gets nothing from the first.
func TestRelease_CustomerDownloadDoesNotAuthorizeEmbedding(t *testing.T) {
	r := fixtureRegistry()
	if b := blockers(t, r, "commercial-ova"); len(b) != 0 {
		t.Fatalf("before embedding, the appliance profile covers one approved use: %v", b)
	}
	s := &r.Suppliers.Suppliers[0]
	s.Uses = append(s.Uses, Use{
		Component: "feed list baked into the appliance", Channel: "ova", Mode: "embedded", DefaultEnabled: true,
		CommercialUse: "permitted", Redistribution: "unverified", Approval: "pending",
	})
	if p := Validate(r, fixtureDay); len(p) != 0 {
		t.Fatalf("recording the embedded use is valid: %v", p)
	}
	b := blockers(t, r, "commercial-ova")
	if len(b) != 1 || !strings.Contains(b[0].Use, "ova, embedded") || !strings.Contains(b[0].Reason, "redistribution is unverified") {
		t.Fatalf("the embedded use must block the appliance on its own; got %v", b)
	}
	// The container profile is untouched by the appliance's problem.
	if b := blockers(t, r, strictProfile); len(b) != 0 {
		t.Fatalf("the container profile must not inherit the appliance's blocker: %v", b)
	}
}

// The shortcuts someone would try to make the embedded copy pass.
func TestRights_EmbeddedUseCannotBorrowCustomerSideClaims(t *testing.T) {
	embed := func(mutate func(*Use)) []string {
		r := fixtureRegistry()
		u := fixtureUse(r)
		u.Channel, u.Mode = "ova", "embedded"
		u.Redistribution = "permitted"
		mutate(u)
		return Validate(r, fixtureDay)
	}
	// Keeping the download's "redistribution: not-applicable".
	wantProblem(t, embed(func(u *Use) { u.Redistribution = "not-applicable" }),
		"Culvert conveys it in this mode, so redistribution cannot be not-applicable")
	// Declaring that no right is needed at all.
	wantProblem(t, embed(func(u *Use) {
		u.Approval, u.CommercialUse, u.Redistribution = "not-applicable", "not-applicable", "not-applicable"
		u.Determination, u.Evidence = "we think it is fine", []string{"e"}
	}), `approval "not-applicable" is not available for a mode in which Culvert conveys the material`)
	// Approving with the redistribution right still unknown.
	wantProblem(t, embed(func(u *Use) { u.Redistribution = "unverified" }),
		`approval "approved" contradicts redistribution "unverified"`)
	// Every conveying mode is held to the same rule.
	for mode := range conveyingModes {
		wantProblem(t, embed(func(u *Use) { u.Mode, u.Redistribution = mode, "not-applicable" }),
			"redistribution cannot be not-applicable")
	}
}

func TestRights_ApprovalMustBeBacked(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*Supplier, *Use)
		want   string
	}{
		"unknown right":        {func(_ *Supplier, u *Use) { u.CommercialUse = "unverified" }, `contradicts commercial_use "unverified"`},
		"licence needed":       {func(_ *Supplier, u *Use) { u.CommercialUse = "requires-license" }, `contradicts commercial_use "requires-license"`},
		"prohibited":           {func(_ *Supplier, u *Use) { u.CommercialUse = "prohibited" }, `contradicts commercial_use "prohibited"`},
		"no evidence":          {func(s *Supplier, _ *Use) { s.Evidence = nil }, "needs evidence and the supplier's terms_url"},
		"no terms":             {func(s *Supplier, _ *Use) { s.TermsURL = "" }, "needs evidence and the supplier's terms_url"},
		"no independent check": {func(_ *Supplier, u *Use) { u.VerifiedBy = "" }, "needs verified_by"},
		"unmet conditions": {func(s *Supplier, u *Use) {
			u.CommercialUse, s.Attribution, u.ConditionsMet = "permitted-with-conditions", "credit the vendor", false
		}, "contradicts conditions_met: false"},
		"open finding":   {func(_ *Supplier, u *Use) { u.Findings = []string{"F-1"} }, "contradicts the open findings it lists"},
		"no expiry":      {func(s *Supplier, _ *Use) { s.Expires = "" }, "is approved and the record has no expires date"},
		"endless expiry": {func(s *Supplier, _ *Use) { s.Expires = "2030-01-01" }, "longer than 366 days"},
		"expired":        {func(s *Supplier, _ *Use) { s.Expires = "2026-12-01" }, "the record expired on 2026-12-01"},
		"unknown state":  {func(_ *Supplier, u *Use) { u.Approval = "grandfathered" }, `approval "grandfathered" is not one of`},
	} {
		r := fixtureRegistry()
		tc.mutate(&r.Suppliers.Suppliers[0], fixtureUse(r))
		t.Run(name, func(t *testing.T) { wantProblem(t, Validate(r, fixtureDay), tc.want) })
	}
}

// not-applicable is a determination, not a way out: it needs a reason, an
// independent check and evidence, and rights fields that agree with it.
func TestRights_NotApplicableMustBeDeterminedAndVerified(t *testing.T) {
	na := func(mutate func(*Use)) (*Registry, []string) {
		r := fixtureRegistry()
		u := fixtureUse(r)
		u.Approval, u.CommercialUse, u.Redistribution = "not-applicable", "not-applicable", "not-applicable"
		u.Determination, u.VerifiedBy, u.Evidence = "first-party data, no third-party terms", "TestX in the tree", []string{"source read"}
		mutate(u)
		return r, Validate(r, fixtureDay)
	}
	r, p := na(func(*Use) {})
	if len(p) != 0 {
		t.Fatalf("a determined, verified not-applicable use is valid: %v", p)
	}
	if b := blockers(t, r, strictProfile); len(b) != 0 {
		t.Fatalf("and it does not block: %v", b)
	}
	_, p = na(func(u *Use) { u.Determination = "" })
	wantProblem(t, p, "needs determination, verified_by and evidence")
	_, p = na(func(u *Use) { u.VerifiedBy = " " })
	wantProblem(t, p, "needs determination, verified_by and evidence")
	_, p = na(func(u *Use) { u.Evidence = nil })
	wantProblem(t, p, "needs determination, verified_by and evidence")
	_, p = na(func(u *Use) { u.CommercialUse = "requires-license" })
	wantProblem(t, p, "requires commercial_use and redistribution to be not-applicable too")
}

func TestRights_UseRecordShape(t *testing.T) {
	r := fixtureRegistry()
	r.Suppliers.Suppliers[0].Uses = nil
	wantProblem(t, Validate(r, fixtureDay), "no uses; say through which channel and in which mode")

	r = fixtureRegistry()
	s := &r.Suppliers.Suppliers[0]
	s.Uses = append(s.Uses, s.Uses[0])
	wantProblem(t, Validate(r, fixtureDay), "is listed twice")

	r = fixtureRegistry()
	fixtureUse(r).Mode = "customer-pull"
	wantProblem(t, Validate(r, fixtureDay), `mode "customer-pull" is not one of`)

	r = fixtureRegistry()
	fixtureUse(r).Channel = "appliance"
	wantProblem(t, Validate(r, fixtureDay), `channel "appliance" is not one of`)

	r = fixtureRegistry()
	fixtureUse(r).Findings = []string{"F-404"}
	wantProblem(t, Validate(r, fixtureDay), `finding "F-404" is not in findings.yaml`)
}

// Internal use is not automatic permission. A supplier whose terms restrict
// commercial development blocks the live-services profile, and only that one:
// work on synthetic fixtures stays eligible.
func TestRelease_InternalUseIsSeparatelyDecided(t *testing.T) {
	r := fixtureRegistry()
	s := &r.Suppliers.Suppliers[0]
	s.Uses = append(s.Uses,
		Use{Component: "feed fetched by CI", Channel: "internal", Mode: "internal-development", DefaultEnabled: true,
			CommercialUse: "requires-license", Redistribution: "not-applicable", Approval: "pending"},
		Use{Component: "compiler", Channel: "internal", Mode: "build-only", DefaultEnabled: true,
			CommercialUse: "permitted", Redistribution: "not-applicable", Approval: "approved", VerifiedBy: "licence text in the toolchain"},
	)
	if p := Validate(r, fixtureDay); len(p) != 0 {
		t.Fatalf("valid record: %v", p)
	}
	if b := blockers(t, r, "internal-development-live"); len(b) != 1 || !strings.Contains(b[0].Reason, "commercial_use is requires-license") {
		t.Fatalf("development against a restricted live service must be refused; got %v", b)
	}
	if b := blockers(t, r, "internal-development-synthetic"); len(b) != 0 {
		t.Fatalf("synthetic-fixture development must stay eligible: %v", b)
	}
	// A customer pilot is a commercial conveyance, not internal use: the
	// internal approval above does not reach it and the container use does.
	fixtureUse(r).Approval = "pending"
	if b := blockers(t, r, "customer-evaluation"); len(b) != 1 {
		t.Fatalf("a customer evaluation needs the customer-facing use decided; got %v", b)
	}
}

// ---- policy integrity: the registry cannot relax what the gate demands ----

func TestPolicy_MandatoryProfilesCannotBeWeakened(t *testing.T) {
	find := func(r *Registry, id string) *Profile {
		for i := range r.Policy.Profiles {
			if r.Policy.Profiles[i].ID == id {
				return &r.Policy.Profiles[i]
			}
		}
		t.Fatalf("no profile %s", id)
		return nil
	}
	for _, m := range MandatoryStrictProfiles {
		r := fixtureRegistry()
		find(r, m.ID).Strict = false
		wantProblem(t, Validate(r, fixtureDay), "policy: profile "+m.ID+": must be strict")

		r = fixtureRegistry()
		kept := r.Policy.Profiles[:0]
		for _, pr := range r.Policy.Profiles {
			if pr.ID != m.ID {
				kept = append(kept, pr)
			}
		}
		r.Policy.Profiles = kept
		wantProblem(t, Validate(r, fixtureDay), "policy: profile "+m.ID+": is mandatory and missing")

		r = fixtureRegistry()
		pr := find(r, m.ID)
		pr.Channels = []string{"source"}
		wantProblem(t, Validate(r, fixtureDay), "policy: profile "+m.ID+": must cover channel "+m.Channels[0])
	}
	// The appliance profile cannot be narrowed to skip the embedded uses.
	r := fixtureRegistry()
	find(r, "commercial-ova").Modes = []string{"customer-direct-download"}
	wantProblem(t, Validate(r, fixtureDay), "policy: profile commercial-ova: modes must be exactly []")
	// Nor the live-services profile widened into the synthetic one.
	r = fixtureRegistry()
	find(r, "internal-development-live").Modes = []string{"build-only"}
	wantProblem(t, Validate(r, fixtureDay), "policy: profile internal-development-live: modes must be exactly [internal-development, internal-qa]")
	// Nor narrowed by naming one mode twice: the count matches, the coverage
	// does not, and QA uses would silently fall outside the profile.
	r = fixtureRegistry()
	find(r, "internal-development-live").Modes = []string{"internal-development", "internal-development"}
	wantProblem(t, Validate(r, fixtureDay), "policy: profile internal-development-live: modes must be exactly [internal-development, internal-qa]")
	// A duplicate definition cannot shadow the strict one.
	r = fixtureRegistry()
	r.Policy.Profiles = append(r.Policy.Profiles, Profile{ID: "commercial-ova", Channels: []string{"ova"}, Note: "x"})
	wantProblem(t, Validate(r, fixtureDay), "policy: profile commercial-ova: defined twice")
}

func TestPolicy_ScanScopeCannotBeNarrowed(t *testing.T) {
	r := fixtureRegistry()
	r.Policy.Egress.ExcludeDirs = append(r.Policy.Egress.ExcludeDirs, "internal/threatfeed")
	wantProblem(t, Validate(r, fixtureDay), `egress.exclude_dirs may not exclude "internal/threatfeed"`)

	r = fixtureRegistry()
	r.Policy.Egress.ExcludeDirs = []string{"internal"}
	wantProblem(t, Validate(r, fixtureDay), `egress.exclude_dirs may not exclude "internal"`)

	for _, f := range MandatoryEgressFiles {
		r = fixtureRegistry()
		kept := []string{}
		for _, have := range r.Policy.Egress.Files {
			if have != f {
				kept = append(kept, have)
			}
		}
		r.Policy.Egress.Files = kept
		wantProblem(t, Validate(r, fixtureDay), "policy: egress.files must include "+f)
	}
	for i, path := range MandatoryProductRoots {
		r = fixtureRegistry()
		r.Policy.ModuleRoots[i].Product = false
		wantProblem(t, Validate(r, fixtureDay), "policy: module root "+path+" must be listed with product: true")
	}
}

// ---- the real registry ----

// Mutation test on the committed files: for every use a strict profile
// covers, forging the rights fields to their most permissive values while
// leaving the approval undecided must still leave the profile refused, and
// forging the approval alone must make the registry invalid unless the
// record really carries the evidence. Either way no single-field edit to
// suppliers.yaml produces eligibility.
func TestTree_NoSingleEditMakesAUseEligible(t *testing.T) {
	r := loadTree(t)
	for i := range r.Suppliers.Suppliers {
		for j := range r.Suppliers.Suppliers[i].Uses {
			u := &r.Suppliers.Suppliers[i].Uses[j]
			if u.Approval == "approved" || u.Approval == "not-applicable" {
				continue
			}
			orig := *u
			label := r.Suppliers.Suppliers[i].ID + " " + u.label()

			// (a) perfect rights, approval untouched: still blocked.
			u.CommercialUse, u.Redistribution, u.ConditionsMet = "permitted", "permitted", true
			blocked := false
			for _, m := range MandatoryStrictProfiles {
				for _, b := range blockers(t, r, m.ID) {
					blocked = blocked || (b.Supplier == r.Suppliers.Suppliers[i].ID && b.Use == u.label())
				}
			}
			if !blocked {
				t.Errorf("%s: with forged rights and approval %s it no longer blocks any profile", label, orig.Approval)
			}
			*u = orig

			// (b) approval forged, nothing else: the registry is invalid.
			u.Approval = "approved"
			if p := Validate(r, fixtureDay); len(p) == 0 {
				t.Errorf("%s: flipping approval to approved alone validates; an approval needs verified_by, evidence, an expiry and no open finding", label)
			}
			*u = orig

			// (c) the not-applicable escape: also invalid on its own.
			u.Approval = "not-applicable"
			if p := Validate(r, fixtureDay); len(p) == 0 {
				t.Errorf("%s: flipping approval to not-applicable alone validates", label)
			}
			*u = orig
		}
	}
}

// What the appliance embeds is recorded as embedded and blocks the appliance
// profile by itself. This is the ClamAV case: a compose pull in the container
// channel, a baked image archive in the appliance.
func TestTree_ApplianceEmbeddedUsesAreRecorded(t *testing.T) {
	r := loadTree(t)
	embedded := map[string]bool{}
	for i := range r.Suppliers.Suppliers {
		s := &r.Suppliers.Suppliers[i]
		for j := range s.Uses {
			if u := &s.Uses[j]; u.Channel == "ova" && u.Mode == "embedded" {
				embedded[s.ID] = true
			}
		}
	}
	for _, id := range []string{"SUP-CLAMAV", "SUP-DOCKER", "SUP-CANONICAL-UBUNTU", "SUP-ALPINE", "SUP-GO-DEPENDENCIES"} {
		if !embedded[id] {
			t.Errorf("%s has no embedded appliance use recorded", id)
		}
	}
	saw := false
	for _, b := range blockers(t, r, "commercial-ova") {
		saw = saw || (b.Supplier == "SUP-CLAMAV" && strings.Contains(b.Use, "ova, embedded"))
	}
	if !saw {
		t.Error("the embedded ClamAV archive does not block commercial-ova")
	}
	for _, b := range blockers(t, r, "commercial-container") {
		if strings.Contains(b.Use, "ova, ") {
			t.Errorf("an appliance use leaked into the container profile: %v", b)
		}
	}
}

// Today nothing is approved, so every mandatory profile but the synthetic one
// is refused. When a use is really approved this list shrinks; it never
// shrinks because a record was reworded.
func TestTree_ProfilesAreRefusedUntilDecided(t *testing.T) {
	r := loadTree(t)
	for _, m := range MandatoryStrictProfiles {
		if len(blockers(t, r, m.ID)) == 0 {
			t.Errorf("profile %s is eligible although no use in the registry is approved", m.ID)
		}
	}
}
