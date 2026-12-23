package compliance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

const (
	digestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	policy1 = "1111111111111111111111111111111111111111111111111111111111111111"
	policy2 = "2222222222222222222222222222222222222222222222222222222222222222"
	commitA = "0123456789abcdef0123456789abcdef01234567"
	commitB = "fedcba9876543210fedcba9876543210fedcba98"
)

// fixtureNotices writes the fixture binary's notices from synthetic licence
// texts, the same way the release job does from the module cache.
func fixtureNotices(t *testing.T, r *Registry, bi *BinaryInfo) string {
	t.Helper()
	cache, goRoot := t.TempDir(), t.TempDir()
	put := func(dir, name, text string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(goRoot, "LICENSE", "Redistribution and use in source and binary forms ... Neither the name of Google")
	put(filepath.Join(cache, "example.test", "alpha@v1.0.0"), "LICENSE", "Copyright Alpha Authors\nPermission is hereby granted, free of charge, to any person obtaining a copy")
	put(filepath.Join(cache, "example.test", "beta@v1.2.0"), "LICENSE", "Apache License\nVersion 2.0")
	text, err := GenerateNotices(r, bi, "product", cache, goRoot, ".")
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func verdictInput(t *testing.T, r *Registry) *VerdictInput {
	t.Helper()
	bi := fixtureBinary()
	return &VerdictInput{Name: "product", ActualDigest: digestA, ExpectedDigest: "sha256:" + digestA,
		Profile: "commercial-container", PolicyRevision: policy1, SourceRevision: commitA,
		Binary: bi, Notices: fixtureNotices(t, r, bi), Now: fixtureDay}
}

func evaluate(t *testing.T, r *Registry, in *VerdictInput) *Verdict {
	t.Helper()
	v, err := Evaluate(r, in)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func failedChecks(v *Verdict) string {
	var ids []string
	for i := range v.Checks {
		if !v.Checks[i].OK {
			ids = append(ids, v.Checks[i].ID)
		}
	}
	return strings.Join(ids, ",")
}

func TestVerdict_SoundArtifactIsVerifiedAndApproved(t *testing.T) {
	r := fixtureRegistry()
	v := evaluate(t, r, verdictInput(t, r))
	if !v.ArtifactVerified || !v.DistributionApproved {
		t.Fatalf("a sound artifact under an approved profile must pass; failed checks: %s", failedChecks(v))
	}
	if v.Artifact.SHA256 != digestA || v.PolicyRevision != policy1 || v.SourceRevision != commitA || v.Profile != "commercial-container" {
		t.Fatalf("the verdict does not record what it was issued for: %+v", v)
	}
	if p := VerifyVerdict(r, fixtureDay, v, digestA, policy1, "commercial-container", true); len(p) != 0 {
		t.Fatalf("the verdict must authorize its own artifact: %v", p)
	}
}

// Each case breaks one requirement of the final approval. The file is then
// not verified, whatever the supplier approvals say.
func TestVerdict_EachArtifactRequirementIsEnforced(t *testing.T) {
	cases := []struct {
		name string
		edit func(r *Registry, in *VerdictInput)
		want string
	}{
		{"digest differs from the build evidence", func(_ *Registry, in *VerdictInput) { in.ExpectedDigest = digestB }, CheckDigestMatch},
		{"no build evidence", func(_ *Registry, in *VerdictInput) { in.ExpectedDigest = "" }, CheckDigestMatch},
		{"a tag is not build evidence", func(_ *Registry, in *VerdictInput) { in.ExpectedDigest = "v1.2.3" }, CheckDigestMatch},
		{"no source revision", func(_ *Registry, in *VerdictInput) { in.SourceRevision = "" }, CheckSourceRev},
		{"an abbreviated commit", func(_ *Registry, in *VerdictInput) { in.SourceRevision = commitA[:12] }, CheckSourceRev},
		{"the binary was stamped with another commit", func(_ *Registry, in *VerdictInput) { in.Binary.Revision = commitB }, CheckSourceRev},
		{"built from uncommitted changes", func(_ *Registry, in *VerdictInput) { in.Binary.Dirty = true }, CheckSourceRev},
		{"links an undeclared module", func(_ *Registry, in *VerdictInput) {
			in.Binary.Deps = append(in.Binary.Deps, BinaryModule{Path: "example.test/smuggled", Version: "v0.0.1"})
		}, CheckInventory},
		{"the registry itself is invalid", func(r *Registry, _ *VerdictInput) { r.Modules.Modules[0].License = "" }, CheckInventory},
		{"notices omit a linked module", func(_ *Registry, in *VerdictInput) {
			in.Notices, _, _ = strings.Cut(in.Notices, "==== example.test/beta")
		}, CheckNotices},
		{"no notices", func(_ *Registry, in *VerdictInput) { in.Notices = "" }, CheckNotices},
		{"a local copy not marked modified", func(_ *Registry, in *VerdictInput) { in.Binary.Deps[0].Dir = "./third_party/alpha" }, CheckSourceDuties},
		{"a modified module with no source note", func(r *Registry, _ *VerdictInput) {
			r.Modules.Modules[0].Modified, r.Modules.Modules[0].Note = true, ""
		}, CheckSourceDuties},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := fixtureRegistry()
			in := verdictInput(t, r)
			c.edit(r, in)
			v := evaluate(t, r, in)
			if v.ArtifactVerified || v.DistributionApproved {
				t.Fatalf("the artifact must not be verified; failed checks: %q", failedChecks(v))
			}
			if !strings.Contains(failedChecks(v), c.want) {
				t.Fatalf("check %s must fail; failed checks: %q", c.want, failedChecks(v))
			}
			if p := VerifyVerdict(r, fixtureDay, v, in.ActualDigest, policy1, in.Profile, false); len(p) == 0 {
				t.Fatal("an unverified artifact's verdict must not verify, even without requiring approval")
			}
		})
	}
}

// A verified file is not an approved distribution: supplier rights are a
// separate answer, and only the caller that requires them is refused.
func TestVerdict_VerifiedIsNotApproved(t *testing.T) {
	r := fixtureRegistry()
	fixtureUse(r).Approval, fixtureUse(r).VerifiedBy = "pending", ""
	in := verdictInput(t, r)
	v := evaluate(t, r, in)
	if !v.ArtifactVerified || v.DistributionApproved {
		t.Fatalf("want verified and not approved; got verified=%t approved=%t (%s)", v.ArtifactVerified, v.DistributionApproved, failedChecks(v))
	}
	if p := VerifyVerdict(r, fixtureDay, v, digestA, policy1, in.Profile, false); len(p) != 0 {
		t.Fatalf("without requiring approval the verified file passes: %v", p)
	}
	wantProblem(t, VerifyVerdict(r, fixtureDay, v, digestA, policy1, in.Profile, true), "distribution under profile commercial-container is not approved")
}

// A verdict that passed cannot be carried to another file, another profile
// or a later registry, and its summary cannot be edited to say more.
func TestVerdict_CannotBeReused(t *testing.T) {
	r := fixtureRegistry()
	in := verdictInput(t, r)
	good := evaluate(t, r, in)

	wantProblem(t, VerifyVerdict(r, fixtureDay, good, digestB, policy1, in.Profile, true), "A verdict authorizes only the file it was issued for")
	wantProblem(t, VerifyVerdict(r, fixtureDay, good, digestA, policy2, in.Profile, true), "Evaluate the artifact again")
	wantProblem(t, VerifyVerdict(r, fixtureDay, good, digestA, policy1, "commercial-ova", true), `the verdict is for profile "commercial-container", not "commercial-ova"`)

	fixtureUse(r).Approval, fixtureUse(r).VerifiedBy = "pending", ""
	forged := evaluate(t, r, in)
	forged.DistributionApproved = true
	wantProblem(t, VerifyVerdict(r, fixtureDay, forged, digestA, policy1, in.Profile, true), "summary does not follow from its checks")

	stripped := evaluate(t, r, in)
	stripped.Checks = stripped.Checks[:len(stripped.Checks)-1]
	stripped.DistributionApproved = true
	wantProblem(t, VerifyVerdict(r, fixtureDay, stripped, digestA, policy1, in.Profile, true), "carries no supplier-approval check")

	relabelled := evaluate(t, r, in)
	for i := range relabelled.Checks {
		relabelled.Checks[i].OK = true
	}
	relabelled.DistributionApproved = true
	wantProblem(t, VerifyVerdict(r, fixtureDay, relabelled, digestA, policy1, in.Profile, true), "is not approved")

	old := *good
	old.Schema = 0
	wantProblem(t, VerifyVerdict(r, fixtureDay, &old, digestA, policy1, in.Profile, true), "verdict schema 0 is not 1")
}

func TestVerdict_UnknownProfileIsAnError(t *testing.T) {
	r := fixtureRegistry()
	in := verdictInput(t, r)
	in.Profile = "no-such-profile"
	if _, err := Evaluate(r, in); err == nil {
		t.Fatal("an unknown profile must be an error, not an empty and therefore passing check")
	}
}

// The policy revision changes with any registry edit, including a rename and
// a move of bytes between two files.
func TestRegistryDigest(t *testing.T) {
	base := fstest.MapFS{
		"policy.yaml":    {Data: []byte("a: 1\n")},
		"suppliers.yaml": {Data: []byte("b: 2\n")},
		"DASHBOARD.md":   {Data: []byte("not a rule\n")},
	}
	want, err := RegistryDigest(base)
	if err != nil {
		t.Fatal(err)
	}
	same := fstest.MapFS{"policy.yaml": base["policy.yaml"], "suppliers.yaml": base["suppliers.yaml"], "DASHBOARD.md": {Data: []byte("rewritten\n")}}
	if got, _ := RegistryDigest(same); got != want {
		t.Error("a generated report is not a rule and must not change the revision")
	}
	for name, tree := range map[string]fstest.MapFS{
		"edited":  {"policy.yaml": {Data: []byte("a: 2\n")}, "suppliers.yaml": base["suppliers.yaml"]},
		"added":   {"policy.yaml": base["policy.yaml"], "suppliers.yaml": base["suppliers.yaml"], "exceptions.yaml": {Data: []byte("c: 3\n")}},
		"renamed": {"policy.yaml": base["policy.yaml"], "vendors.yaml": base["suppliers.yaml"]},
		"shifted": {"policy.yaml": {Data: []byte("a: 1\nb")}, "suppliers.yaml": {Data: []byte(": 2\n")}},
	} {
		got, err := RegistryDigest(tree)
		if err != nil {
			t.Fatal(err)
		}
		if got == want {
			t.Errorf("%s: the revision did not change", name)
		}
	}
	if _, err := RegistryDigest(fstest.MapFS{"README.md": {Data: []byte("x")}}); err == nil {
		t.Error("an empty registry must be an error")
	}
}

// The stored document round-trips: what approve writes, verify-verdict reads.
func TestVerdict_JSONRoundTrip(t *testing.T) {
	r := fixtureRegistry()
	v := evaluate(t, r, verdictInput(t, r))
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var back Verdict
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&back); err != nil {
		t.Fatal(err)
	}
	if p := VerifyVerdict(r, fixtureDay, &back, digestA, policy1, "commercial-container", true); len(p) != 0 {
		t.Fatalf("round-tripped verdict: %v", p)
	}
}

// A date passing changes no registry byte, so the policy revision still
// matches. The verdict must stop authorizing once an approval it relied on
// has expired.
func TestVerdict_DoesNotOutliveAnExpiredApproval(t *testing.T) {
	r := fixtureRegistry()
	in := verdictInput(t, r)
	v := evaluate(t, r, in)
	if p := VerifyVerdict(r, fixtureDay, v, digestA, policy1, in.Profile, true); len(p) != 0 {
		t.Fatalf("on the day of issue the verdict authorizes: %v", p)
	}
	later := fixtureDay.AddDate(5, 0, 0)
	if fresh := Validate(r, later); len(fresh) == 0 {
		t.Fatal("fixture changed: something in it is expected to have expired five years on")
	}
	wantProblem(t, VerifyVerdict(r, later, v, digestA, policy1, in.Profile, true), "the registry no longer validates today")
}
