package compliance

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"time"
)

// A release has two questions, and this file keeps them apart.
//
// Preliminary eligibility (ReleaseBlockers, `compliancecheck release`) asks
// whether a distribution profile could be released at all: it reads only the
// registry and names no artifact. It is a planning answer.
//
// The verdict below is the final answer for one file. It records the
// artifact's own digest, the registry content it was judged against and the
// commit it was built from, so it cannot be carried over to another artifact
// or survive a change of the rules.

// VerdictSchema is the version of the verdict document.
const VerdictSchema = 1

// VerdictKindGoBinary is the one artifact kind a verdict can be issued for
// today: a Go binary, whose linked modules are read from the file itself.
const VerdictKindGoBinary = "go-binary"

// Verdict check identifiers, in the order they are reported.
const (
	CheckDigestMatch   = "artifact-digest"
	CheckSourceRev     = "source-revision"
	CheckInventory     = "inventory"
	CheckNotices       = "notices"
	CheckSourceDuties  = "source-obligations"
	CheckSupplierRight = "supplier-approval"
)

// artifactChecks are the checks that describe the file. supplier-approval is
// the only one that describes the right to distribute it.
var artifactChecks = []string{CheckDigestMatch, CheckSourceRev, CheckInventory, CheckNotices, CheckSourceDuties}

// VerdictCheck is one named check and what it found.
type VerdictCheck struct {
	ID       string   `json:"id"`
	OK       bool     `json:"ok"`
	Problems []string `json:"problems"`
}

// Verdict is the machine-readable result for exactly one artifact.
type Verdict struct {
	Schema int `json:"schema"`
	// Artifact is the file that was read. SHA256 is its digest as computed
	// during the evaluation, not a value the caller supplied.
	Artifact struct {
		Name   string `json:"name"`
		Kind   string `json:"kind"`
		SHA256 string `json:"sha256"`
	} `json:"artifact"`
	Profile string `json:"profile"`
	// PolicyRevision is the digest of every registry file the evaluation read.
	PolicyRevision string `json:"policy_revision"`
	// SourceRevision is the commit the artifact was built from.
	SourceRevision string         `json:"source_revision"`
	Checks         []VerdictCheck `json:"checks"`
	// ArtifactVerified: the file is the expected one, its inventory is
	// complete and declared, its notices cover it, and its source
	// obligations are recorded.
	ArtifactVerified bool `json:"artifact_verified"`
	// DistributionApproved: ArtifactVerified, and every supplier use the
	// profile covers is approved. Only this authorizes distribution under
	// the profile.
	DistributionApproved bool   `json:"distribution_approved"`
	Checked              string `json:"checked"`
}

var (
	reSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// RegistryDigest is the policy revision: a SHA-256 over every file in the
// registry directory, by name and content. Any edit to any registry file,
// including one that only relaxes a rule, changes it.
func RegistryDigest(dir fs.FS) (string, error) {
	entries, err := fs.ReadDir(dir, ".")
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("the registry directory holds no .yaml file")
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		data, err := fs.ReadFile(dir, n)
		if err != nil {
			return "", err
		}
		if _, err := fmt.Fprintf(h, "%s\x00%d\x00", n, len(data)); err != nil {
			return "", err
		}
		if _, err := h.Write(data); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerdictInput is everything a final evaluation needs. Nothing here is
// optional: a missing value fails its check instead of being skipped.
type VerdictInput struct {
	Name string
	// ActualDigest is the SHA-256 computed from the artifact file.
	ActualDigest string
	// ExpectedDigest comes from the build's own evidence (the checksum the
	// release job recorded when it built the file).
	ExpectedDigest string
	Profile        string
	PolicyRevision string
	SourceRevision string
	Binary         *BinaryInfo
	Notices        string
	Now            time.Time
}

// Evaluate produces the verdict for one artifact. It returns an error only
// for a request that cannot be evaluated (an unknown profile); every
// compliance failure is recorded in the verdict.
func Evaluate(r *Registry, in *VerdictInput) (*Verdict, error) {
	blockers, err := ReleaseBlockers(r, in.Profile)
	if err != nil {
		return nil, err
	}
	v := &Verdict{Schema: VerdictSchema, Profile: in.Profile, PolicyRevision: in.PolicyRevision,
		SourceRevision: in.SourceRevision, Checked: in.Now.UTC().Format(time.RFC3339)}
	v.Artifact.Name, v.Artifact.Kind, v.Artifact.SHA256 = in.Name, VerdictKindGoBinary, in.ActualDigest

	add := func(id string, found []string) {
		if found == nil {
			found = []string{}
		}
		v.Checks = append(v.Checks, VerdictCheck{ID: id, OK: len(found) == 0, Problems: found})
	}
	add(CheckDigestMatch, digestProblems(in))
	add(CheckSourceRev, revisionProblems(in))
	add(CheckInventory, append(Validate(r, in.Now), CheckBinary(r, in.Binary)...))
	add(CheckNotices, VerifyNotices(r, in.Notices, in.Binary))
	add(CheckSourceDuties, sourceObligationProblems(r, in.Binary))
	var rights []string
	for _, b := range blockers {
		rights = append(rights, b.String())
	}
	add(CheckSupplierRight, rights)

	v.ArtifactVerified = true
	for i := range v.Checks {
		if c := &v.Checks[i]; !c.OK && c.ID != CheckSupplierRight {
			v.ArtifactVerified = false
		}
	}
	v.DistributionApproved = v.ArtifactVerified && len(rights) == 0
	return v, nil
}

func digestProblems(in *VerdictInput) []string {
	var p problems
	want := strings.ToLower(strings.TrimPrefix(in.ExpectedDigest, "sha256:"))
	switch {
	case !reSHA256.MatchString(in.ActualDigest):
		p.addf("the artifact's digest %q is not a SHA-256", in.ActualDigest)
	case !reSHA256.MatchString(want):
		p.addf("the expected digest %q is not a SHA-256: it must come from the build's own evidence", in.ExpectedDigest)
	case want != in.ActualDigest:
		p.addf("the artifact has digest sha256:%s, the build evidence says sha256:%s: this is not the file that was built", in.ActualDigest, want)
	}
	return p
}

func revisionProblems(in *VerdictInput) []string {
	var p problems
	if !reCommit.MatchString(in.SourceRevision) {
		p.addf("the source revision %q is not a full commit id", in.SourceRevision)
		return p
	}
	// The binary's own stamp is the stronger evidence: when it carries one,
	// the stated revision must agree with it. A binary built without VCS
	// stamping carries none, and the stated revision then rests on the build
	// job alone; that is accepted, not failed.
	if bi := in.Binary; bi.Revision != "" && bi.Revision != in.SourceRevision {
		p.addf("the binary was stamped with commit %s, not the stated %s", bi.Revision, in.SourceRevision)
	}
	if in.Binary.Dirty {
		p.addf("the binary was built from a tree with uncommitted changes, so no commit describes it")
	}
	return p
}

// sourceObligationProblems checks the duties that come with what the binary
// links: a modified module, and any module under a conditional licence that
// is modified, must record where its changed source is offered.
func sourceObligationProblems(r *Registry, bi *BinaryInfo) []string {
	var p problems
	declared := map[string]*Module{}
	for i := range r.Modules.Modules {
		declared[r.Modules.Modules[i].Path] = &r.Modules.Modules[i]
	}
	for _, d := range bi.Deps {
		m := declared[d.Path]
		if m == nil {
			continue // reported by the inventory check
		}
		if d.Dir != "" && !m.Modified {
			p.addf("%s is built from the local copy %s but %s does not mark it modified", d.Path, d.Dir, ModulesFile)
		}
		if m.Modified && strings.TrimSpace(m.Note) == "" {
			p.addf("%s is shipped modified under %s with no note recording where its source and changes are offered", d.Path, m.License)
		}
	}
	return p
}

// VerifyVerdict decides whether a stored verdict authorizes the artifact in
// hand under the registry in hand. actualDigest and policyRevision are
// computed by the caller from the real file and the real registry; nothing
// in the verdict is trusted to describe them.
//
// The registry is also judged again at now. A date passing (an approval or
// an exception expiring) changes no registry byte, so the policy revision
// still matches while a fresh evaluation would refuse; a verdict must not
// outlive the approvals it was issued under.
func VerifyVerdict(r *Registry, now time.Time, v *Verdict, actualDigest, policyRevision, profile string, requireApproval bool) []string {
	var p problems
	for _, why := range Validate(r, now) {
		p.addf("the registry no longer validates today: %s", why)
	}
	if requireApproval {
		if blockers, err := ReleaseBlockers(r, profile); err != nil {
			p.addf("%v", err)
		} else if len(blockers) > 0 {
			p.addf("profile %s has %d supplier use(s) not approved today", profile, len(blockers))
		}
	}
	if v.Schema != VerdictSchema {
		p.addf("verdict schema %d is not %d", v.Schema, VerdictSchema)
		return p
	}
	if v.Artifact.SHA256 != actualDigest {
		p.addf("the verdict is for sha256:%s; this artifact is sha256:%s. A verdict authorizes only the file it was issued for", v.Artifact.SHA256, actualDigest)
	}
	if v.PolicyRevision != policyRevision {
		p.addf("the verdict was issued under policy revision %s; the registry is now %s. Evaluate the artifact again", v.PolicyRevision, policyRevision)
	}
	if v.Profile != profile {
		p.addf("the verdict is for profile %q, not %q", v.Profile, profile)
	}
	verified, rights := recomputeSummary(&p, v)
	if v.ArtifactVerified != verified || v.DistributionApproved != (verified && rights) {
		p.addf("the verdict's summary does not follow from its checks")
	}
	if requireApproval && (!verified || !rights) {
		p.addf("distribution under profile %s is not approved: the supplier-approval check did not pass", v.Profile)
	}
	return p
}

// recomputeSummary derives the two summary answers from the checks alone, so
// editing a flag in a stored verdict does not change what it authorizes. A
// check counts as passed only when it says so and lists no problem.
func recomputeSummary(p *problems, v *Verdict) (verified, rights bool) {
	seen := map[string]bool{}
	verified = true
	for i := range v.Checks {
		c := &v.Checks[i]
		seen[c.ID] = true
		ok := c.OK && len(c.Problems) == 0
		if c.ID == CheckSupplierRight {
			rights = ok
		} else if !ok {
			verified = false
			p.addf("check %s did not pass", c.ID)
		}
	}
	for _, id := range artifactChecks {
		if !seen[id] {
			verified = false
			p.addf("the verdict carries no %s check", id)
		}
	}
	if !seen[CheckSupplierRight] {
		p.addf("the verdict carries no %s check", CheckSupplierRight)
	}
	return verified, rights
}
