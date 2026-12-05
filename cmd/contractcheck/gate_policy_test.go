package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Standing policies (ADR-0066 D2, design §16.2; W-PR2b). A policy is read
// from the BASE revision only, so authority comes from an owner-approved
// merge, never from the pull request that uses it. It must be valid at the
// live clock (-today, gateToday here) and at the base commit's committer
// date. These tests run the gate exactly as the workflow does (gateVerdict);
// the base commit's date is pinned with GIT_COMMITTER_DATE.

const gatePolicyPath = "contracts/standing-policies/SP-001.yaml"

const gateBaseDate = "2026-12-01T12:00:00Z"

// gatePolicySP1 pre-authorizes GATE_*_TOKEN env vars as secrets.
const gatePolicySP1 = `id: SP-001
issued: 2026-11-01
expires: 2027-10-31
authorizes:
  class: secret
  claim_template: 'env:proxy:GATE_*_TOKEN'
  requires: [doc, tests.redacted]
`

// gateCapDBVar is a complete secret classification of GATE_DB_TOKEN.
const gateCapDBVar = `  - id: proxy.db.token
    class: secret
    owner: security
    claims:
      - "env:proxy:GATE_DB_TOKEN"
    doc: "docs/secrets.md"
    tests:
      redacted: {file: "mgmt_surface_bindings_test.go", name: "TestSecretNonDisclosureCrawler"}
`

const gateBindingRowDBVar = `		{Capability: "proxy.db.token", Path: ""},
`

// withSecret adds an env read named env and its complete secret capability
// (doc, redaction test, crawler binding row) to the product.
func withSecret(t *testing.T, g gateTree, env string) gateTree {
	t.Helper()
	g = g.clone().edit(t, "main.go", `	_ = os.Getenv("GATE_INTERNAL")
`, `	_ = os.Getenv("GATE_INTERNAL")
	_ = os.Getenv("`+env+`")
`)
	g = addCapability(t, g, strings.ReplaceAll(gateCapDBVar, "GATE_DB_TOKEN", env))
	g = g.edit(t, gateBindings, gateBindingRowWidget, gateBindingRowWidget+gateBindingRowDBVar)
	g["docs/secrets.md"] = "# Secrets\n"
	return g
}

// policyBase is the sound fixture with the given policy files committed and
// no signature: since gap 4 of the security hardening such a policy
// authorizes nothing (a merge is not authority).
func policyBase(policies map[string]string) gateTree {
	g := gateBase()
	for p, body := range policies {
		g[p] = body
	}
	return g
}

// signedPolicyBase is policyBase with an owner signature over every policy
// (the stand-in the workflow's signature step verifies; see gateCommit).
func signedPolicyBase(policies map[string]string) gateTree {
	return signPolicies(policyBase(policies))
}

// policyVerdict runs the gate with the base committed at baseDate.
func policyVerdict(t *testing.T, baseDate string, base, head gateTree, approved ...string) (string, error) {
	t.Helper()
	t.Setenv("GIT_COMMITTER_DATE", baseDate)
	return gateVerdict(t, base, head, approved...)
}

func TestPolicy_ControlTheFixtureWithAPolicyIsSound(t *testing.T) {
	base := signedPolicyBase(map[string]string{gatePolicyPath: gatePolicySP1})
	out, err := policyVerdict(t, gateBaseDate, base, base.clone())
	mustPass(t, out, err)
}

// A valid base policy authorizes a matching secret classification with no
// signature, and the use is listed with the policy id.
func TestPolicy_AuthorizesAMatchingSecretAndListsTheUse(t *testing.T) {
	base := signedPolicyBase(map[string]string{gatePolicyPath: gatePolicySP1})
	out, err := policyVerdict(t, gateBaseDate, base, withSecret(t, base, "GATE_DB_TOKEN"))
	mustPass(t, out, err)
	if !strings.Contains(out, "POLICY SP-001 authorizes proxy.db.token (secret)") {
		t.Fatalf("the policy use is not listed:\n%s", out)
	}
}

// Negative control: without any policy the same classification needs the
// owner's per-entry signature.
func TestPolicy_WithoutAPolicyASecretNeedsASignature(t *testing.T) {
	out, err := policyVerdict(t, gateBaseDate, gateBase(), withSecret(t, gateBase(), "GATE_DB_TOKEN"))
	mustFail(t, out, err, "proxy.db.token: entering low-requirement class secret needs an owner approval")
}

func TestPolicy_NonMatchingClaimStillNeedsASignature(t *testing.T) {
	base := signedPolicyBase(map[string]string{gatePolicyPath: gatePolicySP1})
	out, err := policyVerdict(t, gateBaseDate, base, withSecret(t, base, "GATE_DB_PASSWORD"))
	mustFail(t, out, err, "proxy.db.token: entering low-requirement class secret needs an owner approval")
	if strings.Contains(out, "POLICY SP-001") {
		t.Fatalf("a non-matching claim was listed as a policy use:\n%s", out)
	}
}

// A policy added in the pull request that uses it authorizes nothing: it is
// not in the base, and adding it is a governance change.
func TestPolicy_AddedInTheSamePullRequestAuthorizesNothing(t *testing.T) {
	head := withSecret(t, gateBase(), "GATE_DB_TOKEN")
	head[gatePolicyPath] = gatePolicySP1
	out, err := policyVerdict(t, gateBaseDate, gateBase(), head)
	mustFail(t, out, err,
		"proxy.db.token: entering low-requirement class secret needs an owner approval",
		"governance change to "+gatePolicyPath)
	if strings.Contains(out, "POLICY SP-001") {
		t.Fatalf("a policy from the pull request was used:\n%s", out)
	}
}

// Every expired or invalid BASE policy authorizes nothing (fail closed) and
// is reported as a NOTE, never a PROBLEM: an expiry date or a defect in a
// merged policy must not block unrelated pull requests until the owner clears
// it (D2: no recurring bottleneck). A classification that only that policy
// would have covered still needs a per-entry signature, and its PROBLEM line
// names the policy when the policy's grant can still be read.
func TestPolicy_InvalidPoliciesAuthorizeNothingAndAreReported(t *testing.T) {
	cases := []struct {
		name, policy, why string
		named             bool // the classification's PROBLEM names the policy
	}{
		{"expired", strings.Replace(gatePolicySP1, "expires: 2027-10-31", "expires: 2026-11-30", 1), "expired", true},
		{"span over 12 months", strings.Replace(gatePolicySP1, "expires: 2027-10-31", "expires: 2027-11-02", 1), "12 months", true},
		{"issued after the base date", strings.Replace(gatePolicySP1, "issued: 2026-11-01", "issued: 2026-12-02", 1), "issued after", true},
		{"forbidden class", strings.Replace(gatePolicySP1, "class: secret", "class: internal_invariant", 1), "internal_invariant", false},
		{"bootstrap", strings.Replace(gatePolicySP1, "class: secret", "class: bootstrap", 1), "bootstrap", false},
		{"break_glass", strings.Replace(gatePolicySP1, "class: secret", "class: break_glass", 1), "break_glass", false},
		{"match-everything template", strings.Replace(gatePolicySP1, "'env:proxy:GATE_*_TOKEN'", "'env:proxy:*'", 1), "claim_template", true},
		{"prefix-only template", strings.Replace(gatePolicySP1, "'env:proxy:GATE_*_TOKEN'", "'env:proxy:GATE_*'", 1), "claim_template", true},
		{"regex instead of a template", strings.Replace(gatePolicySP1, "'env:proxy:GATE_*_TOKEN'", "'env:proxy:[A-Z_]+'", 1), "claim_template", false},
		{"empty template", strings.Replace(gatePolicySP1, "'env:proxy:GATE_*_TOKEN'", "''", 1), "claim_template", false},
		{"old claims_match field", strings.Replace(gatePolicySP1, "claim_template:", "claims_match:", 1), "claims_match", false},
		{"unknown requires term", strings.Replace(gatePolicySP1, "[doc, tests.redacted]", "[doc, reviewed]", 1), "reviewed", true},
		{"unknown field", gatePolicySP1 + "exemptions: [EX-1]\n", "exemptions", false},
		{"unknown authorizes field", strings.Replace(gatePolicySP1, "  class: secret\n", "  class: secret\n  debt: true\n", 1), "debt", false},
		{"modules on a secret policy", strings.Replace(gatePolicySP1, "  class: secret\n", "  class: secret\n  modules: [example.com/dep]\n", 1), "modules", true},
	}
	for _, c := range cases {
		t.Run(c.name+"/unrelated pull request passes", func(t *testing.T) {
			base := signedPolicyBase(map[string]string{gatePolicyPath: c.policy})
			head := base.clone().edit(t, "main.go", "// Command gate is", "// Command gate (edited) is")
			out, err := policyVerdict(t, gateBaseDate, base, head)
			mustPass(t, out, err)
			note := reportLine(out, "NOTE standing policy "+gatePolicyPath)
			if note == "" || !strings.Contains(note, "authorizes nothing") || !strings.Contains(note, c.why) {
				t.Fatalf("no NOTE names the policy and why (%q):\n%s", c.why, out)
			}
		})
		t.Run(c.name+"/classification it would cover fails", func(t *testing.T) {
			base := signedPolicyBase(map[string]string{gatePolicyPath: c.policy})
			out, err := policyVerdict(t, gateBaseDate, base, withSecret(t, base, "GATE_DB_TOKEN"))
			mustFail(t, out, err, "proxy.db.token: entering low-requirement class secret needs an owner approval")
			if strings.Contains(out, "POLICY SP-001 authorizes") {
				t.Fatalf("an invalid policy authorized a classification:\n%s", out)
			}
			if reportLine(out, "PROBLEM standing policy") != "" {
				t.Fatalf("an invalid base policy is a PROBLEM in itself:\n%s", out)
			}
			named := strings.Contains(reportLine(out, "PROBLEM proxy.db.token: entering low-requirement class secret needs an owner approval"), gatePolicyPath)
			if named != c.named {
				t.Fatalf("the classification's PROBLEM names the policy = %v, want %v:\n%s", named, c.named, out)
			}
			noGovernance(t, out)
		})
	}
}

// reportLine returns the first report line starting with prefix ("" when
// none).
func reportLine(out, prefix string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

// Two policies with one id are both invalid: NOTEs, and they authorize
// nothing.
func TestPolicy_DuplicateIDsAreInvalid(t *testing.T) {
	base := signedPolicyBase(map[string]string{gatePolicyPath: gatePolicySP1, "contracts/standing-policies/SP-001b.yaml": gatePolicySP1})
	out, err := policyVerdict(t, gateBaseDate, base, base.clone().edit(t, "main.go", "// Command gate is", "// Command gate (edited) is"))
	mustPass(t, out, err)
	if !strings.Contains(reportLine(out, "NOTE standing policy"), "duplicate") {
		t.Fatalf("the duplicate is not a NOTE:\n%s", out)
	}
	out, err = policyVerdict(t, gateBaseDate, base, withSecret(t, base, "GATE_DB_TOKEN"))
	mustFail(t, out, err, "proxy.db.token: entering low-requirement class secret needs an owner approval")
}

// The clock (gap 1 of the security hardening): a policy must be valid at
// BOTH the live clock (-today) and the base commit's committer date. This
// replaces the original "base date only, so re-runs agree" rule, under which a
// stale or forged base date kept an expired policy authorizing; a historical
// run is reproduced by passing its date as -today instead. The full matrix is
// TestPolicySec_StaleBaseClock.
func TestPolicy_UsesTheLiveClockAndTheBaseCommitDate(t *testing.T) {
	base := signedPolicyBase(map[string]string{gatePolicyPath: gatePolicySP1})
	head := withSecret(t, base, "GATE_DB_TOKEN")
	t.Run("valid at the base date, -today long after expiry", func(t *testing.T) {
		t.Setenv("GIT_COMMITTER_DATE", gateBaseDate)
		fe, ap := gateCommit(t, base, head)
		args := gateArgs(fe, ap)
		args[slicesIndex(args, "-today")+1] = "2030-01-01"
		var b strings.Builder
		err := runSurface(args, &b)
		mustFail(t, b.String(), err, "expired on 2027-10-31 (live clock 2030-01-01)")
	})
	t.Run("expired at the base date, -today before expiry", func(t *testing.T) {
		out, err := policyVerdict(t, "2027-11-01T00:00:00Z", base, head)
		mustFail(t, out, err, "expired on 2027-10-31 (base commit date 2027-11-01)")
	})
}

// noGovernance asserts a verdict is not (also) caused by a governance change,
// so a negative fixture fails for the reason it is about.
func noGovernance(t *testing.T, out string) {
	t.Helper()
	if strings.Contains(out, "governance change") {
		t.Fatalf("the fixture changes the governance surface, so the verdict proves nothing about the policy:\n%s", out)
	}
}

func slicesIndex(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}

// A class change of an existing capability is never pre-authorized, even
// when its claims match; moving a claim off the unclassified baseline into a
// new secret capability is a classification the policy covers.
func TestPolicy_ClassChangeOfAnExistingCapabilityNeedsASignature(t *testing.T) {
	withOld := func(capYAML string) gateTree {
		g := signedPolicyBase(map[string]string{gatePolicyPath: gatePolicySP1}).edit(t, "main.go", `	_ = os.Getenv("GATE_INTERNAL")
`, `	_ = os.Getenv("GATE_INTERNAL")
	_ = os.Getenv("GATE_OLD_TOKEN")
`)
		g["docs/secrets.md"] = "# Secrets\n"
		return addCapability(t, g, capYAML)
	}
	reclassifiedOld := `  - id: proxy.old.token
    class: secret
    owner: security
    claims:
      - "env:proxy:GATE_OLD_TOKEN"
    doc: "docs/secrets.md"
    tests:
      redacted: {file: "mgmt_surface_bindings_test.go", name: "TestSecretNonDisclosureCrawler"}
`
	bound := func(g gateTree) gateTree {
		return g.edit(t, gateBindings, gateBindingRowWidget, gateBindingRowWidget+`		{Capability: "proxy.old.token", Path: ""},
`)
	}
	t.Run("negative/internal_invariant to secret", func(t *testing.T) {
		base := withOld(`  - id: proxy.old.token
    class: internal_invariant
    owner: security
    claims:
      - "env:proxy:GATE_OLD_TOKEN"
    rationale: "an internal invariant"
`)
		head := bound(withOld(reclassifiedOld))
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "proxy.old.token: entering low-requirement class secret needs an owner approval")
	})
	t.Run("positive/claim moved off the baseline into a new secret", func(t *testing.T) {
		base := signedPolicyBase(map[string]string{gatePolicyPath: gatePolicySP1}).edit(t, "main.go", `	_ = os.Getenv("GATE_INTERNAL")
`, `	_ = os.Getenv("GATE_INTERNAL")
	_ = os.Getenv("GATE_OLD_TOKEN")
`).edit(t, gateManifest, `      - "env:proxy:GATE_TUNING"
`, `      - "env:proxy:GATE_TUNING"
      - "env:proxy:GATE_OLD_TOKEN"
`)
		head := bound(base.clone().edit(t, gateManifest, `      - "env:proxy:GATE_OLD_TOKEN"
`, ""))
		head["docs/secrets.md"] = "# Secrets\n"
		head = addCapability(t, head, reclassifiedOld)
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustPass(t, out, err)
		if !strings.Contains(out, "POLICY SP-001 authorizes proxy.old.token (secret)") {
			t.Fatalf("the policy use is not listed:\n%s", out)
		}
	})
}

// The dependency fixture is a real, dependency-free module already in the
// local module cache (the repository's own YAML library), so discovery needs
// no network. A directory replacement would not do: the code that runs is
// not the module go.sum names, and the policy rightly never covers it.
const (
	gateDepModule  = "github.com/goccy/go-yaml"
	gateDepVersion = "v1.19.2"
	gateDepSum     = "github.com/goccy/go-yaml v1.19.2 h1:PmFC1S6h8ljIz6gMRBopkjP1TVT7xuwrButHID66PoM=\n" +
		"github.com/goccy/go-yaml v1.19.2/go.mod h1:XBurs7gK8ATbW4ZPGKgcbrY1Br56PdM69F7LkFRi1kA=\n"
)

const gatePolicyDep = `id: SP-002
issued: 2026-11-01
expires: 2027-10-31
authorizes:
  class: dependency
  modules: [github.com/goccy/go-yaml]
`

const gateCapDep = `  - id: proxy.dep
    class: dependency
    owner: platform
    claims:
      - "module:proxy:github.com/goccy/go-yaml"
    rationale: "a transitive dependency the product now imports directly"
`

// depTrees returns a base whose go.sum is baseSum and a head that imports
// the module at gateDepVersion.
func depTrees(t *testing.T, baseSum string) (base, head gateTree) {
	t.Helper()
	base = signedPolicyBase(map[string]string{"contracts/standing-policies/SP-002.yaml": gatePolicyDep})
	base["go.sum"] = baseSum
	head = base.clone()
	head["go.mod"] = "module example.com/gate\n\ngo 1.25\n\nrequire " + gateDepModule + " " + gateDepVersion + "\n"
	head["go.sum"] = gateDepSum
	head = head.edit(t, "main.go", "import (\n", "import (\n\t\"github.com/goccy/go-yaml\"\n")
	head = head.edit(t, "main.go", "\t_ = configSurfaces[0].ID\n", "\t_ = configSurfaces[0].ID\n\t_, _ = yaml.Marshal(1)\n")
	return base, addCapability(t, head, gateCapDep)
}

func TestPolicy_DependencyInTheBaseGoSumIsAuthorized(t *testing.T) {
	base, head := depTrees(t, gateDepSum)
	out, err := policyVerdict(t, gateBaseDate, base, head)
	mustPass(t, out, err)
	if !strings.Contains(out, "POLICY SP-002 authorizes proxy.dep (dependency)") {
		t.Fatalf("the dependency policy use is not listed:\n%s", out)
	}
}

func TestPolicy_DependencyNotInTheBaseGoSumIsNotAuthorized(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		base, head := depTrees(t, "")
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "proxy.dep: entering low-requirement class dependency needs an owner approval")
		noGovernance(t, out)
	})
	t.Run("another version", func(t *testing.T) {
		base, head := depTrees(t, strings.ReplaceAll(gateDepSum, "v1.19.2", "v1.19.1"))
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "proxy.dep: entering low-requirement class dependency needs an owner approval")
		noGovernance(t, out)
	})
	t.Run("module not on the policy's list", func(t *testing.T) {
		base, head := depTrees(t, gateDepSum)
		base["contracts/standing-policies/SP-002.yaml"] = strings.Replace(gatePolicyDep, "[github.com/goccy/go-yaml]", "[github.com/goccy/other]", 1)
		head["contracts/standing-policies/SP-002.yaml"] = base["contracts/standing-policies/SP-002.yaml"]
		signPolicies(base)
		signPolicies(head)
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "proxy.dep: entering low-requirement class dependency needs an owner approval")
		noGovernance(t, out)
	})
	t.Run("pattern instead of a module path", func(t *testing.T) {
		base, head := depTrees(t, gateDepSum)
		base["contracts/standing-policies/SP-002.yaml"] = strings.Replace(gatePolicyDep, "[github.com/goccy/go-yaml]", "['github.com/goccy/.*']", 1)
		head["contracts/standing-policies/SP-002.yaml"] = base["contracts/standing-policies/SP-002.yaml"]
		signPolicies(base)
		signPolicies(head)
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "standing policy contracts/standing-policies/SP-002.yaml", "proxy.dep: entering low-requirement class dependency needs an owner approval")
		noGovernance(t, out)
	})
}

// Permanent bypass regressions: editing a base policy in the pull request
// (widening claim_template, extending expires, changing the class) authorizes
// nothing beyond the base policy until it is merged with an owner signature.
func TestPolicyBypass_EditingABasePolicyAuthorizesNothingNew(t *testing.T) {
	cases := []struct {
		name, from, to, env, baseDate string
	}{
		{"widen claim_template", "'env:proxy:GATE_*_TOKEN'", "'env:proxy:GATE_*_PASSWORD'", "GATE_DB_PASSWORD", gateBaseDate},
		{"change the class", "class: secret", "class: internal_invariant", "GATE_DB_PASSWORD", gateBaseDate},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base := signedPolicyBase(map[string]string{gatePolicyPath: gatePolicySP1})
			head := withSecret(t, base, c.env)
			head = head.edit(t, gatePolicyPath, c.from, c.to)
			out, err := policyVerdict(t, c.baseDate, base, head)
			mustFail(t, out, err,
				"proxy.db.token: entering low-requirement class secret needs an owner approval",
				"governance change to "+gatePolicyPath)
		})
	}
	t.Run("extend an expired policy's expires", func(t *testing.T) {
		expired := strings.Replace(gatePolicySP1, "expires: 2027-10-31", "expires: 2026-11-30", 1)
		base := signedPolicyBase(map[string]string{gatePolicyPath: expired})
		head := withSecret(t, base, "GATE_DB_TOKEN").edit(t, gatePolicyPath, "expires: 2026-11-30", "expires: 2027-10-31")
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "expired",
			"proxy.db.token: entering low-requirement class secret needs an owner approval",
			"governance change to "+gatePolicyPath)
	})
	t.Run("add a second policy", func(t *testing.T) {
		base := signedPolicyBase(map[string]string{gatePolicyPath: gatePolicySP1})
		head := withSecret(t, base, "GATE_DB_PASSWORD")
		head["contracts/standing-policies/SP-003.yaml"] = strings.Replace(strings.Replace(gatePolicySP1, "SP-001", "SP-003", 1), "_TOKEN'", "_PASSWORD'", 1)
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "proxy.db.token: entering low-requirement class secret needs an owner approval",
			"governance change to contracts/standing-policies/SP-003.yaml")
	})
}

// A policy file must be a regular file in the base: a symlink authorizes
// nothing.
func TestPolicy_SymlinkedPolicyIsRefused(t *testing.T) {
	base := signedPolicyBase(map[string]string{"notes/policy.yaml": gatePolicySP1})
	head := withSecret(t, base, "GATE_DB_TOKEN")
	t.Setenv("GIT_COMMITTER_DATE", gateBaseDate)
	aux := t.TempDir()
	t.Chdir(t.TempDir())
	git(t, "init", "-q")
	writeTree(t, base, nil)
	if err := os.MkdirAll("contracts/standing-policies", 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../notes/policy.yaml", gatePolicyPath); err != nil {
		t.Fatal(err)
	}
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "base")
	writeTree(t, head, base)
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "pull request")
	fe, ap := filepath.Join(aux, "fe.tsv"), filepath.Join(aux, "ap.txt")
	write(t, fe, head[gateFrontendKey])
	write(t, ap, "")
	write(t, policySignaturesFile(ap), "")
	var b strings.Builder
	err := runSurface(gateArgs(fe, ap), &b)
	mustFail(t, b.String(), err, "standing policy "+gatePolicyPath, "regular file",
		"proxy.db.token: entering low-requirement class secret needs an owner approval")
}
