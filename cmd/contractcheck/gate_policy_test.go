package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Standing policies (ADR-0066 D2, design §16.2; W-PR2b). A policy is read
// from the BASE revision only, so authority comes from an owner-approved
// merge, never from the pull request that uses it. Its clock is the base
// commit's committer date. These tests run the gate exactly as the workflow
// does (gateVerdict); the base commit's date is pinned with
// GIT_COMMITTER_DATE.

const gatePolicyPath = "contracts/standing-policies/SP-001.yaml"

const gateBaseDate = "2026-12-01T12:00:00Z"

// gatePolicySecret pre-authorizes GATE_*_TOKEN env vars as secrets.
const gatePolicySecret = `id: SP-001
issued: 2026-11-01
expires: 2027-10-31
authorizes:
  class: secret
  claims_match: 'env:proxy:GATE_[A-Z0-9_]+_TOKEN'
  requires: [doc, tests.redacted]
`

// gateCapToken is a complete secret classification of GATE_DB_TOKEN.
const gateCapToken = `  - id: proxy.db.token
    class: secret
    owner: security
    claims:
      - "env:proxy:GATE_DB_TOKEN"
    doc: "docs/secrets.md"
    tests:
      redacted: {file: "mgmt_surface_bindings_test.go", name: "TestSecretNonDisclosureCrawler"}
`

const gateBindingRowToken = `		{Capability: "proxy.db.token", Path: ""},
`

// withSecret adds an env read named env and its complete secret capability
// (doc, redaction test, crawler binding row) to the product.
func withSecret(t *testing.T, g gateTree, env string) gateTree {
	t.Helper()
	g = g.clone().edit(t, "main.go", `	_ = os.Getenv("GATE_INTERNAL")
`, `	_ = os.Getenv("GATE_INTERNAL")
	_ = os.Getenv("`+env+`")
`)
	g = addCapability(t, g, strings.ReplaceAll(gateCapToken, "GATE_DB_TOKEN", env))
	g = g.edit(t, gateBindings, gateBindingRowWidget, gateBindingRowWidget+gateBindingRowToken)
	g["docs/secrets.md"] = "# Secrets\n"
	return g
}

// policyBase is the sound fixture with the given policy files committed.
func policyBase(policies map[string]string) gateTree {
	g := gateBase()
	for p, body := range policies {
		g[p] = body
	}
	return g
}

// policyVerdict runs the gate with the base committed at baseDate.
func policyVerdict(t *testing.T, baseDate string, base, head gateTree, approved ...string) (string, error) {
	t.Helper()
	t.Setenv("GIT_COMMITTER_DATE", baseDate)
	return gateVerdict(t, base, head, approved...)
}

func TestPolicy_ControlTheFixtureWithAPolicyIsSound(t *testing.T) {
	base := policyBase(map[string]string{gatePolicyPath: gatePolicySecret})
	out, err := policyVerdict(t, gateBaseDate, base, base.clone())
	mustPass(t, out, err)
}

// A valid base policy authorizes a matching secret classification with no
// signature, and the use is listed with the policy id.
func TestPolicy_AuthorizesAMatchingSecretAndListsTheUse(t *testing.T) {
	base := policyBase(map[string]string{gatePolicyPath: gatePolicySecret})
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
	base := policyBase(map[string]string{gatePolicyPath: gatePolicySecret})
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
	head[gatePolicyPath] = gatePolicySecret
	out, err := policyVerdict(t, gateBaseDate, gateBase(), head)
	mustFail(t, out, err,
		"proxy.db.token: entering low-requirement class secret needs an owner approval",
		"governance change to "+gatePolicyPath)
	if strings.Contains(out, "POLICY SP-001") {
		t.Fatalf("a policy from the pull request was used:\n%s", out)
	}
}

// Every invalid base policy authorizes nothing and is reported.
func TestPolicy_InvalidPoliciesAuthorizeNothingAndAreReported(t *testing.T) {
	cases := []struct {
		name, policy, baseDate, why string
	}{
		{"expired", strings.Replace(gatePolicySecret, "expires: 2027-10-31", "expires: 2026-11-30", 1), gateBaseDate, "expired"},
		{"span over 12 months", strings.Replace(gatePolicySecret, "expires: 2027-10-31", "expires: 2027-11-02", 1), gateBaseDate, "12 months"},
		{"issued after the base date", strings.Replace(gatePolicySecret, "issued: 2026-11-01", "issued: 2026-12-02", 1), gateBaseDate, "issued after"},
		{"forbidden class", strings.Replace(gatePolicySecret, "class: secret", "class: internal_invariant", 1), gateBaseDate, "internal_invariant"},
		{"bootstrap", strings.Replace(gatePolicySecret, "class: secret", "class: bootstrap", 1), gateBaseDate, "bootstrap"},
		{"break_glass", strings.Replace(gatePolicySecret, "class: secret", "class: break_glass", 1), gateBaseDate, "break_glass"},
		{"match-everything regex", strings.Replace(gatePolicySecret, "'env:proxy:GATE_[A-Z0-9_]+_TOKEN'", "'.*'", 1), gateBaseDate, "claims_match"},
		{"broad regex", strings.Replace(gatePolicySecret, "'env:proxy:GATE_[A-Z0-9_]+_TOKEN'", "'env:proxy:[A-Z_]+'", 1), gateBaseDate, "claims_match"},
		{"empty regex", strings.Replace(gatePolicySecret, "'env:proxy:GATE_[A-Z0-9_]+_TOKEN'", "''", 1), gateBaseDate, "claims_match"},
		{"unknown requires term", strings.Replace(gatePolicySecret, "[doc, tests.redacted]", "[doc, reviewed]", 1), gateBaseDate, "reviewed"},
		{"unknown field", gatePolicySecret + "exemptions: [EX-1]\n", gateBaseDate, "exemptions"},
		{"unknown authorizes field", strings.Replace(gatePolicySecret, "  class: secret\n", "  class: secret\n  debt: true\n", 1), gateBaseDate, "debt"},
		{"modules on a secret policy", strings.Replace(gatePolicySecret, "  class: secret\n", "  class: secret\n  modules: [example.com/dep]\n", 1), gateBaseDate, "modules"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base := policyBase(map[string]string{gatePolicyPath: c.policy})
			out, err := policyVerdict(t, c.baseDate, base, withSecret(t, base, "GATE_DB_TOKEN"))
			mustFail(t, out, err,
				"standing policy "+gatePolicyPath,
				"proxy.db.token: entering low-requirement class secret needs an owner approval")
			if !strings.Contains(out, c.why) {
				t.Errorf("the report does not say why (%q):\n%s", c.why, out)
			}
			if strings.Contains(out, "POLICY SP-001 authorizes") {
				t.Fatalf("an invalid policy authorized a classification:\n%s", out)
			}
			noGovernance(t, out)
		})
	}
}

// Two policies with one id are both invalid.
func TestPolicy_DuplicateIDsAreInvalid(t *testing.T) {
	base := policyBase(map[string]string{gatePolicyPath: gatePolicySecret, "contracts/standing-policies/SP-001b.yaml": gatePolicySecret})
	out, err := policyVerdict(t, gateBaseDate, base, withSecret(t, base, "GATE_DB_TOKEN"))
	mustFail(t, out, err, "duplicate", "proxy.db.token: entering low-requirement class secret needs an owner approval")
}

// The clock is the base commit's committer date, not wall time or -today.
func TestPolicy_UsesTheBaseCommitDate(t *testing.T) {
	base := policyBase(map[string]string{gatePolicyPath: gatePolicySecret})
	head := withSecret(t, base, "GATE_DB_TOKEN")
	t.Run("valid at the base date, -today long after expiry", func(t *testing.T) {
		t.Setenv("GIT_COMMITTER_DATE", gateBaseDate)
		fe, ap := gateCommit(t, base, head)
		args := gateArgs(fe, ap)
		args[slicesIndex(args, "-today")+1] = "2030-01-01"
		var b strings.Builder
		err := runSurface(args, &b)
		mustPass(t, b.String(), err)
	})
	t.Run("expired at the base date, -today before expiry", func(t *testing.T) {
		out, err := policyVerdict(t, "2027-11-01T00:00:00Z", base, head)
		mustFail(t, out, err, "expired")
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
		g := policyBase(map[string]string{gatePolicyPath: gatePolicySecret}).edit(t, "main.go", `	_ = os.Getenv("GATE_INTERNAL")
`, `	_ = os.Getenv("GATE_INTERNAL")
	_ = os.Getenv("GATE_OLD_TOKEN")
`)
		g["docs/secrets.md"] = "# Secrets\n"
		return addCapability(t, g, capYAML)
	}
	secretOld := `  - id: proxy.old.token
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
		head := bound(withOld(secretOld))
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "proxy.old.token: entering low-requirement class secret needs an owner approval")
	})
	t.Run("positive/claim moved off the baseline into a new secret", func(t *testing.T) {
		base := policyBase(map[string]string{gatePolicyPath: gatePolicySecret}).edit(t, "main.go", `	_ = os.Getenv("GATE_INTERNAL")
`, `	_ = os.Getenv("GATE_INTERNAL")
	_ = os.Getenv("GATE_OLD_TOKEN")
`).edit(t, gateManifest, `      - "env:proxy:GATE_TUNING"
`, `      - "env:proxy:GATE_TUNING"
      - "env:proxy:GATE_OLD_TOKEN"
`)
		head := bound(base.clone().edit(t, gateManifest, `      - "env:proxy:GATE_OLD_TOKEN"
`, ""))
		head["docs/secrets.md"] = "# Secrets\n"
		head = addCapability(t, head, secretOld)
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
	base = policyBase(map[string]string{"contracts/standing-policies/SP-002.yaml": gatePolicyDep})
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
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "proxy.dep: entering low-requirement class dependency needs an owner approval")
		noGovernance(t, out)
	})
	t.Run("pattern instead of a module path", func(t *testing.T) {
		base, head := depTrees(t, gateDepSum)
		base["contracts/standing-policies/SP-002.yaml"] = strings.Replace(gatePolicyDep, "[github.com/goccy/go-yaml]", "['github.com/goccy/.*']", 1)
		head["contracts/standing-policies/SP-002.yaml"] = base["contracts/standing-policies/SP-002.yaml"]
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "standing policy contracts/standing-policies/SP-002.yaml", "proxy.dep: entering low-requirement class dependency needs an owner approval")
		noGovernance(t, out)
	})
}

// Permanent bypass regressions: editing a base policy in the pull request
// (widening claims_match, extending expires, changing the class) authorizes
// nothing beyond the base policy until it is merged with an owner signature.
func TestPolicyBypass_EditingABasePolicyAuthorizesNothingNew(t *testing.T) {
	cases := []struct {
		name, from, to, env, baseDate string
	}{
		{"widen claims_match", "'env:proxy:GATE_[A-Z0-9_]+_TOKEN'", "'env:proxy:GATE_[A-Z0-9_]+_(TOKEN|PASSWORD)'", "GATE_DB_PASSWORD", gateBaseDate},
		{"change the class", "class: secret", "class: internal_invariant", "GATE_DB_PASSWORD", gateBaseDate},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base := policyBase(map[string]string{gatePolicyPath: gatePolicySecret})
			head := withSecret(t, base, c.env)
			head = head.edit(t, gatePolicyPath, c.from, c.to)
			out, err := policyVerdict(t, c.baseDate, base, head)
			mustFail(t, out, err,
				"proxy.db.token: entering low-requirement class secret needs an owner approval",
				"governance change to "+gatePolicyPath)
		})
	}
	t.Run("extend an expired policy's expires", func(t *testing.T) {
		expired := strings.Replace(gatePolicySecret, "expires: 2027-10-31", "expires: 2026-11-30", 1)
		base := policyBase(map[string]string{gatePolicyPath: expired})
		head := withSecret(t, base, "GATE_DB_TOKEN").edit(t, gatePolicyPath, "expires: 2026-11-30", "expires: 2027-10-31")
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "expired",
			"proxy.db.token: entering low-requirement class secret needs an owner approval",
			"governance change to "+gatePolicyPath)
	})
	t.Run("add a second policy", func(t *testing.T) {
		base := policyBase(map[string]string{gatePolicyPath: gatePolicySecret})
		head := withSecret(t, base, "GATE_DB_PASSWORD")
		head["contracts/standing-policies/SP-003.yaml"] = strings.Replace(strings.Replace(gatePolicySecret, "SP-001", "SP-003", 1), "_TOKEN'", "_PASSWORD'", 1)
		out, err := policyVerdict(t, gateBaseDate, base, head)
		mustFail(t, out, err, "proxy.db.token: entering low-requirement class secret needs an owner approval",
			"governance change to contracts/standing-policies/SP-003.yaml")
	})
}

// A policy file must be a regular file in the base: a symlink authorizes
// nothing.
func TestPolicy_SymlinkedPolicyIsRefused(t *testing.T) {
	base := policyBase(map[string]string{"notes/policy.yaml": gatePolicySecret})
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
	var b strings.Builder
	err := runSurface(gateArgs(fe, ap), &b)
	mustFail(t, b.String(), err, "standing policy "+gatePolicyPath, "regular file",
		"proxy.db.token: entering low-requirement class secret needs an owner approval")
}
