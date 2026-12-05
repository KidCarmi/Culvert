package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"github.com/KidCarmi/Culvert/internal/contracts/surface"
)

// Security hardening of the standing-policy mechanism (ADR-0066 D2, design
// §16.2; W-PR2b). Each test reproduces one concrete bypass through the
// workflow's own invocation (gateArgs) and is kept as a permanent regression.

// policyVerdictAt runs the gate with the base committed at baseDate and the
// checker's live clock (-today) at today.
func policyVerdictAt(t *testing.T, baseDate, today string, base, head gateTree, approved ...string) (string, error) {
	t.Helper()
	t.Setenv("GIT_COMMITTER_DATE", baseDate)
	fe, ap := gateCommit(t, base, head, approved...)
	args := gateArgs(fe, ap)
	args[slicesIndex(args, "-today")+1] = today
	var b strings.Builder
	err := runSurface(args, &b)
	return b.String(), err
}

// Gap 1, stale base clock. The base commit's committer date is chosen by
// whoever made the commit, and a re-run reuses an old event's merge ref, so
// the base date can lie arbitrarily far in the past (or future). A policy must
// therefore be valid at the trusted live clock (the base-built checker's
// -today, which the workflow leaves at the runner's wall clock) as well as at
// the base date; the base date alone authorizes nothing.
func TestPolicySec_StaleBaseClock(t *testing.T) {
	base := policyBase(map[string]string{gatePolicyPath: gatePolicySP1}) // issued 2026-11-01, expires 2027-10-31
	head := withSecret(t, base, "GATE_DB_TOKEN")
	t.Run("negative/valid at a stale base date, expired at the live clock", func(t *testing.T) {
		out, err := policyVerdictAt(t, gateBaseDate, "2027-11-05", base, head)
		mustFail(t, out, err, "proxy.db.token: entering low-requirement class secret needs an owner approval")
		if strings.Contains(out, "POLICY SP-001 authorizes") {
			t.Fatalf("a policy expired at the live clock authorized a classification:\n%s", out)
		}
		if note := reportLine(out, "NOTE standing policy "+gatePolicyPath); !strings.Contains(note, "expired") {
			t.Fatalf("no NOTE says the policy expired at the live clock:\n%s", out)
		}
	})
	t.Run("negative/expires on the live clock date", func(t *testing.T) {
		out, err := policyVerdictAt(t, gateBaseDate, "2027-10-31", base, head)
		mustFail(t, out, err, "proxy.db.token: entering low-requirement class secret needs an owner approval")
	})
	t.Run("negative/forged future base date, issued after the live clock", func(t *testing.T) {
		future := strings.Replace(strings.Replace(gatePolicySP1, "issued: 2026-11-01", "issued: 2027-05-01", 1),
			"expires: 2027-10-31", "expires: 2028-04-30", 1)
		b := policyBase(map[string]string{gatePolicyPath: future})
		out, err := policyVerdictAt(t, "2027-06-01T00:00:00Z", "2026-12-01", b, withSecret(t, b, "GATE_DB_TOKEN"))
		mustFail(t, out, err, "proxy.db.token: entering low-requirement class secret needs an owner approval")
		if note := reportLine(out, "NOTE standing policy "+gatePolicyPath); !strings.Contains(note, "issued after") {
			t.Fatalf("no NOTE says the policy was issued after the live clock:\n%s", out)
		}
	})
	t.Run("negative/expired at the base date, live clock before expiry", func(t *testing.T) {
		out, err := policyVerdictAt(t, "2027-11-01T00:00:00Z", "2027-01-01", base, head)
		mustFail(t, out, err, "expired")
	})
	t.Run("positive/valid at both the base date and the live clock", func(t *testing.T) {
		out, err := policyVerdictAt(t, gateBaseDate, "2027-10-30", base, head)
		mustPass(t, out, err)
		if !strings.Contains(out, "POLICY SP-001 authorizes proxy.db.token (secret)") {
			t.Fatalf("the policy use is not listed:\n%s", out)
		}
	})
}

// The live clock is trusted only because no pull-request data can set it:
// the base workflow never passes -today, so the base-built checker uses the
// runner's wall clock (its flag default). Pin that, so a later workflow edit
// cannot route a date from the pull request (or anywhere else) into it.
func TestPolicySec_WorkflowLeavesTheLiveClockToTheRunner(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", surface.DefaultWorkflow))
	if err != nil {
		t.Fatal(err)
	}
	var wf wfFile
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatal(err)
	}
	var surfaceRuns int
	for _, job := range wf.Jobs {
		for _, s := range job.Steps {
			if strings.Contains(s.Run, "-today") {
				t.Errorf("step %q passes -today: the standing-policy and approval clock must be the runner's wall clock", s.Name)
			}
			if strings.Contains(s.Run, "contractcheck\" surface") {
				surfaceRuns++
			}
		}
	}
	if surfaceRuns == 0 {
		t.Fatal("no step runs contractcheck surface: the check above proves nothing")
	}
}

// Gap 3, regex scope. The original narrowness check probed a finite set of
// claims (the empty claim and one-character keys); a free RE2 pattern that
// misses those probes can still match every declaration of a kind. Each of
// these base policies would pre-authorize GATE_DB_PASSWORD (and nearly every
// other env var) as a secret, so none may authorize anything: neither as the
// retired free-RE2 claims_match field nor as a claim_template value, and
// neither may a broad template.
func TestPolicySec_BroadPatternsAuthorizeNothing(t *testing.T) {
	const line = "  claim_template: 'env:proxy:GATE_*_TOKEN'\n"
	cases := map[string]string{}
	for name, pat := range map[string]string{
		"two or more of anything":       `env:proxy:.{2,}`,
		"anything with an underscore":   `env:proxy:.+_.*`,
		"character classes":             `env:proxy:[A-Z]+_[A-Z_]+`,
		"product prefix only":           `env:proxy:GATE_.+`,
		"alternation across kinds":      `(?:env|flag|file):proxy:GATE_[A-Z_]{2,}`,
		"alternation with a broad half": `env:proxy:GATE_[A-Z0-9_]+_TOKEN|env:proxy:[A-Z]{2,}[A-Z_]*`,
		"case folding":                  `(?i)env:proxy:g[a-z_]{3,}`,
	} {
		cases["claims_match/"+name] = "  claims_match: '" + pat + "'\n"
		cases["claim_template/"+name] = "  claim_template: '" + pat + "'\n"
	}
	for name, tmpl := range map[string]string{
		"wildcard name":       `env:proxy:*`,
		"product prefix only": `env:proxy:GATE_*`,
		"short anchors":       `env:proxy:*_PASSWORD`,
		"two wildcards":       `env:proxy:GATE_*_*_PASSWORD`,
		"lower-case env name": `env:proxy:gate_*_password`,
	} {
		cases["template/"+name] = "  claim_template: '" + tmpl + "'\n"
	}
	for name, repl := range cases {
		t.Run(name, func(t *testing.T) {
			base := policyBase(map[string]string{gatePolicyPath: strings.Replace(gatePolicySP1, line, repl, 1)})
			if !strings.Contains(base[gatePolicyPath], repl) {
				t.Fatal("the fixture mutation did not apply")
			}
			out, err := policyVerdict(t, gateBaseDate, base, withSecret(t, base, "GATE_DB_PASSWORD"))
			mustFail(t, out, err, "proxy.db.token: entering low-requirement class secret needs an owner approval")
			if strings.Contains(out, "POLICY SP-001 authorizes") {
				t.Fatalf("a broad pattern authorized a classification:\n%s", out)
			}
			if note := reportLine(out, "NOTE standing policy "+gatePolicyPath); !strings.Contains(note, "authorizes nothing") {
				t.Fatalf("no NOTE refuses the broad policy:\n%s", out)
			}
			noGovernance(t, out)
		})
	}
}

// The authorized set of a valid policy is printed in every run, with the
// discovered declarations inside it, and each use lists the concrete claims.
func TestPolicySec_ScopeIsReported(t *testing.T) {
	base := policyBase(map[string]string{gatePolicyPath: gatePolicySP1})
	out, err := policyVerdict(t, gateBaseDate, base, withSecret(t, base, "GATE_DB_TOKEN"))
	mustPass(t, out, err)
	for _, want := range []string{
		"POLICY-SCOPE SP-001 (secret, expires 2027-10-31): env:proxy:GATE_*_TOKEN where * is one or more of [A-Z0-9_]; discovered declarations in scope: env:proxy:GATE_DB_TOKEN",
		"POLICY SP-001 authorizes proxy.db.token (secret): env:proxy:GATE_DB_TOKEN",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report does not say %q:\n%s", want, out)
		}
	}
}

// Gap 4, report-only laundering. While MSC_ENFORCE is "false" nothing blocks
// a merge, so a standing policy can reach main WITHOUT the governance-digest
// signature that was supposed to be its owner authorization. Once the guard
// is flipped, that base file must still authorize nothing: authority has to
// be intrinsic to the policy and verified when it is USED.
func TestPolicySec_ReportOnlyLaunderedPolicyHasNoAuthority(t *testing.T) {
	// 1. Report-only: the pull request that adds the policy is a governance
	//    change without a signature. The verdict says so, but the guard is
	//    off, so it merges anyway.
	main := gateBase()
	adding := policyBase(map[string]string{gatePolicyPath: gatePolicySP1})
	out, err := policyVerdict(t, gateBaseDate, main, adding)
	mustFail(t, out, err, "governance change to "+gatePolicyPath)

	// 2. Enforcement on: a later pull request relies on the merged, never
	//    signed policy.
	out, err = policyVerdict(t, gateBaseDate, adding, withSecret(t, adding, "GATE_DB_TOKEN"))
	mustFail(t, out, err, "proxy.db.token: entering low-requirement class secret needs an owner approval")
	if strings.Contains(out, "POLICY SP-001 authorizes") {
		t.Fatalf("a policy merged without an owner signature authorized a classification:\n%s", out)
	}
	if note := reportLine(out, "NOTE standing policy "+gatePolicyPath); !strings.Contains(note, "authorizes nothing") {
		t.Fatalf("no NOTE says the unsigned policy authorizes nothing:\n%s", out)
	}
	noGovernance(t, out)
}
