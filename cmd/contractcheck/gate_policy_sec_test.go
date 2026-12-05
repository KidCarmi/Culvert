package main

import (
	"strings"
	"testing"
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
