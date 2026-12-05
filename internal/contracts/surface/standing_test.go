package surface

import (
	"strings"
	"testing"
)

// Unit coverage of the standing-policy parser (design §16.2). The
// command-level tests, through the workflow's own invocation, are
// TestPolicy* in cmd/contractcheck.

const unitPolicy = `id: SP-001
issued: 2026-11-01
expires: 2027-11-01
authorizes:
  class: secret
  claims_match: 'env:proxy:CULVERT_[A-Z0-9_]+_TOKEN'
  requires: [doc, tests.redacted]
`

func loadOne(t *testing.T, path, mode, body, baseDate string) (valid []*StandingPolicy, problems []string) {
	t.Helper()
	valid, unusable := LoadPolicies(&PolicyInput{Files: []PolicyFile{{Path: path, Mode: mode, Data: []byte(body)}}, BaseDate: baseDate}, baseDate, []string{"proxy", "maint"})
	for _, u := range unusable {
		problems = append(problems, u.Message)
	}
	return valid, problems
}

func TestStandingPolicy_TwelveMonthBoundaryIsInclusive(t *testing.T) {
	valid, problems := loadOne(t, "contracts/standing-policies/a.yaml", "100644", unitPolicy, "2026-12-01")
	if len(valid) != 1 || len(problems) != 0 {
		t.Fatalf("a policy spanning exactly 12 months is refused: %v", problems)
	}
}

func TestStandingPolicy_ClaimsMatchIsAnchored(t *testing.T) {
	valid, problems := loadOne(t, "contracts/standing-policies/a.yaml", "100644",
		strings.Replace(unitPolicy, "'env:proxy:CULVERT_[A-Z0-9_]+_TOKEN'", "'CULVERT_[A-Z]+_TOKEN'", 1), "2026-12-01")
	if len(valid) != 1 {
		t.Fatalf("control: %v", problems)
	}
	if valid[0].claims.MatchString("env:proxy:CULVERT_DB_TOKEN") || valid[0].claims.MatchString("CULVERT_DB_TOKEN_X") {
		t.Fatal("claims_match matched a claim it does not match in full")
	}
	if !valid[0].claims.MatchString("CULVERT_DB_TOKEN") {
		t.Fatal("claims_match does not match a full match")
	}
}

func TestStandingPolicy_RefusedShapes(t *testing.T) {
	cases := map[string]struct {
		path, mode, body, baseDate, why string
	}{
		"symlink":            {"contracts/standing-policies/a.yaml", "120000", unitPolicy, "2026-12-01", "not a regular file"},
		"not yaml":           {"contracts/standing-policies/README.md", "100644", unitPolicy, "2026-12-01", "not a .yaml"},
		"two documents":      {"contracts/standing-policies/a.yaml", "100644", unitPolicy + "---\n" + unitPolicy, "2026-12-01", "more than one YAML document"},
		"no base date":       {"contracts/standing-policies/a.yaml", "100644", unitPolicy, "", "base commit date"},
		"bad id":             {"contracts/standing-policies/a.yaml", "100644", strings.Replace(unitPolicy, "id: SP-001", "id: \"SP 001\\n\"", 1), "2026-12-01", "not a policy id"},
		"too long":           {"contracts/standing-policies/a.yaml", "100644", strings.Replace(unitPolicy, "CULVERT_[A-Z0-9_]+_TOKEN", "CULVERT_"+strings.Repeat("A", maxClaimsMatch)+"_TOKEN", 1), "2026-12-01", "longer than"},
		"does not compile":   {"contracts/standing-policies/a.yaml", "100644", strings.Replace(unitPolicy, "[A-Z0-9_]+", "[A-Z", 1), "2026-12-01", "does not compile"},
		"case-folded all":    {"contracts/standing-policies/a.yaml", "100644", strings.Replace(unitPolicy, "'env:proxy:CULVERT_[A-Z0-9_]+_TOKEN'", "'(?i)env:maint:.+'", 1), "2026-12-01", "env:maint:X"},
		"dependency pattern": {"contracts/standing-policies/a.yaml", "100644", "id: SP-2\nissued: 2026-11-01\nexpires: 2027-01-01\nauthorizes:\n  class: dependency\n  claims_match: 'module:proxy:.+'\n", "2026-12-01", "claims_match is not allowed on a dependency policy"},
		"dependency empty":   {"contracts/standing-policies/a.yaml", "100644", "id: SP-2\nissued: 2026-11-01\nexpires: 2027-01-01\nauthorizes:\n  class: dependency\n", "2026-12-01", "needs modules"},
		"redacted on dep":    {"contracts/standing-policies/a.yaml", "100644", "id: SP-2\nissued: 2026-11-01\nexpires: 2027-01-01\nauthorizes:\n  class: dependency\n  modules: [example.com/m]\n  requires: [tests.redacted]\n", "2026-12-01", "tests.redacted"},
		"unknown class":      {"contracts/standing-policies/a.yaml", "100644", strings.Replace(unitPolicy, "class: secret", "class: anything", 1), "2026-12-01", "can never be pre-authorized"},
		"missing dates":      {"contracts/standing-policies/a.yaml", "100644", strings.Replace(unitPolicy, "issued: 2026-11-01\n", "", 1), "2026-12-01", "issued"},
		"expires on base":    {"contracts/standing-policies/a.yaml", "100644", unitPolicy, "2027-11-01", "expired"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			valid, problems := loadOne(t, c.path, c.mode, c.body, c.baseDate)
			if len(valid) != 0 {
				t.Fatalf("a refused policy is valid: %+v", valid[0])
			}
			if !hasProblem(problems, c.why) {
				t.Fatalf("the problem does not say %q: %v", c.why, problems)
			}
		})
	}
}

// Codex review of ed4c58d on #2235: a duplicate id disables BOTH policies even
// when one of them is expired or otherwise invalid. Otherwise the expiry of one
// twin would silently reactivate the other, a grant no owner signed anew.
func TestStandingPolicy_DuplicateIDWithAnUnusableTwinAuthorizesNothing(t *testing.T) {
	expired := strings.Replace(strings.Replace(unitPolicy, "issued: 2026-11-01", "issued: 2025-11-01", 1),
		"expires: 2027-11-01", "expires: 2026-11-15", 1)
	malformed := strings.Replace(unitPolicy, "class: secret", "class: break_glass", 1)
	for name, twin := range map[string]string{"expired twin": expired, "invalid twin": malformed} {
		t.Run(name, func(t *testing.T) {
			valid, unusable := LoadPolicies(&PolicyInput{Files: []PolicyFile{
				{Path: "contracts/standing-policies/a.yaml", Mode: "100644", Data: []byte(unitPolicy)},
				{Path: "contracts/standing-policies/b.yaml", Mode: "100644", Data: []byte(twin)},
			}, BaseDate: "2026-12-01"}, "2026-12-01", []string{"proxy", "maint"})
			if len(valid) != 0 {
				t.Fatalf("a policy whose id is shared with an unusable twin still authorizes (%d valid)", len(valid))
			}
			var dupNamed bool
			for _, u := range unusable {
				if strings.Contains(u.Message, "a.yaml") && strings.Contains(u.Message, "duplicate id") {
					dupNamed = true
				}
			}
			if !dupNamed {
				t.Fatalf("the usable twin is not reported as a duplicate: %v", unusable)
			}
		})
	}
	// Control: the twin alone (no duplicate) is just unusable, and unitPolicy alone is valid.
	if valid, _ := loadOne(t, "contracts/standing-policies/a.yaml", "100644", unitPolicy, "2026-12-01"); len(valid) != 1 {
		t.Fatal("control: the single valid policy is refused")
	}
}
