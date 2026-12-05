package surface

import (
	"strings"
	"testing"
)

// Security hardening of the standing-policy parser (design §16.2; W-PR2b).
// The command-level reproductions are TestPolicySec_* in cmd/contractcheck.

// Gap 2, malformed duplicates. A duplicated id disables every policy that
// carries it. A twin that fails strict decoding (an unknown field, a wrong
// type, a duplicate key, a second document) must still take part: otherwise a
// broken copy of a policy silently leaves the original authorizing, a grant
// the duplicate rule exists to refuse.
func TestStandingPolicySec_MalformedTwinStillDisablesItsID(t *testing.T) {
	twins := map[string]string{
		"unknown top-level field":  unitPolicy + "exemptions: [EX-1]\n",
		"unknown authorizes field": strings.Replace(unitPolicy, "  class: secret\n", "  class: secret\n  debt: true\n", 1),
		"wrong type":               strings.Replace(unitPolicy, "requires: [doc, tests.redacted]", "requires: {doc: 1}", 1),
		"wrong type date":          strings.Replace(unitPolicy, "issued: 2026-11-01", "issued: [2026-11-01]", 1),
		"duplicate key":            strings.Replace(unitPolicy, "id: SP-001\n", "id: SP-001\nid: SP-001\n", 1),
		"id in a second document":  strings.Replace(unitPolicy, "id: SP-001", "id: SP-OTHER", 1) + "---\nid: SP-001\n",
		"tagged id":                strings.Replace(unitPolicy, "id: SP-001", "id: !!str SP-001", 1) + "bogus: 1\n",
		"quoted id":                strings.Replace(unitPolicy, "id: SP-001", "id: \"SP-001\"", 1) + "bogus: 1\n",
	}
	for name, twin := range twins {
		t.Run(name, func(t *testing.T) {
			valid, unusable := LoadPolicies(&PolicyInput{Files: []PolicyFile{
				{Path: "contracts/standing-policies/a.yaml", Mode: "100644", Data: []byte(unitPolicy)},
				{Path: "contracts/standing-policies/b.yaml", Mode: "100644", Data: []byte(twin)},
			}, BaseDate: "2026-12-01"}, "2026-12-01", []string{"proxy", "maint"})
			if len(valid) != 0 {
				t.Fatalf("a policy whose id a malformed twin also asserts still authorizes: %+v\n%v", valid[0], unusable)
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
}

// The decision for a file whose asserted id cannot be read (not YAML at all,
// a non-scalar id, a merge key): no id is provably unique, so EVERY policy
// authorizes nothing (fail closed on authority; NOTEs only, so no unrelated
// pull request is blocked). A malformed file that asserts another id, or no
// id, disables nothing else.
func TestStandingPolicySec_UnreadableIDDisablesEveryPolicy(t *testing.T) {
	other := strings.Replace(unitPolicy, "id: SP-001", "id: SP-777", 1)
	load := func(twin string) ([]*StandingPolicy, []UnusablePolicy) {
		return LoadPolicies(&PolicyInput{Files: []PolicyFile{
			{Path: "contracts/standing-policies/a.yaml", Mode: "100644", Data: []byte(unitPolicy)},
			{Path: "contracts/standing-policies/b.yaml", Mode: "100644", Data: []byte(twin)},
		}, BaseDate: "2026-12-01"}, "2026-12-01", []string{"proxy", "maint"})
	}
	for name, twin := range map[string]string{
		"not YAML":           "id: SP-001\nauthorizes: [1, 2\n",
		"alias id":           "x: &a SP-001\nid: *a\n",
		"collection id":      "id: [SP-001]\n",
		"merge key":          "<<: {id: SP-001}\nbogus: 1\n",
		"complex key":        "? [id]\n: SP-001\n",
		"not YAML, other id": strings.Replace(other, "requires: [doc, tests.redacted]", "requires: [doc", 1),
	} {
		t.Run("negative/"+name, func(t *testing.T) {
			valid, unusable := load(twin)
			if len(valid) != 0 {
				t.Fatalf("a policy authorizes although another file's id cannot be read: %v", unusable)
			}
			var named bool
			for _, u := range unusable {
				named = named || (strings.Contains(u.Message, "a.yaml") && strings.Contains(u.Message, "b.yaml cannot be read"))
			}
			if !named {
				t.Fatalf("the reason is not reported: %v", unusable)
			}
		})
	}
	for name, twin := range map[string]string{
		"malformed, another id": other + "bogus: 1\n",
		"no id at all":          strings.Replace(unitPolicy, "id: SP-001\n", "", 1),
		"not a mapping":         "- id: SP-001\n",
	} {
		t.Run("positive/"+name, func(t *testing.T) {
			if valid, unusable := load(twin); len(valid) != 1 || valid[0].ID != "SP-001" {
				t.Fatalf("a file that asserts no SP-001 disabled it: %v", unusable)
			}
		})
	}
}
