package surface

import (
	"strings"
	"testing"
)

// The enforcing gate (ADR-0066 W-PR2) turns every absent input into a
// problem; report-only mode keeps it a note. Command-level coverage, with the
// workflow's own arguments, is TestGateEnforce_* in cmd/contractcheck.
func TestRequireInputs_MissingInputsAreProblems(t *testing.T) {
	m := fixtureManifest(t)
	inv := fixtureInventory(t, fixtureDir, m, "")
	want := []string{
		"the base revision has no manifest",
		"no frontend extract supplied",
		"no binding table supplied",
		"no OpenAPI spec supplied",
	}
	for _, enforce := range []bool{false, true} {
		r := Evaluate(RunInput{Repo: fixtureDir, Head: m, Today: testToday, RequireInputs: enforce}, inv)
		for _, w := range want {
			inProblems, inNotes := hasProblem(r.Problems, w), hasProblem(r.Notes, w)
			if enforce && !inProblems {
				t.Errorf("enforcing: %q is not a problem: %v", w, r.Problems)
			}
			if !enforce && (inProblems || !inNotes) {
				t.Errorf("report-only: %q is not (only) a note: problems %v, notes %v", w, r.Problems, r.Notes)
			}
		}
	}
}

func TestRequireInputs_EmptyFrontendExtractIsAProblem(t *testing.T) {
	m := fixtureManifest(t)
	inv := fixtureInventory(t, fixtureDir, m, "")
	for _, enforce := range []bool{false, true} {
		r := Evaluate(RunInput{Repo: fixtureDir, Head: m, Today: testToday, RequireInputs: enforce, Frontend: strings.NewReader("")}, inv)
		if got := hasProblem(r.Problems, "frontend extract is empty"); got != enforce {
			t.Errorf("enforce=%v: empty-extract problem reported=%v: %v", enforce, got, r.Problems)
		}
	}
}
