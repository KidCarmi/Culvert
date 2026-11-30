package surface

// Permanent regressions for ASTRA round 7 (the checker's build inputs).
// Findings 1-3 at the command level are TestASTRA7_* in cmd/contractcheck.

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

// goInvocation finds a `go` command in a shell script.
var goInvocation = regexp.MustCompile(`(^|[\s;&|(])go\s`)

// Finding 3, class rule: every Go invocation of the trusted job runs with a
// hardened environment, so nothing in the repository (a go.work, a go env
// file, inherited GOFLAGS) can change what the trusted go command resolves
// or builds, and the toolchain is asserted to be the pinned local one.
func TestASTRA7_TrustedGoInvocationsAreHardened(t *testing.T) {
	steps := trustedGoSteps(t, "../../..")
	if len(steps) < 3 {
		t.Fatalf("found %d go invocations in the trusted workflow, want at least 3 (build, module cache, surface): the self-test would be vacuous", len(steps))
	}
	for _, s := range steps {
		for _, why := range hardeningGaps(s.Env, s.WD, s.Run) {
			t.Errorf("step %q runs go without %s", s.Name, why)
		}
	}
}

type workflowStep struct {
	Name string            `yaml:"name"`
	Run  string            `yaml:"run"`
	Env  map[string]string `yaml:"env"`
	WD   string            `yaml:"working-directory"`
}

// trustedGoSteps returns the steps of the trusted workflow that run go.
func trustedGoSteps(t *testing.T, repo string) []workflowStep {
	t.Helper()
	b, err := os.ReadFile(repo + "/" + DefaultWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Jobs map[string]struct {
			Steps []workflowStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var out []workflowStep
	for _, job := range doc.Jobs {
		for _, s := range job.Steps {
			if goInvocation.MatchString(s.Run) {
				out = append(out, s)
			}
		}
	}
	return out
}

// hardeningGaps lists what a go-invoking step's environment lacks.
func hardeningGaps(env map[string]string, wd, run string) []string {
	var gaps []string
	for k, want := range map[string]string{"GOWORK": "off", "GOENV": "off", "CGO_ENABLED": "0"} {
		if env[k] != want {
			gaps = append(gaps, k+"="+want)
		}
	}
	flags := env["GOFLAGS"]
	// Only the step that loads the pull request's tree as data may let
	// go.mod be rewritten (owner requirement 2); everything else is readonly.
	if !strings.Contains(flags, "-mod=readonly") && (!strings.HasPrefix(wd, "pr") || !strings.Contains(flags, "-mod=mod")) {
		gaps = append(gaps, "GOFLAGS=-mod=readonly")
	}
	if !strings.Contains(run, "env GOTOOLCHAIN") {
		gaps = append(gaps, "an assertion that GOTOOLCHAIN is local")
	}
	return gaps
}
