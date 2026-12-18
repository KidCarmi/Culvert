package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// The unsharded audit reference's budget (roadmap/CI-REDESIGN.md §25).
//
// The reference is an EVIDENCE run: the single-process race run the sharded
// gate is compared against. Its root package used ~80–87 % of the old 40m
// per-binary budget on normal runners and exceeded it on slower ones, so the
// audit failed for want of a baseline rather than for a difference. The
// budget became:
//
//   - a 60m HARD per-binary -timeout, so a correct run can finish;
//   - a 75m job timeout, so compile, the budget report and the upload still
//     fit after a 60m test binary;
//   - the old 40m kept as an ADVISORY performance threshold, reported by
//     .github/scripts/audit-reference-budget.sh, which always exits 0.
//
// What must NOT change is pinned here and in the existing audit tests: the
// sharded per-binary -timeout stays 40m (qa_race_shards_test.go), the
// reference command keeps every other flag (qa_gate_coverage_test.go), the
// Fast and QA audits stay identical (fast_gate_race_shards_test.go), and
// nothing in the reference job may soften a failure.
// ─────────────────────────────────────────────────────────────────────────────

const (
	auditReferenceTimeout    = "60m"
	auditReferenceJobMinutes = 75
	auditWarnSeconds         = 2400
	auditBudgetScript        = ".github/scripts/audit-reference-budget.sh"
)

type auditReferenceJob struct {
	workflow, job, prefix string
	steps                 map[string]interface{}
}

func auditReferenceJobs(t *testing.T) []auditReferenceJob {
	t.Helper()
	return []auditReferenceJob{
		{qaGateWorkflowPath, qaAuditJob, "qa-audit-reference", asMap(asMap(genericWorkflow(t, qaGateWorkflowPath)["jobs"])[qaAuditJob])},
		{fastGateWorkflowPath, fastAuditJob, "fast-audit-reference", asMap(fastJobs(t)[fastAuditJob])},
	}
}

// auditWarnDuration reads the performance threshold from the reference job's
// budget step, so every pin derives from the workflow, not from a constant.
func auditWarnDuration(t *testing.T, job map[string]interface{}) time.Duration {
	t.Helper()
	for _, st := range jobSteps(job) {
		run := strings.TrimSpace(toStr(asMap(st)["run"]))
		if !strings.HasPrefix(run, auditBudgetScript+" ") {
			continue
		}
		f := strings.Fields(run)
		if len(f) != 3 {
			t.Fatalf("the budget step must be `%s <log> <seconds>`, got %q", auditBudgetScript, run)
		}
		secs, err := strconv.Atoi(f[2])
		if err != nil || secs <= 0 {
			t.Fatalf("the budget step's threshold %q is not a positive number of seconds", f[2])
		}
		return time.Duration(secs) * time.Second
	}
	t.Fatalf("the audit reference job has no %s step", auditBudgetScript)
	return 0
}

// auditStepIndexes returns the positions of the reference's `go test` step and
// its budget step.
func auditStepIndexes(steps []interface{}) (testStep, budgetStep int) {
	testStep, budgetStep = -1, -1
	for i, st := range steps {
		run := toStr(asMap(st)["run"])
		switch {
		case strings.Contains(run, "go test -race"):
			testStep = i
		case strings.Contains(run, auditBudgetScript):
			budgetStep = i
		}
	}
	return testStep, budgetStep
}

func TestAuditReference_BudgetIsHeadroomNotLeniency(t *testing.T) {
	for _, a := range auditReferenceJobs(t) {
		t.Run(a.job+"@"+a.workflow, func(t *testing.T) {
			if a.steps == nil {
				t.Fatalf("%s has no %s job", a.workflow, a.job)
			}
			assertAuditJobBudget(t, a.steps)
			steps := jobSteps(a.steps)
			ti, bi := auditStepIndexes(steps)
			if ti < 0 || bi < 0 {
				t.Fatalf("reference test step at %d, budget step at %d: both must exist", ti, bi)
			}
			if bi < ti {
				t.Error("the budget step must follow the test step it reports on")
			}
			assertAuditTestStep(t, toStr(asMap(steps[ti])["run"]), a.prefix)
			assertAuditBudgetStep(t, asMap(steps[bi]), a.prefix)
			if warn, hard := auditWarnDuration(t, a.steps), mustDuration(t, auditReferenceTimeout); warn >= hard {
				t.Errorf("the performance threshold %s must sit below the hard -timeout %s", warn, hard)
			}
		})
	}
}

func mustDuration(t *testing.T, s string) time.Duration {
	t.Helper()
	d, err := time.ParseDuration(s)
	if err != nil {
		t.Fatalf("bad duration %q: %v", s, err)
	}
	return d
}

// assertAuditJobBudget: the 75m job budget, with at least 10m of headroom over
// the hard test binary, and nothing anywhere in the job that softens a failure.
func assertAuditJobBudget(t *testing.T, job map[string]interface{}) {
	t.Helper()
	if got := fmt.Sprint(job["timeout-minutes"]); got != strconv.Itoa(auditReferenceJobMinutes) {
		t.Errorf("job timeout-minutes = %s, want %d (60m test binary + compile, report, upload)", got, auditReferenceJobMinutes)
	}
	if time.Duration(auditReferenceJobMinutes)*time.Minute-mustDuration(t, auditReferenceTimeout) < 10*time.Minute {
		t.Errorf("job timeout %dm leaves under 10m of headroom over the %s test binary", auditReferenceJobMinutes, auditReferenceTimeout)
	}
	if _, ok := job["continue-on-error"]; ok {
		t.Error("the reference job must not set continue-on-error: a failed reference has to fail the audit")
	}
	for i, st := range jobSteps(job) {
		if _, ok := asMap(st)["continue-on-error"]; ok {
			t.Errorf("step %d sets continue-on-error: nothing in the reference job may soften a failure", i)
		}
	}
}

func assertAuditTestStep(t *testing.T, run, prefix string) {
	t.Helper()
	if !strings.Contains(run, "-timeout="+auditReferenceTimeout+" ") {
		t.Errorf("the reference must run with the %s hard -timeout:\n%s", auditReferenceTimeout, run)
	}
	if !strings.Contains(run, "tee "+prefix+"/logic.log") {
		t.Errorf("the test step must tee to %s/logic.log, which the budget step reads", prefix)
	}
}

func assertAuditBudgetStep(t *testing.T, step map[string]interface{}, prefix string) {
	t.Helper()
	if got := normaliseExpr(toStr(step["if"])); got != "always()" {
		t.Errorf("the budget step must run when the test step fails too (if: always()), got %q", got)
	}
	want := fmt.Sprintf("%s %s/logic.log %d", auditBudgetScript, prefix, auditWarnSeconds)
	if got := strings.TrimSpace(toStr(step["run"])); got != want {
		t.Errorf("budget step must read the log the test step tees:\n got: %q\nwant: %q", got, want)
	}
}

// TestAuditReference_BudgetScriptIsAdvisory runs the real script on log
// fixtures shaped like `go test -v` output. Every case must exit 0 and none may
// emit ::error: the script reports, the test step decides.
func TestAuditReference_BudgetScriptIsAdvisory(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })

	cases := []struct {
		name, log string
		args      []string
		warnings  int
	}{
		{"under threshold", "ok  \tgithub.com/KidCarmi/Culvert\t2039.791s\tcoverage: 87.0% of statements\nok  \tgithub.com/KidCarmi/Culvert/internal/ca\t13.1s\n", nil, 0},
		{"passing package over threshold", "ok  \tgithub.com/KidCarmi/Culvert\t2501.2s\tcoverage: 87.0% of statements\n", nil, 1},
		{"hard timeout", "panic: test timed out after 60m0s\n\trunning tests:\nFAIL\tgithub.com/KidCarmi/Culvert\t3602.5s\nFAIL\n", nil, 2},
		{"failing package under threshold", "--- FAIL: TestX (0.01s)\nFAIL\tgithub.com/KidCarmi/Culvert/internal/ca\t3.2s\n", nil, 0},
		{"missing log", "", []string{"absent.log", "2400"}, 1},
		{"bad threshold", "ok  \tx\t1s\n", []string{"case.log", "forty"}, 1},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			name := fmt.Sprintf("case-%d.log", i)
			logPath, threshold := root.Name()+"/"+name, strconv.Itoa(auditWarnSeconds)
			if c.args != nil {
				logPath, threshold = root.Name()+"/"+c.args[0], c.args[1]
			}
			if c.log != "" {
				if err := root.WriteFile(name, []byte(c.log), 0o600); err != nil {
					t.Fatal(err)
				}
				if c.args != nil {
					if err := root.WriteFile(c.args[0], []byte(c.log), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			// #nosec G204 -- the script is a checked-in constant; logPath is under this
			// test's own t.TempDir() and threshold comes from the fixed case table above.
			cmd := exec.CommandContext(t.Context(), "bash", auditBudgetScript, logPath, threshold)
			cmd.Env = append(os.Environ(), "GITHUB_STEP_SUMMARY=")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("the budget script must always exit 0, got %v:\n%s", err, out)
			}
			if strings.Contains(string(out), "::error") {
				t.Errorf("the budget script must never emit ::error:\n%s", out)
			}
			if got := strings.Count(string(out), "::warning"); got != c.warnings {
				t.Errorf("warnings = %d, want %d:\n%s", got, c.warnings, out)
			}
		})
	}
}
