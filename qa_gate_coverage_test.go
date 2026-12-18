package main

import (
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

// ─────────────────────────────────────────────────────────────────────────────
// QA coverage-provenance wall (CI-REDESIGN stage 2A).
//
// QA used to execute the whole `./...` suite TWICE per main push: once in
// qa-logic under `-race`, and once again in qa-coverage under `-coverprofile`,
// with the same TEST_SEED and the same package scope. The second run existed
// only to instrument what the first had already executed.
//
// Stage 2A adds `-coverprofile` to the race run and turns qa-coverage into a
// VERIFIER: it downloads the profile qa-logic published and enforces the
// existing floors on it. Nothing about the floor table, its arithmetic or its
// blast-radius scope moves — only where the profile comes from.
//
// That makes the coverage verdict depend on an artifact crossing a job
// boundary, which introduces failure modes a single job did not have: a
// producer that goes green without publishing a usable profile, and a transfer
// that arrives empty or truncated. Both must refuse, because a floor enforced
// against nothing is indistinguishable from a floor that passed. This file
// pins the provenance structurally AND drives the real shipped shell for both
// the guards and the floor script.
//
// It deliberately does NOT re-implement coverage-floor.sh's arithmetic: that
// script is shared with the Fast PR Gate and is exercised here as the binary
// CI actually runs.
//
// CI-REDESIGN §23 removed the verifier JOB. The floors now run in the race
// verdict job itself, on the file its own upload step has just published: the
// artifact no longer crosses a job boundary on its way to the floors, so the
// transfer failure modes above are gone, and a breach fails the caller's race
// job (qa-race, test-race) directly. What this file now pins is the ORDER of
// that tail — guard, upload, qualification fault, floors — and it drives the
// shipped tail end to end against real profiles (section 4b).
// ─────────────────────────────────────────────────────────────────────────────

const (
	qaCoverageArtifact = "qa-coverage"
	qaCoverageFile     = "coverage.out"
	coverageFloorSh    = ".github/scripts/coverage-floor.sh"
	// qaRetiredCoverageJobs are the verifier jobs §23 folded into the verdict.
	// Neither may come back as a separate dependency level.
	qaRetiredCoverageJob   = "qa-coverage"
	fastRetiredFloorsJob   = "coverage-floors"
	coverageFloorFailFault = "coverage-floor-fails"
	// qaCoverageProducer is the ONE job that publishes the profile: the
	// sharded race verdict (stage 5B; qa-logic's race run in stage 2A).
	qaCoverageProducer     = "race-verdict"
	qaCoverageProducerPath = ".github/workflows/qa-race-shards.yml"
	// qaReferenceJob runs the unsharded command qa-logic ran until stage 5B.
	qaReferenceJob = "qa-unsharded-audit"
)

// toScalar renders any YAML scalar as text. The shared toStr helper returns ""
// for non-strings, and `retention-days: 30` decodes as an int — comparing it
// through toStr silently compares "" to "30" and passes whatever is there.
func toScalar(v interface{}) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

// qaJobSteps returns a job's steps as generic maps so a step's `with:` block
// can be inspected without adding QA-only fields to the wfStepWith struct the
// release-workflow tests share.
func qaJobSteps(t *testing.T, job string) []map[string]interface{} {
	t.Helper()
	return qaJobStepsIn(t, qaGateWorkflowPath, job)
}

func qaJobStepsIn(t *testing.T, path, job string) []map[string]interface{} {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var generic struct {
		Jobs map[string]struct {
			Steps []map[string]interface{} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	steps := generic.Jobs[job].Steps
	if len(steps) == 0 {
		t.Fatalf("job %q has no steps — the selector is stale", job)
	}
	return steps
}

// shellRunOnly concatenates a job's `run:` bodies with `#` comments stripped, so
// a comment ABOUT a command is never mistaken for the command (the
// shellCodeOnly discipline from release_publication_gating_test.go).
func shellRunOnly(steps []map[string]interface{}) string {
	var b strings.Builder
	for _, st := range steps {
		b.WriteString(shellCodeOnly(toStr(st["run"])))
		b.WriteByte('\n')
	}
	return b.String()
}

// ─── 1. One execution, and the profile comes out of it ───────────────────────

// TestQAGateCoverage_ProfileIsProducedByTheRaceRun pins the whole point of
// stage 2A — the race run also produces the profile — across stage 5B's move:
//
//   - the published profile is the sharded race verdict's merged profile
//     (qa-race-shards.yml race-verdict copies it to coverage.out), and
//   - the unsharded command that DEFINES what the sharded run must match is
//     still the exact pre-5B qa-logic command, now run by the audit job; its
//     flags are pinned here so the reference cannot drift either. The
//     sharded run's own flags are pinned against it by
//     TestQARaceShards_MatchesTheUnshardedCommand and, for the compiled
//     binary and the lane, by cmd/rootshard's TestRunConfig_* tests.
func TestQAGateCoverage_ProfileIsProducedByTheRaceRun(t *testing.T) {
	producer := shellRunOnly(qaJobStepsIn(t, qaCoverageProducerPath, qaCoverageProducer))
	if !strings.Contains(producer, "cp race-verdict/merged.cover.out "+qaCoverageFile) {
		t.Errorf("%s no longer publishes the verdict's merged profile as %s", qaCoverageProducer, qaCoverageFile)
	}
	run := shellRunOnly(qaJobSteps(t, qaReferenceJob))

	var cmd string
	for _, line := range strings.Split(run, "\n") {
		if strings.Contains(line, "go test ") && strings.Contains(line, "-race") {
			cmd = strings.TrimSpace(line)
		}
	}
	if cmd == "" {
		t.Fatal("the audit reference no longer runs a `go test -race` command — the selector is stale and this test proves nothing")
	}

	// Every flag the race run carried before stage 2A must survive: the seed is
	// an env var (checked separately), the rest are on the command line.
	for _, want := range []string{"-race", "-count=1", "-timeout=" + auditReferenceTimeout, "-v", "./...", "-coverprofile=qa-audit-reference/" + qaCoverageFile} {
		if !strings.Contains(cmd, want) {
			t.Errorf("the unsharded reference command lost %q — it must stay the exact pre-5B race run.\ngot: %s", want, cmd)
		}
	}

	// `go test` hands arguments AFTER the package list to the test binary, so a
	// trailing -coverprofile is silently passed to the tests and no profile is
	// written — a green run that publishes nothing.
	if iCov, iPkg := strings.Index(cmd, "-coverprofile="), strings.Index(cmd, "./..."); iCov > iPkg {
		t.Errorf("-coverprofile must precede the package list, or `go test` passes it to the test binary instead of the tool.\ngot: %s", cmd)
	}

	if !strings.Contains(run, "pipefail") {
		t.Error("the audit reference lost `set -o pipefail` — the run is piped into tee, whose exit status is always 0, so failing tests would go green")
	}
	if !strings.Contains(run, "tee ") {
		t.Error("the audit reference no longer tees its output to a log — the comparison parses that log")
	}
}

// TestQAGateCoverage_FloorsRunWhereTheProfileIsMade pins §23's fusion: the
// floors are enforced by the race verdict on the file it has just published,
// and no caller job reads the coverage artifact back to enforce them again.
//
// The second half is what makes the first meaningful. A floor job that
// survived beside the fused step would be a duplicate dependency level — the
// cost §23 removed — and a caller that re-downloaded the profile would
// reintroduce the cross-run read the verifier's download contract guarded.
func TestQAGateCoverage_FloorsRunWhereTheProfileIsMade(t *testing.T) {
	tail := raceVerdictCoverageTail(t)
	if tail.floor < 0 {
		t.Fatalf("%s no longer runs %s — the floors would stop being enforced on any gate", qaCoverageProducer, coverageFloorSh)
	}
	if tail.upload < 0 || tail.guard < 0 || tail.fault < 0 {
		t.Fatalf("%s lost a step of the coverage tail (guard %d, upload %d, fault %d, floor %d)",
			qaCoverageProducer, tail.guard, tail.upload, tail.fault, tail.floor)
	}
	// guard < upload < fault < floor. The upload must precede the fault so a
	// qualification run still publishes the verdict's real profile; the fault
	// must precede the floors or it proves nothing.
	if tail.guard >= tail.upload || tail.upload >= tail.fault || tail.fault >= tail.floor {
		t.Errorf("the coverage tail must run guard → upload → fault → floors (got indices %d, %d, %d, %d)",
			tail.guard, tail.upload, tail.fault, tail.floor)
	}
	floor := tail.steps[tail.floor]
	if got := strings.TrimSpace(shellCodeOnly(toStr(floor["run"]))); got != coverageFloorSh+" "+qaCoverageFile {
		t.Errorf("the floor step must run exactly `%s %s` on the published file (got %q)", coverageFloorSh, qaCoverageFile, got)
	}
	// No `if:` — it runs exactly when every earlier step passed — and nothing
	// that could turn a breach into a green job.
	for _, key := range []string{"if", "continue-on-error"} {
		if v, present := floor[key]; present {
			t.Errorf("the floor step must not set %s (got %v): a breach must fail the verdict job", key, v)
		}
	}
	fault := tail.steps[tail.fault]
	if got := normaliseExpr(toStr(fault["if"])); got != "inputs.fault == '"+coverageFloorFailFault+"'" {
		t.Errorf("the coverage fault must run only when inputs.fault == %q (got if: %q)", coverageFloorFailFault, got)
	}
	if body := shellCodeOnly(toStr(fault["run"])); strings.Contains(body, "merged.cover.out") || !strings.Contains(body, qaCoverageFile) {
		t.Errorf("the coverage fault must mutate %s only — never the verdict's merged profile, which the unsharded audit compares\n%s", qaCoverageFile, body)
	}

	assertNoCallerReadsCoverageBack(t)
}

// assertNoCallerReadsCoverageBack fails when either gate has a retired floor
// job again, or any of its jobs downloads the coverage artifact.
func assertNoCallerReadsCoverageBack(t *testing.T) {
	t.Helper()
	for _, wf := range []string{qaGateWorkflowPath, fastGateWorkflowPath} {
		jobs := asMap(genericWorkflow(t, wf)["jobs"])
		for _, retired := range []string{qaRetiredCoverageJob, fastRetiredFloorsJob} {
			if _, back := jobs[retired]; back {
				t.Errorf("%s has a %q job again — §23 folded it into %s; a second floor job is a second dependency level", wf, retired, qaCoverageProducer)
			}
		}
		for name, j := range jobs {
			for _, st := range jobSteps(asMap(j)) {
				s := asMap(st)
				if !strings.Contains(toStr(s["uses"]), "actions/download-artifact") {
					continue
				}
				if n := toStr(asMap(s["with"])["name"]); n == qaCoverageArtifact || n == fastCoverageArtifact {
					t.Errorf("%s / %s downloads %q — the floors run in the verdict now, and nothing in the gate should read the profile back", wf, name, n)
				}
			}
		}
	}
}

// coverageTail locates the verdict job's coverage tail by step identity.
type coverageTail struct {
	steps                       []map[string]interface{}
	guard, upload, fault, floor int
}

func raceVerdictCoverageTail(t *testing.T) coverageTail {
	t.Helper()
	tail := coverageTail{steps: qaJobStepsIn(t, qaCoverageProducerPath, qaCoverageProducer), guard: -1, upload: -1, fault: -1, floor: -1}
	for i, st := range tail.steps {
		run := shellCodeOnly(toStr(st["run"]))
		switch {
		case strings.Contains(toStr(st["name"]), "coverage profile is usable"):
			tail.guard = i
		case strings.Contains(toStr(st["uses"]), "actions/upload-artifact") &&
			normaliseExpr(toStr(asMap(st["with"])["name"])) == "${{ inputs.coverage-artifact }}":
			tail.upload = i
		case strings.Contains(toStr(st["if"]), coverageFloorFailFault):
			tail.fault = i
		case strings.Contains(run, coverageFloorSh):
			tail.floor = i
		}
	}
	return tail
}

// ─── 2. Artifact provenance: one producer, current run only ──────────────────

// TestQAGateCoverage_ArtifactHasExactlyOneProducer pins the contract the
// stage-2A brief states directly: the immutable artifact name must not be
// uploaded from two jobs, and its name, path and retention must survive the
// move from consumer to producer.
func TestQAGateCoverage_ArtifactHasExactlyOneProducer(t *testing.T) {
	// Every workflow, not only the two QA files: an artifact name is scoped to
	// the RUN, and a reusable workflow's uploads land in its caller's run.
	producers := []string{}
	for _, wf := range workflowFiles(t) {
		raw, err := os.ReadFile(wf)
		if err != nil {
			t.Fatalf("read %s: %v", wf, err)
		}
		var generic struct {
			Jobs map[string]struct {
				Steps []map[string]interface{} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(raw, &generic); err != nil {
			t.Fatalf("parse %s: %v", wf, err)
		}
		producers = append(producers, coverageUploaders(t, wf, generic.Jobs)...)
	}

	if len(producers) != 1 {
		t.Fatalf("the %q artifact must have exactly ONE producer; got %v. Uploading an immutable artifact name from "+
			"two jobs is a race whose winner decides what the floors are enforced against.", qaCoverageArtifact, producers)
	}
	if want := qaCoverageProducerPath + " / " + qaCoverageProducer; producers[0] != want {
		t.Errorf("the %q artifact must be produced by %s (the sharded race verdict); got %q", qaCoverageArtifact, want, producers[0])
	}
}

// coverageUploaders returns "<workflow> / <job>" for every step uploading the
// coverage artifact, checking the upload contract on each.
func coverageUploaders(t *testing.T, wf string, jobs map[string]struct {
	Steps []map[string]interface{} `yaml:"steps"`
}) []string {
	t.Helper()
	var producers []string
	for job := range jobs {
		for _, st := range jobs[job].Steps {
			if !strings.Contains(toStr(st["uses"]), "actions/upload-artifact") {
				continue
			}
			with, _ := st["with"].(map[string]interface{})
			if resolveEngineName(t, wf, toStr(with["name"])) != qaCoverageArtifact {
				continue
			}
			producers = append(producers, wf+" / "+job)

			if got := toScalar(with["path"]); got != qaCoverageFile {
				t.Errorf("the %q artifact must stay at path %q (got %q)", qaCoverageArtifact, qaCoverageFile, got)
			}
			if got := toScalar(with["retention-days"]); got != "30" {
				t.Errorf("the %q artifact must keep 30-day retention (got %q)", qaCoverageArtifact, got)
			}
			// A missing profile must FAIL the producer. The default
			// (`warn`) publishes no artifact and leaves the job green, which
			// then fails downstream as a confusing download error.
			if got := toScalar(with["if-no-files-found"]); got != "error" {
				t.Errorf("the %q upload must set if-no-files-found: error so a vanished profile fails the producer (got %q)",
					qaCoverageArtifact, got)
			}
		}
	}

	return producers
}

// ─── 3. The floor contract itself did not move ───────────────────────────────

// TestQAGateCoverage_FloorTableUnchanged pins that stage 2A did not buy a
// passing instrumented result by lowering a threshold. The brief forbids
// filtering files, reducing thresholds or suppressing failures; this asserts
// the shipped values, so any of those is a named diff.
func TestQAGateCoverage_FloorTableUnchanged(t *testing.T) {
	raw, err := os.ReadFile(coverageFloorSh)
	if err != nil {
		t.Fatalf("read %s: %v", coverageFloorSh, err)
	}
	body := string(raw)

	if !strings.Contains(body, "GLOBAL_FLOOR=55") {
		t.Error("the global coverage floor is no longer 55 — stage 2A must not move a threshold to make an instrumented result pass")
	}
	for file, floor := range map[string]string{
		"totp.go":                         "85",
		"security.go":                     "70",
		"internal/ssrf/ssrf.go":           "85",
		"internal/hostutil/hostutil.go":   "80",
		"internal/admission/engine.go":    "70",
		"internal/admission/freshness.go": "70",
		"session.go":                      "75",
		"lockout.go":                      "80",
		"policy.go":                       "60",
		"autoexclude.go":                  "85",
		"autoexclude_resolve.go":          "80",
		"controlplane_delta.go":           "80",
		"controlplane_client.go":          "55",
	} {
		if !regexpFloorRow(body, file, floor) {
			t.Errorf("per-file floor for %s is no longer %s%% — stage 2A changes where the profile comes from, never what it must clear", file, floor)
		}
	}
}

// regexpFloorRow reports whether the floors table still carries "<file> <floor>"
// on one line, tolerating the column alignment the table uses.
func regexpFloorRow(body, file, floor string) bool {
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == file && f[1] == floor {
			return true
		}
	}
	return false
}

// ─── 4. The REAL guard shell, against real failure shapes ────────────────────

// qaGuardScript extracts the shipped body of a named guard step so the test
// drives what CI runs rather than a copy that could agree with the test and
// disagree with CI.
func qaGuardScript(t *testing.T, path, job, stepNameSubstr string) string {
	t.Helper()
	for _, st := range qaJobStepsIn(t, path, job) {
		if strings.Contains(toStr(st["name"]), stepNameSubstr) {
			if body := toStr(st["run"]); strings.TrimSpace(body) != "" {
				return body
			}
		}
	}
	t.Fatalf("job %q has no step named like %q with a run body — the selector is stale", job, stepNameSubstr)
	return ""
}

func runShell(t *testing.T, script, dir string) (string, bool) {
	t.Helper()
	sh := filepath.Join(t.TempDir(), "guard.sh")
	if err := os.WriteFile(sh, []byte(script), 0o700); err != nil { //nolint:gosec // test harness script in a temp dir
		t.Fatalf("write harness: %v", err)
	}
	// CommandContext, not Command: the harness must die with the test (noctx).
	// #nosec G204 -- program is the literal "bash"; the only variable is a path
	// under this test's own t.TempDir(), supplied by no caller.
	cmd := exec.CommandContext(t.Context(), "bash", sh)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// TestQAGateCoverage_GuardsRefuseUnusableEvidence drives the shipped producer
// guard against the shapes that would otherwise let a floor be "enforced"
// against nothing. (The verifier's download guard went with its job in §23:
// nothing is downloaded between the guard and the floors any more.)
func TestQAGateCoverage_GuardsRefuseUnusableEvidence(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	// The guard reads the profile from the verdict's merged output.
	type guard struct{ script, seed string }
	guards := map[string]guard{
		"producer": {qaGuardScript(t, qaCoverageProducerPath, qaCoverageProducer, "coverage profile is usable"), "race-verdict/merged.cover.out"},
	}

	cases := []struct {
		name    string
		content *string // nil = do not create the file at all
		wantOK  bool
	}{
		{"absent", nil, false},
		{"empty", strptr(""), false},
		{"mode line only", strptr("mode: atomic\n"), false},
		{"not a profile", strptr("PASS\nok  github.com/KidCarmi/Culvert 12.3s\n"), false},
		{"usable", strptr("mode: atomic\ngithub.com/KidCarmi/Culvert/totp.go:1.1,2.2 1 1\n"), true},
	}

	for name, g := range guards {
		for _, tc := range cases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				if tc.content != nil {
					seed := filepath.Join(dir, g.seed)
					if err := os.MkdirAll(filepath.Dir(seed), 0o750); err != nil {
						t.Fatalf("seed dir: %v", err)
					}
					if err := os.WriteFile(seed, []byte(*tc.content), 0o600); err != nil {
						t.Fatalf("seed profile: %v", err)
					}
				}
				out, ok := runShell(t, g.script, dir)
				if ok != tc.wantOK {
					t.Fatalf("%s guard on a %s profile: ok=%v want %v\noutput:\n%s", name, tc.name, ok, tc.wantOK, out)
				}
				if !tc.wantOK && !strings.Contains(out, "::error::") {
					t.Errorf("%s guard refused a %s profile without an ::error:: annotation — the operator cannot see why\noutput:\n%s", name, tc.name, out)
				}
			})
		}
	}
}

func strptr(s string) *string { return &s }

// ─── 4b. The fused tail, end to end (CI-REDESIGN §23) ──────────────────────

// floorTableRows returns the file column of the shipped floor table, parsed
// from coverage-floor.sh so a row added there is covered here without an edit.
func floorTableRows(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(coverageFloorSh)
	if err != nil {
		t.Fatalf("read %s: %v", coverageFloorSh, err)
	}
	_, rest, found := strings.Cut(string(raw), "FLOORS=\"")
	table, _, closed := strings.Cut(rest, "\"")
	if !found || !closed {
		t.Fatalf("%s has no FLOORS=\"...\" table — the parser below is stale", coverageFloorSh)
	}
	var files []string
	for _, line := range strings.Split(table, "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			files = append(files, f[0])
		}
	}
	if len(files) < 10 {
		t.Fatalf("parsed only %d floor rows from %s — the parser is stale", len(files), coverageFloorSh)
	}
	return files
}

// floorTableModule builds a throwaway module holding one fully covered
// function in EVERY file the shipped floor table names, at that file's path,
// and returns its directory and real coverage profile. A profile that clears
// EVERY floor gives the positive control the toy single-file profile cannot:
// the whole script exits 0. Writes go through os.Root, so no row of the table
// can place a file outside the module.
func floorTableModule(t *testing.T) (dir, profile string) {
	t.Helper()
	dir = t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("open module root: %v", err)
	}
	defer root.Close() //nolint:errcheck // read-only use ends here; the dir is t.TempDir()
	pkgName := func(pkgDir string) string {
		if pkgDir == "." {
			return "floortable"
		}
		return path.Base(pkgDir)
	}
	tests := map[string]*strings.Builder{} // package dir → test body
	for n, file := range floorTableRows(t) {
		pkgDir := path.Dir(file)
		if err := root.MkdirAll(pkgDir, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", pkgDir, err)
		}
		src := fmt.Sprintf("package %s\n\nfunc F%d(a int) int {\n\treturn a + 1\n}\n", pkgName(pkgDir), n)
		if err := root.WriteFile(file, []byte(src), 0o600); err != nil {
			t.Fatalf("write %s: %v", file, err)
		}
		if tests[pkgDir] == nil {
			tests[pkgDir] = &strings.Builder{}
		}
		fmt.Fprintf(tests[pkgDir], "\tif F%d(1) != 2 {\n\t\tt.Fatal(\"bad\")\n\t}\n", n)
	}
	for pkgDir, body := range tests {
		src := fmt.Sprintf("package %s\n\nimport \"testing\"\n\nfunc TestAll(t *testing.T) {\n%s}\n", pkgName(pkgDir), body.String())
		if err := root.WriteFile(path.Join(pkgDir, "floortable_test.go"), []byte(src), 0o600); err != nil {
			t.Fatalf("write test: %v", err)
		}
	}
	if err := root.WriteFile("go.mod", []byte("module culvert.test/floortable\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	return dir, generateProfile(t, dir)
}

// generateProfile runs the module's tests with -coverprofile and returns the
// profile, leaving nothing behind in the module directory.
func generateProfile(t *testing.T, dir string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "gen.out")
	// #nosec G204 -- fixed argv; the only variable is a path under t.TempDir().
	cmd := exec.CommandContext(t.Context(), "go", "test", "-covermode=atomic", "-coverprofile="+out, "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("could not build the floor-table module: %v\n%s", err, b)
	}
	p, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read generated profile: %v", err)
	}
	return string(p)
}

// tailStepRuns models a runner's step gating inside the coverage tail: a step
// with no `if:` runs only while the job is green, and the qualification fault
// runs only when requested. Any other condition is a step this harness does
// not understand, so the caller fails rather than guess.
func tailStepRuns(cond string, green, fault bool) (run, known bool) {
	switch cond {
	case "":
		return green, true
	case "inputs.fault == '" + coverageFloorFailFault + "'":
		return green && fault, true
	default:
		return false, false
	}
}

// runCoverageTail executes the verdict job's SHIPPED coverage tail — from the
// guard through the floors, in the job's own step order — the way a runner
// does: each `run:` under `bash -eo pipefail`, gated as tailStepRuns models,
// and the coverage upload simulated as a snapshot of the file it publishes (a
// missing file fails it, as if-no-files-found: error does). Any other step
// inside the tail stops the test, so a new step cannot slip in unexercised.
//
// It returns the combined output, whether the job ended green, and the bytes
// the upload published (nil when it never ran).
func runCoverageTail(t *testing.T, dir string, fault bool) (out string, green bool, uploaded []byte) {
	t.Helper()
	tail := raceVerdictCoverageTail(t)
	var log strings.Builder
	green = true
	for i := tail.guard; i <= tail.floor; i++ {
		st := tail.steps[i]
		run, known := tailStepRuns(normaliseExpr(toStr(st["if"])), green, fault)
		if !known {
			t.Fatalf("step %q in the coverage tail has an if: this harness does not model (%v)", st["name"], st["if"])
		}
		if !run {
			continue
		}
		if i == tail.upload {
			b, err := os.ReadFile(filepath.Join(dir, qaCoverageFile))
			if err != nil {
				fmt.Fprintf(&log, "upload: no files found (%v)\n", err)
				green = false
				continue
			}
			uploaded = b
			continue
		}
		body := toStr(st["run"])
		if strings.TrimSpace(body) == "" {
			t.Fatalf("step %q in the coverage tail is neither the upload nor a run step — model it here", st["name"])
		}
		stepOut, stepOK := runShell(t, "set -eo pipefail\n"+body, dir)
		fmt.Fprintf(&log, "── %s (ok=%v)\n%s", st["name"], stepOK, stepOut)
		green = green && stepOK
	}
	return log.String(), green, uploaded
}

// coverageJobDir lays out a copy of the module the way the verdict job sees
// its workspace: the shipped floor script at its repository path and, unless
// profile is nil, the verdict's merged profile at race-verdict/merged.cover.out.
func coverageJobDir(t *testing.T, modDir string, profile *string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(modDir)); err != nil {
		t.Fatalf("copy module: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".github", "scripts"), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(filepath.Join(pkgSourceDir(), coverageFloorSh), filepath.Join(dir, coverageFloorSh)); err != nil {
		t.Fatalf("link the shipped floor script: %v", err)
	}
	if profile == nil {
		return dir
	}
	if err := os.MkdirAll(filepath.Join(dir, "race-verdict"), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "race-verdict", "merged.cover.out"), []byte(*profile), 0o600); err != nil {
		t.Fatalf("seed profile: %v", err)
	}
	return dir
}

// degradedProfiles derives, from a real complete profile, the same profile
// with every count zeroed and the same profile with totp.go's blocks dropped.
func degradedProfiles(t *testing.T, full string) (zeroed, incomplete string) {
	t.Helper()
	lines := strings.Split(strings.TrimRight(full, "\n"), "\n")
	z, inc := []string{lines[0]}, []string{lines[0]}
	for _, l := range lines[1:] {
		if k := strings.LastIndex(l, " "); k > 0 {
			z = append(z, l[:k]+" 0")
		}
		if !strings.Contains(l, "/totp.go:") {
			inc = append(inc, l)
		}
	}
	if len(inc) == len(lines) {
		t.Fatal("the floor-table module has no totp.go blocks — the incomplete case would prove nothing")
	}
	return strings.Join(z, "\n") + "\n", strings.Join(inc, "\n") + "\n"
}

// TestQAGateCoverage_FusedTailFailsClosed proves, on the shipped steps, the
// failure shapes the fusion must keep refusing: a missing, empty, malformed,
// incomplete or below-threshold profile fails the verdict job (and so the
// caller's race job, which both aggregates require to be exactly success —
// TestQAGateCoverage_VerdictRefusesMissingCoverageEvidence and
// TestFastGateRace_AggregateRefusesAnIncompleteRacePath close that last hop
// on the real needs-verdict action). The coverage-floor-fails qualification
// fault fails it too, while the artifact it publishes is still the verdict's
// real profile. The control proves none of it passes because the tail started
// refusing everything.
//
// "Incomplete" here is the floor-level shape (a gate-critical file's blocks
// absent from the profile). An incomplete SHARD set never reaches this tail:
// cmd/rootshard's verdict refuses it first, which its own tests drive.
func TestQAGateCoverage_FusedTailFailsClosed(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOWORK", "off")
	modDir, full := floorTableModule(t)
	zeroed, incomplete := degradedProfiles(t, full)
	mode := strings.SplitN(full, "\n", 2)[0]

	for _, tc := range []struct {
		name     string
		profile  *string // nil: the verdict published no merged profile
		fault    bool
		wantOK   bool
		wantText string // must appear in the output on a refusal
	}{
		{"missing", nil, false, false, "::error::"},
		{"empty", strptr(""), false, false, "::error::"},
		{"mode line only", strptr("mode: atomic\n"), false, false, "::error::"},
		{"not a profile", strptr("PASS\nok  culvert.test/floortable 0.1s\n"), false, false, "::error::"},
		{"malformed block line", strptr(mode + "\nculvert.test/floortable/totp.go:not-a-range 1 1\n"), false, false, ""},
		{"incomplete: a gate-critical file is absent", &incomplete, false, false, "::error file=totp.go::"},
		{"below every floor", &zeroed, false, false, "below the 55% floor"},
		{"qualification fault on a passing profile", &full, true, false, "below the 55% floor"},
		{"control: a complete covered profile passes", &full, false, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := coverageJobDir(t, modDir, tc.profile)
			out, ok, uploaded := runCoverageTail(t, dir, tc.fault)
			if ok != tc.wantOK {
				t.Fatalf("coverage tail on %s: ok=%v want %v\n%s", tc.name, ok, tc.wantOK, out)
			}
			if tc.wantText != "" && !strings.Contains(out, tc.wantText) {
				t.Errorf("the refusal does not say %q, so an operator cannot see why\n%s", tc.wantText, out)
			}
			assertCanonicalArtifact(t, dir, tc.profile, uploaded)
		})
	}
}

// assertCanonicalArtifact checks the two artifact contracts on one tail run:
// whatever the upload published is the verdict's merged profile byte for byte
// (in particular on a fault run, whose mutation must come after it), an
// unusable profile publishes nothing, and the merged profile the unsharded
// audit compares is never modified.
func assertCanonicalArtifact(t *testing.T, dir string, profile *string, uploaded []byte) {
	t.Helper()
	usable := profile != nil && strings.HasPrefix(*profile, "mode:") && strings.Count(*profile, "\n") > 1
	if (uploaded != nil) != usable {
		t.Fatalf("published artifact: got %v, want %v (a usable profile publishes; an unusable one must not)", uploaded != nil, usable)
	}
	if uploaded != nil && string(uploaded) != *profile {
		t.Error("the published artifact differs from the verdict's merged profile — the fault or another step ran before the upload")
	}
	if profile == nil {
		return
	}
	if merged, err := os.ReadFile(filepath.Join(dir, "race-verdict", "merged.cover.out")); err != nil || string(merged) != *profile {
		t.Errorf("the tail modified race-verdict/merged.cover.out, which the unsharded audit compares (err %v)", err)
	}
}

// ─── 5. The REAL floor script, against real profiles ─────────────────────────

// realCoverageProfile builds a genuinely valid coverage profile by compiling
// and running a throwaway one-file module, rather than hand-writing profile
// lines. `go tool cover -func` OPENS each file a profile names and maps its
// byte ranges onto real statements, so a synthesised line pointing at a path
// that does not exist — or at offsets that do not — fails to parse and the
// script errors for a reason that has nothing to do with the floors. Returning
// the module directory too lets the caller run the script with a cwd where
// those import paths resolve.
//
// covered=false rewrites every block's execution count to 0, which is exactly
// what an uncovered run produces and keeps the profile structurally valid.
func realCoverageProfile(t *testing.T, covered bool) (dir, profile string) {
	t.Helper()
	dir = t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("go.mod", "module culvert.test/covsample\n\ngo 1.21\n")
	write("sample.go", "package covsample\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n")
	write("sample_test.go", "package covsample\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n")

	out := filepath.Join(dir, "gen.out")
	// #nosec G204 -- fixed argv; the only variable is a path under t.TempDir().
	cmd := exec.CommandContext(t.Context(), "go", "test", "-covermode=atomic", "-coverprofile="+out, "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("could not build a sample coverage profile in this environment: %v\n%s", err, b)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read generated profile: %v", err)
	}

	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("generated profile has no statement blocks:\n%s", raw)
	}
	if !covered {
		for i := 1; i < len(lines); i++ {
			if idx := strings.LastIndex(lines[i], " "); idx > 0 {
				lines[i] = lines[i][:idx] + " 0"
			}
		}
	}
	return dir, strings.Join(lines, "\n") + "\n"
}

// TestQAGateCoverage_FloorScriptRefusesUnusableAndBreachedProfiles runs the
// SHIPPED coverage-floor.sh — the same file the Fast PR Gate runs — so a pass
// or a refusal here means what CI would mean by it.
func TestQAGateCoverage_FloorScriptRefusesUnusableAndBreachedProfiles(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	script := filepath.Join(pkgSourceDir(), coverageFloorSh)
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("%s is missing — the coverage contract this test reports is gone", coverageFloorSh)
	}

	runFloor := func(t *testing.T, dir, profile string) (string, bool) {
		t.Helper()
		if dir == "" {
			dir = t.TempDir()
		}
		path := filepath.Join(dir, qaCoverageFile)
		if err := os.WriteFile(path, []byte(profile), 0o600); err != nil {
			t.Fatalf("write profile: %v", err)
		}
		// #nosec G204 -- fixed in-repo script; the only variable is a t.TempDir() path.
		cmd := exec.CommandContext(t.Context(), "bash", script, path)
		cmd.Dir = dir // `go tool cover -func` resolves import paths relative to here
		cmd.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off")
		out, err := cmd.CombinedOutput()
		return string(out), err == nil
	}

	// A structurally valid profile that covers nothing: the global floor is
	// breached and every per-file floor is missing, and the script must say so
	// per file rather than exiting quietly.
	t.Run("zero coverage breaches the floors", func(t *testing.T) {
		dir, profile := realCoverageProfile(t, false)
		out, ok := runFloor(t, dir, profile)
		if ok {
			t.Fatalf("coverage-floor.sh approved a zero-coverage profile\noutput:\n%s", out)
		}
		if !strings.Contains(out, "below the 55% floor") {
			t.Errorf("the global floor breach was not reported\noutput:\n%s", out)
		}
		if !strings.Contains(out, "::error file=") {
			t.Errorf("no per-file floor breach was annotated — the blast-radius table is not being enforced\noutput:\n%s", out)
		}
	})

	// An unusable profile must never be read as "nothing below the floor".
	// This is the failure the stage-2A guards exist for, re-checked at the last
	// layer: even with both guards removed, the script still refuses.
	for _, tc := range []struct{ name, profile string }{
		{"empty", ""},
		{"mode line only", "mode: atomic\n"},
	} {
		t.Run("unusable/"+tc.name, func(t *testing.T) {
			out, ok := runFloor(t, "", tc.profile)
			if ok {
				t.Fatalf("coverage-floor.sh approved a %s profile — a floor enforced against no evidence is not a floor\noutput:\n%s", tc.name, out)
			}
		})
	}

	// CONTROL. The cheapest way to pass every assertion above is a script that
	// always fails. A fully covered profile must CLEAR the global floor,
	// proving that check is live and independent of the per-file table (which
	// still breaches, since none of the nine files appears in this profile).
	t.Run("control: the global check can pass", func(t *testing.T) {
		dir, profile := realCoverageProfile(t, true)
		out, ok := runFloor(t, dir, profile)
		if ok {
			t.Fatal("expected the per-file table to still breach on a profile containing none of the nine files")
		}
		if strings.Contains(out, "below the 55% floor") {
			t.Errorf("a fully covered profile was reported as below the GLOBAL floor — the global check is not computing what it claims\noutput:\n%s", out)
		}
		if !strings.Contains(out, "total ... 100.0%") {
			t.Errorf("expected the global line to report 100.0%%\noutput:\n%s", out)
		}
	})
}

// ─── 6. Effect on the FINAL verdict ──────────────────────────────────────────

// TestQAGateCoverage_VerdictRefusesMissingCoverageEvidence closes the loop the
// brief asks for: a coverage failure, and the skip that a failed producer
// causes, must each end in a refused QA verdict. It drives the REAL
// needs-verdict action, so this is the aggregate CI actually evaluates.
//
// Since §23 a floor breach, an unusable profile and the qualification fault
// all fail qa-race itself (TestQAGateCoverage_FusedTailFailsClosed). There is
// no downstream coverage job left whose `skipped` the action could read as a
// pass, so the cases below are qa-race's own failure shapes — on an ordinary
// main push (no require-success) and on the push arm, which must refuse a
// qa-race that never ran.
func TestQAGateCoverage_VerdictRefusesMissingCoverageEvidence(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq unavailable — the shared action's verdict is jq-based")
	}
	script := needsVerdictScript(t)

	for _, tc := range []struct {
		name    string
		mutate  func(map[string]string)
		wantRef string // a job name the refusal must mention
	}{
		{
			name:    "floor breach or unusable profile failed the verdict job",
			mutate:  func(r map[string]string) { r[qaRaceJob] = "failure" },
			wantRef: qaRaceJob,
		},
		{
			name:    "verdict job cancelled before the floors ran",
			mutate:  func(r map[string]string) { r[qaRaceJob] = "cancelled" },
			wantRef: qaRaceJob,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results := allQAResults("success")
			tc.mutate(results)
			out, ok := runNeedsVerdict(t, script, needsJSON(results))
			if ok {
				t.Fatalf("the QA verdict APPROVED a run with no usable coverage evidence (%s)\noutput:\n%s", tc.name, out)
			}
			if !strings.Contains(out, tc.wantRef) {
				t.Errorf("the refusal does not name %q, so an operator cannot tell what went wrong\noutput:\n%s", tc.wantRef, out)
			}
		})
	}

	// The push arm requires qa-race to be exactly success: a qa-race that was
	// skipped on a main push — so the floors never ran — must not approve.
	t.Run("push arm: skipped qa-race refuses", func(t *testing.T) {
		results := allQAResults("success")
		results[qaRaceJob] = "skipped"
		out, ok := runNeedsVerdictRequiring(t, script, needsJSON(results), strings.Join(qaSubstantiveJobs, ","))
		if ok || !strings.Contains(out, qaRaceJob) {
			t.Fatalf("a main push whose qa-race never ran was approved, or the refusal does not name it\noutput:\n%s", out)
		}
	})

	// CONTROL: the PR shape still passes. Stage 2A must not wedge the required
	// check on pull requests, where every substantive job skips.
	t.Run("control: PR all-skipped still approves", func(t *testing.T) {
		out, ok := runNeedsVerdict(t, script, needsJSON(allQAResults("skipped")))
		if !ok {
			t.Fatalf("the PR shape must still approve or branch protection wedges at \"Expected\"\noutput:\n%s", out)
		}
	})

	// CONTROL: a fully green run still approves, so none of the above passes
	// merely because the verdict started refusing everything.
	t.Run("control: all success approves", func(t *testing.T) {
		out, ok := runNeedsVerdict(t, script, needsJSON(allQAResults("success")))
		if !ok {
			t.Fatalf("an all-success run must approve\noutput:\n%s", out)
		}
	})
}
