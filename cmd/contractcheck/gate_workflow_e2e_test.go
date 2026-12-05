package main

import (
	"context"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/KidCarmi/Culvert/internal/contracts/surface"
)

// The trusted workflow's own commands, reproduced locally (ADR-0066 W-PR2):
// the real .github/workflows/product-contracts.yml is parsed and every `run:`
// step executes verbatim under bash -eo pipefail, as on a hosted runner, in a
// workspace holding the base checker and a synthetic pull-request merge tree
// under ./pr (a real 3-parent-line merge commit). Expressions are evaluated
// only when this harness knows them; an unknown one fails the test, so a
// workflow change cannot silently escape the reproduction.
//
// Opt-in (it installs the base-pinned TypeScript with npm ci, so it needs the
// npm registry): CULVERT_MSC_WORKFLOW_E2E=1 go test -run TestGateWorkflowE2E ./cmd/contractcheck

type wfStep struct {
	Name            string            `yaml:"name"`
	ID              string            `yaml:"id"`
	If              string            `yaml:"if"`
	Uses            string            `yaml:"uses"`
	Run             string            `yaml:"run"`
	WorkingDir      string            `yaml:"working-directory"`
	ContinueOnError any               `yaml:"continue-on-error"`
	Env             map[string]string `yaml:"env"`
}

type wfFile struct {
	Jobs map[string]struct {
		Env   map[string]string `yaml:"env"`
		Steps []wfStep          `yaml:"steps"`
	} `yaml:"jobs"`
}

// wfRun is one simulated job run.
type wfRun struct {
	t         *testing.T
	workspace string
	temp      string
	summary   string
	jobEnv    map[string]string
	outcomes  map[string]string // step id -> success|failure|skipped
	outputs   map[string]map[string]string
	failed    bool // the job's status
}

var exprRe = regexp.MustCompile(`\$\{\{\s*(.*?)\s*\}\}`)

// value resolves one context reference the workflow uses.
func (r *wfRun) value(ref string) string {
	r.t.Helper()
	switch {
	case ref == "runner.temp":
		return r.temp
	case strings.HasPrefix(ref, "env."):
		return r.jobEnv[strings.TrimPrefix(ref, "env.")]
	case strings.HasPrefix(ref, "steps.") && strings.HasSuffix(ref, ".outcome"):
		return r.outcomes[strings.TrimSuffix(strings.TrimPrefix(ref, "steps."), ".outcome")]
	case strings.HasPrefix(ref, "steps.") && strings.Contains(ref, ".outputs."):
		id, key, _ := strings.Cut(strings.TrimPrefix(ref, "steps."), ".outputs.")
		return r.outputs[id][key]
	}
	r.t.Fatalf("the reproduction does not know the expression context %q: extend it before changing the workflow", ref)
	return ""
}

var cmpRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*(==|!=)\s*'([^']*)'$`)

// eval evaluates an expression body: a reference, or a reference compared
// with a string literal.
func (r *wfRun) eval(e string) string {
	r.t.Helper()
	e = strings.TrimSpace(e)
	if m := cmpRe.FindStringSubmatch(e); m != nil {
		eq := r.value(m[1]) == m[3]
		return map[bool]string{true: "true", false: "false"}[eq == (m[2] == "==")]
	}
	if regexp.MustCompile(`^[A-Za-z0-9_.-]+$`).MatchString(e) {
		return r.value(e)
	}
	r.t.Fatalf("the reproduction cannot evaluate %q", e)
	return ""
}

func (r *wfRun) interpolate(s string) string {
	return exprRe.ReplaceAllStringFunc(s, func(m string) string { return r.eval(exprRe.FindStringSubmatch(m)[1]) })
}

func (r *wfRun) continueOnError(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return r.interpolate(x) == "true"
	}
	r.t.Fatalf("continue-on-error %v", v)
	return false
}

// step runs one workflow step and updates the job status like a runner.
func (r *wfRun) step(s *wfStep, env []string) {
	r.t.Helper()
	cond := strings.TrimSpace(s.If)
	run := !r.failed
	if cond != "" {
		run = run && r.eval(strings.TrimSuffix(strings.TrimPrefix(cond, "${{"), "}}")) == "true"
	}
	if !run {
		r.outcomes[s.ID] = "skipped"
		return
	}
	switch {
	case strings.HasPrefix(s.Uses, "actions/checkout@"): // prepared by the harness
		r.outcomes[s.ID] = "success"
		return
	case s.Uses == "./.github/actions/setup-go-cache": // its contract: GOTOOLCHAIN=local
		r.outcomes[s.ID] = "success"
		return
	case s.Uses != "":
		r.t.Fatalf("the reproduction does not know the action %q", s.Uses)
	}
	script := filepath.Join(r.t.TempDir(), "step.sh")
	write(r.t, script, s.Run)
	out := filepath.Join(r.t.TempDir(), "output")
	write(r.t, out, "")
	stepEnv := slices.Clone(env)
	for _, k := range slices.Sorted(maps.Keys(s.Env)) {
		stepEnv = append(stepEnv, k+"="+r.interpolate(s.Env[k]))
	}
	stepEnv = append(stepEnv, "GITHUB_OUTPUT="+out)
	cmd := exec.CommandContext(context.Background(), "bash", "--noprofile", "--norc", "-eo", "pipefail", script) // #nosec G204 -- the repository's own workflow step
	cmd.Dir = r.workspace
	if s.WorkingDir != "" {
		wd := r.interpolate(s.WorkingDir)
		if !filepath.IsAbs(wd) {
			wd = filepath.Join(r.workspace, wd)
		}
		cmd.Dir = wd
	}
	cmd.Env = stepEnv
	log, err := cmd.CombinedOutput()
	r.t.Logf("step %q: err=%v\n%s", s.Name, err, log)
	r.outputs[s.ID] = map[string]string{}
	if b, rerr := os.ReadFile(out); rerr == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				r.outputs[s.ID][k] = v
			}
		}
	}
	if err == nil {
		r.outcomes[s.ID] = "success"
		return
	}
	r.outcomes[s.ID] = "failure"
	if !r.continueOnError(s.ContinueOnError) {
		r.failed = true
	}
}

// copyInto copies the base checkout's files the job uses (the checker's
// module, the extractor, the signature script, the pinned lockfile, the
// signer list and the workflow itself) from the repository working tree.
func copyInto(t *testing.T, repo, dst string, roots ...string) {
	t.Helper()
	for _, root := range roots {
		err := filepath.WalkDir(filepath.Join(repo, root), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			if d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(repo, p)
			if err != nil {
				return err
			}
			b, err := os.ReadFile(p) // #nosec G304 G122 -- repository files
			if err != nil {
				return err
			}
			write(t, filepath.Join(dst, rel), string(b))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// e2eFrontend is a real frontend tree whose extraction is gateFrontend.
var e2eFrontend = map[string]string{
	"frontend/src/api/client.ts": "export async function apiRequest<T>(path: string, decoder: (v: unknown) => T, opts: { method?: string } = {}): Promise<T> {\n" +
		"  void path;\n  void opts;\n  return decoder(null);\n}\n",
	"frontend/src/api/widget.ts": "import { apiRequest } from \"./client\";\n\n" +
		"export function saveWidget(): Promise<unknown> {\n  return apiRequest(\"/api/widget\", (v: unknown) => v, { method: \"POST\" });\n}\n",
	"frontend/src/Widget.tsx":      "export function Widget() {\n  return <input data-capability=\"proxy.widget.size\" />;\n}\n",
	"frontend/src/widget.test.tsx": "declare function test(title: string, fn: () => void): void;\n\ntest(\"widget control posts\", () => {});\n",
}

func e2eTree(g gateTree) gateTree {
	g = g.clone()
	delete(g, gateFrontendKey)
	maps.Copy(g, e2eFrontend)
	// The job's first contract step (impact) needs a product-contract
	// registry; an empty one has nothing to weaken.
	g["contracts/registry.yaml"] = "version: 1\nprotected: []\ncontracts: []\namended: []\nretired: []\n"
	return g
}

// runWorkflow runs the job for head merged into base with the guard set.
func runWorkflow(t *testing.T, base, head gateTree, enforce bool) *wfRun {
	t.Helper()
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	r := &wfRun{t: t, workspace: t.TempDir(), temp: t.TempDir(), outcomes: map[string]string{}, outputs: map[string]map[string]string{}}
	copyInto(t, repo, r.workspace, "go.mod", "go.sum", "cmd/contractcheck", "internal/contracts", "frontend/package-lock.json",
		surface.SignersPath, surface.DefaultWorkflow)
	// The workspace root IS the base checkout: the files the workflow's
	// signature steps read from it (the signer list and the standing-policy
	// signatures) are the base tree's.
	for p, body := range base {
		if p == surface.SignersPath || strings.HasPrefix(p, surface.StandingPoliciesDir+"/") {
			write(t, filepath.Join(r.workspace, filepath.FromSlash(p)), body)
		}
	}
	wfText, err := os.ReadFile(filepath.Join(r.workspace, surface.DefaultWorkflow))
	if err != nil {
		t.Fatal(err)
	}
	if enforce { // the owner's activation change, made in the base
		wfText = []byte(strings.Replace(string(wfText), `MSC_ENFORCE: "false"`, `MSC_ENFORCE: "true"`, 1))
	}
	var wf wfFile
	if err := yaml.Unmarshal(wfText, &wf); err != nil {
		t.Fatal(err)
	}
	job, ok := wf.Jobs["contracts"]
	if !ok {
		t.Fatal("the workflow has no contracts job")
	}
	r.jobEnv = job.Env

	// The merge ref: base, the pull request on top of it, and the merge.
	pr := filepath.Join(r.workspace, "pr")
	t.Chdir(t.TempDir())
	git(t, "init", "-q", "-b", "main", pr)
	t.Chdir(pr)
	writeTree(t, base, nil)
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "base")
	git(t, "checkout", "-q", "-b", "pull")
	writeTree(t, head, base)
	git(t, "add", "-A")
	git(t, "commit", "-q", "--allow-empty", "-m", "pull request")
	git(t, "checkout", "-q", "main")
	git(t, "merge", "-q", "--no-ff", "-m", "merge", "pull")

	r.summary = filepath.Join(r.temp, "summary.md")
	write(t, r.summary, "")
	env := []string{}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(k, "GITHUB_") && !strings.HasPrefix(k, "RUNNER_") && !strings.HasPrefix(k, "GO") && k != "CGO_ENABLED" && k != "NODE_PATH" {
			env = append(env, kv)
		}
	}
	gopath, err := exec.CommandContext(context.Background(), "go", "env", "GOMODCACHE", "GOCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	caches := strings.Fields(string(gopath))
	env = append(env, "GOMODCACHE="+caches[0], "GOCACHE="+caches[1], "GOTOOLCHAIN=local",
		"RUNNER_TEMP="+r.temp, "GITHUB_WORKSPACE="+r.workspace, "GITHUB_STEP_SUMMARY="+r.summary)
	for _, k := range slices.Sorted(maps.Keys(r.jobEnv)) {
		env = append(env, k+"="+r.jobEnv[k])
	}
	for i := range job.Steps {
		r.step(&job.Steps[i], env)
	}
	return r
}

func (r *wfRun) summaryText() string {
	b, err := os.ReadFile(r.summary)
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

func TestGateWorkflowE2E(t *testing.T) {
	if os.Getenv("CULVERT_MSC_WORKFLOW_E2E") != "1" {
		t.Skip("set CULVERT_MSC_WORKFLOW_E2E=1 to run the workflow's commands locally (needs the npm registry)")
	}
	base := e2eTree(gateBase())
	positive := base.clone().edit(t, gateBindings, `Invalid: []string{"-1"}`, `Invalid: []string{"-1", "0"}`)
	rowDeleted := base.clone().edit(t, gateBindings, gateBindingRowWidget, "")
	noFrontend := base.clone()
	for p := range e2eFrontend {
		delete(noFrontend, p)
	}
	cases := []struct {
		name      string
		head      gateTree
		enforce   bool
		jobFails  bool
		inSummary []string
	}{
		{"guard off/positive", positive, false, false, []string{"result: sound", "MSC_ENFORCE=false"}},
		{"guard off/binding row deleted", rowDeleted, false, false, []string{"PROBLEM proxy.widget.size: no behavioural binding row", "MSC_ENFORCE=false", "did not pass"}},
		{"guard on/positive", positive, true, false, []string{"result: sound", "MSC_ENFORCE=true"}},
		{"guard on/binding row deleted", rowDeleted, true, true, []string{"PROBLEM proxy.widget.size: no behavioural binding row", "MSC_ENFORCE=true"}},
		{"guard on/frontend deleted", noFrontend, true, true, []string{"PROBLEM frontend extract is empty"}},
	}
	// Standing policies (W-PR2b): a BASE policy whose owner signature over
	// its digest verifies in the workflow's own signature step (a real,
	// throwaway key in the base signer list) authorizes a new secret env var
	// with the guard on; the same policy added by the pull request itself
	// authorizes nothing, and so does the policy merged while the guard was
	// off without that signature (report-only laundering).
	ownerKey, ownerLine := newPolicySigner(t, t.TempDir(), "owner")
	signedBase := func(g gateTree) gateTree { return realSigned(t, g, ownerKey, ownerLine) }
	withSigners := signedBase(base)
	withPolicy := withSigners.clone()
	// The workflow never passes -today, so the policy's live clock is this
	// machine's wall clock: date the base commit and the policies relative to
	// it, so the reproduction does not expire with the fixture's fixed dates.
	now := time.Now().UTC()
	day := func(d int) string { return now.AddDate(0, 0, d).Format("2006-01-02") }
	livePolicy := strings.Replace(strings.Replace(gatePolicySP1, "issued: 2026-11-01", "issued: "+day(-30), 1),
		"expires: 2027-10-31", "expires: "+day(300), 1)
	withPolicy[gatePolicyPath] = livePolicy
	unsignedPolicy := withPolicy.clone()
	withPolicy = signedBase(withPolicy)
	secretHead := withSecret(t, withPolicy, "GATE_DB_TOKEN")
	// An expired base policy must not block an unrelated change.
	expiredBase := withSigners.clone()
	expiredBase[gatePolicyPath] = strings.Replace(livePolicy, "expires: "+day(300), "expires: "+day(-1), 1)
	expiredBase = signedBase(expiredBase)
	unrelated := expiredBase.clone().edit(t, "main.go", "// Command gate is", "// Command gate (edited) is")
	for _, c := range []struct {
		name      string
		base      gateTree
		enforce   bool
		jobFails  bool
		inSummary string
		head      gateTree
	}{
		{"guard on/base policy authorizes a new secret", withPolicy, true, false, "POLICY SP-001 authorizes proxy.db.token (secret)", nil},
		{"guard on/policy added by the pull request", withSigners, true, true, "proxy.db.token: entering low-requirement class secret needs an owner approval", nil},
		{"guard on/expired base policy, unrelated change", expiredBase, true, false, "NOTE standing policy " + gatePolicyPath + " (SP-001) authorizes nothing: expired", unrelated},
		{"guard off/unsigned policy merges (report only)", withSigners, false, false, "governance change to " + gatePolicyPath, unsignedPolicy},
		{"guard on/policy merged unsigned has no authority", unsignedPolicy, true, true, "NOTE standing policy " + gatePolicyPath + " (SP-001) authorizes nothing: no owner signature over its digest", withSecret(t, unsignedPolicy, "GATE_DB_TOKEN")},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("GIT_COMMITTER_DATE", now.Format(time.RFC3339))
			head := secretHead
			if c.head != nil {
				head = c.head
			}
			r := runWorkflow(t, c.base, head, c.enforce)
			sum := r.summaryText()
			if r.failed != c.jobFails {
				t.Errorf("job failed = %v, want %v (outcomes %v)\n%s", r.failed, c.jobFails, r.outcomes, sum)
			}
			if !strings.Contains(sum, c.inSummary) {
				t.Errorf("the job summary does not say %q:\n%s", c.inSummary, sum)
			}
		})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runWorkflow(t, base, c.head, c.enforce)
			sum := r.summaryText()
			if r.failed != c.jobFails {
				t.Errorf("job failed = %v, want %v (outcomes %v)\n%s", r.failed, c.jobFails, r.outcomes, sum)
			}
			if r.outcomes["surface"] == "skipped" {
				t.Errorf("the surface step did not run (outcomes %v)", r.outcomes)
			}
			for _, w := range c.inSummary {
				if !strings.Contains(sum, w) {
					t.Errorf("the job summary does not say %q:\n%s", w, sum)
				}
			}
		})
	}
}

// realSigned returns g with ownerLine as its signer list and a real owner
// signature (ownerKey, standing-policy namespace) over every policy in it.
func realSigned(t *testing.T, g gateTree, ownerKey, ownerLine string) gateTree {
	t.Helper()
	g = g.clone()
	g[surface.SignersPath] = "# signers\n" + ownerLine
	for p, body := range g {
		if strings.HasPrefix(p, surface.StandingPoliciesDir+"/") && strings.HasSuffix(p, ".yaml") {
			d := surface.StandingPolicyDigest([]byte(body))
			g[surface.StandingPoliciesDir+"/"+d+".sig"] = signIn(t, ownerKey, surface.StandingPolicyNamespace, d)
		}
	}
	return g
}
