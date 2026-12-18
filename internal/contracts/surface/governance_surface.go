package surface

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/goccy/go-yaml"
)

// The governance surface is the trusted job's executable closure, derived
// mechanically rather than listed (ASTRA round 6: a local composite action the
// job executes was not governed):
//
//   - the trusted workflow file;
//   - every local action it uses (`uses: ./...`), recursively, as a whole
//     directory;
//   - every repository file or directory a step names by path: in `run:`
//     scripts executed from the workspace root (or prefixed with
//     $GITHUB_WORKSPACE), in `with:` and `env:` values, and in local actions'
//     input defaults (the verify-approvals script, the TypeScript extractor,
//     the signer list, ...);
//   - the checker's EFFECTIVE build, not its textual inputs (ASTRA round 7):
//     the import closure of ./cmd/contractcheck loaded with go/packages from
//     the base and the head trees under the hardened environment (GOWORK=off,
//     GOENV=off, GOFLAGS=-mod=readonly, CGO_ENABLED=0, GOTOOLCHAIN=local).
//     Every in-repository package of it is governed as a directory (all
//     non-test files directly inside, so a new file is covered), and every
//     module of it is bound in the effective-build projection: path, version,
//     replacement (module path and version, or for a directory replacement its
//     path and the mode and SHA-256 of every file the build reads there) and
//     its go.sum lines, plus go.mod's go, toolchain and godebug lines. A
//     go.mod or go.sum change that leaves the projection unchanged (a bump of
//     a module the checker does not import) needs no signature;
//   - every other module-resolution input in full: go.work, go.work.sum and
//     vendor/;
//   - the files the checker itself reads from the base: the signer list,
//     contracts/standing-policies/ and the inventory-expansion file
//     (ExpansionsPath, expansions.go);
//   - and frontend/package-lock.json by projection: the typescript entry the
//     job installs.
//
// Every governed path, full or projected, must be a regular file with no
// symlink in its ancestry before it is read.
//
// The workflow and its actions are read from BOTH the base and the head, so a
// change cannot drop a reference it relies on; so is the checker's closure.

const (
	// DefaultWorkflow is the trusted gate workflow.
	DefaultWorkflow = ".github/workflows/product-contracts.yml"
	// DefaultCheckerPackage is the checker the workflow builds.
	DefaultCheckerPackage = "./cmd/contractcheck"
)

var (
	governedDirs = []string{"contracts/standing-policies", "vendor"}
	// moduleResolutionFiles are governed in full: the trusted build ignores
	// them (GOWORK=off, -mod=readonly), so any change is unexplained.
	moduleResolutionFiles = []string{"go.work", "go.work.sum", "vendor/modules.txt"}
	// projectedByBuild are the module-resolution inputs bound through the
	// effective-build projection instead of their bytes.
	projectedByBuild = map[string]bool{"go.mod": true, "go.sum": true}
)

// projection is the governed part of a partially governed file.
type projection struct {
	name    string
	project func([]byte) []byte
}

type govSurface struct {
	// buildBefore and buildAfter are the checker's effective-build
	// projections at the base and the head.
	buildBefore, buildAfter []byte
	files                   map[string]bool
	dirs                    map[string]bool // whole directory trees
	pkgDirs                 map[string]bool // non-test files directly inside
	selectors               map[string]projection
}

func (gs *govSurface) covers(p string) bool {
	if gs.files[p] || gs.pkgDirs[p] {
		return true
	}
	for d := range gs.dirs {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return gs.pkgDirs[path.Dir(p)] && !strings.HasSuffix(p, "_test.go")
}

func (gs *govSurface) selector(p string) (projection, bool) {
	s, ok := gs.selectors[p]
	return s, ok
}

// treeView is one revision of the repository: the head working tree or the
// base revision.
type treeView interface {
	ReadFile(p string) ([]byte, error)
	IsDir(p string) bool
	Exists(p string) bool
}

type headView struct{ repo string }

func (h headView) abs(p string) string { return filepath.Join(h.repo, filepath.FromSlash(p)) }

// ReadFile reads a working-tree file.
func (h headView) ReadFile(p string) ([]byte, error) { return os.ReadFile(h.abs(p)) } // #nosec G304 -- repository-relative path

// IsDir reports a working-tree directory (never through a symlink).
func (h headView) IsDir(p string) bool {
	fi, err := os.Lstat(h.abs(p))
	return err == nil && fi.IsDir()
}

// Exists reports any working-tree entry, symlinks included.
func (h headView) Exists(p string) bool {
	_, err := os.Lstat(h.abs(p))
	return err == nil
}

type baseTree struct{ BaseView }

// Exists reports a base file or directory.
func (b baseTree) Exists(p string) bool {
	_, ok := b.Entry(p)
	return ok || b.IsDir(p)
}

// deriveSurface computes the governance surface for this change.
func deriveSurface(repo string, g *GovernanceInput) (gs *govSurface, problems []string) {
	gs = &govSurface{files: map[string]bool{SignersPath: true, ExpansionsPath: true}, dirs: map[string]bool{}, pkgDirs: map[string]bool{}}
	for _, d := range governedDirs {
		gs.dirs[d] = true
	}
	wf, checker := g.Workflow, g.Checker
	if wf == "" {
		wf = DefaultWorkflow
	}
	if checker == "" {
		checker = DefaultCheckerPackage
	}
	gs.files[wf] = true
	for _, v := range []treeView{baseTree{g.Base}, headView{repo}} {
		w := &workflowWalk{v: v, gs: gs, visited: map[string]bool{}}
		if err := w.file(wf); err != nil {
			problems = append(problems, "governance: cannot read the trusted workflow: "+err.Error())
		}
	}
	for _, f := range moduleResolutionFiles {
		gs.files[f] = true
	}
	gs.selectors = map[string]projection{"frontend/package-lock.json": {name: "typescript", project: typescriptProjection}}
	problems = append(problems, gs.addEffectiveBuilds(repo, g, checker)...)
	return gs, problems
}

// addEffectiveBuilds loads the checker's effective build at the head and the
// base, governs the in-repository packages of both and records the two
// projections.
func (gs *govSurface) addEffectiveBuilds(repo string, g *GovernanceInput, checker string) []string {
	var problems []string
	after, err := loadEffectiveBuild(repo, checker, g.Options)
	switch {
	case err != nil:
		problems = append(problems, "governance: the checker's effective build at the head could not be computed: "+err.Error())
	case after != nil:
		problems = append(problems, after.refused...)
		gs.addPkgDirs(after.pkgDirs)
		gs.buildAfter = after.projection()
	}
	if g.BaseTree == "" {
		if after != nil {
			problems = append(problems, "governance: no base tree was supplied, so the checker's effective build was not compared")
		}
		return problems
	}
	before, err := loadEffectiveBuild(g.BaseTree, checker, g.Options)
	switch {
	case err != nil:
		problems = append(problems, "governance: the checker's effective build at the base could not be computed: "+err.Error())
	case before != nil:
		gs.addPkgDirs(before.pkgDirs)
		gs.buildBefore = before.projection()
	}
	return problems
}

func (gs *govSurface) addPkgDirs(dirs []string) {
	for _, d := range dirs {
		gs.pkgDirs[d] = true
	}
}

// workflowWalk collects what a workflow or action references in one view.
type workflowWalk struct {
	v       treeView
	gs      *govSurface
	visited map[string]bool
}

func (w *workflowWalk) file(name string) error {
	b, err := w.v.ReadFile(name)
	if err != nil {
		return nil //nolint:nilerr // a view without the workflow references nothing
	}
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("%s does not parse: %w", name, err)
	}
	jobs, _ := doc["jobs"].(map[string]any)
	for _, k := range sortedMapKeys(jobs) {
		job, _ := jobs[k].(map[string]any)
		w.steps(job["steps"])
	}
	return nil
}

func (w *workflowWalk) action(dir string) {
	if w.visited[dir] {
		return
	}
	w.visited[dir] = true
	w.gs.dirs[dir] = true
	for _, name := range []string{"action.yml", "action.yaml"} {
		b, err := w.v.ReadFile(dir + "/" + name)
		if err != nil {
			continue
		}
		var doc map[string]any
		if yaml.Unmarshal(b, &doc) != nil {
			continue // the directory is governed whole anyway
		}
		inputs, _ := doc["inputs"].(map[string]any)
		for _, k := range sortedMapKeys(inputs) {
			if in, ok := inputs[k].(map[string]any); ok {
				w.tokens(fmt.Sprint(in["default"]), "")
			}
		}
		runs, _ := doc["runs"].(map[string]any)
		w.steps(runs["steps"])
	}
}

func (w *workflowWalk) steps(v any) {
	steps, _ := v.([]any)
	for _, s := range steps {
		step, ok := s.(map[string]any)
		if !ok {
			continue
		}
		if uses, ok := step["uses"].(string); ok && strings.HasPrefix(uses, "./") {
			w.action(path.Clean(uses))
		}
		wd, _ := step["working-directory"].(string)
		if run, ok := step["run"].(string); ok {
			w.tokens(run, wd)
		}
		for _, key := range []string{"with", "env"} {
			m, _ := step[key].(map[string]any)
			for _, k := range sortedMapKeys(m) {
				w.tokens(fmt.Sprint(m[k]), "")
			}
		}
	}
}

var workspacePrefixes = []string{"$GITHUB_WORKSPACE/", "${GITHUB_WORKSPACE}/"}

// tokens adds every repository path named in s. Relative paths count only
// when s runs from the workspace root (wd empty); a $GITHUB_WORKSPACE path
// always counts.
func (w *workflowWalk) tokens(s, wd string) {
	for _, tok := range strings.FieldsFunc(s, isShellSeparator) {
		rooted := false
		for _, p := range workspacePrefixes {
			if rest, ok := strings.CutPrefix(tok, p); ok {
				tok, rooted = rest, true
			}
		}
		if !rooted && wd != "" {
			continue
		}
		tok = path.Clean(strings.TrimPrefix(tok, "./"))
		if tok == "." || tok == ".." || strings.ContainsAny(tok, "$*{}") || strings.HasPrefix(tok, "-") ||
			strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, "../") {
			continue
		}
		switch {
		case w.v.IsDir(tok):
			w.gs.dirs[tok] = true
		case w.v.Exists(tok):
			w.gs.files[tok] = true
		}
	}
}

func isShellSeparator(r rune) bool {
	return strings.ContainsRune(" \t\r\n;|&<>()'\"`=,:", r)
}

func typescriptProjection(b []byte) []byte {
	var lock struct {
		Packages map[string]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return b
	}
	return lock.Packages["node_modules/typescript"]
}
