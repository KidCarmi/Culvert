package surface

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
	"golang.org/x/mod/modfile"
	"golang.org/x/tools/go/packages"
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
//   - the checker's build: every in-repository package in the import closure
//     of ./cmd/contractcheck (all non-test files directly in its directory, so
//     a new file is covered too) and its embedded files;
//   - the files the checker itself reads from the base: the signer list and
//     contracts/standing-policies/;
//   - and three partially governed files, by projection: go.mod (the go,
//     toolchain and godebug lines and the require/replace lines of modules in
//     the checker's closure), go.sum (those modules' lines) and
//     frontend/package-lock.json (the typescript entry the job installs). An
//     ordinary bump of a module the checker does not import needs no
//     signature.
//
// The workflow and its actions are read from BOTH the base and the head, so a
// change cannot drop a reference it relies on. The checker closure is computed
// on the head tree: adding a package to it, or removing one, requires editing
// a file already in it.

const (
	// DefaultWorkflow is the trusted gate workflow.
	DefaultWorkflow = ".github/workflows/product-contracts.yml"
	// DefaultCheckerPackage is the checker the workflow builds.
	DefaultCheckerPackage = "./cmd/contractcheck"
)

var checkerReadDirs = []string{"contracts/standing-policies"}

// projection is the governed part of a partially governed file.
type projection struct {
	name    string
	project func([]byte) []byte
}

type govSurface struct {
	files     map[string]bool
	dirs      map[string]bool // whole directory trees
	pkgDirs   map[string]bool // non-test files directly inside
	selectors map[string]projection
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
	gs = &govSurface{files: map[string]bool{SignersPath: true}, dirs: map[string]bool{}, pkgDirs: map[string]bool{}}
	for _, d := range checkerReadDirs {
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
	mods, err := gs.addCheckerClosure(repo, checker, g.Options)
	if err != nil {
		problems = append(problems, "governance: the checker's build closure could not be computed: "+err.Error())
	}
	gs.selectors = map[string]projection{
		"go.mod":                     {name: "checker-build", project: func(b []byte) []byte { return goModProjection(b, mods) }},
		"go.sum":                     {name: "checker-build", project: func(b []byte) []byte { return goSumProjection(b, mods) }},
		"frontend/package-lock.json": {name: "typescript", project: typescriptProjection},
	}
	return gs, problems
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

// addCheckerClosure governs every in-repository package the checker imports
// and returns the external modules of its closure.
func (gs *govSurface) addCheckerClosure(repo, pkg string, opts Options) (map[string]bool, error) {
	mods := map[string]bool{}
	repo, err := filepath.Abs(repo)
	if err != nil {
		return mods, err
	}
	if resolved, err := filepath.EvalSymlinks(repo); err == nil {
		repo = resolved
	}
	if fi, err := os.Stat(filepath.Join(repo, filepath.FromSlash(pkg))); err != nil || !fi.IsDir() {
		return mods, nil // no checker in this tree (fixtures)
	}
	env := opts.Env
	if env == nil {
		env = os.Environ()
	}
	cfg := &packages.Config{Dir: repo, Env: append(append([]string{}, env...), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0"),
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedModule | packages.NeedImports | packages.NeedDeps | packages.NeedEmbedFiles}
	roots, err := packages.Load(cfg, pkg)
	if err != nil {
		return mods, err
	}
	var errs []string
	packages.Visit(roots, nil, func(p *packages.Package) {
		for _, e := range p.Errors {
			errs = append(errs, e.Error())
		}
		gs.addClosurePackage(repo, p, mods)
	})
	if len(errs) > 0 {
		return mods, fmt.Errorf("%s", strings.Join(uniqSorted(errs), "; "))
	}
	return mods, nil
}

func (gs *govSurface) addClosurePackage(repo string, p *packages.Package, mods map[string]bool) {
	if p.Module == nil || len(p.GoFiles) == 0 {
		return // standard library
	}
	rel, err := filepath.Rel(repo, filepath.Dir(p.GoFiles[0]))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		mods[p.Module.Path] = true
		return
	}
	gs.pkgDirs[filepath.ToSlash(rel)] = true
	for _, f := range p.EmbedFiles {
		if r, err := filepath.Rel(repo, f); err == nil {
			gs.files[filepath.ToSlash(r)] = true
		}
	}
}

func goModProjection(b []byte, mods map[string]bool) []byte {
	f, err := modfile.Parse("go.mod", b, nil)
	if err != nil {
		return b // unparsable: every change counts
	}
	out := struct {
		Go, Toolchain string
		Godebug       []string
		Require       map[string]string
		Replace       map[string]string
	}{Require: map[string]string{}, Replace: map[string]string{}}
	if f.Go != nil {
		out.Go = f.Go.Version
	}
	if f.Toolchain != nil {
		out.Toolchain = f.Toolchain.Name
	}
	for _, d := range f.Godebug {
		out.Godebug = append(out.Godebug, d.Key+"="+d.Value)
	}
	sort.Strings(out.Godebug)
	for _, r := range f.Require {
		if mods[r.Mod.Path] {
			out.Require[r.Mod.Path] = r.Mod.Version
		}
	}
	for _, r := range f.Replace {
		if mods[r.Old.Path] {
			out.Replace[r.Old.Path+"@"+r.Old.Version] = r.New.Path + "@" + r.New.Version
		}
	}
	j, _ := json.Marshal(out)
	return j
}

func goSumProjection(b []byte, mods map[string]bool) []byte {
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) > 0 && mods[f[0]] {
			lines = append(lines, sc.Text())
		}
	}
	sort.Strings(lines)
	return []byte(strings.Join(lines, "\n"))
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
