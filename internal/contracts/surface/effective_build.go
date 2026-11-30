package surface

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/tools/go/packages"
)

// The checker's effective build (ASTRA round 7): what `go build
// ./cmd/contractcheck` resolves under the trusted job's hardened environment,
// not the text of the files that feed it. Binding this projection, from the
// base and the head, governs every way to change the trusted checker's
// dependencies: a require or replace edit, an in-repository module activated
// by a replace, a go.sum change, a module that joins the closure.

// effectiveModule is one module of the checker's import closure.
type effectiveModule struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	// Replace is "path@version" for a module replacement, "dir:<path>" for
	// a directory inside the checkout, "dir-outside-checkout:<path>" otherwise.
	Replace string `json:"replace,omitempty"`
	// Files binds, for a directory replacement inside the checkout, the mode
	// and SHA-256 of every file the build reads there.
	Files map[string]string `json:"files,omitempty"`
	Sum   []string          `json:"sum,omitempty"`
}

type effectiveBuild struct {
	Go, Toolchain string
	Godebug       []string
	Modules       []effectiveModule
	// not serialized
	pkgDirs []string
	refused []string
}

func (eb *effectiveBuild) projection() []byte {
	j, err := json.Marshal(struct {
		Go, Toolchain string
		Godebug       []string
		Modules       []effectiveModule
	}{eb.Go, eb.Toolchain, eb.Godebug, eb.Modules})
	if err != nil {
		panic(fmt.Sprintf("surface: effective build: %v", err)) // plain strings always marshal
	}
	return j
}

// hardenedGoEnv is the environment of the effective-build load: nothing in
// the repository or inherited from the caller can change what resolves. The
// toolchain is inherited, not forced: the trusted job runs with
// GOTOOLCHAIN=local (setup-go exports it and every go step asserts it, see
// TestASTRA7_TrustedGoInvocationsAreHardened), while a developer machine that
// switches toolchains (GOTOOLCHAIN=auto) can still run the checker.
func hardenedGoEnv(base []string) []string {
	if base == nil {
		base = os.Environ()
	}
	return append(append([]string{}, base...), "GOWORK=off", "GOENV=off", "GOFLAGS=-mod=readonly",
		"CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
}

// loadEffectiveBuild loads pkg's import closure in tree. It returns nil when
// the tree has no such package (fixtures without a checker).
func loadEffectiveBuild(tree, pkg string, opts Options) (*effectiveBuild, error) {
	root, err := filepath.Abs(tree)
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	if fi, err := os.Stat(filepath.Join(root, filepath.FromSlash(pkg))); err != nil || !fi.IsDir() {
		return nil, nil //nolint:nilnil // no checker in this tree: nothing to bind
	}
	cfg := &packages.Config{Dir: root, Env: hardenedGoEnv(opts.Env),
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedModule | packages.NeedImports | packages.NeedDeps | packages.NeedEmbedFiles}
	roots, err := packages.Load(cfg, pkg)
	if err != nil {
		return nil, err
	}
	eb := &effectiveBuild{}
	mods := map[string]*effectiveModule{}
	var errs []string
	packages.Visit(roots, nil, func(p *packages.Package) {
		for _, e := range p.Errors {
			errs = append(errs, e.Error())
		}
		eb.addPackage(root, p, mods)
	})
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(uniqSorted(errs), "; "))
	}
	eb.finish(root, mods)
	return eb, nil
}

func (eb *effectiveBuild) addPackage(root string, p *packages.Package, mods map[string]*effectiveModule) {
	if p.Module == nil || len(p.GoFiles) == 0 {
		return // standard library
	}
	if p.Module.Main {
		if rel, ok := relInside(root, filepath.Dir(p.GoFiles[0])); ok {
			eb.pkgDirs = append(eb.pkgDirs, rel)
		}
		return
	}
	m := mods[p.Module.Path]
	if m == nil {
		m = &effectiveModule{Path: p.Module.Path, Version: p.Module.Version}
		mods[p.Module.Path] = m
	}
	r := p.Module.Replace
	switch {
	case r == nil:
	case r.Version != "":
		m.Replace = r.Path + "@" + r.Version
	default:
		eb.addDirectoryReplacement(root, p, m)
	}
}

// addDirectoryReplacement binds a directory replacement: inside the checkout,
// every file the build reads there (and the package directory is governed);
// outside it, the replacement path as written.
func (eb *effectiveBuild) addDirectoryReplacement(root string, p *packages.Package, m *effectiveModule) {
	r := p.Module.Replace
	dirRel, inside := relInside(root, r.Dir)
	if !inside {
		m.Replace = "dir-outside-checkout:" + r.Path
		return
	}
	m.Replace = "dir:" + dirRel
	if m.Files == nil {
		m.Files = map[string]string{}
		if r.GoMod != "" {
			eb.bindFile(root, r.GoMod, m)
		}
	}
	if rel, ok := relInside(root, filepath.Dir(p.GoFiles[0])); ok {
		eb.pkgDirs = append(eb.pkgDirs, rel)
	}
	for _, f := range append(append(append([]string{}, p.GoFiles...), p.OtherFiles...), p.EmbedFiles...) {
		eb.bindFile(root, f, m)
	}
}

func (eb *effectiveBuild) bindFile(root, abs string, m *effectiveModule) {
	rel, ok := relInside(root, abs)
	if !ok {
		return
	}
	state, refused := headEntry(root, rel)
	if refused != "" {
		eb.refused = append(eb.refused, "governance path refused: "+refused+" (read by the checker's build): governed paths must be regular files, signed or not")
	}
	m.Files[rel] = state
}

// finish adds the go.mod directives and go.sum lines and sorts everything.
func (eb *effectiveBuild) finish(root string, mods map[string]*effectiveModule) {
	if b, err := os.ReadFile(filepath.Join(root, "go.mod")); err == nil { // #nosec G304 -- fixed name under the analysed tree
		if f, err := modfile.Parse("go.mod", b, nil); err == nil {
			eb.directives(f)
		}
	}
	sum, _ := os.ReadFile(filepath.Join(root, "go.sum")) // #nosec G304 -- fixed name under the analysed tree
	for _, m := range mods {
		m.Sum = sumLines(sum, m.Path, m.Version)
		if rp, rv, ok := strings.Cut(m.Replace, "@"); ok {
			m.Sum = append(m.Sum, sumLines(sum, rp, rv)...)
		}
		eb.Modules = append(eb.Modules, *m)
	}
	sort.Slice(eb.Modules, func(i, j int) bool { return eb.Modules[i].Path < eb.Modules[j].Path })
	eb.pkgDirs = uniqSorted(eb.pkgDirs)
	eb.refused = uniqSorted(eb.refused)
}

func (eb *effectiveBuild) directives(f *modfile.File) {
	if f.Go != nil {
		eb.Go = f.Go.Version
	}
	if f.Toolchain != nil {
		eb.Toolchain = f.Toolchain.Name
	}
	for _, d := range f.Godebug {
		eb.Godebug = append(eb.Godebug, d.Key+"="+d.Value)
	}
	sort.Strings(eb.Godebug)
}

// sumLines returns the go.sum lines of path@version (module and go.mod).
func sumLines(sum []byte, path, version string) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(sum))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 3 && f[0] == path && (f[1] == version || f[1] == version+"/go.mod") {
			out = append(out, sc.Text())
		}
	}
	sort.Strings(out)
	return out
}

// relInside returns abs relative to root, slash-separated, when it lies
// inside root.
func relInside(root, abs string) (string, bool) {
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}
