package surface

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Product is one shipped binary: the module it lives in and its main package.
type Product struct {
	Component string `yaml:"component"`  // short name used in declaration ids
	ModuleDir string `yaml:"module_dir"` // module root, relative to the repository
	Main      string `yaml:"main"`       // import path of the product's package main
}

// DefaultDecoders maps each config-file decoder package to the struct tag its
// keys are read from. Any call to a Decode*/Unmarshal* function or method of
// these packages is a config-file declaration site.
var DefaultDecoders = map[string]string{
	"github.com/goccy/go-yaml":   "yaml",
	"github.com/BurntSushi/toml": "toml",
	"gopkg.in/yaml.v2":           "yaml",
	"gopkg.in/yaml.v3":           "yaml",
	"go.yaml.in/yaml/v2":         "yaml",
	"go.yaml.in/yaml/v3":         "yaml",
	"go.yaml.in/yaml/v4":         "yaml",
	"sigs.k8s.io/yaml":           "json", // converts YAML to JSON and decodes with json tags
}

// Options configures discovery.
type Options struct {
	// Decoders replaces DefaultDecoders when non-nil (tests map a local stub
	// package so fixtures need no module download).
	Decoders map[string]string
	// Env is the environment `go list` runs with; nil inherits the process
	// environment. Each variant's GOOS and GOARCH, CGO_ENABLED=0, GOWORK=off
	// and GOENV=off are always appended (Variant.loadEnv): no C toolchain is
	// ever invoked on the analysed sources, and nothing in the tree redirects
	// module resolution.
	Env []string
	// Variants maps each product component to the build variants discovery
	// loads (variants.go); nil means the shipped registry, releaseVariants.
	// Either way the tree's release builds are checked against it
	// (releaseEvidence).
	Variants map[string][]Variant
	// DepsFromExport loads every package outside the checkout from compiler
	// export data instead of type-checking it from source (ADR-0067). It is
	// for this repository's test suites only: `go list -export` COMPILES the
	// packages it lists, the analysed tree included, and the trusted
	// product-contracts job never builds the pull request's tree. No non-test
	// file may set it (TestDepsFromExport_OnlyTestsSetIt in cmd/contractcheck).
	DepsFromExport bool
	// noReplaceRoots drops the in-checkout replace roots of DepsFromExport,
	// for the negative control that proves checkoutSyntax fails closed.
	noReplaceRoots bool
	// skipEvidence turns that check off for this package's miniature
	// fixtures, which have no release builds; unexported, so no caller
	// outside the package can.
	skipEvidence bool
}

// Inventory is the result of discovery.
type Inventory struct {
	Decls []Decl
	// Issues are reasons discovery is incomplete (load or type errors, a
	// registry table it cannot read). Any issue fails the contract.
	Issues []string
	// Deployments lists every setting a shipped deployment artifact passes
	// to a product and what it resolved to (discover_deploy.go).
	Deployments []DeployOccurrence
	// RouteBodies maps "component:path" of each uiRoutes row to what its
	// handler decodes from a JSON body (discover_routebody.go).
	RouteBodies map[string]*RouteBody
	// Variants is the build variants each product was discovered in.
	Variants map[string][]Variant
	// Installers lists every knob, prompt, product invocation and written
	// setting of the product installers, and what it resolved to
	// (discover_installer.go).
	Installers []InstallerOccurrence
	// Channels describes what each discovery channel covered in this run
	// (the targets it read and excluded), for the report's channel list.
	Channels []string
	// JSONSites classifies every JSON decode site, and JSONUnread lists the
	// configSurfaces bindings no persisted decode reads
	// (discover_jsonstore.go).
	JSONSites  []JSONSite
	JSONUnread []string
}

type discoverer struct {
	repo     string
	fset     *token.FileSet
	decoders map[string]string
	decls    []Decl
	issues   []string
	// sinks maps each env-reading function (or function-typed variable or
	// parameter) to the indices of the parameters that name the variable.
	sinks map[types.Object]map[int]bool
	// analyzed holds the packages whose bodies discovery reads. A value passed
	// into a function OUTSIDE this set (os.Expand(s, os.Getenv)) is never
	// followed, so it counts as an alias (ASTRA round 3).
	analyzed map[string]bool
	// bools holds "variant|component:name" of every default-set flag Go's flag
	// package reads as boolean: the token after it is never its value.
	bools map[string]bool
	// setBools holds "variant|component:<set>:-name" of every boolean flag
	// of any flag set, and flagSets maps "variant|component:<subcommand>" to
	// the flag sets (enclosing functions) a flag.NewFlagSet of that name
	// keys (installer channel; installerView keeps the host variants').
	setBools  map[string]bool
	flagSets  map[string][]string
	deploy    []DeployOccurrence
	installer []InstallerOccurrence
	channels  []string
	// handlers are the uiRoutes rows' handlers of the load being read and
	// bodies what each decodes, over every variant (discover_routebody.go).
	handlers []routeHandler
	bodies   map[string]*RouteBody
	// variant is the build variant being loaded; add records it on every
	// declaration (Decl.Variants). used is each product's loaded variants.
	variant string
	used    map[string][]Variant
	// jsonSites and jsonUnread are the JSON store channel's report
	// (discover_jsonstore.go).
	jsonSites  []JSONSite
	jsonUnread []string
	// export and noRoots are Options.DepsFromExport and noReplaceRoots
	// (discover_exportdeps.go).
	export  bool
	noRoots bool
}

// Discover finds every declaration point of the given products in the
// repository at repo. It never builds or runs the analysed code, unless a
// test sets Options.DepsFromExport.
func Discover(repo string, products []Product, opts Options) (*Inventory, error) {
	abs, err := filepath.Abs(repo)
	if err != nil {
		return nil, fmt.Errorf("surface: resolve repository: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	d := &discoverer{
		repo:     abs,
		decoders: opts.Decoders,
		bools:    map[string]bool{},
		bodies:   map[string]*RouteBody{},
		setBools: map[string]bool{},
		flagSets: map[string][]string{},
		export:   opts.DepsFromExport,
		noRoots:  opts.noReplaceRoots,
	}
	if d.decoders == nil {
		d.decoders = DefaultDecoders
	}
	env := opts.Env
	if env == nil {
		env = os.Environ()
	}
	reg := opts.Variants
	if reg == nil {
		reg = releaseVariants
	}
	if !opts.skipEvidence {
		d.issues = append(d.issues, releaseEvidence(abs, products, reg)...)
	}
	used := map[string][]Variant{}
	for _, p := range products {
		if err := d.productVariants(p, reg[p.Component], env); err != nil {
			return nil, err
		}
		used[p.Component] = reg[p.Component]
	}
	d.variant, d.used = "", used
	d.deployments(products)
	d.installers(products)
	sort.Strings(d.issues)
	return &Inventory{Decls: dedupe(d.decls), Issues: uniqSorted(d.issues), Deployments: d.deploy,
		RouteBodies: d.bodies, Variants: used, Installers: d.installer, Channels: d.channels,
		JSONSites: uniqSites(d.jsonSites), JSONUnread: uniqSorted(d.jsonUnread)}, nil
}

func (d *discoverer) product(p Product, v Variant, first bool, base []string) (map[string]bool, error) {
	// Each variant is a separate load: its own file set, type objects and
	// env sinks (discover_env.go keys them by type object).
	// One process-wide file set: a file outside the checkout parsed by an
	// earlier load is reused (discover_parsecache.go), and its positions
	// must resolve in this load's file set.
	d.fset = outsideParseFset
	d.sinks = map[types.Object]map[int]bool{}
	d.analyzed = map[string]bool{}
	// A route handler names a package of this load; one left from an earlier
	// variant would be looked up in another load's objects (routeBodies).
	d.handlers = nil
	d.variant = v.String()
	env, buildFlags := v.loadEnv(base)
	dir := filepath.Join(d.repo, p.ModuleDir)
	patterns, err := d.loadPatterns(dir)
	if err != nil {
		return nil, err
	}
	cfg := &packages.Config{
		Mode:       d.loadMode(),
		Dir:        dir,
		Fset:       d.fset,
		Env:        env,
		BuildFlags: buildFlags,
		ParseFile:  d.parseFile,
	}
	loaded, err := packages.Load(cfg, patterns...)
	if err != nil {
		return nil, fmt.Errorf("surface: load %s for %s: %w", p.ModuleDir, v, err)
	}
	reach, external := d.reachable(loaded, p.Main)
	if err := d.checkoutSyntax(reach); err != nil {
		return nil, fmt.Errorf("surface: load %s for %s: %w", p.ModuleDir, v, err)
	}
	d.loadErrors(loaded, reach, first)
	if len(reach) == 0 {
		return nil, fmt.Errorf("surface: product main %q not found in %s for %s", p.Main, p.ModuleDir, v)
	}
	for mod, v := range external {
		d.add(Decl{Kind: KindModule, Component: p.Component, Key: mod, Pos: filepath.ToSlash(filepath.Join(p.ModuleDir, "go.mod")), Detail: v})
	}
	dirs := map[string]bool{}
	for _, rp := range reach {
		d.analyzed[rp.PkgPath] = true
		for _, f := range rp.GoFiles {
			if d.insideRepo(f) {
				dirs[filepath.Dir(f)] = true
			}
		}
	}
	d.findSinks(reach)
	d.checkRegistriesReadOnly(p.Component, reach)
	for _, lp := range reach {
		d.scan(p.Component, lp)
	}
	d.routeBodies(p.Component, reach)
	d.jsonStores(p.Component, reach)
	// Every package main in the module must be a declared product or tool.
	for _, lp := range loaded {
		if lp.Name == "main" && d.ownModule(lp) {
			d.add(Decl{Kind: KindMain, Component: p.Component, Key: lp.PkgPath, Pos: d.relDir(lp.GoFiles)})
		}
	}
	return dirs, nil
}

// loadErrors reports load and type errors: under a product's first variant
// those of every loaded package, as discovery always has; under any other
// variant those of the packages the product compiles there. A package
// outside the product (a Linux-only tool that does not build for windows)
// cannot hide a declaration of that variant's binary.
func (d *discoverer) loadErrors(loaded, reach []*packages.Package, first bool) {
	pkgs := loaded
	if !first {
		pkgs = reach
	}
	for _, lp := range pkgs {
		for _, e := range lp.Errors {
			d.issues = append(d.issues, fmt.Sprintf("load error in %s: %v", lp.PkgPath, e))
		}
	}
}

// add records a declaration of the variant being loaded.
func (d *discoverer) add(x Decl) {
	if x.Variants == "" {
		x.Variants = d.variant
	}
	d.decls = append(d.decls, x)
}

func (d *discoverer) issue(format string, a ...any) {
	d.issues = append(d.issues, fmt.Sprintf(format, a...))
}

func (d *discoverer) relDir(files []string) string {
	if len(files) == 0 {
		return "?"
	}
	r, err := filepath.Rel(d.repo, filepath.Dir(files[0]))
	if err != nil {
		return "?"
	}
	return filepath.ToSlash(r)
}

func (d *discoverer) pos(p token.Pos) string {
	pp := d.fset.Position(p)
	r, err := filepath.Rel(d.repo, pp.Filename)
	if err != nil {
		r = pp.Filename
	}
	return filepath.ToSlash(r) + ":" + strconv.Itoa(pp.Line)
}

// inCheckout reports whether any source file of p lies inside the repository.
func (d *discoverer) inCheckout(p *packages.Package) bool {
	for _, f := range append(append([]string{}, p.GoFiles...), p.CompiledGoFiles...) {
		if d.insideRepo(f) {
			return true
		}
	}
	return false
}

func (d *discoverer) insideRepo(file string) bool {
	rel, err := filepath.Rel(d.repo, file)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// parseFile parses like go/packages does, but replaces the function bodies of
// files OUTSIDE the checkout (the standard library, the module cache) with a
// terminating panic(0). Discovery never analyses those bodies (an external
// module is a declaration, design §6.1), and importers only need their
// declarations, so type-checking them is wasted work: this keeps a fixture
// that imports net/http, and the real tree, fast. Files inside the checkout
// are parsed unchanged.
func (d *discoverer) parseFile(fset *token.FileSet, filename string, src []byte) (*ast.File, error) {
	if d.insideRepo(filename) {
		return parser.ParseFile(fset, filename, src, parser.AllErrors|parser.ParseComments|parser.SkipObjectResolution)
	}
	return parseOutside(fset, filename, src)
}

// parseOutsideUncached parses a file outside the checkout and strips it as
// parseFile describes. parseOutside memoizes it.
func parseOutsideUncached(fset *token.FileSet, filename string, src []byte) (*ast.File, error) {
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if f == nil {
		return nil, err
	}
	for _, decl := range f.Decls {
		switch dd := decl.(type) {
		case *ast.FuncDecl:
			if dd.Body != nil {
				at := dd.Body.Lbrace
				dd.Body.List = []ast.Stmt{&ast.ExprStmt{X: &ast.CallExpr{
					Fun: &ast.Ident{NamePos: at, Name: "panic"}, Lparen: at, Rparen: at,
					Args: []ast.Expr{&ast.BasicLit{ValuePos: at, Kind: token.INT, Value: "0"}},
				}}}
			}
		case *ast.GenDecl:
			if dd.Tok == token.VAR {
				for _, spec := range dd.Specs {
					for _, v := range spec.(*ast.ValueSpec).Values {
						emptyCompositeLits(v)
					}
				}
			}
		}
	}
	return f, err
}

// emptyCompositeLits drops the elements of every composite literal in a
// package-level variable initializer OUTSIDE the checkout, for the reason
// function bodies are replaced: importers need the variable's type, never
// its value, and the standard library's tables (unicode, idna, norm) made
// type-checking these elements the largest share of every load. A
// literal's type is its type expression, except an array literal of
// length [...], whose length IS its element count: an unkeyed one is
// rewritten to the identical type [N]T, and a keyed one (its length
// follows from constant index values) keeps its elements, with only the
// literals nested inside it emptied. The operand of len or cap is left
// whole: len of an array is constant only when the operand holds no
// function call or receive, so emptying [64]int{f()} would turn
// uint64(1) << len(...) from a valid shift into an overflowing constant.
// The callee is unparenthesised first: (len)(x) and ((len))(x) are the
// same builtin call, and parentheses are the only other way to spell it,
// since a builtin can be neither renamed nor passed as a value.
func emptyCompositeLits(e ast.Expr) {
	ast.Inspect(e, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && (id.Name == "len" || id.Name == "cap") {
				return false
			}
		}
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if at, ok := lit.Type.(*ast.ArrayType); ok {
			if open, ok := at.Len.(*ast.Ellipsis); ok {
				if keyedElements(lit.Elts) {
					return true
				}
				at.Len = &ast.BasicLit{ValuePos: open.Ellipsis, Kind: token.INT, Value: strconv.Itoa(len(lit.Elts))}
			}
		}
		lit.Elts = nil
		return false
	})
}

func keyedElements(elts []ast.Expr) bool {
	for _, e := range elts {
		if _, ok := e.(*ast.KeyValueExpr); ok {
			return true
		}
	}
	return false
}

// reachable returns the packages discovery must ANALYSE: every package
// transitively imported by main whose source lives inside the checkout,
// whatever module it belongs to. Scoping by module path let a pull request
// move a reader into a local module (`replace example.com/knobs => ./knobs`)
// and out of the inspection boundary (ASTRA round 4). Packages from OUTSIDE
// the checkout (the module cache, or a replace pointing outside the
// repository) execute in the product but are not analysed: they are returned
// as modules, each a declaration the manifest must claim.
func (d *discoverer) reachable(loaded []*packages.Package, main string) (analysed []*packages.Package, external map[string]string) {
	var root *packages.Package
	for _, p := range loaded {
		if p.PkgPath == main {
			root = p
		}
	}
	if root == nil || root.Module == nil {
		return nil, nil
	}
	seen := map[string]*packages.Package{}
	external = map[string]string{}
	var walk func(*packages.Package)
	walk = func(p *packages.Package) {
		if seen[p.PkgPath] != nil || p.Module == nil { // visited, or standard library
			return
		}
		if !d.inCheckout(p) {
			external[p.Module.Path] = moduleDetail(p.Module)
			return
		}
		seen[p.PkgPath] = p
		for _, imp := range p.Imports {
			walk(imp)
		}
	}
	walk(root)
	analysed = make([]*packages.Package, 0, len(seen))
	for _, p := range seen {
		analysed = append(analysed, p)
	}
	sort.Slice(analysed, func(i, j int) bool { return analysed[i].PkgPath < analysed[j].PkgPath })
	return analysed, external
}

func moduleDetail(m *packages.Module) string {
	if m.Replace != nil {
		v := "replace " + m.Replace.Path
		if m.Replace.Version != "" {
			v += " " + m.Replace.Version
		}
		return v
	}
	return m.Version
}

// callee returns the static callee of call (function or method), or nil.
func callee(info *types.Info, call *ast.CallExpr) types.Object {
	switch f := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return info.Uses[f]
	case *ast.SelectorExpr:
		if sel := info.Selections[f]; sel != nil {
			return sel.Obj()
		}
		return info.Uses[f.Sel]
	case *ast.IndexExpr: // explicit instantiation f[T](...)
		return calleeIdent(info, f.X)
	case *ast.IndexListExpr:
		return calleeIdent(info, f.X)
	}
	return nil
}

func calleeIdent(info *types.Info, e ast.Expr) types.Object {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		return info.Uses[x]
	case *ast.SelectorExpr:
		return info.Uses[x.Sel]
	}
	return nil
}

// objKey is a stable name for a function or method: "pkg.Name" or
// "pkg.(Recv).Name".
func objKey(o types.Object) string {
	if o == nil || o.Pkg() == nil {
		return ""
	}
	if recv := receiverName(o); recv != "" {
		return o.Pkg().Path() + ".(" + recv + ")." + o.Name()
	}
	return o.Pkg().Path() + "." + o.Name()
}

// receiverName returns the named receiver type of a method, or "".
func receiverName(o types.Object) string {
	fn, ok := o.(*types.Func)
	if !ok {
		return ""
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return ""
	}
	t := sig.Recv().Type()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if n, ok := types.Unalias(t).(*types.Named); ok {
		return n.Obj().Name()
	}
	return ""
}

func constString(info *types.Info, e ast.Expr) (string, bool) {
	tv, ok := info.Types[e]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

// paramIndex maps each named parameter object of a function to its index.
func paramIndex(info *types.Info, ft *ast.FuncType) map[types.Object]int {
	m := map[types.Object]int{}
	i := 0
	for _, fl := range ft.Params.List {
		if len(fl.Names) == 0 {
			i++
			continue
		}
		for _, n := range fl.Names {
			m[info.Defs[n]] = i
			i++
		}
	}
	return m
}

// enclosingName names a declaration site: "pkg.Func" or "pkg.<pkg-var>".
func enclosingName(pkgName string, fd *ast.FuncDecl) string {
	if fd == nil {
		return pkgName + ".<pkg-var>"
	}
	return pkgName + "." + fd.Name.Name
}
