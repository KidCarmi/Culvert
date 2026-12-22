package main

// CFG-001 × MCP cpdp: no CFG-001 whole-value path (export, import, the version
// list/rollback door, the configuration-version capture and apply, the SIGHUP
// reload) reaches MCP state. The proof walks package main's call graph with
// compiler-grade resolution (go/types over the production files, imports
// stubbed as in roster_facts_wall_test.go): a call, method value or function
// value of a package-main function is an edge; a reference to an
// internal/mcp package, to a package-level symbol named for MCP, or to a
// struct field named for MCP is a hit. Calls through an interface or a
// function-typed variable are not followed (a variable named for MCP is a hit).
//
// One boundary is crossed on purpose: a CFG-001 change on a control plane
// republishes the SWG snapshot through CurrentConfigSnapshot, which stamps the
// currently published signed MCP envelopes onto it unchanged. That function's
// MCP references are pinned to exactly those reads.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// cfg001WholeValueRoots are CFG-001's local whole-value paths.
var cfg001WholeValueRoots = []string{
	"apiConfigExport", "apiConfigImport", "apiConfigVersions",
	"captureConfigBackup", "applyConfigBackupAs", "applyHotReload",
}

// cfg001MCPCaptureBoundary is the outbound snapshot capture, and
// cfg001MCPCaptureReads every MCP reference it may hold.
const cfg001MCPCaptureBoundary = "CurrentConfigSnapshot"

var cfg001MCPCaptureReads = []string{"MCPGatewaySnapshot", "MCPManagementSnapshot", "mcpCapturedGateway", "mcpCapturedManagement"}

func TestCFG001MCP_WholeValuePathsNeverReachMCPState(t *testing.T) {
	g := loadMainCallGraph(t, nil)
	for _, root := range cfg001WholeValueRoots {
		if _, ok := g.byName[root]; !ok {
			t.Fatalf("CFG-001 root %s not found in package main", root)
		}
		if hit, via := g.reachesMCP(root, cfg001MCPCaptureBoundary); hit != "" {
			t.Errorf("CFG-001 path %s reaches MCP state (%s, in %s); MCP state answers to the cpdp contract only", root, hit, via)
		}
	}
	if n := g.reachableFrom(cfg001WholeValueRoots); n < 50 {
		t.Fatalf("only %d functions reachable from the CFG-001 roots; the call graph is broken", n)
	}
	boundary := g.byName[cfg001MCPCaptureBoundary]
	if boundary == nil {
		t.Fatalf("%s not found", cfg001MCPCaptureBoundary)
	}
	if got := g.hits[boundary]; !reflect.DeepEqual(got, cfg001MCPCaptureReads) {
		t.Errorf("%s's MCP references = %v, want exactly the capture reads %v", cfg001MCPCaptureBoundary, got, cfg001MCPCaptureReads)
	}
}

// The capture reads are reads: capturing the outbound snapshot carries the
// published envelopes by identity and changes no MCP distribution state.
func TestCFG001MCP_CaptureReadsAreReadOnly(t *testing.T) {
	signer, _ := mcpProdSetup(t)
	gw := mcpSignedGWEnv(t, signer, 1, nil)
	globalMCPDistribution.setCPPublished(gw)
	before := mcpDistributionStatus()
	snap := CurrentConfigSnapshot()
	if snap.MCPGatewaySnapshot != gw || snap.MCPManagementSnapshot != nil {
		t.Fatalf("capture did not carry the published envelopes unchanged: gw=%p want %p mg=%p",
			snap.MCPGatewaySnapshot, gw, snap.MCPManagementSnapshot)
	}
	if after := mcpDistributionStatus(); !reflect.DeepEqual(after, before) {
		t.Errorf("capturing the snapshot changed MCP distribution state:\n got %v\nwant %v", after, before)
	}
}

// The walk is not vacuous: a root that calls the cpdp apply seam through a
// helper is reported, and the capture boundary does not hide a hit elsewhere.
func TestCFG001MCP_WholeValueWalkCatchesAnMCPCall(t *testing.T) {
	g := loadMainCallGraph(t, map[string]string{"cfg001_negative_control.go": `package main
func cfg001NegativeRoot() { _ = CurrentConfigSnapshot(); cfg001NegativeHelper() }
func cfg001NegativeHelper() { applySnapshotMCP(ConfigSnapshot{}) }
`})
	if hit, via := g.reachesMCP("cfg001NegativeRoot", cfg001MCPCaptureBoundary); hit != "applySnapshotMCP" || via != "cfg001NegativeHelper" {
		t.Fatalf("negative control not caught: hit=%q via=%q", hit, via)
	}
}

// mainCallGraph is package main's call graph keyed by function object.
type mainCallGraph struct {
	byName map[string]*types.Func // top-level functions only (no receiver)
	edges  map[*types.Func][]*types.Func
	hits   map[*types.Func][]string // sorted, distinct MCP references
}

func loadMainCallGraph(t *testing.T, extra map[string]string) *mainCallGraph {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(pkgSourceDir(), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	add := func(name string, src any) {
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files = append(files, f)
	}
	for _, p := range paths {
		if !strings.HasSuffix(p, "_test.go") {
			add(p, nil)
		}
	}
	for name, src := range extra {
		add(name, src)
	}
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: stubImporter{}, Error: func(error) {}, FakeImportC: true}
	pkg, _ := conf.Check("github.com/KidCarmi/Culvert", fset, files, info) // errors: stubbed imports
	g := &mainCallGraph{byName: map[string]*types.Func{}, edges: map[*types.Func][]*types.Func{}, hits: map[*types.Func][]string{}}
	for _, f := range files {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				g.addFunc(pkg, info, fd)
			}
		}
	}
	return g
}

func (g *mainCallGraph) addFunc(pkg *types.Package, info *types.Info, fd *ast.FuncDecl) {
	fn, ok := info.Defs[fd.Name].(*types.Func)
	if !ok {
		return
	}
	if fd.Recv == nil {
		g.byName[fn.Name()] = fn
	}
	hits := map[string]bool{}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			edge, hit := classifyUse(pkg, info.Uses[id])
			if edge != nil {
				g.edges[fn] = append(g.edges[fn], edge)
			}
			if hit != "" {
				hits[hit] = true
			}
		}
		return true
	})
	for h := range hits {
		g.hits[fn] = append(g.hits[fn], h)
	}
	sort.Strings(g.hits[fn])
}

// classifyUse returns the package-main function a use calls or takes as a
// value (an edge), and the MCP reference it is, if any (a hit).
func classifyUse(pkg *types.Package, obj types.Object) (fn *types.Func, kind string) {
	if pn, ok := obj.(*types.PkgName); ok {
		if p := pn.Imported().Path(); strings.Contains(p, "/internal/mcp") {
			return nil, "package " + p
		}
		return nil, ""
	}
	if obj == nil || obj.Pkg() != pkg {
		return nil, ""
	}
	var hit string
	v, isVar := obj.(*types.Var)
	if (obj.Parent() == pkg.Scope() || isVar && v.IsField()) && isMCPName(obj.Name()) {
		hit = obj.Name()
	}
	fn, _ = obj.(*types.Func)
	return fn, hit
}

// isMCPName matches package-main MCP symbols (mcpX, xMCP, applySnapshotMCP).
func isMCPName(s string) bool {
	return strings.HasPrefix(s, "mcp") || strings.Contains(s, "MCP")
}

// walk visits every function reachable from roots, never entering the
// top-level function named stop.
func (g *mainCallGraph) walk(roots []string, stop string, visit func(*types.Func) bool) {
	seen := map[*types.Func]bool{}
	var queue []*types.Func
	for _, r := range roots {
		if fn := g.byName[r]; fn != nil {
			queue = append(queue, fn)
		}
	}
	for len(queue) > 0 {
		fn := queue[0]
		queue = queue[1:]
		if seen[fn] || fn == g.byName[stop] {
			continue
		}
		seen[fn] = true
		if !visit(fn) {
			return
		}
		queue = append(queue, g.edges[fn]...)
	}
}

// reachesMCP returns the first MCP reference reachable from root, not
// entering the boundary, and the function holding it.
func (g *mainCallGraph) reachesMCP(root, boundary string) (hit, via string) {
	g.walk([]string{root}, boundary, func(fn *types.Func) bool {
		if h := g.hits[fn]; len(h) > 0 {
			hit, via = h[0], fn.Name()
			return false
		}
		return true
	})
	return hit, via
}

func (g *mainCallGraph) reachableFrom(roots []string) int {
	n := 0
	g.walk(roots, "", func(*types.Func) bool { n++; return true })
	return n
}
