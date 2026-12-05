package main

// Regression tests for ASTRA round 3 on PR #2182, which attacked the two
// class-level principles adopted after round 2.

import (
	"go/ast"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

func discoverModule(t *testing.T, mainSrc string) ([]Decl, []string) {
	t.Helper()
	dir := t.TempDir()
	sum, err := os.ReadFile("go.sum")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/fx\n\ngo 1.27.0\n\nrequire github.com/goccy/go-yaml v1.19.2\n")
	writeFile(t, filepath.Join(dir, "go.sum"), string(sum))
	writeFile(t, filepath.Join(dir, "main.go"), mainSrc)
	cmd := exec.Command("go", "mod", "download")
	cmd.Dir = dir
	_ = cmd.Run()
	decls, issues, err := discover(dir, []Product{{Component: "fx", ModuleDir: ".", MainPkg: "example.com/fx"}})
	if err != nil {
		t.Fatal(err)
	}
	return decls, issues
}

// Finding: os.ExpandEnv was not a declaration API; os.Expand with os.Getenv
// as the mapping was treated as a followed call although os is not analysed.
func TestASTRA3_ExpandEnvAndExpandAreDeclarations(t *testing.T) {
	decls, issues := discoverModule(t, `package main

import "os"

func main() {
	_ = os.ExpandEnv("${CULVERT_NEW_SETTING}") == "true"
	_ = os.ExpandEnv("$CULVERT_OTHER/x")
	_ = os.Expand("${CULVERT_THIRD}", os.Getenv)
}
`)
	if len(issues) > 0 {
		t.Fatalf("issues: %v", issues)
	}
	ids := map[string]bool{}
	for _, d := range decls {
		ids[d.ID()] = true
	}
	for _, want := range []string{"env:fx:CULVERT_NEW_SETTING", "env:fx:CULVERT_OTHER", "env:fx:alias@main.main:Getenv"} {
		if !ids[want] {
			t.Errorf("not discovered: %s (got %v)", want, ids)
		}
	}
}

// Finding: `func init() { configSurfaces = append(configSurfaces, ...) }`
// added a row the gate never extracted. The registry must be provably
// read-only; read-only uses (range, field copies, &elem bound to a local that
// is only read, passing to a product function that only reads) must pass.
func TestASTRA3_RegistryMustBeReadOnly(t *testing.T) {
	const decl = `package main

type row struct {
	ID   string
	Tags []string
}

var configSurfaces = []row{{ID: "a"}}

func ids(rs []row) (out []string) {
	for i := range rs {
		r := &rs[i]
		out = append(out, r.ID)
	}
	return out
}
`
	proofs := func(decls []Decl) []string {
		var out []string
		for _, d := range decls {
			if d.Kind == "proof" && strings.HasPrefix(d.Key, "configSurfaces@") {
				out = append(out, d.Key+": "+d.Detail)
			}
		}
		return out
	}
	decls, issues := discoverModule(t, decl+"\nfunc main() { _ = ids(configSurfaces); _ = len(configSurfaces) }\n")
	if len(issues) != 0 || len(proofs(decls)) != 0 {
		t.Fatalf("read-only uses flagged: %v %v", issues, proofs(decls))
	}
	for name, body := range map[string]string{
		"init append":        "func init() { configSurfaces = append(configSurfaces, row{ID: \"b\"}) }\nfunc main() {}\n",
		"element write":      "func main() { configSurfaces[0].ID = \"x\" }\n",
		"alias then write":   "func main() { s := configSurfaces; s[0].ID = \"x\" }\n",
		"pointer then write": "func main() { r := &configSurfaces[0]; r.ID = \"x\" }\n",
		"callee writes":      "func mut(rs []row) { rs[0].ID = \"x\" }\nfunc main() { mut(configSurfaces) }\n",
		"shared slice field": "func main() { t := configSurfaces[0].Tags; t[0] = \"x\" }\n",
		"to std function":    "func main() { copy(configSurfaces, []row{}) }\n",
	} {
		decls, _ := discoverModule(t, decl+body)
		if len(proofs(decls)) == 0 {
			t.Errorf("%s: write not detected (no proof declaration)", name)
		}
	}
}

// Finding: emptying a binding's Invalid list made the validation and
// direct-path proofs vacuous.
func TestASTRA3_ProbeVectorsAreContract(t *testing.T) {
	head := &Manifest{Capabilities: []Capability{{ID: "x.interval", Class: "customer_managed",
		Surfaces: map[string]string{"api_write": "proxy:PUT /api/p"}}}}
	f := filepath.Join(t.TempDir(), "b.go")
	writeFile(t, f, "package b\nfunc mgmtBindings() []binding {\nreturn []binding{\n{Capability: \"x.interval\", Path: \"/api/p\", Valid: []any{60, 5}, Invalid: []any{}},\n}\n}\n"+harnessTests)
	if ps := checkBindings(head, f); !hasProblem(ps, "validation proof would be vacuous") {
		t.Fatalf("empty Invalid accepted: %v", ps)
	}
	base := []byte("package b\nfunc mgmtBindings() []binding { return []binding{{Capability: \"x.interval\", Valid: []any{60, 5}, Invalid: []any{0, 4, 3601}, Direct: true}} }\n")
	shrunk := []byte("package b\nfunc mgmtBindings() []binding { return []binding{{Capability: \"x.interval\", Valid: []any{60, 5}, Invalid: []any{0}}} }\n")
	ps := compareBindingVectors(base, shrunk, nil)
	if !hasProblem(ps, "Invalid probe values removed: 4, 3601") || !hasProblem(ps, "Direct switched off") {
		t.Fatalf("weakened vectors accepted: %v", ps)
	}
	if ps := compareBindingVectors(base, shrunk, map[string]bool{"x.interval": true}); len(ps) != 0 {
		t.Fatalf("an amended record should allow it: %v", ps)
	}
	grown := []byte("package b\nfunc mgmtBindings() []binding { return []binding{{Capability: \"x.interval\", Valid: []any{60, 5, 30}, Invalid: []any{0, 4, 3601, -1}, Direct: true}} }\n")
	if ps := compareBindingVectors(base, grown, nil); len(ps) != 0 {
		t.Fatalf("growing vectors rejected: %v", ps)
	}
}

// pinnedStdEnvAccessors is the set of exported standard-library functions in
// which a CALLER-supplied value decides which environment variable is read,
// computed by the same parameter-forwarding fixed point discovery uses, plus
// the accessors discovery handles explicitly. A Go upgrade that adds one
// fails TestASTRA3_StdEnvAccessorsArePinned until discovery handles it.
var pinnedStdEnvAccessors = []string{
	"os.Getenv",
	"os.LookupEnv",
	"syscall.Getenv",
}

// explicitlyHandled are accessors discovery treats specially rather than via
// parameter forwarding (whole-environment readers and expansion).
var explicitlyHandled = map[string]bool{"os.ExpandEnv": true, "os.Environ": true, "syscall.Environ": true, "os/exec.(Cmd).Environ": true}

func TestASTRA3_StdEnvAccessorsArePinned(t *testing.T) {
	cfg := &packages.Config{Mode: packages.NeedName | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo}
	pkgs, err := packages.Load(cfg, "std")
	if err != nil {
		t.Fatal(err)
	}
	d := &discoverer{}
	d.findSinks(pkgs)
	got := map[string]bool{}
	for o := range d.sinks {
		fn, ok := o.(*types.Func)
		if !ok || !fn.Exported() || fn.Pkg() == nil {
			continue
		}
		path := fn.Pkg().Path()
		if strings.Contains(path, "internal") || strings.Contains(path, "vendor") || strings.HasPrefix(path, "testing") {
			continue
		}
		got[objKey(fn)] = true
	}
	// Exported functions that use an env reader as a VALUE also let the
	// caller choose the variable (os.ExpandEnv passes os.Getenv to Expand).
	for _, p := range pkgs {
		if strings.Contains(p.PkgPath, "internal") || strings.Contains(p.PkgPath, "vendor") || strings.HasPrefix(p.PkgPath, "testing") {
			continue
		}
		for _, f := range p.Syntax {
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil || !fd.Name.IsExported() {
					continue
				}
				called := map[ast.Expr]bool{}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					if c, ok := n.(*ast.CallExpr); ok {
						called[ast.Unparen(c.Fun)] = true
					}
					return true
				})
				// A reader referenced without being called, qualified
				// (os.Getenv) or not (Getenv inside package os).
				selIdent := map[*ast.Ident]bool{}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					var id *ast.Ident
					var whole ast.Expr
					switch x := n.(type) {
					case *ast.SelectorExpr:
						selIdent[x.Sel] = true
						id, whole = x.Sel, x
					case *ast.Ident:
						if selIdent[x] {
							return true
						}
						id, whole = x, x
					default:
						return true
					}
					if called[whole] {
						return true
					}
					if o := p.TypesInfo.Uses[id]; o != nil && baseEnvSinks[objKey(o)] {
						got[objKey(p.TypesInfo.Defs[fd.Name])] = true
					}
					return true
				})
			}
		}
	}
	// Non-vacuity: the computation must find the accessors we know exist.
	for _, must := range []string{"os.Getenv", "os.LookupEnv", "os.ExpandEnv"} {
		if !got[must] {
			t.Fatalf("std scan did not find %s: the drift check would be vacuous (got %v)", must, got)
		}
	}
	t.Logf("computed std env accessors: %v", got)
	pinned := map[string]bool{}
	for _, k := range pinnedStdEnvAccessors {
		pinned[k] = true
	}
	var unhandled []string
	for k := range got {
		if !pinned[k] && !explicitlyHandled[k] {
			unhandled = append(unhandled, k)
		}
	}
	sort.Strings(unhandled)
	if len(unhandled) > 0 {
		t.Fatalf("standard-library env accessors discovery does not handle: %v", unhandled)
	}
}
