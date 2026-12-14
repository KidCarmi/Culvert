package surface

// Permanent regressions for ASTRA round 3, which attacked the two
// class-level principles adopted after round 2 (closed-world references,
// runtime-consumed artifacts immutable by construction).

import (
	"go/ast"
	"go/types"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// Finding: os.ExpandEnv was not a declaration API; os.Expand with os.Getenv
// as the mapping was treated as a followed call although os is not analysed.
func TestASTRA3_ExpandEnvAndExpandAreDeclarations(t *testing.T) {
	ids := discoverFx(t, map[string]string{"main.go": `package main

import "os"

func main() {
	_ = os.ExpandEnv("${CULVERT_NEW_SETTING}") == "true"
	_ = os.ExpandEnv("$CULVERT_OTHER/x")
	_ = os.Expand("${CULVERT_THIRD}", os.Getenv)
	name := os.Args[0]
	_ = os.ExpandEnv(name)
}
`})
	requireIDs(t, ids,
		"env:fx:CULVERT_NEW_SETTING",
		"env:fx:CULVERT_OTHER",
		"env:fx:alias@main.main:Getenv", // reader passed to a function discovery does not analyse
		"env:fx:dynamic@main.main",      // non-constant ExpandEnv argument
	)
}

// Finding: `func init() { configSurfaces = append(configSurfaces, ...) }`
// added a row the gate never extracted. The registry must be provably
// read-only; read-only uses (range, field copies, &elem bound to a local that
// is only read, passing to an analysed function that only reads) must pass.
func TestASTRA3_RegistryMustBeReadOnly(t *testing.T) {
	const decl = `package main

type row struct {
	ID   string
	Tags []string
}

var configSurfaces = []row{{ID: "a"}}

func (r row) name() string { return r.ID }

func (r row) mut() { r.Tags[0] = "x" }

func ids(rs []row) (out []string) {
	for i := range rs {
		r := &rs[i]
		out = append(out, r.ID)
	}
	return out
}
`
	proofs := func(ids map[string]Decl) []string {
		var out []string
		for id, d := range ids {
			if strings.HasPrefix(id, "proof:fx:configSurfaces@") {
				out = append(out, id+": "+d.Detail)
			}
		}
		return out
	}
	ids := discoverFx(t, map[string]string{"main.go": decl + "\nfunc main() { _ = ids(configSurfaces); _ = len(configSurfaces); _ = configSurfaces[0].name() }\n"})
	if p := proofs(ids); len(p) != 0 {
		t.Fatalf("read-only uses flagged: %v", p)
	}
	requireIDs(t, ids, "surface:fx:a") // non-vacuity: the registry was read
	for name, body := range map[string]string{
		"init append":        "func init() { configSurfaces = append(configSurfaces, row{ID: \"b\"}) }\nfunc main() {}\n",
		"element write":      "func main() { configSurfaces[0].ID = \"x\" }\n",
		"alias then write":   "func main() { s := configSurfaces; s[0].ID = \"x\" }\n",
		"pointer then write": "func main() { r := &configSurfaces[0]; r.ID = \"x\" }\n",
		"callee writes":      "func mut(rs []row) { rs[0].ID = \"x\" }\nfunc main() { mut(configSurfaces) }\n",
		"shared slice field": "func main() { t := configSurfaces[0].Tags; t[0] = \"x\" }\n",
		"to std function":    "func main() { copy(configSurfaces, []row{}) }\n",
		"returned":           "func get() []row { return configSurfaces }\nfunc main() { _ = get() }\n",
		// Added with the production port: a value receiver copies the row
		// but shares its slices, so the method body is tracked.
		"value-receiver method": "func main() { configSurfaces[0].mut() }\n",
	} {
		ids := discoverFx(t, map[string]string{"main.go": decl + body})
		if len(proofs(ids)) == 0 {
			t.Errorf("%s: write not detected (no proof declaration)", name)
		}
	}
}

// Finding: emptying a binding's Invalid list made the validation and
// direct-path proofs vacuous.
func TestASTRA3_ProbeVectorsAreContract(t *testing.T) {
	head := &Manifest{Capabilities: []Capability{{ID: "x.interval", Class: ClassCustomerManaged,
		Surfaces: map[string]string{SurfaceAPIWrite: "proxy:PUT /api/p"}}}}
	src := []byte("package b\nfunc mgmtBindings() []binding {\nreturn []binding{\n{Capability: \"x.interval\", Path: \"/api/p\", Valid: []any{60, 5}, Invalid: []any{}},\n}\n}\n" + harnessTests)
	if ps := CheckBindings(head, "b.go", src); !hasProblem(ps, "validation proof would be vacuous") {
		t.Fatalf("empty Invalid accepted: %v", ps)
	}
	base := []byte("package b\nfunc mgmtBindings() []binding { return []binding{{Capability: \"x.interval\", Valid: []any{60, 5}, Invalid: []any{0, 4, 3601}, Direct: true}} }\n")
	shrunk := []byte("package b\nfunc mgmtBindings() []binding { return []binding{{Capability: \"x.interval\", Valid: []any{60, 5}, Invalid: []any{0}}} }\n")
	ps := CompareBindingVectors(base, shrunk, nil)
	if !hasProblem(ps, "Invalid probe values removed: 4, 3601") || !hasProblem(ps, "Direct switched off") {
		t.Fatalf("weakened vectors accepted: %v", ps)
	}
	if ps := CompareBindingVectors(base, shrunk, map[string]bool{"x.interval": true}); len(ps) != 0 {
		t.Fatalf("an amended record should allow it: %v", ps)
	}
	grown := []byte("package b\nfunc mgmtBindings() []binding { return []binding{{Capability: \"x.interval\", Valid: []any{60, 5, 30}, Invalid: []any{0, 4, 3601, -1}, Direct: true}} }\n")
	if ps := CompareBindingVectors(base, grown, nil); len(ps) != 0 {
		t.Fatalf("growing vectors rejected: %v", ps)
	}
}

// Design §16.6, last row: a row that declares it changes traffic handling
// (Traffic) makes the harness probe the real proxy; switching it off would
// silently drop that proof, so it is held against the base like Direct.
func TestBindingTrafficIsContract(t *testing.T) {
	base := []byte("package b\nfunc mgmtBindings() []binding { return []binding{{Capability: \"x.action\", Valid: []any{1, 2}, Invalid: []any{0}, Traffic: true}} }\n")
	off := []byte("package b\nfunc mgmtBindings() []binding { return []binding{{Capability: \"x.action\", Valid: []any{1, 2}, Invalid: []any{0}}} }\n")
	if ps := CompareBindingVectors(base, off, nil); !hasProblem(ps, "x.action: Traffic switched off") {
		t.Fatalf("Traffic switched off without a record was accepted: %v", ps)
	}
	if ps := CompareBindingVectors(base, off, map[string]bool{"x.action": true}); len(ps) != 0 {
		t.Fatalf("an approved amended record should allow it: %v", ps)
	}
	if ps := CompareBindingVectors(off, base, nil); len(ps) != 0 {
		t.Fatalf("switching Traffic on was refused: %v", ps)
	}
	if rows := parseRows(base); !rows["x.action"].Traffic || parseRows(off)["x.action"].Traffic {
		t.Fatalf("the row read for an approval digest does not carry Traffic: %+v / %+v", rows, parseRows(off))
	}
}

// TestASTRA3_StdEnvAccessorsArePinned computes the exported standard-library
// functions in which a CALLER-supplied value decides which environment
// variable is read (the same parameter-forwarding fixed point discovery uses,
// plus functions that use an env reader as a value) and fails when one is not
// handled by discovery: a Go upgrade that adds an accessor fails here until
// discovery covers it. The declaration-API set is computed and pinned, never
// only hand-maintained (design §15, round 3).
func TestASTRA3_StdEnvAccessorsArePinned(t *testing.T) {
	cfg := &packages.Config{Mode: packages.NeedName | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo, Env: testOptions().Env}
	pkgs, err := packages.Load(cfg, "std")
	if err != nil {
		t.Fatal(err)
	}
	d := &discoverer{sinks: map[types.Object]map[int]bool{}}
	d.findSinks(pkgs)
	got := map[string]bool{}
	for o := range d.sinks {
		if fn, ok := o.(*types.Func); ok && fn.Exported() && fn.Pkg() != nil && publicStd(fn.Pkg().Path()) {
			got[objKey(fn)] = true
		}
	}
	for _, p := range pkgs {
		if publicStd(p.PkgPath) {
			valueUsers(p, got)
		}
	}
	// Non-vacuity: the computation must find the accessors known to exist.
	// Its first version only looked for qualified references and, inside
	// package os, found nothing new while passing.
	for _, must := range []string{"os.Getenv", "os.LookupEnv", "os.ExpandEnv"} {
		if !got[must] {
			t.Fatalf("std scan did not find %s: the drift check would be vacuous (got %v)", must, got)
		}
	}
	var unhandled []string
	for k := range got {
		if !baseEnvSinks[k] && !environReaders[k] && k != expandEnv {
			unhandled = append(unhandled, k)
		}
	}
	sort.Strings(unhandled)
	if len(unhandled) > 0 {
		t.Fatalf("standard-library env accessors discovery does not handle: %v", unhandled)
	}
}

func publicStd(path string) bool {
	return !strings.Contains(path, "internal") && !strings.Contains(path, "vendor") && !strings.HasPrefix(path, "testing")
}

// valueUsers marks exported functions of p that reference an env reader
// without calling it, qualified (os.Getenv) or not (Getenv inside os).
func valueUsers(p *packages.Package, got map[string]bool) {
	for _, f := range p.Syntax {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || !fd.Name.IsExported() {
				continue
			}
			called := map[ast.Expr]bool{}
			selIdent := map[*ast.Ident]bool{}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					called[ast.Unparen(x.Fun)] = true
				case *ast.SelectorExpr:
					selIdent[x.Sel] = true
				}
				return true
			})
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				var id *ast.Ident
				var whole ast.Expr
				switch x := n.(type) {
				case *ast.SelectorExpr:
					id, whole = x.Sel, x
				case *ast.Ident:
					if selIdent[x] {
						return true
					}
					id, whole = x, x
				default:
					return true
				}
				if o := p.TypesInfo.Uses[id]; o != nil && !called[whole] && baseEnvSinks[objKey(o)] {
					got[objKey(p.TypesInfo.Defs[fd.Name])] = true
				}
				return true
			})
		}
	}
}
