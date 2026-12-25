package defaultaction

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// Boundary: the default action's owner is a leaf. Its only import is
// "sync/atomic"; it has no package-level variable (the live Word belongs to
// the application), no init func and no goroutine. Its read methods are one
// atomic load each: no lock, no further call.

var allowedImports = map[string]bool{"sync/atomic": true}

// readMethods must each be a single atomic load of the word.
var readMethods = map[string]bool{"Load": true, "Allows": true, "Action": true}

func boundaryViolations(name string, source []byte) []string {
	f, err := parser.ParseFile(token.NewFileSet(), name, source, 0)
	if err != nil {
		return []string{err.Error()}
	}
	var v []string
	for _, imp := range f.Imports {
		if p := strings.Trim(imp.Path.Value, `"`); !allowedImports[p] {
			v = append(v, "dependency: "+p)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if _, ok := n.(*ast.GoStmt); ok {
			v = append(v, "goroutine")
		}
		return true
	})
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name.Name == "init" {
				v = append(v, "implicit initialization")
			}
			if d.Recv != nil && readMethods[d.Name.Name] {
				v = append(v, readPathViolations(d)...)
			}
		case *ast.GenDecl:
			if d.Tok == token.VAR {
				for _, s := range d.Specs {
					for _, n := range s.(*ast.ValueSpec).Names {
						v = append(v, "package state: "+n.Name)
					}
				}
			}
		}
	}
	return v
}

// readPathViolations reports a read method that is not exactly one call,
// w.v.Load(), possibly masked or converted.
func readPathViolations(fn *ast.FuncDecl) []string {
	var calls []string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
			if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "v" && sel.Sel.Name == "Load" {
				calls = append(calls, "load")
				return true
			}
			calls = append(calls, sel.Sel.Name)
			return true
		}
		if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "Action" {
			return true // a conversion, not a call
		}
		calls = append(calls, "call")
		return true
	})
	if len(calls) != 1 || calls[0] != "load" || len(fn.Body.List) != 1 {
		return []string{"read path " + fn.Name.Name + " is not one atomic load: " + strings.Join(calls, ",")}
	}
	return nil
}

func exportedSurface(source []byte) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", source, 0)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			names = append(names, exportedFuncName(d)...)
		case *ast.GenDecl:
			names = append(names, exportedSpecNames(d.Specs)...)
		}
	}
	return names, nil
}

// exportedFuncName is d's name, receiver-qualified for a method, when it is
// exported.
func exportedFuncName(d *ast.FuncDecl) []string {
	switch {
	case !d.Name.IsExported():
		return nil
	case d.Recv != nil:
		return []string{recvName(d) + "." + d.Name.Name}
	}
	return []string{d.Name.Name}
}

func exportedSpecNames(specs []ast.Spec) []string {
	var names []string
	for _, s := range specs {
		switch sp := s.(type) {
		case *ast.TypeSpec:
			if sp.Name.IsExported() {
				names = append(names, sp.Name.Name)
			}
		case *ast.ValueSpec:
			for _, n := range sp.Names {
				if n.IsExported() {
					names = append(names, n.Name)
				}
			}
		}
	}
	return names
}

func recvName(d *ast.FuncDecl) string {
	t := d.Recv.List[0].Type
	if st, ok := t.(*ast.StarExpr); ok {
		t = st.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return "?"
}

func TestDefaultActionBoundary_LeafWithOneLoadReads(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	var exported []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		src, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		checked++
		if got := boundaryViolations(e.Name(), src); len(got) != 0 {
			t.Errorf("%s: %v", e.Name(), got)
		}
		names, err := exportedSurface(src)
		if err != nil {
			t.Fatal(err)
		}
		exported = append(exported, names...)
	}
	if checked < 2 {
		t.Fatalf("inspected %d production files, want doc.go and defaultaction.go", checked)
	}
	sort.Strings(exported)
	want := "Action Action.String Allow Decide Deny Word Word.Action Word.Allows Word.Load Word.Set"
	if got := strings.Join(exported, " "); got != want {
		t.Fatalf("exported surface changed:\n got %s\nwant %s", got, want)
	}
}

func TestDefaultActionBoundary_RejectsRegressions(t *testing.T) {
	const word = "package defaultaction; import \"sync/atomic\"; type Word struct{ v atomic.Uint64 }; "
	for name, src := range map[string]string{
		"root import":    `package defaultaction; import "github.com/KidCarmi/Culvert"`,
		"sibling import": `package defaultaction; import "github.com/KidCarmi/Culvert/internal/obs"`,
		"lock":           `package defaultaction; import "sync"`,
		"logging":        `package defaultaction; import "log"`,
		"package state":  "package defaultaction; var live Word",
		"implicit init":  "package defaultaction; func init() {}",
		"goroutine":      "package defaultaction; func f() { go func() {}() }",
		"locked read":    word + "func (w *Word) Allows() bool { w.mu.RLock(); defer w.mu.RUnlock(); return w.v.Load()&1 == 1 }",
		"two loads":      word + "func (w *Word) Load() uint64 { _ = w.v.Load(); return w.v.Load() }",
		"indirect read":  word + "func (w *Word) Allows() bool { return w.read()&1 == 1 }",
		"no load":        word + "func (w *Word) Action() Action { return Deny }",
	} {
		t.Run(name, func(t *testing.T) {
			if len(boundaryViolations("r.go", []byte(src))) == 0 {
				t.Fatal("boundary accepted regression")
			}
		})
	}
	ok := word + "func (w *Word) Allows() bool { return w.v.Load()&1 == 1 }; func (w *Word) Action() Action { return Action(w.v.Load() & 1) }"
	if got := boundaryViolations("ok.go", []byte(ok)); len(got) != 0 {
		t.Fatalf("a one-load read was rejected: %v", got)
	}
	names, err := exportedSurface([]byte("package defaultaction; type A int; const B, C = 1, 2; func D() {}; func (A) M() {}; func (*A) n() {}"))
	if err != nil || strings.Join(names, " ") != "A B C D A.M" {
		t.Fatalf("surface counter missed a deliberate surface: %v %v", names, err)
	}
}
