package hafailover

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// Boundary: the failover history is a leaf owned by the application. Its only
// imports are "sync" and "time" (time for the timestamp form only: no clock);
// no package-level variable, no init func, no goroutine.

var allowedImports = map[string]bool{"sync": true, "time": true}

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
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == "time" && (sel.Sel.Name == "Now" || sel.Sel.Name == "Since" || sel.Sel.Name == "Until") {
				v = append(v, "clock: time."+sel.Sel.Name)
			}
		}
		return true
	})
	for _, decl := range f.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "init" {
			v = append(v, "implicit initialization")
		}
		if g, ok := decl.(*ast.GenDecl); ok && g.Tok == token.VAR {
			for _, s := range g.Specs {
				for _, n := range s.(*ast.ValueSpec).Names {
					v = append(v, "package state: "+n.Name)
				}
			}
		}
	}
	return v
}

func exportedTopLevel(source []byte) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", source, 0)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name.IsExported() {
				names = append(names, d.Name.Name)
			}
		case *ast.GenDecl:
			names = append(names, exportedSpecNames(d.Specs)...)
		}
	}
	return names, nil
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

func TestHAFailoverBoundary_NoAppImportsOrSharedState(t *testing.T) {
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
		names, err := exportedTopLevel(src)
		if err != nil {
			t.Fatal(err)
		}
		exported = append(exported, names...)
	}
	if checked < 2 {
		t.Fatalf("inspected %d production files, want doc.go and ring.go", checked)
	}
	sort.Strings(exported)
	want := "Event MaxEvents MaxReasonBytes Ring"
	if got := strings.Join(exported, " "); got != want {
		t.Fatalf("exported surface changed:\n got %s\nwant %s", got, want)
	}
}

func TestHAFailoverBoundary_RejectsRegressions(t *testing.T) {
	for name, src := range map[string]string{
		"root import":    `package hafailover; import "github.com/KidCarmi/Culvert"`,
		"sibling import": `package hafailover; import "github.com/KidCarmi/Culvert/internal/halease"`,
		"file I/O":       `package hafailover; import "os"`,
		"logging":        `package hafailover; import "log"`,
		"clock":          `package hafailover; import "time"; func f() { _ = time.Now() }`,
		"sentinel error": `package hafailover; import "errors"; var ErrX = errors.New("x")`,
		"package state":  "package hafailover; var held = map[string]int{}",
		"implicit init":  "package hafailover; func init() {}",
		"goroutine":      "package hafailover; func f() { go func() {}() }",
	} {
		t.Run(name, func(t *testing.T) {
			if len(boundaryViolations("r.go", []byte(src))) == 0 {
				t.Fatal("boundary accepted regression")
			}
		})
	}
	if got := boundaryViolations("ok.go", []byte(`package hafailover; import ("sync"; "time"); type r struct{ mu sync.Mutex }; func f(t time.Time) { _ = t.UTC() }`)); len(got) != 0 {
		t.Fatalf("the allowed imports were rejected: %v", got)
	}
	names, err := exportedTopLevel([]byte("package hafailover; type A int; const B, C = 1, 2; func D() {}; var E int; func (A) M() {}"))
	if err != nil || len(names) != 5 {
		t.Fatalf("export counter missed a deliberate 5-name surface: %v %v", names, err)
	}
}
