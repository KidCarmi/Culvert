package gatealert

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// Boundary: the alert engine is a leaf owned by the application. Its only
// imports are "strconv", "sync" and "time" (durations and the passed-in
// time; never time.Now); it has no package-level variable, no init func, no
// goroutine, and no dispatch, subscription index or clock of its own.

var allowedImports = map[string]bool{"strconv": true, "sync": true, "time": true}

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

func TestGateAlertBoundary_NoAppImportsOrSharedState(t *testing.T) {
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
		t.Fatalf("inspected %d production files, want doc.go and gatealert.go", checked)
	}
	sort.Strings(exported)
	want := "Alert ClearFor Counts Engine EventContradiction EventNotAncestry EventRecovered Hysteresis"
	if got := strings.Join(exported, " "); got != want {
		t.Fatalf("exported surface changed:\n got %s\nwant %s", got, want)
	}
}

func TestGateAlertBoundary_RejectsRegressions(t *testing.T) {
	for name, src := range map[string]string{
		"root import":    `package gatealert; import "github.com/KidCarmi/Culvert"`,
		"sibling import": `package gatealert; import "github.com/KidCarmi/Culvert/internal/alerts"`,
		"file I/O":       `package gatealert; import "os"`,
		"logging":        `package gatealert; import "log"`,
		"clock":          `package gatealert; import "time"; func f() { _ = time.Now() }`,
		"clock since":    `package gatealert; import "time"; func f(t time.Time) { _ = time.Since(t) }`,
		"package state":  "package gatealert; var held = map[string]int{}",
		"implicit init":  "package gatealert; func init() {}",
		"goroutine":      "package gatealert; func f() { go func() {}() }",
	} {
		t.Run(name, func(t *testing.T) {
			if len(boundaryViolations("r.go", []byte(src))) == 0 {
				t.Fatal("boundary accepted regression")
			}
		})
	}
	if got := boundaryViolations("ok.go", []byte(`package gatealert; import ("strconv"; "sync"; "time"); func f(now time.Time) { _ = strconv.Itoa; var mu sync.Mutex; mu.Lock(); _ = now.Add(time.Minute) }`)); len(got) != 0 {
		t.Fatalf("the allowed imports were rejected: %v", got)
	}
	names, err := exportedTopLevel([]byte("package gatealert; type A int; const B, C = 1, 2; func D() {}; var E int; func (A) M() {}"))
	if err != nil || len(names) != 5 {
		t.Fatalf("export counter missed a deliberate 5-name surface: %v %v", names, err)
	}
}
