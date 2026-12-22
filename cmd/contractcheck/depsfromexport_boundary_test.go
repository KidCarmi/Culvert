package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The export-data load mode (surface.Options.DepsFromExport, ADR-0067)
// compiles the analysed tree. The trusted product-contracts job runs this
// command on a pull request's tree and must never build it, so only tests may
// turn the mode on. These tests fail if any non-test Go file in the repository
// can: the command's one pass-through of surfaceDepsFromExport, which only
// TestMain sets, is the single allowed use.

const passThrough = "surfaceDepsFromExport"

// depsFromExportWrites returns every way f could turn the mode on.
func depsFromExportWrites(fset *token.FileSet, f *ast.File) []string {
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		if what := depsFromExportWrite(n); what != "" {
			out = append(out, fset.Position(n.Pos()).String()+": "+what)
		}
		return true
	})
	return out
}

func isDepsField(e ast.Expr) bool {
	s, ok := e.(*ast.SelectorExpr)
	return ok && s.Sel.Name == "DepsFromExport"
}

func isPassThrough(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == passThrough
}

// depsFromExportWrite names what n does to turn the mode on, or "".
func depsFromExportWrite(n ast.Node) string {
	switch x := n.(type) {
	case *ast.KeyValueExpr:
		if k, ok := x.Key.(*ast.Ident); ok && k.Name == "DepsFromExport" && !isPassThrough(x.Value) {
			return "sets DepsFromExport in a literal"
		}
	case *ast.AssignStmt:
		for _, l := range x.Lhs {
			if isDepsField(l) || isPassThrough(l) {
				return "assigns the export-data mode"
			}
		}
	case *ast.ValueSpec:
		return initializesPassThrough(x)
	case *ast.UnaryExpr:
		if x.Op == token.AND && (isDepsField(x.X) || isPassThrough(x.X)) {
			return "takes the address of the export-data switch"
		}
	case *ast.CompositeLit:
		return positionalOptions(x)
	case *ast.BasicLit:
		if x.Kind == token.STRING && strings.Contains(x.Value, "DepsFromExport") {
			return "names the field in a string (reflection)"
		}
	}
	return ""
}

func initializesPassThrough(x *ast.ValueSpec) string {
	for _, name := range x.Names {
		if name.Name == passThrough && len(x.Values) > 0 {
			return "initializes " + passThrough
		}
	}
	return ""
}

func positionalOptions(x *ast.CompositeLit) string {
	if typeName(x.Type) != "Options" || len(x.Elts) == 0 {
		return ""
	}
	if _, keyed := x.Elts[0].(*ast.KeyValueExpr); keyed {
		return ""
	}
	return "builds Options positionally"
}

func typeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return t.Sel.Name
	}
	return ""
}

func TestDepsFromExport_OnlyTestsSetIt(t *testing.T) {
	const repo = "../.."
	fset := token.NewFileSet()
	var scanned, passThroughs int
	err := filepath.WalkDir(repo, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			switch e.Name() {
			case ".git", "node_modules", "testdata", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(p) // #nosec G304,G122 -- a repository file under the walked tree
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, p, src, parser.SkipObjectResolution)
		if err != nil {
			return nil // not this test's concern; the build reports it
		}
		scanned++
		for _, w := range depsFromExportWrites(fset, f) {
			t.Errorf("non-test code can turn on the export-data load mode: %s", w)
		}
		passThroughs += strings.Count(string(src), "DepsFromExport: "+passThrough)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Non-vacuity: the walk read the repository and found the one allowed use.
	if scanned < 100 || passThroughs != 1 {
		t.Fatalf("scanned %d files, found %d pass-throughs of %s (want >= 100 and exactly 1)", scanned, passThroughs, passThrough)
	}
}

// Negative and positive controls of the detector itself.
func TestDepsFromExport_DetectorControls(t *testing.T) {
	const pre = "package p\n\nfunc f() {\n"
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		{"field assignment", "\topts.DepsFromExport = true\n", true},
		{"keyed literal", "\t_ = surface.Options{DepsFromExport: true}\n", true},
		{"keyed literal from another value", "\t_ = surface.Options{DepsFromExport: x}\n", true},
		{"pass-through variable assigned", "\tsurfaceDepsFromExport = true\n", true},
		{"address of the field", "\tp := &opts.DepsFromExport\n\t_ = p\n", true},
		{"address of the variable", "\tp := &surfaceDepsFromExport\n\t_ = p\n", true},
		{"positional literal", "\t_ = surface.Options{nil, nil, nil, true}\n", true},
		{"reflection by name", "\t_ = reflect.ValueOf(&o).Elem().FieldByName(\"DepsFromExport\")\n", true},
		{"the allowed pass-through", "\t_ = surface.Options{Variants: v, DepsFromExport: surfaceDepsFromExport}\n", false},
		{"a read", "\tif opts.DepsFromExport {\n\t}\n", false},
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", pre+c.body+"}\n", parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := len(depsFromExportWrites(fset, f)) > 0; got != c.want {
			t.Errorf("%s: flagged=%v, want %v", c.name, got, c.want)
		}
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", "package p\n\nvar surfaceDepsFromExport = true\n", parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if len(depsFromExportWrites(fset, f)) == 0 {
		t.Error("an initialized pass-through variable was not flagged")
	}
}
