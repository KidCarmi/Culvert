package logcursor

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// Boundary: the cursor codec is a leaf. Standard-library encoding and hashing
// only; no package-level variable, no init func, no goroutine, no clock.

var allowedImports = map[string]bool{
	"crypto/sha256": true, "encoding/base64": true, "encoding/hex": true,
	"encoding/json": true, "net/url": true, "strconv": true,
}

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

func exportedTopLevel(f *ast.File) []string {
	var names []string
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name.IsExported() {
				names = append(names, d.Name.Name)
			}
		case *ast.GenDecl:
			for _, s := range d.Specs {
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
		}
	}
	return names
}

func TestLogCursorBoundary_NoAppImportsOrSharedState(t *testing.T) {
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
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), src, 0)
		if err != nil {
			t.Fatal(err)
		}
		exported = append(exported, exportedTopLevel(f)...)
	}
	if checked < 2 {
		t.Fatalf("inspected %d production files, want doc.go and cursor.go", checked)
	}
	sort.Strings(exported)
	want := "Cursor Decode Encode ErrMalformed ErrMismatch Error Fingerprint MaxLen"
	if got := strings.Join(exported, " "); got != want {
		t.Fatalf("exported surface changed:\n got %s\nwant %s", got, want)
	}
}

func TestLogCursorBoundary_RejectsRegressions(t *testing.T) {
	for name, src := range map[string]string{
		"root import":    `package logcursor; import "github.com/KidCarmi/Culvert"`,
		"sibling import": `package logcursor; import "github.com/KidCarmi/Culvert/internal/logstore"`,
		"http":           `package logcursor; import "net/http"`,
		"clock":          `package logcursor; import "time"`,
		"sentinel var":   `package logcursor; import "errors"; var ErrX = errors.New("x")`,
		"package state":  "package logcursor; var params = []string{}",
		"implicit init":  "package logcursor; func init() {}",
		"goroutine":      "package logcursor; func f() { go func() {}() }",
	} {
		t.Run(name, func(t *testing.T) {
			if len(boundaryViolations("r.go", []byte(src))) == 0 {
				t.Fatal("boundary accepted regression")
			}
		})
	}
	if got := boundaryViolations("ok.go", []byte(`package logcursor; import ("net/url"; "strconv"); const c = 1; func f(q url.Values) string { return strconv.Itoa(len(q)) }`)); len(got) != 0 {
		t.Fatalf("the allowed imports were rejected: %v", got)
	}
}
