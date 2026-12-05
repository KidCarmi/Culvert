package ancestry

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// Boundary: the record is a leaf owned by the application. Its only imports
// are standard-library encoding, "errors" and "fmt"; it has no package-level
// variable (no shared registry, no sentinel error value), no init func, no
// goroutine, and no I/O, clock or randomness (the application owns the file,
// the durable write and the lineage IDs).

var allowedImports = map[string]bool{"encoding/hex": true, "encoding/json": true, "errors": true, "fmt": true}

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

func TestAncestryBoundary_NoAppImportsOrSharedState(t *testing.T) {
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
		t.Fatalf("inspected %d production files, want doc.go and ancestry.go", checked)
	}
	sort.Strings(exported)
	want := "Absent Ancestor BeyondCapped BeyondClosed Capped Closed Decode Encode End FollowLeader Lineage MaxSegments MaxStoredSegments MaxTombstones Normal Open ParseLineage Record Resyncing Segment State Tombstone Unknown Verdict"
	if got := strings.Join(exported, " "); got != want {
		t.Fatalf("exported surface changed:\n got %s\nwant %s", got, want)
	}
}

func TestAncestryBoundary_RejectsRegressions(t *testing.T) {
	for name, src := range map[string]string{
		"root import":    `package ancestry; import "github.com/KidCarmi/Culvert"`,
		"sibling import": `package ancestry; import "github.com/KidCarmi/Culvert/internal/fileutil"`,
		"file I/O":       `package ancestry; import "os"`,
		"logging":        `package ancestry; import "log"`,
		"clock":          `package ancestry; import "time"`,
		"randomness":     `package ancestry; import "crypto/rand"`,
		"sentinel error": `package ancestry; import "errors"; var ErrX = errors.New("x")`,
		"package state":  "package ancestry; var held = map[string]int{}",
		"implicit init":  "package ancestry; func init() {}",
		"goroutine":      "package ancestry; func f() { go func() {}() }",
	} {
		t.Run(name, func(t *testing.T) {
			if len(boundaryViolations("r.go", []byte(src))) == 0 {
				t.Fatal("boundary accepted regression")
			}
		})
	}
	if got := boundaryViolations("ok.go", []byte(`package ancestry; import ("encoding/hex"; "encoding/json"; "errors"; "fmt"); func f() { _ = hex.EncodeToString; _ = json.Marshal; _ = errors.New; _ = fmt.Sprint }`)); len(got) != 0 {
		t.Fatalf("the allowed imports were rejected: %v", got)
	}
	names, err := exportedTopLevel([]byte("package ancestry; type A int; const B, C = 1, 2; func D() {}; var E int; func (A) M() {}"))
	if err != nil || len(names) != 5 {
		t.Fatalf("export counter missed a deliberate 5-name surface: %v %v", names, err)
	}
}
