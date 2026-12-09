package surface

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/KidCarmi/Culvert/internal/contracts"
)

// testChecker validates behavioural test references: Go tests against the
// tree, frontend tests against the frontend extract.
type testChecker struct {
	tree     fs.FS
	frontend *Frontend
}

func isFrontendTest(file string) bool {
	for _, suf := range []string{".spec.ts", ".test.ts", ".spec.tsx", ".test.tsx"} {
		if strings.HasSuffix(file, suf) {
			return true
		}
	}
	return false
}

// check reports why a test reference is not usable, or "".
func (tc *testChecker) check(t TestRef) string {
	if isFrontendTest(t.File) {
		return tc.checkFrontendTest(t)
	}
	if !strings.HasSuffix(t.File, "_test.go") {
		return fmt.Sprintf("%q is not a _test.go file", t.File)
	}
	src, err := fs.ReadFile(tc.tree, path.Clean(t.File))
	if err != nil {
		return fmt.Sprintf("test file %q is missing", t.File)
	}
	// A file the default build leaves out holds tests the ordinary run never
	// executes; same rule as the product contracts registry.
	if ok, err := contracts.InDefaultBuild(tc.tree, path.Clean(t.File)); err != nil || !ok {
		return fmt.Sprintf("test file %q is excluded from the default build", t.File)
	}
	file, err := parser.ParseFile(token.NewFileSet(), t.File, src, parser.SkipObjectResolution)
	if err != nil {
		return fmt.Sprintf("test file %q does not parse: %v", t.File, err)
	}
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == t.Name && fd.Body != nil {
			if why := notRunnableTest(file, fd); why != "" {
				return why
			}
			if via := reachableSkip(tc.tree, path.Dir(path.Clean(t.File)), fd); via != "" {
				return fmt.Sprintf("test %s can skip itself (%s)", t.Name, via)
			}
			return ""
		}
	}
	return fmt.Sprintf("test %s is not defined in %s", t.Name, t.File)
}

// notRunnableTest reports why go test would not run fd as a test, or "":
// the name must be Test or TestXxx with Xxx not starting with a lower-case
// letter, and the declaration exactly func TestXxx(t *testing.T): no type
// parameters, one non-variadic parameter of type *testing.T (by the file's
// own name for the "testing" import), no results. go test itself only
// checks for *T or *x.T; a stricter rule fails closed.
func notRunnableTest(file *ast.File, fd *ast.FuncDecl) string {
	name := fd.Name.Name
	rest, ok := strings.CutPrefix(name, "Test")
	if r, _ := utf8.DecodeRuneInString(rest); !ok || (rest != "" && unicode.IsLower(r)) {
		return fmt.Sprintf("%s is not a test function go test runs (want Test or TestXxx, Xxx not starting with a lower-case letter)", name)
	}
	ft := fd.Type
	params := ft.Params.List
	if ft.TypeParams.NumFields() != 0 || ft.Results.NumFields() != 0 || len(params) != 1 || len(params[0].Names) > 1 || !isTestingT(file, params[0].Type) {
		return fmt.Sprintf("%s has the wrong signature: must be func %s(t *testing.T)", name, name)
	}
	return ""
}

// isTestingT reports whether e is *testing.T under the file's own name for
// the "testing" import (bare *T when it is dot-imported).
func isTestingT(file *ast.File, e ast.Expr) bool {
	star, ok := e.(*ast.StarExpr)
	if !ok {
		return false
	}
	switch x := star.X.(type) {
	case *ast.SelectorExpr:
		pkg, ok := x.X.(*ast.Ident)
		return ok && pkg.Name != "_" && x.Sel.Name == "T" && importsTestingAs(file, pkg.Name)
	case *ast.Ident:
		return x.Name == "T" && importsTestingAs(file, ".")
	}
	return false
}

func importsTestingAs(file *ast.File, local string) bool {
	for _, imp := range file.Imports {
		name := "testing"
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if p, err := strconv.Unquote(imp.Path.Value); err == nil && p == "testing" && name == local {
			return true
		}
	}
	return false
}

func (tc *testChecker) checkFrontendTest(t TestRef) string {
	if tc.frontend == nil {
		return fmt.Sprintf("frontend test %q cannot be validated: no frontend extract was supplied", t.Name)
	}
	switch tc.frontend.Tests[frontendTestKey(t.File, t.Name)] {
	case "runs":
		return ""
	case "skippable":
		return fmt.Sprintf("frontend test %q can skip itself", t.Name)
	}
	return fmt.Sprintf("frontend test %q is not declared in %s", t.Name, t.File)
}

func frontendTestKey(file, title string) string { return file + "\x00" + title }

// reachableSkip reports how a registered test can reach a Skip, Skipf or
// SkipNow: in its own body, or through any function, method or package-level
// function literal of the same package directory it references,
// transitively (ASTRA rounds 1 and 2). References are matched by NAME, which
// is conservative for method values and interface calls. Calls into other
// packages are not followed (design §13.8): the race lane's -json skip check
// covers that residual.
func reachableSkip(tree fs.FS, dir string, root *ast.FuncDecl) string {
	funcs := packageBodies(tree, dir)
	seen := map[*ast.BlockStmt]bool{}
	var visit func(body *ast.BlockStmt, trail string) string
	visit = func(body *ast.BlockStmt, trail string) string {
		if seen[body] {
			return ""
		}
		seen[body] = true
		found := ""
		ast.Inspect(body, func(n ast.Node) bool {
			if found != "" {
				return false
			}
			name := refName(n)
			if name == "" {
				return true
			}
			if name == "Skip" || name == "Skipf" || name == "SkipNow" {
				found = trail + name
				return false
			}
			for _, b := range funcs[name] {
				if via := visit(b, trail+name+" -> "); via != "" {
					found = via
					return false
				}
			}
			return true
		})
		return found
	}
	return visit(root.Body, "")
}

func refName(n ast.Node) string {
	switch x := n.(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.Ident:
		return x.Name
	}
	return ""
}

// packageBodies indexes, by name, every function and method body and every
// function literal in a package-level variable of the .go files in dir.
func packageBodies(tree fs.FS, dir string) map[string][]*ast.BlockStmt {
	funcs := map[string][]*ast.BlockStmt{}
	entries, _ := fs.ReadDir(tree, dir)
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		src, err := fs.ReadFile(tree, path.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), src, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		for _, d := range f.Decls {
			indexDecl(funcs, d)
		}
	}
	return funcs
}

func indexDecl(funcs map[string][]*ast.BlockStmt, d ast.Decl) {
	switch x := d.(type) {
	case *ast.FuncDecl:
		if x.Body != nil {
			funcs[x.Name.Name] = append(funcs[x.Name.Name], x.Body)
		}
	case *ast.GenDecl:
		// `var skipSurface = func(t *testing.T) { t.SkipNow() }`, reached
		// through t.Run(name, skipSurface) (ASTRA round 2).
		for _, sp := range x.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, v := range vs.Values {
				if i >= len(vs.Names) {
					continue
				}
				name := vs.Names[i].Name
				ast.Inspect(v, func(n ast.Node) bool {
					if fl, ok := n.(*ast.FuncLit); ok {
						funcs[name] = append(funcs[name], fl.Body)
					}
					return true
				})
			}
		}
	}
}
