package surface

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"testing"
)

// stubFixture holds every shape of package-level initializer the
// out-of-checkout stub rewrites or must leave alone: typed, pointer, slice
// and map literals, a fixed-length array, unkeyed and keyed [...] arrays
// (with a constant-expression key), nested and elided literals, a
// multi-name spec, a function literal and an array length computed from a
// [...] literal inside a declared type, and len/cap of an array holding a
// call: such a len is not constant, and emptying the array would make it
// one (uint64(1) << 64 then overflows and invalidates the variable).
const stubFixture = `package fixture

type T struct{ A, B int }

const N = 4

var (
	typed    = T{A: 1, B: 2}
	ptr      = &T{1, 2}
	slice    = []int{1, 2, 3}
	m        = map[string]int{"a": 1}
	fixed    = [N]int{1, 2}
	open     = [...]string{"a", "b", "c"}
	keyed    = [...]string{5: "f", N: "e"}
	nested   = [...][]T{{{1, 2}}, {}}
	inKeyed  = [...]T{N + 1: {A: 1}}
	a, b     = [...]int{1}, []T{{}}
	fn       = func() int { return len([...]int{1, 2}) }
	arrLen   = len([...]byte{1, 2, 3})
	declared [len([...]int{1, 2})]int
	shift    = uint64(1) << len([64]int{g()})
	capped   = cap([...]int{g(), 2})
	ch       = make(chan int)
	paren    = uint64(1) << (len)([64]int{g()})
	parens   = uint64(1) << ((len)([64]int{g()}))
	twice    = uint64(1) << ((len))([64]int{g()})
	recv     = uint64(1) << (len)(&[64]int{<-ch})
	divisor  = 10 / ((cap)([1]int{g()}) - 1)
)

func F() []T { return []T{{1, 2}} }

func g() int { return 1 }
`

// scopeTypes type-checks one parsed file and returns the declared type of
// every package-level object, by name.
func scopeTypes(t *testing.T, fset *token.FileSet, f *ast.File) map[string]string {
	t.Helper()
	conf := types.Config{Error: func(error) {}}
	pkg, _ := conf.Check("fixture", fset, []*ast.File{f}, nil)
	out := map[string]string{}
	for _, n := range pkg.Scope().Names() {
		out[n] = types.ObjectString(pkg.Scope().Lookup(n), nil)
	}
	return out
}

func diffTypes(full, stub map[string]string) []string {
	var d []string
	for n, v := range full {
		if stub[n] != v {
			d = append(d, n+": "+v+" became "+stub[n])
		}
	}
	return d
}

// keptElements counts, per package-level variable, the composite-literal
// elements its initializer still holds outside len/cap operands (which the
// stub keeps whole by design).
func keptElements(f *ast.File) map[string]int {
	kept := map[string]int{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for _, v := range vs.Values {
				ast.Inspect(v, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok {
						if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && (id.Name == "len" || id.Name == "cap") {
							return false
						}
					}
					if lit, ok := n.(*ast.CompositeLit); ok {
						kept[vs.Names[0].Name] += len(lit.Elts)
					}
					return true
				})
			}
		}
	}
	return kept
}

// TestParseFile_OutsideStubKeepsEveryDeclaredType proves the stub parse of a
// file outside the checkout declares exactly the types a full parse does,
// while dropping the elements it exists to skip. Only a keyed [...] array
// keeps elements (its length follows from constant keys); the control shows
// the comparison sees the length change a naive emptying would make.
func TestParseFile_OutsideStubKeepsEveryDeclaredType(t *testing.T) {
	d := &discoverer{repo: t.TempDir()}
	outside := filepath.Join(t.TempDir(), "fixture.go")
	fullSet, stubSet := token.NewFileSet(), token.NewFileSet()
	full, err := parser.ParseFile(fullSet, outside, stubFixture, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	stub, err := d.parseFile(stubSet, outside, []byte(stubFixture))
	if err != nil {
		t.Fatal(err)
	}
	want := scopeTypes(t, fullSet, full)
	if diff := diffTypes(want, scopeTypes(t, stubSet, stub)); len(diff) > 0 {
		t.Fatalf("stub changed declared types: %v", diff)
	}
	if want["open"] != "var fixture.open [3]string" || want["keyed"] != "var fixture.keyed [6]string" ||
		want["shift"] != "var fixture.shift uint64" || want["twice"] != "var fixture.twice uint64" ||
		want["divisor"] != "var fixture.divisor int" {
		t.Fatalf("fixture no longer exercises [...] lengths: %v", want)
	}
	kept := keptElements(stub)
	for name, n := range kept {
		if n > 0 && name != "keyed" && name != "inKeyed" {
			t.Errorf("%s kept %d literal elements; the stub should drop them", name, n)
		}
	}

	// Control: emptying every literal, [...] arrays included, must be seen.
	naive, err := parser.ParseFile(stubSet, outside, stubFixture, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(naive, func(n ast.Node) bool {
		if lit, ok := n.(*ast.CompositeLit); ok {
			lit.Elts = nil
		}
		return true
	})
	if diff := diffTypes(want, scopeTypes(t, stubSet, naive)); len(diff) == 0 {
		t.Fatal("control: emptying [...] arrays changed no declared type; the comparison cannot see a length change")
	}
}

// TestParseFile_InsideCheckoutIsUnchanged proves files inside the checkout,
// the ones discovery analyses, keep every element.
func TestParseFile_InsideCheckoutIsUnchanged(t *testing.T) {
	repo := t.TempDir()
	d := &discoverer{repo: repo}
	f, err := d.parseFile(token.NewFileSet(), filepath.Join(repo, "fixture.go"), []byte(stubFixture))
	if err != nil {
		t.Fatal(err)
	}
	elts := 0
	ast.Inspect(f, func(n ast.Node) bool {
		if lit, ok := n.(*ast.CompositeLit); ok {
			elts += len(lit.Elts)
		}
		return true
	})
	if elts == 0 {
		t.Fatal("a file inside the checkout lost its literal elements")
	}
}
