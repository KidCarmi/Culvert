package geoip

// guard_wall_test.go — CHAOS-150's structural gate.
//
// Containment that guards one call site leaks through the next one somebody
// adds. CHAOS-74 learned this on the category store: with only Lookup guarded, a
// latched store still had Stats and BulkWrite reaching the damaged database
// from the feed syncer's goroutine. This engine has exactly ONE call that reads
// the memory mapping today, and the whole design rests on that being true, so
// the claim is checked by parsing the package rather than asserted in a comment.
//
// It also closes, for this package, the blind spot CHAOS-149 §10.9 recorded in
// the sibling walls: they scan METHODS only (`fn.Recv == nil` skip), so a
// package-level helper reaching the store would pass. This engine's state is
// package-level, so the wall scans every function declaration — methods,
// package-level functions and function literals alike.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// guardCalls arm containment. A function literal passed directly to one of them
// is GUARDED.
var guardCalls = map[string]bool{"read": true, "readForLoad": true}

// mappingReads name every call that reads the `.mmdb` memory mapping.
//
//   - Country: geoip2's accessor; walks the search tree and decodes the data
//     section straight out of the mapped region (maxminddb reader.go →
//     node.go). Every other geoip2 accessor (City, ASN, …) would be the same
//     hazard; the engine calls none of them, and adding one unguarded must fail
//     this wall, so they are listed too.
//   - Open: maps the file and then decodes the metadata section out of the
//     mapping before it returns.
//
// Metadata() is deliberately NOT here: geoip2/maxminddb decode the metadata
// into a plain struct field at open time, so reading it back touches no mapped
// page. readerBuildTime depends on that and is covered by
// TestReaderBuildTimeTouchesNoMapping below.
var mappingReads = map[string]bool{
	"Country":          true,
	"City":             true,
	"Enterprise":       true,
	"ASN":              true,
	"ConnectionType":   true,
	"Domain":           true,
	"ISP":              true,
	"AnonymousIP":      true,
	"Lookup":           true,
	"LookupNetwork":    true,
	"LookupOffset":     true,
	"Networks":         true,
	"NetworksWithin":   true,
	"Open":             true,
	"FromBytes":        true,
	"Verify":           true,
	"Decode":           true,
	"DecodeDeprecated": true,
}

// packageFiles parses the package's non-test sources.
func packageFiles(t *testing.T) (fset *token.FileSet, files map[string]*ast.File) {
	t.Helper()
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset = token.NewFileSet()
	out := map[string]*ast.File{}
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		out[name] = f
	}
	if len(out) == 0 {
		t.Fatal("no non-test sources found; the wall would pass vacuously")
	}
	return fset, out
}

// inGuardClosure reports whether the ancestor stack contains a function literal
// passed directly as an argument to one of guardCalls.
func inGuardClosure(stack []ast.Node) bool {
	for i := len(stack) - 1; i > 0; i-- {
		lit, ok := stack[i].(*ast.FuncLit)
		if !ok {
			continue
		}
		call, ok := stack[i-1].(*ast.CallExpr)
		if !ok {
			continue
		}
		fn, ok := call.Fun.(*ast.Ident)
		if !ok || !guardCalls[fn.Name] {
			continue
		}
		for _, arg := range call.Args {
			if arg == lit {
				return true
			}
		}
	}
	return false
}

// mappingReadOwners is the exact set of functions allowed to contain a mapping
// read. An allowlist, not a count: a refactor that moves a read into a new
// helper has to say so here, and a read that disappears from one of these is
// visible as a missing entry rather than as a number that still adds up.
var mappingReadOwners = map[string]string{
	"lookup":        "geoCache.lookup — db.Country, the engine's one hot-path mapping read",
	"openContained": "geoip2.Open — maps the file and decodes metadata out of the mapping",
}

// enclosingFunc returns the name of the innermost function DECLARATION on the
// ancestor stack, so a read inside a closure is attributed to the function that
// owns the closure.
func enclosingFunc(stack []ast.Node) string {
	for i := len(stack) - 1; i >= 0; i-- {
		if fn, ok := stack[i].(*ast.FuncDecl); ok {
			return fn.Name.Name
		}
	}
	return ""
}

// TestNoUnguardedMappingRead fails the build if any call that reads the
// database's memory mapping sits outside a containment closure, and if a
// mapping read appears in a function that is not on the allowlist. A new
// accessor, a "quick" direct lookup, or a refactor that hoists db.Country out
// of the closure all land here instead of in a customer's crash.
func TestNoUnguardedMappingRead(t *testing.T) {
	fset, files := packageFiles(t)
	found := map[string]bool{}
	for _, f := range files {
		var stack []ast.Node
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !mappingReads[sel.Sel.Name] {
				return true
			}
			// geoiptest and the storeguard/obs helpers are not the reader.
			if pkg, ok := sel.X.(*ast.Ident); ok && (pkg.Name == "storeguard" || pkg.Name == "obs" || pkg.Name == "geoiptest") {
				return true
			}
			owner := enclosingFunc(stack)
			if !inGuardClosure(stack) {
				t.Errorf("%s: %s in %s reads the .mmdb mapping outside a containment closure; "+
					"wrap it in read(resolvedPath, func() error { ... }) — see faultguard.go",
					fset.Position(call.Pos()), sel.Sel.Name, owner)
				return true
			}
			if _, allowed := mappingReadOwners[owner]; !allowed {
				t.Errorf("%s: %s reads the .mmdb mapping from %s, which is not on mappingReadOwners; "+
					"add it with the reason, or move the read back to an owner that is", fset.Position(call.Pos()), sel.Sel.Name, owner)
				return true
			}
			found[owner] = true
			return true
		})
	}
	for owner, why := range mappingReadOwners {
		if !found[owner] {
			t.Errorf("mappingReadOwners lists %s (%s) but the wall found no guarded mapping read there; "+
				"either the read moved and the list is stale, or the wall stopped scanning what it claims to", owner, why)
		}
	}
}
