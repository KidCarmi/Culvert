package upstream

// chaos133_predicate_ownership_test.go — CHAOS-133: the ownership boundary
// that makes the defect unrepeatable, pinned at the SOURCE rather than at a
// behaviour.
//
// The behavioural gates beside this one prove that today's List and Effective
// do not spend a breaker's retry window. They cannot prove that the NEXT
// read-only surface will not, because the transitioning call is still
// reachable: Proxy.CB is an exported field and CircuitBreaker.Allow is an
// exported method, so any new caller can take the state machine step by
// asking what looks like a question. That is exactly how the defect arrived:
// Pool.List and Pool.Effective were written against the predicate the request
// path already had.
//
// The sibling breaker guards the same boundary with prose —
// cdr_breaker.go's Available says "every liveness, status, UI and diagnostic
// caller must use this, never Reserve/Allow", and each of its four call sites
// repeats "non-consuming" inline. Prose is what this package had too (the
// half-open arm said "allow the probe request") and it is not a gate. This is.
//
// The rule: inside this package, the TRANSITIONING breaker call may appear
// only in CircuitBreaker.Allow (the one-value wrapper) and Proxy.eligible
// (the request path's predicate, which owns the count and the log line), and
// the read-only surfaces must reach the breaker through eligibleView.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// chaos133Package parses every non-test file of this package.
//
// One ParseFile per entry rather than parser.ParseDir, which is deprecated
// (SA1019) precisely because it ignores build tags when grouping files into
// packages. This package has none, so enumerating the directory is exact
// here, and the gate asserts it found something so a future split into
// build-tagged files cannot silently empty the inventory and pass.
func chaos133Package(t *testing.T) (*token.FileSet, []*ast.File) {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, perr := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if perr != nil {
			t.Fatalf("ParseFile %s: %v", name, perr)
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		t.Fatal("no non-test source files found: the gate would pass by inspecting nothing")
	}
	return fset, files
}

// enclosingFunc names the function declaration containing pos.
func enclosingFunc(files []*ast.File, pos token.Pos) string {
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if pos < fd.Pos() || pos > fd.End() {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) == 1 {
				name = recvTypeName(fd.Recv.List[0].Type) + "." + name
			}
			return name
		}
	}
	return "<file scope>"
}

func recvTypeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return recvTypeName(t.X)
	case *ast.Ident:
		return t.Name
	}
	return "?"
}

// TestChaos133_OnlyTheRequestPathCallsTheTransitioningPredicate pins who may
// take the open→half-open step.
func TestChaos133_OnlyTheRequestPathCallsTheTransitioningPredicate(t *testing.T) {
	fset, files := chaos133Package(t)

	// Callers permitted to reach the transitioning breaker call.
	allowedBreakerCallers := map[string]string{
		"CircuitBreaker.Allow": "the one-value wrapper over AllowRequest",
		"Proxy.eligible":       "the request path's predicate; it owns the count and the log line",
	}
	// Callers permitted to reach the transitioning PROXY predicate.
	allowedEligibleCallers := map[string]string{
		"Pool.Next": "the only caller that can produce the outcome the transition collects",
	}

	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			where := enclosingFunc(files, call.Pos())
			pos := fset.Position(call.Pos())
			switch sel.Sel.Name {
			case "Allow", "AllowRequest":
				// Matched by method NAME, not by resolved type: this package
				// has no other Allow, and if one is ever added, failing here
				// is the right outcome — whoever adds it names it in the
				// allowlist below with the reason it is safe, which is the
				// decision this gate exists to force.
				if _, okCaller := allowedBreakerCallers[where]; !okCaller {
					t.Errorf("%s: %s calls the TRANSITIONING breaker predicate %s().\n"+
						"  Only %v may. A read-only surface must use CircuitBreaker.Permits:\n"+
						"  calling Allow here spends the open→half-open transition that exists to\n"+
						"  authorize ONE retry REQUEST, so the request it was saved for is never\n"+
						"  sent and the circuit field reports this caller's own side effect\n"+
						"  (CHAOS-133).", pos, where, sel.Sel.Name, keysOf(allowedBreakerCallers))
				}
			case "eligible":
				if _, okCaller := allowedEligibleCallers[where]; !okCaller {
					t.Errorf("%s: %s calls Proxy.eligible, which CHANGES breaker state.\n"+
						"  Only %v may; every read-only surface must use Proxy.eligibleView,\n"+
						"  which returns the identical verdict with no write (CHAOS-133).\n"+
						"  If this is an unrelated method that happens to be called `eligible`,\n"+
						"  add its caller to allowedEligibleCallers with the reason it is safe.",
						pos, where, keysOf(allowedEligibleCallers))
				}
			}
			return true
		})
	}
}

// TestChaos133_StatusSurfacesUseTheViewPredicate is the positive half: the two
// read-only surfaces must actually reach the breaker, through eligibleView.
// Without it, a surface that simply stopped asking would pass the gate above.
func TestChaos133_StatusSurfacesUseTheViewPredicate(t *testing.T) {
	_, files := chaos133Package(t)
	want := map[string]bool{"Pool.List": false, "Pool.Effective": false}

	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "eligibleView" {
				return true
			}
			if where := enclosingFunc(files, call.Pos()); want[where] == false {
				if _, tracked := want[where]; tracked {
					want[where] = true
				}
			}
			return true
		})
	}
	for fn, found := range want {
		if !found {
			t.Errorf("%s does not call Proxy.eligibleView: the status surface either "+
				"stopped reporting the breaker's verdict at all (so Eligible, usable_count "+
				"and OK no longer mean what /api/diagnose documents) or went back to the "+
				"transitioning predicate under another name (CHAOS-133)", fn)
		}
	}
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
