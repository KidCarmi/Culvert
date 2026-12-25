package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// bcryptProductionCostRun reports whether this test binary runs every test at
// production bcrypt cost (CULVERT_TEST_BCRYPT_COST=production). The same run
// seals CA bundles at the production PBKDF2 count (main_test.go TestMain).
func bcryptProductionCostRun() bool {
	return os.Getenv("CULVERT_TEST_BCRYPT_COST") == "production"
}

// withProductionBcryptCost makes credential hashing use productionBcryptCost
// for the rest of t, for tests whose contract is the cost of a comparison.
//
// t.Setenv is the guard: it panics in a parallel test, and a parallel sibling
// restoring the override early would silently hand this test the cheap cost.
func withProductionBcryptCost(t *testing.T) {
	t.Helper()
	t.Setenv("CULVERT_TEST_PRODUCTION_BCRYPT_COST", "1")
	prev := credentialBcryptCostOverride.Swap(0)
	t.Cleanup(func() { credentialBcryptCostOverride.Store(prev) })
}

// TestBcryptCost_ProductionCostIsDefaultCost pins the production value and
// that an unset override means production cost.
func TestBcryptCost_ProductionCostIsDefaultCost(t *testing.T) {
	if productionBcryptCost != bcrypt.DefaultCost {
		t.Fatalf("productionBcryptCost = %d, want bcrypt.DefaultCost (%d)", productionBcryptCost, bcrypt.DefaultCost)
	}
	withProductionBcryptCost(t)
	if got := credentialBcryptCost(); got != bcrypt.DefaultCost {
		t.Fatalf("credentialBcryptCost() with no override = %d, want %d", got, bcrypt.DefaultCost)
	}
}

// TestBcryptCost_EveryCredentialWriteUsesTheSeam proves the seam reaches every
// place a credential hash is generated, and that the RISK-008 equaliser costs
// what a stored hash costs, at both the test cost and production cost. If a
// write path bypassed the seam, the production half would still pass but the
// MinCost half would not, and vice versa for a path hard-coding MinCost.
func TestBcryptCost_EveryCredentialWriteUsesTheSeam(t *testing.T) {
	check := func(t *testing.T, want int) {
		t.Helper()
		c := newTestConfig()
		if err := c.SetAuth("legacy", "Passw0rd1"); err != nil {
			t.Fatalf("SetAuth: %v", err)
		}
		if err := c.SetUIUser("ui", "Passw0rd1", RoleAdmin); err != nil {
			t.Fatalf("SetUIUser: %v", err)
		}
		if err := c.SetUIUser("changed", "Passw0rd1", RoleViewer); err != nil {
			t.Fatalf("SetUIUser: %v", err)
		}
		if err := c.ChangeUIUserPassword("changed", "Passw0rd2", RoleViewer); err != nil {
			t.Fatalf("ChangeUIUserPassword: %v", err)
		}
		c.mu.RLock()
		hashes := map[string][]byte{
			"SetAuth legacy hash":   c.passHash,
			"SetAuth roster mirror": c.uiUsers["legacy"].passHash,
			"SetUIUser":             c.uiUsers["ui"].passHash,
			"ChangeUIUserPassword":  c.uiUsers["changed"].passHash,
			"RISK-008 equaliser":    dummyBcryptHashFor(credentialBcryptCost()),
		}
		c.mu.RUnlock()
		for site, h := range hashes {
			got, err := bcrypt.Cost(h)
			if err != nil {
				t.Fatalf("%s: bcrypt.Cost: %v", site, err)
			}
			if got != want {
				t.Errorf("%s hashed at cost %d, want %d", site, got, want)
			}
		}
		if _, ok := c.VerifyUIUser("changed", "Passw0rd2"); !ok {
			t.Error("the changed password does not verify")
		}
	}
	t.Run("test binary cost", func(t *testing.T) {
		want := bcrypt.MinCost
		if bcryptProductionCostRun() {
			want = bcrypt.DefaultCost
		}
		if got := credentialBcryptCost(); got != want {
			t.Fatalf("TestMain set the wrong cost: credentialBcryptCost() = %d, want %d (production-cost run: %v)", got, want, bcryptProductionCostRun())
		}
		check(t, want)
	})
	t.Run("production cost", func(t *testing.T) {
		withProductionBcryptCost(t)
		check(t, bcrypt.DefaultCost)
	})
}

// bcryptCostViolations reports every way a non-test source could lower or
// bypass the production cost. Every reference is suspect unless it has an
// allowed shape, so a new spelling (a method value, &override, an alias
// import, a cheaper equaliser) is a violation rather than invisible:
//   - credentialBcryptCostOverride only as the receiver of a direct .Load();
//   - bcrypt imported under its own name, and bcrypt.GenerateFromPassword
//     only called directly, at credentialBcryptCost() (dummyBcryptHashFor,
//     which takes the cost as its parameter, is the one exception);
//   - dummyBcryptHashFor only called, at credentialBcryptCost() or
//     productionBcryptCost, so the RISK-008 equaliser costs what a stored
//     hash costs.
func bcryptCostViolations(fset *token.FileSet, file *ast.File) []string {
	var out []string
	report := func(n ast.Node, msg string) { out = append(out, fset.Position(n.Pos()).String()+": "+msg) }
	for _, imp := range file.Imports {
		if imp.Path.Value == `"golang.org/x/crypto/bcrypt"` && imp.Name != nil && imp.Name.Name != "bcrypt" {
			report(imp, "bcrypt imported as "+imp.Name.Name)
		}
	}
	calls, allowed := bcryptSeamIndex(file)
	for _, decl := range file.Decls {
		fn, isFunc := decl.(*ast.FuncDecl)
		inDummy := isFunc && fn.Name.Name == "dummyBcryptHashFor"
		ast.Inspect(decl, func(n ast.Node) bool {
			var v string
			switch e := n.(type) {
			case *ast.Ident:
				if !allowed[e] {
					v = bcryptSeamIdentViolation(e, calls[e])
				}
			case *ast.SelectorExpr:
				v = bcryptHashSelectorViolation(e, calls[e], inDummy)
			}
			if v != "" {
				report(n, v)
			}
			return true
		})
	}
	return out
}

// bcryptSeamIndex maps each call's callee to the call, and lists the
// identifiers that are allowed outright: declarations of the seam's names
// and the receiver of a direct credentialBcryptCostOverride.Load().
func bcryptSeamIndex(file *ast.File) (calls map[ast.Expr]*ast.CallExpr, allowed map[*ast.Ident]bool) {
	calls = map[ast.Expr]*ast.CallExpr{}
	allowed = map[*ast.Ident]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		switch e := n.(type) {
		case *ast.CallExpr:
			fun := ast.Unparen(e.Fun)
			calls[fun] = e
			if sel, ok := fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Load" {
				if x, ok := sel.X.(*ast.Ident); ok {
					allowed[x] = true
				}
			}
		case *ast.ValueSpec:
			for _, name := range e.Names {
				allowed[name] = true
			}
		case *ast.FuncDecl:
			allowed[e.Name] = true
		}
		return true
	})
	return calls, allowed
}

// bcryptSeamIdentViolation classifies a reference to one of the seam's names
// that is not a declaration or an override .Load() receiver.
func bcryptSeamIdentViolation(id *ast.Ident, call *ast.CallExpr) string {
	switch id.Name {
	case "credentialBcryptCostOverride":
		return "credentialBcryptCostOverride used other than as .Load()"
	case "dummyBcryptHashFor":
		if call == nil {
			return "dummyBcryptHashFor used as a value"
		}
		if len(call.Args) == 1 && (isIdentNamed(call.Args[0], "productionBcryptCost") || isCredentialCostCall(call.Args[0])) {
			return ""
		}
		return "dummyBcryptHashFor not at credentialBcryptCost() or productionBcryptCost"
	}
	return ""
}

// bcryptHashSelectorViolation classifies a bcrypt.GenerateFromPassword
// reference: it must be called directly, at credentialBcryptCost().
func bcryptHashSelectorViolation(sel *ast.SelectorExpr, call *ast.CallExpr, inDummy bool) string {
	if !isIdentNamed(sel.X, "bcrypt") || sel.Sel.Name != "GenerateFromPassword" {
		return ""
	}
	if call == nil {
		return "bcrypt.GenerateFromPassword used as a value"
	}
	if len(call.Args) == 2 && (isCredentialCostCall(call.Args[1]) || (inDummy && isIdentNamed(call.Args[1], "cost"))) {
		return ""
	}
	return "bcrypt.GenerateFromPassword not at credentialBcryptCost()"
}

func isIdentNamed(e ast.Expr, name string) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	return ok && id.Name == name
}

func isCredentialCostCall(e ast.Expr) bool {
	c, ok := ast.Unparen(e).(*ast.CallExpr)
	return ok && len(c.Args) == 0 && isIdentNamed(c.Fun, "credentialBcryptCost")
}

// TestBcryptCost_ProductionNeverLowersTheCost is the wall that makes the test
// binary's lower cost safe: no non-test file in this package stores to the
// override or hashes a credential at any cost but credentialBcryptCost(). It
// carries its own CONTROL, so a predicate that matches nothing cannot pass.
func TestBcryptCost_ProductionNeverLowersTheCost(t *testing.T) {
	const control = `package main
import (
	"golang.org/x/crypto/bcrypt"
	b2 "golang.org/x/crypto/bcrypt"
)
var credentialBcryptCostOverride atomic.Int32
func lowersIt() { credentialBcryptCostOverride.Store(4) }
func viaPointer() { (&credentialBcryptCostOverride).Store(4) }
func viaMethodValue() { f := credentialBcryptCostOverride.Store; f(4) }
func hardCodes(p string) { _, _ = bcrypt.GenerateFromPassword([]byte(p), bcrypt.MinCost) }
var atInit, _ = bcrypt.GenerateFromPassword([]byte("x"), 4)
func hashValue() { g := bcrypt.GenerateFromPassword; _, _ = g(nil, 4) }
func cheapEqualiser() { _ = dummyBcryptHashFor(bcrypt.MinCost) }
func equaliserValue() { e := dummyBcryptHashFor; _ = e(4) }
func dummyBcryptHashFor(cost int) []byte { h, _ := bcrypt.GenerateFromPassword(nil, cost); return h }
func fine(p string) { _, _ = bcrypt.GenerateFromPassword([]byte(p), credentialBcryptCost()) }
func reads() int { return int(credentialBcryptCostOverride.Load()) }
var _ = dummyBcryptHashFor(productionBcryptCost)
func equalises() { _ = dummyBcryptHashFor(credentialBcryptCost()) }
`
	cfset := token.NewFileSet()
	cf, err := parser.ParseFile(cfset, "control.go", control, 0)
	if err != nil {
		t.Fatalf("parse control: %v", err)
	}
	// The alias import, three override writes, three bad hash calls or
	// values, and two bad equaliser uses; the last five lines are allowed.
	if got := bcryptCostViolations(cfset, cf); len(got) != 9 {
		t.Fatalf("control: the predicate found %d violations, want 9: %v", len(got), got)
	}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	seen := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name) // #nosec G304 -- a source file of this package, from a fixed glob
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		seen++
		for _, v := range bcryptCostViolations(fset, f) {
			t.Errorf("%s: production must hash credentials at credentialBcryptCost() and never store to its override", v)
		}
	}
	if seen == 0 {
		t.Fatal("no non-test sources were inspected")
	}
}

// TestBcryptCost_OverrideIgnoredOutsideATestBinary is the runtime barrier's
// proof: with the override set, a process that is not a test binary still
// hashes at productionBcryptCost. It covers a write the source wall cannot
// see, such as one through //go:linkname in a production build.
func TestBcryptCost_OverrideIgnoredOutsideATestBinary(t *testing.T) {
	t.Setenv("CULVERT_TEST_PRODUCTION_BCRYPT_COST", "1") // serial: the override is process-wide
	prev := credentialBcryptCostOverride.Swap(int32(bcrypt.MinCost))
	t.Cleanup(func() { credentialBcryptCostOverride.Store(prev) })
	if got := bcryptCostFor(false); got != productionBcryptCost {
		t.Fatalf("outside a test binary: cost = %d, want %d", got, productionBcryptCost)
	}
	if got := bcryptCostFor(true); got != bcrypt.MinCost {
		t.Fatalf("inside a test binary: cost = %d, want the override %d", got, bcrypt.MinCost)
	}
}

// TestBcryptCost_ReleaseGateRunsAtProductionCost pins the one whole-module run
// at production cost: security-release-gate.yml's tests-race (release tags,
// weekly, dispatch) must set CULVERT_TEST_BCRYPT_COST=production on the step
// that runs the root module under the race detector. Without it, no run would
// hash at production cost outside the tests that restore it themselves.
func TestBcryptCost_ReleaseGateRunsAtProductionCost(t *testing.T) {
	steps := workflowStepsByJob(t, securityWorkflowPath)[securityRaceJob]
	found := 0
	for _, st := range steps {
		if len(wholeModuleRaceRuns([]map[string]interface{}{st})) == 0 {
			continue
		}
		found++
		env, _ := st["env"].(map[string]interface{})
		if got := toStr(env["CULVERT_TEST_BCRYPT_COST"]); got != "production" {
			t.Errorf("%s %s: the whole-module race step sets CULVERT_TEST_BCRYPT_COST=%q, want \"production\"", securityWorkflowPath, securityRaceJob, got)
		}
	}
	if found != 1 {
		t.Fatalf("%s %s: found %d whole-module race steps, want 1 (the selector is stale)", securityWorkflowPath, securityRaceJob, found)
	}
}
