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
		if got := credentialBcryptCost(); got != bcrypt.MinCost {
			t.Fatalf("TestMain did not lower the cost: credentialBcryptCost() = %d, want bcrypt.MinCost", got)
		}
		check(t, bcrypt.MinCost)
	})
	t.Run("production cost", func(t *testing.T) {
		withProductionBcryptCost(t)
		check(t, bcrypt.DefaultCost)
	})
}

// bcryptCostViolations reports every way a non-test source could lower or
// bypass the production cost: storing to the override, or generating a hash
// with any cost other than credentialBcryptCost() (dummyBcryptHashFor, which
// takes the cost as its parameter, is the one exception).
func bcryptCostViolations(fset *token.FileSet, file *ast.File) []string {
	var out []string
	for _, decl := range file.Decls {
		fn, isFunc := decl.(*ast.FuncDecl)
		inDummy := isFunc && fn.Name.Name == "dummyBcryptHashFor"
		ast.Inspect(decl, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if v := bcryptCostCallViolation(call, inDummy); v != "" {
				out = append(out, fset.Position(call.Pos()).String()+": "+v)
			}
			return true
		})
	}
	return out
}

// bcryptCostCallViolation classifies one call for bcryptCostViolations.
func bcryptCostCallViolation(call *ast.CallExpr, inDummy bool) string {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	x, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	if x.Name == "credentialBcryptCostOverride" && sel.Sel.Name != "Load" {
		return "credentialBcryptCostOverride." + sel.Sel.Name
	}
	if x.Name != "bcrypt" || sel.Sel.Name != "GenerateFromPassword" || len(call.Args) != 2 {
		return ""
	}
	if id, ok := call.Args[1].(*ast.Ident); ok && inDummy && id.Name == "cost" {
		return ""
	}
	if c, ok := call.Args[1].(*ast.CallExpr); ok && len(c.Args) == 0 {
		if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "credentialBcryptCost" {
			return ""
		}
	}
	return "bcrypt.GenerateFromPassword not at credentialBcryptCost()"
}

// TestBcryptCost_ProductionNeverLowersTheCost is the wall that makes the test
// binary's lower cost safe: no non-test file in this package stores to the
// override or hashes a credential at any cost but credentialBcryptCost(). It
// carries its own CONTROL, so a predicate that matches nothing cannot pass.
func TestBcryptCost_ProductionNeverLowersTheCost(t *testing.T) {
	const control = `package main
func lowersIt() { credentialBcryptCostOverride.Store(4) }
func hardCodes(p string) { _, _ = bcrypt.GenerateFromPassword([]byte(p), bcrypt.MinCost) }
var atInit, _ = bcrypt.GenerateFromPassword([]byte("x"), 4)
func dummyBcryptHashFor(cost int) []byte { h, _ := bcrypt.GenerateFromPassword(nil, cost); return h }
func fine(p string) { _, _ = bcrypt.GenerateFromPassword([]byte(p), credentialBcryptCost()) }
`
	cfset := token.NewFileSet()
	cf, err := parser.ParseFile(cfset, "control.go", control, 0)
	if err != nil {
		t.Fatalf("parse control: %v", err)
	}
	if got := bcryptCostViolations(cfset, cf); len(got) != 3 {
		t.Fatalf("control: the predicate found %d violations, want 3 (a Store, a hard-coded cost, a package-level hash): %v", len(got), got)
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
