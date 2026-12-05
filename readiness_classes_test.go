package main

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// readinessRowNamesInSource returns every /ready row name the package's
// non-test source writes (`checks["<name>"] = …`), and whether a
// `checks["state_file_"+kind]` row is written.
func readinessRowNamesInSource(t *testing.T) (names map[string]bool, stateFilePrefix bool) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	names = map[string]bool{}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if as, ok := n.(*ast.AssignStmt); ok {
				for _, lhs := range as.Lhs {
					if noteReadinessRowKey(t, fset, lhs, names) {
						stateFilePrefix = true
					}
				}
			}
			return true
		})
	}
	return names, stateFilePrefix
}

// noteReadinessRowKey records the row name lhs writes when it is
// `checks[<string key>]`, and reports a `checks["state_file_"+kind]` write.
// Any other index (checks[i] on a slice of diagnostics rows) is not a row.
func noteReadinessRowKey(t *testing.T, fset *token.FileSet, lhs ast.Expr, names map[string]bool) (stateFilePrefix bool) {
	t.Helper()
	ix, ok := lhs.(*ast.IndexExpr)
	if !ok {
		return false
	}
	if id, ok := ix.X.(*ast.Ident); !ok || id.Name != "checks" {
		return false
	}
	switch k := ix.Index.(type) {
	case *ast.BasicLit:
		if s, err := strconv.Unquote(k.Value); err == nil {
			names[s] = true
		}
	case *ast.BinaryExpr:
		if lit, ok := k.X.(*ast.BasicLit); ok {
			if s, err := strconv.Unquote(lit.Value); err == nil && s == readinessStateFilePrefix {
				return true
			}
		}
		t.Errorf("%s: a readiness row name built in a way this test cannot read", fset.Position(k.Pos()))
	}
	return false
}

// TestReadiness_EveryRowIsClassified: every row the source can write has a
// class in readinessRowClass, and the table names no row the source no longer
// writes. A new row cannot ship without deciding what its failure means for
// the node and for maintenance (contract UPG-901).
func TestReadiness_EveryRowIsClassified(t *testing.T) {
	names, prefix := readinessRowNamesInSource(t)
	if len(names) < len(readinessRowClass) || !prefix {
		t.Fatalf("found %d row names (state_file_ prefix %v), want at least %d: the scan is not reading the source", len(names), prefix, len(readinessRowClass))
	}
	var unclassified, stale []string
	for n := range names {
		if _, ok := readinessRowClass[n]; !ok {
			unclassified = append(unclassified, n)
		}
	}
	for n := range readinessRowClass {
		if !names[n] {
			stale = append(stale, n)
		}
	}
	sort.Strings(unclassified)
	sort.Strings(stale)
	if len(unclassified) > 0 {
		t.Errorf("readiness rows with no class in readiness_classes.go: %v", unclassified)
	}
	if len(stale) > 0 {
		t.Errorf("readiness_classes.go classifies rows the source never writes: %v", stale)
	}
	for n, c := range readinessRowClass {
		if c != readinessCritical && c != readinessDegraded && c != readinessAdvisory {
			t.Errorf("row %q has class %q, not critical, degraded or advisory", n, c)
		}
	}
	if got := readinessClassOf("state_file_ui_users"); got != readinessDegraded {
		t.Errorf("state_file_* class = %q, want degraded", got)
	}
}

// TestReadiness_CriticalIsTheFormerGatingSet: the critical rows are exactly
// the rows whose failure made the default verdict 503 before classes existed.
// Widening it changes an external interface (load balancers, Kubernetes) and
// what fails every maintenance gate; narrowing it lets a node that cannot
// serve be called ready. Either needs an amended UPG-901.
func TestReadiness_CriticalIsTheFormerGatingSet(t *testing.T) {
	want := []string{"clamav", "config_snapshot_validator", "session_secret", "shutdown", "startup"}
	var got []string
	for n, c := range readinessRowClass {
		if c == readinessCritical {
			got = append(got, n)
		}
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("critical rows = %v, want %v", got, want)
	}
}

// TestReadiness_DefaultVerdictIsTheCriticalRows: the default verdict fails
// exactly when a critical row fails, whatever the other rows say, and every
// row is stamped with its class.
func TestReadiness_DefaultVerdictIsTheCriticalRows(t *testing.T) {
	all := func(failing string) map[string]*readinessCheck {
		m := map[string]*readinessCheck{"state_file_cluster": {Status: "ok"}}
		for n := range readinessRowClass {
			m[n] = &readinessCheck{Status: "ok"}
		}
		if failing != "" {
			m[failing].Status = "fail"
		}
		return m
	}
	if m := all(""); !classifyReadiness(m) {
		t.Error("all rows ok: not ready")
	}
	for name := range all("") {
		m := all(name)
		ready := classifyReadiness(m)
		if critical := readinessClassOf(name) == readinessCritical; ready == critical {
			t.Errorf("only %q (class %s) failing: ready = %v", name, readinessClassOf(name), ready)
		}
		for n, c := range m {
			if c.Class != readinessClassOf(n) {
				t.Errorf("row %q stamped %q, want %q", n, c.Class, readinessClassOf(n))
			}
		}
	}
}

// TestHandleReady_RowsCarryTheirClass: the body names each row's class, so a
// probe (the maintenance agent) can tell a degraded row from a critical one
// without a table of its own.
func TestHandleReady_RowsCarryTheirClass(t *testing.T) {
	w := httptest.NewRecorder()
	handleReady(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ready", http.NoBody))
	var rep struct {
		Status string `json:"status"`
		Checks map[string]struct {
			Status string `json:"status"`
			Class  string `json:"class"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatalf("body: %v %s", err, w.Body.String())
	}
	if len(rep.Checks) == 0 {
		t.Fatal("no rows")
	}
	for n, c := range rep.Checks {
		if c.Class != readinessClassOf(n) {
			t.Errorf("row %q: class %q, want %q", n, c.Class, readinessClassOf(n))
		}
	}
	if pl, ok := rep.Checks["policy_loaded"]; !ok || pl.Class != readinessAdvisory {
		t.Errorf("policy_loaded = %+v, want an advisory row", pl)
	}
}
