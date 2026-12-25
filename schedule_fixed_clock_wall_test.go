package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// TestScheduleTests_BoundsAreNotDerivedFromTheWallClock is a wall: no root
// test may read time.Now() and also call matchSchedule, which matches against
// its own time.Now().
//
// Such a test builds its window from one reading of the clock and is judged
// against another. Five tests had that shape. They skipped at certain UTC hours
// or weekdays, raced a minute or midnight rollover, and exercised a
// different overnight half depending on the hour. So two identical CI runs
// either side of midnight reported different skip sets: run 50553708753 skipped
// TestMatchSchedule_BoundaryEndExclusive, which its reference had passed
// (CI-REDESIGN §29). A test that needs a particular time of day passes a fixed
// instant to matchScheduleAt (scheduleTestAt).
func TestScheduleTests_BoundsAreNotDerivedFromTheWallClock(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var offenders []string
	for _, f := range files {
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		for _, d := range af.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			if readsWallClockAndMatchesAgainstIt(fn.Body) {
				offenders = append(offenders, f+":"+fn.Name.Name)
			}
		}
	}
	if len(offenders) != 0 {
		t.Fatalf("tests read time.Now() and call matchSchedule (which reads the clock again): "+
			"pass a fixed instant to matchScheduleAt instead: %v", offenders)
	}
}

// readsWallClockAndMatchesAgainstIt reports whether a body calls both
// time.Now and matchSchedule.
func readsWallClockAndMatchesAgainstIt(body *ast.BlockStmt) bool {
	readsNow, callsWallMatcher := false, false
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			if fun.Name == "matchSchedule" {
				callsWallMatcher = true
			}
		case *ast.SelectorExpr:
			if pkg, ok := fun.X.(*ast.Ident); ok && pkg.Name == "time" && fun.Sel.Name == "Now" {
				readsNow = true
			}
		}
		return true
	})
	return readsNow && callsWallMatcher
}
