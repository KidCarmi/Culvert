package main

// release_dispatch_wake_test.go — pins how apiReleaseDispatch waits for its
// worker (CI-REDESIGN §29).
//
// The handler used to wait in a two-case select on `applied` and `done`. When
// the worker had already applied AND finished by the time the handler reached
// the select, both cases were ready and Go picked one at random. Both arms
// answered 202, so the reply was right, but which code ran was a coin flip.
// That made the coverage evidence of identical runs differ
// (release_api.go:774). The wait is now one channel, closed once by whichever
// comes first, and the reply is decided by appliedFlag after it.
//
// The reply itself is covered behaviorally elsewhere: 202 for an applied op
// (TestReleaseAPI_DispatchSuccess and the CHAOS-75 after-apply tests) and the
// pre-apply answers (TestReleaseAPI_ApplyFailureBeforeOpIsError,
// TestCHAOS75_DispatchWorkerPanicBeforeApply_Answers500). What no behavioral
// test can pin is the absence of the random choice, because a test cannot
// steer select. So this wall pins the structure.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// TestReleaseDispatch_ReplyWaitIsNotARandomSelect: in the handler's own body
// (the worker goroutine excluded), no select may have more than one
// communication case. Reintroducing `select { case <-applied: … case <-done: … }`
// brings back the random choice between ready cases and fails here.
func TestReleaseDispatch_ReplyWaitIsNotARandomSelect(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "release_api.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse release_api.go: %v", err)
	}
	var handler *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "apiReleaseDispatch" && fd.Body != nil {
			handler = fd
		}
	}
	if handler == nil {
		t.Fatal("apiReleaseDispatch not found in release_api.go — update this wall if it moved")
	}

	sawWake := false
	ast.Inspect(handler.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false // the worker goroutine and callbacks: not the handler's wait
		case *ast.SelectStmt:
			if comm := len(x.Body.List); comm > 1 {
				t.Errorf("%s: apiReleaseDispatch waits in a select with %d cases — when more than one "+
					"is ready Go picks at random, so the code that answers the request is a coin flip; "+
					"wait on the single wake channel and decide the reply from appliedFlag",
					fset.Position(x.Pos()), comm)
			}
		case *ast.UnaryExpr:
			if id, ok := x.X.(*ast.Ident); ok && x.Op == token.ARROW && id.Name == "wake" {
				sawWake = true
			}
		}
		return true
	})
	if !sawWake {
		t.Error("apiReleaseDispatch no longer receives from `wake` — update this wall to the new wait")
	}
}
