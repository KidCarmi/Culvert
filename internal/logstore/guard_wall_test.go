package logstore

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"
)

// guardCalls are the Store methods that arm memory-fault containment (and, for
// access and view, the degraded refusal). A closure passed directly to one of
// them is GUARDED: `view` wraps its closure in `access`, which wraps it in
// `storeguard.ContainFault`.
var guardCalls = map[string]bool{"access": true, "contain": true, "view": true}

// guardedOnlyHelpers may touch s.db outside a guard closure because they are
// reachable ONLY from inside one. The wall checks that claim: every call to
// them must sit inside a guard closure or inside another helper on this list.
// Empty today — every badger access in this package sits inside a guard
// closure — and kept so a future helper has a reasoned home rather than an
// exemption bolted onto the wall.
var guardedOnlyHelpers = map[string]string{}

// noBadgerAccess are exported methods that must never touch badger at all.
// Each carries the reason it needs no guard.
var noBadgerAccess = map[string]string{
	"Encrypted":        "reports an immutable open-time flag",
	"BytesUsed":        "reads one atomic",
	"Degraded":         "reads one atomic; must stay answerable on a dead store",
	"Faults":           "reads two atomics; must stay answerable on a dead store",
	"SetCancelJanitor": "records a cancel func",
	"SetRetention":     "writes two atomics",
	"RetentionDays":    "reads one atomic",
	"RetentionMaxGB":   "reads one atomic",
	"Add":              "queues on a channel; the write itself happens in flushBatch",
}

// delegatesToGuarded are exported methods that reach badger only through
// another method of this type. The wall requires the NAMED target to arm a
// guard, so the delegation is verified rather than asserted.
var delegatesToGuarded = map[string]string{
	"RunRetention": "CleanupBytes",
	"QueryPage":    "QueryPageWithBudget",
}

// storeMethods parses the package's non-test sources and returns every method
// declared on *Store.
func storeMethods(t *testing.T) map[string]*ast.FuncDecl {
	t.Helper()
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*ast.FuncDecl{}
	fset := token.NewFileSet()
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 || fn.Body == nil {
				continue
			}
			star, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			if id, ok := star.X.(*ast.Ident); ok && id.Name == "Store" {
				out[fn.Name.Name] = fn
			}
		}
	}
	return out
}

func recvName(fn *ast.FuncDecl) string {
	if names := fn.Recv.List[0].Names; len(names) == 1 {
		return names[0].Name
	}
	return ""
}

// inGuardClosure reports whether the innermost-first ancestor stack contains a
// function literal passed directly as an argument to recv.access / recv.contain
// / recv.view.
func inGuardClosure(stack []ast.Node, recv string) bool {
	for i := len(stack) - 1; i > 0; i-- {
		lit, ok := stack[i].(*ast.FuncLit)
		if !ok {
			continue
		}
		call, ok := stack[i-1].(*ast.CallExpr)
		if !ok {
			continue
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !guardCalls[sel.Sel.Name] {
			continue
		}
		if id, ok := sel.X.(*ast.Ident); !ok || id.Name != recv {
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

// inspectWithStack walks n, calling visit with each node and its ancestors.
func inspectWithStack(n ast.Node, visit func(node ast.Node, stack []ast.Node)) {
	var stack []ast.Node
	ast.Inspect(n, func(node ast.Node) bool {
		if node == nil {
			stack = stack[:len(stack)-1]
			return false
		}
		visit(node, stack)
		stack = append(stack, node)
		return true
	})
}

// recvSelector reports whether node is recv.<field> and returns field.
func recvSelector(node ast.Node, recv string) (string, bool) {
	sel, ok := node.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Name != recv {
		return "", false
	}
	return sel.Sel.Name, true
}

// TestStore_EveryBadgerAccessIsGuarded is the CHAOS-149 wall, and it is the
// sibling store's hard-won lesson applied before the same bill arrives here:
// containment that guards one method leaks through the others (CHAOS-74's own
// correction, where a latched catdb still reached badger through Stats and
// BulkWrite and SIGBUS'd on a goroutine with no guard).
//
// Any reference to s.db must sit inside a closure passed to access/contain/view,
// or in a helper that is itself reachable only from inside one, and every
// exported method must arm the guard, delegate to a method that does, or be on
// the reasoned noBadgerAccess list. A new method that touches badger any other
// way fails here.
func TestStore_EveryBadgerAccessIsGuarded(t *testing.T) {
	methods := storeMethods(t)
	if len(methods) == 0 {
		t.Fatal("found no Store methods; the wall is not looking at the right sources")
	}
	usesGuard := map[string]bool{}
	touchesDB := map[string]bool{}
	for name, fn := range methods {
		usesGuard[name], touchesDB[name] = scanMethod(t, name, fn)
	}
	for name := range guardedOnlyHelpers {
		if methods[name] == nil {
			t.Errorf("guardedOnlyHelpers lists %s, which no longer exists; prune the list", name)
		}
	}
	for name, target := range delegatesToGuarded {
		if methods[name] == nil {
			t.Errorf("delegatesToGuarded lists %s, which no longer exists; prune the list", name)
			continue
		}
		if methods[target] == nil {
			t.Errorf("%s is recorded as delegating to %s, which no longer exists", name, target)
			continue
		}
		if !usesGuard[target] && delegatesToGuarded[target] == "" {
			t.Errorf("%s delegates to %s, which no longer arms the guard", name, target)
		}
	}
	checkExportedClassification(t, usesGuard, touchesDB)
}

// scanMethod reports whether the method arms a guard and whether it touches
// s.db, flagging any s.db reference or guarded-only helper call that is not
// inside an access/contain/view closure.
func scanMethod(t *testing.T, name string, fn *ast.FuncDecl) (usesGuard, touchesDB bool) {
	t.Helper()
	recv := recvName(fn)
	if recv == "" {
		return false, false
	}
	_, isHelper := guardedOnlyHelpers[name]
	inspectWithStack(fn.Body, func(node ast.Node, stack []ast.Node) {
		field, ok := recvSelector(node, recv)
		if !ok {
			return
		}
		guarded := isHelper || inGuardClosure(stack, recv)
		switch {
		case field == "db":
			touchesDB = true
			if !guarded {
				t.Errorf("%s touches s.db outside an access/contain/view closure", name)
			}
		case guardCalls[field]:
			usesGuard = true
		case guardedOnlyHelpers[field] != "" && !guarded:
			t.Errorf("%s calls guarded-only helper %s outside an access/contain/view closure", name, field)
		}
	})
	return usesGuard, touchesDB
}

// checkExportedClassification requires every exported method to arm the guard,
// to delegate to a recorded method that does, or to be on noBadgerAccess and
// provably not reach badger.
func checkExportedClassification(t *testing.T, usesGuard, touchesDB map[string]bool) {
	t.Helper()
	typ := reflect.TypeOf(&Store{})
	for i := 0; i < typ.NumMethod(); i++ {
		name := typ.Method(i).Name
		_, exempt := noBadgerAccess[name]
		_, delegates := delegatesToGuarded[name]
		switch {
		case exempt && (touchesDB[name] || usesGuard[name]):
			t.Errorf("%s is on noBadgerAccess but reaches badger; route it through access instead", name)
		case exempt || delegates:
		case !usesGuard[name]:
			t.Errorf("exported method %s neither goes through access/contain/view, nor delegates to a recorded guarded method, nor is on the reasoned noBadgerAccess list", name)
		}
	}
}

// TestStore_DegradedStoreNeverReachesBadger mirrors the reproduction — latch,
// then query, stats, purge and write — without a real SIGBUS, so it runs on
// every platform. The store has NO badger handle at all, so any method that
// touched badger after the latch would nil-dereference, and a nil dereference
// is a plain panic that ContainFault re-raises rather than contains. Passing
// means each method refused on the latch alone.
func TestStore_DegradedStoreNeverReachesBadger(t *testing.T) {
	s := &Store{}
	if !s.noteMemFault() {
		t.Fatal("first fault must latch")
	}
	if _, _, err := s.Query(0, 0, 0, 10, nil); !errors.Is(err, ErrDegraded) {
		t.Errorf("Query on a degraded store = %v, want ErrDegraded", err)
	}
	if _, err := s.QueryPage(0, 0, 0, 0, 10, nil); !errors.Is(err, ErrDegraded) {
		t.Errorf("QueryPage on a degraded store = %v, want ErrDegraded", err)
	}
	if st := s.Stats(); st.Count != 0 || st.Capped {
		t.Errorf("Stats on a degraded store = %+v, want the zero value", st)
	}
	if err := s.PurgeAll(); !errors.Is(err, ErrDegraded) {
		t.Errorf("PurgeAll on a degraded store = %v, want ErrDegraded", err)
	}
	// A degraded store accepts no entries: Add returns before it ever touches
	// the (nil) channel, which is why this does not block.
	before := Dropped()
	s.Add(Entry{Host: "example.test", Level: "INFO"})
	if Dropped() != before+1 {
		t.Errorf("Add on a degraded store did not account a drop: %d -> %d", before, Dropped())
	}
	if mem, degraded := s.Faults(); mem != 1 || !degraded {
		t.Errorf("refusals were counted as new faults or un-latched: mem=%d degraded=%v", mem, degraded)
	}
}
