package surface

import (
	"go/ast"
	"go/token"
)

// Effects of harness code (harness_compare.go classifies every statement a
// pull request adds to a base function with it).
//
// A statement is INERT when it cannot change anything a later base
// statement observes: it reads (assertion-record methods, testing logs and
// failures, the engine's reader fields, pure standard-library functions,
// harness functions that are themselves inert) and writes only locals the
// base does not use. Everything else is an EFFECT: an assignment to a
// package variable or through memory the function did not create, an
// engine mutator (Install, Persist, Shadow, Hold, Wipe and every field not
// in engineReaders), any product function or method (its effects are
// unknown, so it fails closed), a function value, a goroutine, a channel
// operation, an in-place standard-library mutator. An EXIT is a statement
// that can leave the base code around it without failing: a return, a
// break, continue or goto out of the statement, t.Skip/Skipf/SkipNow,
// runtime.Goexit, os.Exit and recover (which turns a failing panic into a
// pass). A failure (t.Fatal, t.FailNow, panic) is not an exit: it fails the
// test.
//
// Harness methods are matched by name (as everywhere in the fingerprint): a
// product method that shares a harness method's name is classified as that
// harness method. Function summaries are a fixpoint over the harness.

// engineReaders are the engine fields that only read the owner; each is held
// to an accessor rule (harness_accessor.go).
var engineReaders = map[string]bool{"Effective": true, "State": true, "Fingerprint": true, "Reload": true, "ReloadState": true, "Audited": true}

// testingInert are the testing.T methods that only log or fail.
var testingInert = map[string]bool{
	"Helper": true, "Log": true, "Logf": true, "Error": true, "Errorf": true, "Fatal": true, "Fatalf": true,
	"Fail": true, "FailNow": true, "Name": true, "Failed": true, "TempDir": true, "Context": true, "Deadline": true,
}

// skipCalls end a test without failing it.
var skipCalls = map[string]bool{"Skip": true, "Skipf": true, "SkipNow": true}

// readOnlyStd are standard-library functions outside pureStd that only
// read.
var readOnlyStd = map[string]bool{
	"os.ReadFile": true, "os.Stat": true, "os.Lstat": true, "os.Getenv": true, "os.LookupEnv": true,
	"encoding/json.Marshal": true, "encoding/json.MarshalIndent": true, "encoding/json.Valid": true,
	"path/filepath.Join": true, "path/filepath.Base": true, "path/filepath.Dir": true, "path/filepath.Ext": true,
	"path/filepath.Clean": true, "path/filepath.Rel": true, "path/filepath.Match": true, "path/filepath.IsAbs": true,
	"net/http.StatusText": true, "time.Now": true, "time.Since": true,
}

// stdMutators change their first argument in place (maps.Copy and
// maps.Insert write their destination, the first argument too); stdWriters write
// through their pointer arguments or to a writer.
var (
	stdMutators = map[string]bool{
		"slices.Sort": true, "slices.SortFunc": true, "slices.SortStableFunc": true, "slices.Reverse": true,
		"slices.Delete": true, "slices.DeleteFunc": true, "slices.Insert": true, "slices.Replace": true,
		"slices.Compact": true, "slices.CompactFunc": true,
		"maps.Copy": true, "maps.DeleteFunc": true, "maps.Insert": true,
		"sort.Strings": true, "sort.Ints": true, "sort.Float64s": true, "sort.Slice": true, "sort.SliceStable": true,
		"sort.Sort": true, "sort.Stable": true,
	}
	stdWriters = map[string]bool{
		"fmt.Sscan": true, "fmt.Sscanf": true, "fmt.Sscanln": true, "fmt.Fscan": true, "fmt.Fscanf": true,
		"fmt.Fscanln": true, "fmt.Scan": true, "fmt.Scanf": true, "fmt.Scanln": true,
		"fmt.Fprint": true, "fmt.Fprintf": true, "fmt.Fprintln": true,
	}
)

// effectScan classifies one unit of harness code.
type effectScan struct {
	b      *fpBuilder
	fd     *ast.FuncDecl
	imp    map[string]string
	locals map[string]bool // the function's locals, parameters and receiver
	params map[string]bool // its parameters and receiver
	fresh  map[string]bool // locals that only ever hold memory the function created
	mapped map[string]bool // locals the base also has (nil: a whole-function summary)
	root   ast.Node
	// summary: returns are the function's own, writes to its own locals
	// and their fresh memory are free.
	summary bool
	exit    string
	effect  string
	write   string // a write to a local the base uses
}

func (b *fpBuilder) newEffectScan(fd *ast.FuncDecl, mapped map[string]bool) *effectScan {
	e := &effectScan{b: b, fd: fd, imp: imports(b.hs.fileOf[fd]), locals: localNames(fd.Type, fd.Body),
		params: map[string]bool{}, mapped: mapped, summary: mapped == nil}
	addFieldNames(e.locals, fd.Recv)
	addFieldNames(e.params, fd.Recv)
	addFieldNames(e.params, fd.Type.Params)
	e.fresh = freshLocals(fd.Body)
	return e
}

func (e *effectScan) setExit(why string) {
	if e.exit == "" {
		e.exit = why
	}
}

func (e *effectScan) setEffect(why string) {
	if e.effect == "" {
		e.effect = why
	}
}

func (e *effectScan) setWrite(why string) {
	if e.write == "" {
		e.write = why
	}
}

// run scans n (the unit).
func (e *effectScan) run(n ast.Node) {
	e.root = n
	var stack []ast.Node
	ast.Inspect(n, func(m ast.Node) bool {
		if m == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, m)
		e.visit(m, stack)
		return true
	})
}

func (e *effectScan) visit(m ast.Node, stack []ast.Node) {
	switch x := m.(type) {
	case *ast.ReturnStmt:
		if !e.summary && !inFuncLit(stack) {
			e.setExit("returns")
		}
	case *ast.BranchStmt:
		if !e.summary && branchEscapes(x, stack) {
			e.setExit(x.Tok.String() + " out of the statement")
		}
	case *ast.CallExpr:
		e.call(x)
	case *ast.AssignStmt:
		e.assign(x)
	case *ast.IncDecStmt:
		e.target(x.X)
	case *ast.RangeStmt:
		if x.Tok == token.ASSIGN {
			e.target(x.Key)
			e.target(x.Value)
		}
	case *ast.UnaryExpr:
		e.unary(x)
	case *ast.GoStmt:
		e.setEffect("starts a goroutine")
	case *ast.SendStmt:
		e.setEffect("sends on a channel")
	}
}

func (e *effectScan) unary(x *ast.UnaryExpr) {
	switch x.Op {
	case token.AND:
		if _, lit := x.X.(*ast.CompositeLit); !lit {
			e.target(x.X)
		}
	case token.ARROW:
		e.setEffect("receives from a channel")
	}
}

// inFuncLit reports whether the last node of stack is inside a function
// literal of the unit.
func inFuncLit(stack []ast.Node) bool {
	for _, n := range stack[:len(stack)-1] {
		if _, ok := n.(*ast.FuncLit); ok {
			return true
		}
	}
	return false
}

// branchEscapes reports whether a break, continue or goto leaves the unit.
func branchEscapes(br *ast.BranchStmt, stack []ast.Node) bool {
	if br.Tok == token.FALLTHROUGH {
		return false
	}
	if br.Tok == token.GOTO {
		return true
	}
	for i := len(stack) - 2; i >= 0; i-- {
		switch x := stack[i].(type) {
		case *ast.FuncLit:
			return false // a statement of the literal's own body
		case *ast.LabeledStmt:
			if br.Label != nil && x.Label.Name == br.Label.Name {
				return false
			}
		case *ast.ForStmt, *ast.RangeStmt:
			if br.Label == nil {
				return false
			}
		case *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			if br.Label == nil && br.Tok == token.BREAK {
				return false
			}
		}
	}
	return true
}

func (e *effectScan) assign(x *ast.AssignStmt) {
	if e.isPhaseGrowth(x) {
		return
	}
	for _, l := range x.Lhs {
		id, isID := l.(*ast.Ident)
		if x.Tok != token.DEFINE || !isID {
			e.target(l)
			continue
		}
		// := at the unit's own level may reassign a base local of the
		// same block; nested, it declares a new one.
		if ast.Node(x) == e.root && e.mapped[id.Name] {
			e.setWrite("redeclares " + id.Name + ", a local the base evidence uses")
		}
	}
}

// isPhaseGrowth: `x = append(x, e...)` with every e naming a phase only
// adds to a phase list (a self-test case, a required phase).
func (e *effectScan) isPhaseGrowth(x *ast.AssignStmt) bool {
	if x.Tok != token.ASSIGN || len(x.Lhs) != 1 || len(x.Rhs) != 1 {
		return false
	}
	l, ok := x.Lhs[0].(*ast.Ident)
	call, isCall := x.Rhs[0].(*ast.CallExpr)
	if !ok || !isCall || len(call.Args) < 2 || call.Ellipsis.IsValid() {
		return false
	}
	fn, ok := call.Fun.(*ast.Ident)
	first, ok2 := call.Args[0].(*ast.Ident)
	if !ok || !ok2 || fn.Name != "append" || e.locals["append"] || first.Name != l.Name {
		return false
	}
	for _, a := range call.Args[1:] {
		if !e.b.namesPhase(a) {
			return false
		}
	}
	return true
}

// target classifies a write to lhs.
func (e *effectScan) target(lhs ast.Expr) {
	if lhs == nil {
		return
	}
	for {
		p, ok := lhs.(*ast.ParenExpr)
		if !ok {
			break
		}
		lhs = p.X
	}
	if id, ok := lhs.(*ast.Ident); ok {
		switch {
		case id.Name == "_":
		case !e.locals[id.Name]:
			e.setEffect("assigns package variable " + id.Name)
		case e.mapped[id.Name]:
			e.setWrite("assigns " + id.Name + ", a local the base evidence uses")
		}
		return
	}
	root := rootIdent(lhs)
	switch {
	case root == nil || !e.locals[root.Name]:
		e.setEffect("writes through " + exprText(lhs))
	case e.mapped[root.Name]:
		e.setWrite("writes through " + exprText(lhs) + ", which a local the base evidence uses reaches")
	case e.fresh[root.Name] && !e.params[root.Name]:
	default:
		e.setEffect("writes through " + exprText(lhs) + ", memory this function did not create")
	}
}

func (e *effectScan) call(x *ast.CallExpr) {
	fun := x.Fun
	for {
		p, ok := fun.(*ast.ParenExpr)
		if !ok {
			break
		}
		fun = p.X
	}
	switch f := fun.(type) {
	case *ast.FuncLit:
		// Its body is scanned with the unit.
	case *ast.Ident:
		e.identCall(f, x)
	case *ast.SelectorExpr:
		e.selectorCall(f, x)
	case *ast.IndexExpr:
		if id, ok := f.X.(*ast.Ident); ok {
			e.identCall(id, x)
			return
		}
		e.setEffect("calls " + exprText(f))
	case *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.FuncType, *ast.InterfaceType, *ast.StructType, *ast.StarExpr:
		// A conversion.
	default:
		e.setEffect("calls a computed function " + exprText(fun))
	}
}

func (e *effectScan) identCall(f *ast.Ident, x *ast.CallExpr) {
	name := f.Name
	if e.locals[name] {
		e.setEffect("calls the function value " + name)
		return
	}
	if fd := e.b.hs.funcs[name]; fd != nil {
		e.summaryOf(fd, name)
		return
	}
	switch name {
	case "recover":
		e.setExit("recovers a panic (a failing assertion could pass)")
	case "copy", "clear", "delete":
		if len(x.Args) > 0 {
			e.target(x.Args[0])
		}
	case "panic", "len", "cap", "append", "make", "new", "min", "max", "complex", "real", "imag", "print", "println":
	default:
		if !universeTypes[name] && !e.b.hs.types[name] {
			e.setEffect("calls " + name + ", which is not a harness function (its effects are unknown)")
		}
	}
}

func (e *effectScan) summaryOf(fd *ast.FuncDecl, name string) {
	if e.b.fnExit[fd] {
		e.setExit("calls " + name + ", which can end the test without failing it")
	}
	if e.b.fnEffect[fd] {
		e.setEffect("calls " + name + ", which has effects")
	}
}

func (e *effectScan) selectorCall(f *ast.SelectorExpr, x *ast.CallExpr) {
	if id, ok := f.X.(*ast.Ident); ok && !e.locals[id.Name] {
		path := e.imp[id.Name]
		if path == "" && (id.Name == "runtime" || id.Name == "os") {
			path = id.Name
		}
		if path != "" {
			e.stdCall(path, f.Sel.Name, x)
			return
		}
	}
	name := f.Sel.Name
	switch {
	case skipCalls[name]:
		e.setExit("calls " + exprText(f) + " (the test ends without failing)")
	case e.b.recordMethods[name]:
		// An assertion.
	case isEngineField(f.X):
		if !engineReaders[name] {
			e.setEffect("calls the engine's " + name)
		}
	case testingInert[name]:
	case len(e.b.hs.methods[name]) > 0:
		for _, m := range e.b.hs.methods[name] {
			e.summaryOf(m, "."+name)
		}
	default:
		e.setEffect("calls " + exprText(f) + " (its effects are unknown)")
	}
}

func (e *effectScan) stdCall(path, name string, x *ast.CallExpr) {
	key := path + "." + name
	switch {
	case key == "runtime.Goexit" || key == "os.Exit":
		e.setExit("calls " + key)
	case stdMutators[key]:
		if len(x.Args) > 0 {
			e.target(x.Args[0])
		}
	case stdWriters[key]:
		e.setEffect("calls " + key + ", which writes through its arguments")
	case pureStd(path, name) || readOnlyStd[key]:
	default:
		e.setEffect("calls " + key)
	}
}

// isEngineField reports whether e is `<x>.Engine`.
func isEngineField(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Engine"
}

// freshLocals are the locals every assignment of which is memory the code
// creates: a composite literal (or its address), make, new, nil, a zero
// var, another such local, or an append to one.
func freshLocals(body ast.Node) map[string]bool {
	defs := localDefs(body)
	fresh := map[string]bool{}
	for name := range defs {
		fresh[name] = true
	}
	for changed := true; changed; {
		changed = false
		for name, srcs := range defs {
			if fresh[name] && !allFresh(srcs, fresh) {
				fresh[name] = false
				changed = true
			}
		}
	}
	return fresh
}

// localDefs maps each local assigned in body to the expressions assigned
// to it (a BadExpr for a value it cannot attribute: a tuple, an op= or a
// range variable; nil for a zero var).
func localDefs(body ast.Node) map[string][]ast.Expr {
	defs := map[string][]ast.Expr{}
	zero := &ast.Ident{Name: "nil"}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, l := range x.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					var src ast.Expr = &ast.BadExpr{}
					if len(x.Lhs) == len(x.Rhs) && (x.Tok == token.DEFINE || x.Tok == token.ASSIGN) {
						src = x.Rhs[i]
					}
					defs[id.Name] = append(defs[id.Name], src)
				}
			}
		case *ast.ValueSpec:
			for i, id := range x.Names {
				var src ast.Expr = &ast.BadExpr{}
				switch {
				case len(x.Values) == 0:
					src = zero
				case len(x.Values) == len(x.Names):
					src = x.Values[i]
				}
				defs[id.Name] = append(defs[id.Name], src)
			}
		case *ast.RangeStmt:
			for _, k := range []ast.Expr{x.Key, x.Value} {
				if id, ok := k.(*ast.Ident); ok {
					defs[id.Name] = append(defs[id.Name], &ast.BadExpr{})
				}
			}
		}
		return true
	})
	return defs
}

func allFresh(srcs []ast.Expr, fresh map[string]bool) bool {
	for _, s := range srcs {
		if !freshExpr(s, fresh) {
			return false
		}
	}
	return true
}

func freshExpr(e ast.Expr, fresh map[string]bool) bool {
	switch x := e.(type) {
	case *ast.CompositeLit:
		return true
	case *ast.UnaryExpr:
		_, lit := x.X.(*ast.CompositeLit)
		return x.Op == token.AND && lit
	case *ast.Ident:
		return x.Name == "nil" || fresh[x.Name]
	case *ast.CallExpr:
		fn, ok := x.Fun.(*ast.Ident)
		if !ok {
			return isNilConversion(x)
		}
		switch fn.Name {
		case "make", "new":
			return true
		case "append":
			return len(x.Args) > 0 && (freshExpr(x.Args[0], fresh) || isNilConversion(x.Args[0]))
		}
	}
	return false
}

// isNilConversion reports whether e is `[]T(nil)`.
func isNilConversion(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	_, arr := call.Fun.(*ast.ArrayType)
	id, isNil := call.Args[0].(*ast.Ident)
	return arr && isNil && id.Name == "nil"
}

// summarize computes, to a fixpoint, which harness functions have effects
// and which can end a test without failing it.
func (b *fpBuilder) summarize() {
	var all []*ast.FuncDecl
	for _, name := range sortedMapKeys(b.hs.funcs) {
		all = append(all, b.hs.funcs[name])
	}
	for _, name := range sortedMapKeys(b.hs.methods) {
		all = append(all, b.hs.methods[name]...)
	}
	for changed := true; changed; {
		changed = false
		for _, fd := range all {
			if fd.Body == nil {
				continue
			}
			e := b.newEffectScan(fd, nil)
			e.run(fd.Body)
			if e.effect != "" && !b.fnEffect[fd] {
				b.fnEffect[fd], changed = true, true
			}
			if e.exit != "" && !b.fnExit[fd] {
				b.fnExit[fd], changed = true, true
			}
		}
	}
}

// inertExprs reports whether evaluating exprs (message arguments) has no
// effect and no exit.
func (b *fpBuilder) inertExprs(fd *ast.FuncDecl, exprs []ast.Expr) bool {
	if b.fnEffect == nil {
		return false
	}
	e := b.newEffectScan(fd, nil)
	for _, x := range exprs {
		e.run(x)
	}
	return e.effect == "" && e.exit == "" && e.write == ""
}
