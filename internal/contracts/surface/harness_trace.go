package surface

import (
	"fmt"
	"go/ast"
	"strings"
)

// The statement trace (review finding 1, "unfingerprinted statements").
//
// The atoms of harness_fingerprint.go fingerprint assertion sites and what
// guards them; a statement that is not a site and does not leave a block was
// invisible, so a fault-conditional fixup (persist, install and publish what
// a broken handler dropped, only when no fault is injected) kept every gate
// green. The trace fingerprints EVERY statement of every function reached
// from MGT-001's registered tests, per phase specialisation
// (harness_spec.go): the registered tests' own bodies, the phases, the
// assertion helpers, the engine constructors and every helper on the
// checked path. Only the binding table function is left out: its rows are
// held by the binding checks, the row atoms and the probe-vector growth rule.
//
// Each statement is one item, in source order: its normalised text (locals
// as "$", constants as their values, message arguments of assertions and
// testing calls dropped when they have no effect, phase-parameter arguments
// dropped) under the path of the statements that enclose it (if, else, for,
// range, switch and select clauses, blocks, labels and function literals,
// each with its own normalised header). Three kinds of item are
// set-like, so adding one is a widening, never a change:
//   - an element of a phase list (a slice, array or map literal every
//     element of which names a phase: requiredPhases, the self-test's fault
//     table, a fault's phases);
//   - a field of an engine constructor's returned literal (a new engine
//     field; an existing field's value is still an item that must remain);
//   - a constant in a switch case list that the base did not declare (a new
//     fault routed to an existing case cannot change what an existing
//     constant selects: Go refuses duplicate constant cases).
//
// harness_compare.go compares the base and head traces of each function.

// traceItem is one statement (or set-like element) of a function trace.
type traceItem struct {
	key    string   // path ⟂ text, locals as $
	names  []string // the locals each $ stands for, in order
	node   ast.Node // the statement, element or field
	parent int      // the enclosing header item, -1 at the function's top level
	loop   bool     // inside a for, range or function literal: may run again later
	free   bool     // a phase-list element or an engine-constructor field
	calls  []string // the specialisations of the harness functions it calls
}

// fnTrace is one specialised function's trace.
type fnTrace struct {
	name     string // funcKey
	key      string // specKey
	helper   bool
	producer bool
	fd       *ast.FuncDecl
	subst    map[string]string
	locals   map[string]bool
	items    []*traceItem
}

func (tr *fnTrace) label() string {
	if tr.helper {
		return "helper " + tr.key
	}
	return "func " + tr.key
}

// tracer renders one function's statements.
type tracer struct {
	b      *fpBuilder
	tr     *fnTrace
	n      *normalizer
	cur    *traceItem
	lits   []*ast.FuncLit
	lists  []*ast.CompositeLit
	fields []*ast.CompositeLit
	engine *ast.CompositeLit
}

// traces builds the trace of every reachable specialisation.
func (b *fpBuilder) traces() []*fnTrace {
	var out []*fnTrace
	for _, sp := range b.specs {
		if sp.fd.Body == nil || (sp.fd.Recv == nil && sp.fd.Name.Name == bindingFunc) {
			continue
		}
		out = append(out, b.trace(sp))
	}
	return out
}

func (b *fpBuilder) trace(sp *fnSpec) *fnTrace {
	fd := sp.fd
	tr := &fnTrace{name: funcKey(fd), key: sp.key, fd: fd, subst: sp.subst, helper: b.helpers[fd],
		locals: localNames(fd.Type, fd.Body), producer: b.isProducer(fd)}
	addFieldNames(tr.locals, fd.Recv)
	tc := &tracer{b: b, tr: tr}
	tc.n = &normalizer{ident: tc.ident, call: tc.call, lit: tc.lit, fn: tc.fn}
	if b.engines[fd] {
		tc.engine, _ = lastReturnLiteral(fd.Body.List)
	}
	tc.stmts(fd.Body.List, "", -1, false)
	return tr
}

func (tc *tracer) ident(id *ast.Ident) string {
	name := id.Name
	if v, ok := tc.tr.subst[name]; ok {
		return v
	}
	if tc.tr.locals[name] && name != "_" {
		tc.cur.names = append(tc.cur.names, name)
		return "$"
	}
	if v := tc.b.hs.consts[name]; v != "" {
		return v
	}
	return name
}

// item renders one item and then the bodies it holds (phase-list
// elements, engine fields, function literals); it returns the item's index
// and the path its children are under.
func (tc *tracer) item(node ast.Node, path string, parent int, loop, free bool, text func() string) (index int, childPath string) {
	it := &traceItem{node: node, parent: parent, loop: loop, free: free}
	cur, sl, sp, sf := tc.cur, tc.lits, tc.lists, tc.fields
	tc.cur, tc.lits, tc.lists, tc.fields = it, nil, nil, nil
	t := text()
	it.key = path + " ⟂ " + t
	lits, lists, fields := tc.lits, tc.lists, tc.fields
	tc.cur, tc.lits, tc.lists, tc.fields = cur, sl, sp, sf
	tc.tr.items = append(tc.tr.items, it)
	i := len(tc.tr.items) - 1
	sub := path + " › " + t
	for k, l := range lists {
		for _, el := range l.Elts {
			tc.item(el, fmt.Sprintf("%s › elements#%d", sub, k), i, loop, true, func() string { return tc.n.expr(el) })
		}
	}
	for _, l := range fields {
		for _, el := range l.Elts {
			tc.item(el, sub+" › fields", i, loop, true, func() string { return tc.n.expr(el) })
		}
	}
	for k, fl := range lits {
		tc.stmts(fl.Body.List, fmt.Sprintf("%s › func#%d", sub, k), i, true)
	}
	return i, sub
}

func (tc *tracer) stmts(list []ast.Stmt, path string, parent int, loop bool) {
	for _, s := range list {
		tc.stmt(s, path, parent, loop)
	}
}

func (tc *tracer) stmt(s ast.Stmt, path string, parent int, loop bool) {
	switch x := s.(type) {
	case *ast.EmptyStmt:
	case *ast.BlockStmt:
		i, sub := tc.item(s, path, parent, loop, false, func() string { return "{" })
		tc.stmts(x.List, sub, i, loop)
	case *ast.IfStmt:
		tc.ifStmt(x, path, parent, loop)
	case *ast.ForStmt:
		i, sub := tc.item(s, path, parent, loop, false, func() string {
			return "for " + tc.simple(x.Init) + "; " + tc.n.expr(x.Cond) + "; " + tc.simple(x.Post)
		})
		tc.stmts(x.Body.List, sub, i, true)
	case *ast.RangeStmt:
		i, sub := tc.item(s, path, parent, loop, false, func() string {
			return "range " + tc.n.expr(x.Key) + ", " + tc.n.expr(x.Value) + " " + x.Tok.String() + " " + tc.n.expr(x.X)
		})
		tc.stmts(x.Body.List, sub, i, true)
	case *ast.SwitchStmt:
		i, sub := tc.item(s, path, parent, loop, false, func() string { return "switch " + tc.simple(x.Init) + "; " + tc.n.expr(x.Tag) })
		tc.clauses(x.Body.List, sub, i, loop)
	case *ast.TypeSwitchStmt:
		i, sub := tc.item(s, path, parent, loop, false, func() string { return "typeswitch " + tc.simple(x.Init) + "; " + tc.simple(x.Assign) })
		tc.clauses(x.Body.List, sub, i, loop)
	case *ast.SelectStmt:
		i, sub := tc.item(s, path, parent, loop, false, func() string { return "select" })
		tc.clauses(x.Body.List, sub, i, loop)
	case *ast.LabeledStmt:
		i, sub := tc.item(s, path, parent, loop, false, func() string { return "label " + x.Label.Name })
		tc.stmt(x.Stmt, sub, i, loop)
	default:
		tc.item(s, path, parent, loop, false, func() string { return tc.simple(s) })
	}
}

func (tc *tracer) ifStmt(x *ast.IfStmt, path string, parent int, loop bool) {
	var cond string
	i, sub := tc.item(x, path, parent, loop, false, func() string {
		cond = tc.simple(x.Init) + "; " + tc.n.expr(x.Cond)
		return "if " + cond
	})
	tc.stmts(x.Body.List, sub, i, loop)
	if x.Else == nil {
		return
	}
	j, esub := tc.item(x.Else, path, parent, loop, false, func() string { return "else of if " + cond })
	switch e := x.Else.(type) {
	case *ast.BlockStmt:
		tc.stmts(e.List, esub, j, loop)
	default:
		tc.stmt(e, esub, j, loop)
	}
}

// clauses renders case, type-switch and select clauses.
func (tc *tracer) clauses(list []ast.Stmt, path string, parent int, loop bool) {
	for _, s := range list {
		switch c := s.(type) {
		case *ast.CaseClause:
			i, sub := tc.item(c, path, parent, loop, false, func() string {
				if c.List == nil {
					return "default"
				}
				return "case " + tc.caseList(c.List)
			})
			tc.stmts(c.Body, sub, i, loop)
		case *ast.CommClause:
			i, sub := tc.item(c, path, parent, loop, false, func() string {
				if c.Comm == nil {
					return "default"
				}
				return "comm " + tc.simple(c.Comm)
			})
			tc.stmts(c.Body, sub, i, loop)
		}
	}
}

// caseList renders a case list without the constants the base does not
// declare (the head's new faults routed to an existing case).
func (tc *tracer) caseList(list []ast.Expr) string {
	var parts []string
	for _, e := range list {
		if id, ok := e.(*ast.Ident); ok && tc.b.baseConsts != nil && isConstName(tc.b.hs, id.Name) && !tc.b.baseConsts[id.Name] {
			continue
		}
		parts = append(parts, tc.n.expr(e))
	}
	return strings.Join(parts, ", ")
}

// simple renders a simple statement.
func (tc *tracer) simple(s ast.Stmt) string {
	n := tc.n
	switch x := s.(type) {
	case nil:
		return ""
	case *ast.AssignStmt:
		return n.list(x.Lhs) + " " + x.Tok.String() + " " + n.list(x.Rhs)
	case *ast.IncDecStmt:
		return n.expr(x.X) + x.Tok.String()
	case *ast.ExprStmt:
		return n.expr(x.X)
	case *ast.SendStmt:
		return n.expr(x.Chan) + " <- " + n.expr(x.Value)
	case *ast.GoStmt:
		return "go " + n.expr(x.Call)
	case *ast.DeferStmt:
		return "defer " + n.expr(x.Call)
	case *ast.ReturnStmt:
		return "return " + n.list(x.Results)
	case *ast.BranchStmt:
		if x.Label != nil {
			return x.Tok.String() + " " + x.Label.Name
		}
		return x.Tok.String()
	case *ast.DeclStmt:
		return tc.decl(x.Decl)
	}
	return fmt.Sprintf("<%T>", s)
}

func (tc *tracer) decl(d ast.Decl) string {
	gd, ok := d.(*ast.GenDecl)
	if !ok {
		return fmt.Sprintf("<%T>", d)
	}
	var parts []string
	for _, sp := range gd.Specs {
		switch s := sp.(type) {
		case *ast.ValueSpec:
			var names []ast.Expr
			for _, id := range s.Names {
				names = append(names, id)
			}
			parts = append(parts, tc.n.list(names)+" "+tc.n.expr(s.Type)+" = "+tc.n.list(s.Values))
		case *ast.TypeSpec:
			parts = append(parts, s.Name.Name+" "+tc.n.expr(s.Type))
		}
	}
	return gd.Tok.String() + " " + strings.Join(parts, "; ")
}

// call renders assertion and testing calls without their message arguments
// (when those have no effect) and phased calls without their phase
// arguments, and records the specialisation each harness callee runs.
func (tc *tracer) call(x *ast.CallExpr) (string, bool) {
	fd := tc.tr.fd
	if callee := tc.b.calleeDecl(fd, x.Fun); callee != nil {
		subst := tc.b.calleeSubst(callee, x, tc.tr.subst)
		tc.cur.calls = append(tc.cur.calls, specKey(callee, subst))
		if pp := tc.b.phaseParams[callee]; len(pp) > 0 {
			var args []ast.Expr
			for i, a := range x.Args {
				if _, phase := pp[i]; !phase {
					args = append(args, a)
				}
			}
			return tc.n.expr(x.Fun) + "(" + tc.n.list(args) + ")", true
		}
	}
	keep := -1
	if sel, ok := tc.b.recordCall(fd, x); ok {
		keep = tc.b.checkedArgs(sel.Sel.Name)
	} else if sel, ok := x.Fun.(*ast.SelectorExpr); ok && testingMessages[sel.Sel.Name] && !tc.b.isImport(fd, sel.X) {
		keep = 0
	}
	if keep < 0 || keep >= len(x.Args) || !tc.b.inertExprs(fd, x.Args[keep:]) {
		return "", false
	}
	return tc.n.expr(x.Fun) + "(" + tc.n.list(x.Args[:keep]) + "…)", true
}

// testingMessages are the testing.T methods whose arguments are messages.
var testingMessages = map[string]bool{"Error": true, "Errorf": true, "Fatal": true, "Fatalf": true, "Log": true, "Logf": true, "Skip": true, "Skipf": true}

// lit splits phase lists and the engine constructor's literal into items.
func (tc *tracer) lit(x *ast.CompositeLit) (string, bool) {
	if x == tc.engine {
		tc.fields = append(tc.fields, x)
		return tc.n.expr(x.Type) + "{…fields}", true
	}
	if !tc.isPhaseList(x) {
		return "", false
	}
	tc.lists = append(tc.lists, x)
	return tc.n.expr(x.Type) + "{…elements}", true
}

func (tc *tracer) isPhaseList(x *ast.CompositeLit) bool {
	switch x.Type.(type) {
	case *ast.ArrayType, *ast.MapType:
	default:
		return false
	}
	if len(x.Elts) == 0 {
		return false
	}
	for _, el := range x.Elts {
		if !tc.b.namesPhase(el) {
			return false
		}
	}
	return true
}

// fn fingerprints a function literal's body as items of its own.
func (tc *tracer) fn(x *ast.FuncLit) (string, bool) {
	tc.lits = append(tc.lits, x)
	return fmt.Sprintf("func%s%s{#%d}", tc.n.fieldTypes(x.Type.Params), tc.n.fieldTypes(x.Type.Results), len(tc.lits)-1), true
}

// isProducer reports whether fd produces the assertion record: it returns
// the record type, builds one through the record constructor and defers no
// evidence. Its tail (after its last base statement) is the one place an
// added statement with effects cannot change what base evidence observes
// (harness_compare.go).
func (b *fpBuilder) isProducer(fd *ast.FuncDecl) bool {
	if fd.Recv != nil || !b.returnsRecord(fd) {
		return false
	}
	builds, defersEvidence := false, false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if c := b.calleeDecl(fd, x.Fun); c != nil && c != fd && c.Recv == nil && b.returnsRecord(c) {
				builds = true
			}
		case *ast.DeferStmt:
			defersEvidence = defersEvidence || b.refsEvidence(fd, x)
		}
		return true
	})
	return builds && !defersEvidence
}

// returnsRecord reports whether fd's only result is the record type.
func (b *fpBuilder) returnsRecord(fd *ast.FuncDecl) bool {
	r := fd.Type.Results
	return r != nil && len(r.List) == 1 && b.isRecordType(r.List[0].Type)
}

// refsEvidence reports whether n (in fd) refers to an evidence function or
// an assertion helper.
func (b *fpBuilder) refsEvidence(fd *ast.FuncDecl, n ast.Node) bool {
	found := false
	imp := imports(b.hs.fileOf[fd])
	ast.Inspect(n, func(m ast.Node) bool {
		for _, r := range b.refNode(imp, m) {
			found = found || b.evidence[r] || b.helpers[r]
		}
		return true
	})
	return found
}

// isReturn reports whether an item is a return statement.
func (it *traceItem) isReturn() bool {
	_, ok := it.node.(*ast.ReturnStmt)
	return ok
}
