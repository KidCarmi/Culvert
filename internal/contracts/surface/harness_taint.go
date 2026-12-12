package surface

import (
	"go/ast"
	"go/token"
	"strings"
)

// taint applies rule 3 of the accessor rule (harness_accessor.go): every
// returned value is owner-derived. A local is owner-derived when every
// assignment to it is owner-derived or constant and at least one is
// owner-derived (the greatest fixpoint, so `x = x + "!"` keeps a derived x
// derived and `x = x + v` does not). Parameters are never derived: they are
// the probe.
type taint struct {
	a       *accessorScan
	params  map[string]bool
	sources map[string][]ast.Expr // a nil source is the zero value
	derived map[string]bool
	named   []*ast.Ident // named results, returned by a bare return
	body    *ast.BlockStmt
	// roots derive in place of the owner (a reader's fresh owner or audit
	// entry, a helper's parameters); neutral are constant-like (a reader's
	// probe); constLocal are locals only ever assigned constant values.
	roots, neutral, constLocal map[string]bool
}

func newTaint(a *accessorScan, ft *ast.FuncType, body *ast.BlockStmt) *taint {
	t := &taint{a: a, params: map[string]bool{}, sources: map[string][]ast.Expr{}, derived: map[string]bool{}, body: body}
	for _, f := range ft.Params.List {
		for _, n := range f.Names {
			t.params[n.Name] = true
		}
	}
	if ft.Results != nil {
		for _, f := range ft.Results.List {
			for _, n := range f.Names {
				t.named = append(t.named, n)
				t.sources[n.Name] = append(t.sources[n.Name], nil)
			}
		}
	}
	ast.Inspect(body, t.collect)
	t.roots, t.neutral = a.roots, a.neutral
	if a.reader == "Reload" || a.reader == "ReloadState" {
		t.roots = a.freshRoots(t.params, t.sources)
	}
	t.constLocal = t.locals()
	t.shrink(t.constLocal, func(srcs []ast.Expr) bool {
		for _, s := range srcs {
			if s != nil && !t.constish(s) {
				return false
			}
		}
		return true
	})
	t.derived = t.locals()
	t.shrink(t.derived, t.fromOwner)
	return t
}

// locals is the set of every assigned non-parameter local.
func (t *taint) locals() map[string]bool {
	set := map[string]bool{}
	for name := range t.sources {
		set[name] = !t.params[name]
	}
	return set
}

// shrink removes from set (in place: keep reads it through t) every local
// with a source keep refuses, to the greatest fixpoint.
func (t *taint) shrink(set map[string]bool, keep func([]ast.Expr) bool) {
	for changed := true; changed; {
		changed = false
		for name, srcs := range t.sources {
			if set[name] && !keep(srcs) {
				set[name] = false
				changed = true
			}
		}
	}
}

// collect records each assignment's source.
func (t *taint) collect(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.FuncLit:
		for _, f := range x.Type.Params.List {
			for _, id := range f.Names {
				t.params[id.Name] = true
			}
		}
	case *ast.AssignStmt:
		t.assign(x)
	case *ast.RangeStmt:
		for _, e := range []ast.Expr{x.Key, x.Value} {
			if id, ok := e.(*ast.Ident); ok {
				t.sources[id.Name] = append(t.sources[id.Name], x.X)
			}
		}
	case *ast.ValueSpec:
		for i, id := range x.Names {
			switch {
			case len(x.Values) == len(x.Names):
				t.sources[id.Name] = append(t.sources[id.Name], x.Values[i])
			case len(x.Values) == 1:
				t.sources[id.Name] = append(t.sources[id.Name], x.Values[0])
			default:
				t.sources[id.Name] = append(t.sources[id.Name], nil)
			}
		}
	}
	return true
}

func (t *taint) assign(x *ast.AssignStmt) {
	for i, l := range x.Lhs {
		id, ok := l.(*ast.Ident)
		if !ok {
			continue
		}
		var src ast.Expr
		switch {
		case len(x.Lhs) != len(x.Rhs):
			src = x.Rhs[0] // a tuple: every result shares the call's derivation
		case x.Tok == token.ASSIGN || x.Tok == token.DEFINE:
			src = x.Rhs[i]
		default: // op=
			src = &ast.BinaryExpr{X: id, Op: token.ADD, Y: x.Rhs[i]}
		}
		t.sources[id.Name] = append(t.sources[id.Name], src)
	}
}

// fromOwner: every source owner-derived or constant, at least one derived.
func (t *taint) fromOwner(srcs []ast.Expr) bool {
	some := false
	for _, s := range srcs {
		switch {
		case s == nil || t.constish(s):
		case t.isDerived(s):
			some = true
		default:
			return false
		}
	}
	return some
}

// isDerived reports whether e is computed from an owner read.
func (t *taint) isDerived(e ast.Expr) bool {
	if t.a.reader != "" && t.a.isFreshOwner(e) {
		return true // a reader's fresh owner, built in place
	}
	if x := readOperand(e); x != nil {
		return t.isDerived(x)
	}
	switch x := e.(type) {
	case *ast.Ident:
		if t.roots[x.Name] {
			return true
		}
		return !t.params[x.Name] && (t.a.owners[x.Name] && !t.a.locals[x.Name] || t.derived[x.Name])
	case *ast.SelectorExpr:
		if t.isPackage(x.X) {
			return false
		}
		return t.isDerived(x.X)
	case *ast.CallExpr:
		return t.callDerived(x)
	case *ast.BinaryExpr:
		return t.fromOwner([]ast.Expr{x.X, x.Y})
	case *ast.CompositeLit:
		return t.fromOwner(elementValues(x))
	}
	return false
}

// callDerived reports whether a call's result is computed from an owner
// read.
func (t *taint) callDerived(x *ast.CallExpr) bool {
	switch f := unparenExpr(x.Fun).(type) {
	case *ast.FuncLit:
		return false // a function literal's result is not followed (A1)
	case *ast.Ident:
		if t.a.locals[f.Name] {
			return false // a function value's result is not followed
		}
		if fd := t.a.hs.funcs[f.Name]; fd != nil {
			// A harness helper passes derivation through only when its
			// results derive from its parameters (A15).
			return t.a.helperDerives(fd) && t.fromOwner(x.Args)
		}
	case *ast.SelectorExpr:
		if !t.isPackage(f.X) && t.isDerived(f.X) {
			return true // a method of a derived value
		}
	}
	if r := rootIdent(x.Fun); r != nil && !t.isPackage(r) && t.isDerived(r) {
		return true // a call on the owner or on an owner-derived value
	}
	return t.fromOwner(x.Args) // a pure transformation of its arguments
}

// elementValues are a composite literal's element values (keys dropped).
func elementValues(x *ast.CompositeLit) []ast.Expr {
	var elts []ast.Expr
	for _, el := range x.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			el = kv.Value
		}
		elts = append(elts, el)
	}
	return elts
}

// readOperand is the one operand an index, slice, dereference, parenthesis,
// type assertion or unary expression reads (derived exactly when it is), or
// nil.
func readOperand(e ast.Expr) ast.Expr {
	switch x := e.(type) {
	case *ast.IndexExpr:
		return x.X
	case *ast.SliceExpr:
		return x.X
	case *ast.StarExpr:
		return x.X
	case *ast.ParenExpr:
		return x.X
	case *ast.TypeAssertExpr:
		return x.X
	case *ast.UnaryExpr:
		return x.X
	}
	return nil
}

func (t *taint) isPackage(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	if !ok || t.a.locals[id.Name] {
		return false
	}
	_, isImport := imports(t.a.file)[id.Name]
	return isImport
}

// constish reports whether e is a constant expression.
func (t *taint) constish(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return t.constIdent(x.Name)
	case *ast.CallExpr:
		return t.pureCall(x) && t.allConstish(x.Args)
	case *ast.SelectorExpr:
		return t.isPackage(x.X)
	case *ast.ParenExpr:
		return t.constish(x.X)
	case *ast.UnaryExpr:
		return t.constish(x.X)
	case *ast.BinaryExpr:
		return t.constish(x.X) && t.constish(x.Y)
	}
	return false
}

// constIdent reports whether a name is a constant: a neutral parameter, a
// local only ever assigned constants, or a non-local constant.
func (t *taint) constIdent(name string) bool {
	if t.neutral[name] || t.constLocal[name] && !t.params[name] {
		return true
	}
	if t.a.locals[name] {
		return false
	}
	return universeConsts[name] || t.a.consts[name] || isConstName(t.a.hs, name)
}

// pureCall reports whether a call is of a builtin, a conversion to a
// builtin type, a pure standard-library function or a harness helper (each
// checked as such by the read rules).
func (t *taint) pureCall(x *ast.CallExpr) bool {
	switch f := unparenExpr(x.Fun).(type) {
	case *ast.Ident:
		return !t.a.locals[f.Name] && (universeFuncs[f.Name] || universeTypes[f.Name] || t.a.hs.funcs[f.Name] != nil)
	case *ast.SelectorExpr:
		return t.isPackage(f.X)
	}
	return false
}

func (t *taint) allConstish(es []ast.Expr) bool {
	for _, e := range es {
		if !t.constish(e) {
			return false
		}
	}
	return true
}

// checkReturns requires every result the accessor itself returns (nested
// function literals excluded) to be owner-derived or a literal zero value,
// and at least one to be owner-derived.
func (t *taint) checkReturns() {
	derived, refused := t.returnVerdict()
	for _, r := range refused {
		t.a.bad("returns %s, which is not computed from a read through owner_accessor %s (constants, the probe value and test-local state are refused)",
			exprText(r), t.ownerText())
	}
	if !derived && len(refused) == 0 {
		t.a.bad("returns no value read through owner_accessor %s", t.ownerText())
	}
}

// ownerText names what a result must derive from.
func (t *taint) ownerText() string {
	if t.a.reader != "" {
		return "(none: a reader derives from the fresh owner it loads or the entry it is given [" + strings.Join(sortedMapKeys(t.roots), ", ") + "])"
	}
	return ownerList(t.a.owners)
}

// returnVerdict reports whether some result is derived, and the results
// that are neither derived nor a zero value.
func (t *taint) returnVerdict() (derived bool, refused []ast.Expr) {
	ast.Inspect(t.body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			results := x.Results
			if len(results) == 0 {
				for _, id := range t.named {
					results = append(results, id)
				}
			}
			for _, r := range results {
				switch {
				case t.isDerived(r):
					derived = true
				case zeroValue(r):
				default:
					refused = append(refused, r)
				}
			}
		}
		return true
	})
	return derived, refused
}
