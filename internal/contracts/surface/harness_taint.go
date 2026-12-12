package surface

import (
	"go/ast"
	"go/token"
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
	for name := range t.sources {
		t.derived[name] = !t.params[name]
	}
	for changed := true; changed; {
		changed = false
		for name, srcs := range t.sources {
			if t.derived[name] && !t.fromOwner(srcs) {
				t.derived[name] = false
				changed = true
			}
		}
	}
	return t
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
	if x := readOperand(e); x != nil {
		return t.isDerived(x)
	}
	switch x := e.(type) {
	case *ast.Ident:
		return !t.params[x.Name] && (t.a.owners[x.Name] && !t.a.locals[x.Name] || t.derived[x.Name])
	case *ast.SelectorExpr:
		if t.isPackage(x.X) {
			return false
		}
		return t.isDerived(x.X)
	case *ast.CallExpr:
		if r := rootIdent(x.Fun); r != nil && !t.isPackage(r) && t.isDerived(r) {
			return true // a call on the owner or on an owner-derived value
		}
		return t.fromOwner(x.Args) // a pure transformation of its arguments
	case *ast.BinaryExpr:
		return t.fromOwner([]ast.Expr{x.X, x.Y})
	case *ast.CompositeLit:
		return t.fromOwner(elementValues(x))
	}
	return false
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
		if t.a.locals[x.Name] {
			return false
		}
		return universeConsts[x.Name] || t.a.consts[x.Name] || isConstName(t.a.hs, x.Name)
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

// checkReturns requires every result the accessor itself returns (nested
// function literals excluded) to be owner-derived or a literal zero value,
// and at least one to be owner-derived.
func (t *taint) checkReturns() {
	derived, refused := false, false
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
					refused = true
					t.a.bad("returns %s, which is not computed from a read through owner_accessor %s (constants, the probe value and test-local state are refused)",
						exprText(r), ownerList(t.a.owners))
				}
			}
		}
		return true
	})
	if !derived && !refused {
		t.a.bad("returns no value read through owner_accessor %s", ownerList(t.a.owners))
	}
}
