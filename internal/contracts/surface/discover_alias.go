package surface

import (
	"go/ast"
	"go/types"
)

// aliases applies the closed-world rule (design §15, after ASTRA round 2): every
// reference to a declaration API (env reader, flag definer, route registrar,
// config decoder) that is not a direct call is itself a declaration.
//
//   - A registrar, flag definer, decoder, os.ExpandEnv or whole-environment
//     reader (os.Environ, syscall.Environ, (*exec.Cmd).Environ) used as a
//     value hides every later use made through it, so any non-call use is a
//     declaration: the parameter-forwarding fixed point does not model them,
//     so no initialiser is followed (ASTRA round 5).
//   - A route registration API also includes interface methods of the
//     registrar shape (discover_iface.go).
//   - An env reader used as a value is followed when the fixed point can
//     resolve it (an argument of a static call into an analysed function, or
//     the initialiser of a named variable). Any other value use, including an
//     argument of a function OUTSIDE the analysed packages (os.Expand(s,
//     os.Getenv)), is an alias declaration.
func (d *discoverer) aliases(s *site, root ast.Node) {
	followed, callees, selIdents := d.valueContexts(s.info(), root)
	ast.Inspect(root, func(n ast.Node) bool {
		var id *ast.Ident
		var whole ast.Expr
		switch x := n.(type) {
		case *ast.SelectorExpr:
			id, whole = x.Sel, x
		case *ast.Ident:
			if selIdents[x] {
				return true
			}
			id, whole = x, x
		default:
			return true
		}
		o := s.info().Uses[id]
		if o == nil {
			return true
		}
		if kind := d.declarationAPIKind(o); kind != "" && !callees[whole] {
			d.add(Decl{Kind: kind, Component: s.comp, Key: "alias@" + s.encl + ":" + o.Name(), Pos: d.pos(id.Pos()), Dynamic: true,
				Detail: kind + " declaration API used as a value"})
			return true
		}
		if callees[whole] || followed[whole] {
			return true
		}
		if _, ok := d.isSink(o); ok {
			d.add(Decl{Kind: KindEnv, Component: s.comp, Key: "alias@" + s.encl + ":" + o.Name(), Pos: d.pos(id.Pos()), Dynamic: true,
				Detail: "env reader used as a value"})
		}
		return true
	})
}

// valueContexts indexes the expressions under root that are called
// (callees), that the env fixed point follows (followed), and the identifiers
// that are the selector of a SelectorExpr (handled with their selector).
func (d *discoverer) valueContexts(info *types.Info, root ast.Node) (followed, callees map[ast.Expr]bool, selIdents map[*ast.Ident]bool) {
	followed = map[ast.Expr]bool{}
	callees = map[ast.Expr]bool{}
	selIdents = map[*ast.Ident]bool{}
	ast.Inspect(root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			selIdents[x.Sel] = true
		case *ast.CallExpr:
			callees[ast.Unparen(x.Fun)] = true
			if fn, ok := callee(info, x).(*types.Func); ok && fn.Pkg() != nil && d.analyzed[fn.Pkg().Path()] {
				for _, a := range x.Args {
					followed[ast.Unparen(a)] = true
				}
			}
		case *ast.ValueSpec:
			for _, v := range x.Values {
				followed[ast.Unparen(v)] = true
			}
		case *ast.AssignStmt:
			for j, v := range x.Rhs {
				if j < len(x.Lhs) {
					if _, ok := x.Lhs[j].(*ast.Ident); ok {
						followed[ast.Unparen(v)] = true
					}
				}
			}
		}
		return true
	})
	return followed, callees, selIdents
}

// declarationAPIKind reports whether o is a declaration API discovery only
// recognises at direct calls (a flag definer, route registrar, config decoder,
// os.ExpandEnv or a whole-environment reader) and which declaration kind a
// non-call reference to it produces.
func (d *discoverer) declarationAPIKind(o types.Object) string {
	key := objKey(o)
	switch {
	case routeRegistrars[key] || isInterfaceRegistrar(o):
		return KindRoute
	case key == expandEnv:
		return KindEnv
	case environReaders[key]:
		return KindEnviron
	}
	fn, ok := o.(*types.Func)
	if !ok || fn.Pkg() == nil {
		return ""
	}
	if _, ok := flagDefs[fn.Name()]; ok && fn.Pkg().Path() == "flag" {
		return KindFlag
	}
	if d.decoderTag(fn) != "" {
		return KindFile
	}
	return ""
}
