package surface

import (
	"go/ast"
	"go/types"
)

// Route registration through an interface (ASTRA round 5). A *http.ServeMux
// held in an interface such as
//
//	type reg interface{ HandleFunc(string, func(http.ResponseWriter, *http.Request)) }
//
// registers routes through calls the static callee rule cannot resolve to
// net/http. Two rules close it:
//
//   - (a) A call of an INTERFACE method named Handle or HandleFunc whose first
//     parameter is a string is a route registration: a constant pattern is a
//     route declaration, anything else a dynamic site. The same method used as
//     a value is an alias declaration (declarationAPIKind).
//   - (b) Converting a value whose method set holds net/http's registrar
//     methods (a *http.ServeMux, or a struct embedding one) to an interface
//     type that has such a method is a dynamic route declaration at the
//     conversion site, in every context where the target type is statically
//     known: assignment, typed var, call argument, explicit conversion,
//     return, composite-literal element and channel send.
//
// Bound: a concrete router type from another library (not net/http) is not
// recognised by name; its module is a `dependency` declaration, and a
// product-side wrapper that forwards a pattern into net/http is a dynamic site
// already.

// isInterfaceRegistrar reports whether o is an interface method of the
// registrar shape.
func isInterfaceRegistrar(o types.Object) bool {
	fn, ok := o.(*types.Func)
	if !ok || (fn.Name() != "Handle" && fn.Name() != "HandleFunc") {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil || sig.Params().Len() == 0 {
		return false
	}
	if _, iface := sig.Recv().Type().Underlying().(*types.Interface); !iface {
		return false
	}
	b, ok := sig.Params().At(0).Type().Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}

// interfaceRegisters reports whether t is an interface type with a method of
// the registrar shape.
func interfaceRegisters(t types.Type) bool {
	it, ok := t.Underlying().(*types.Interface)
	if !ok {
		return false
	}
	for i := 0; i < it.NumMethods(); i++ {
		if isInterfaceRegistrar(it.Method(i)) {
			return true
		}
	}
	return false
}

// holdsMuxRegistrar reports whether a concrete type's method set includes
// net/http's registrar methods.
func holdsMuxRegistrar(t types.Type) bool {
	if t == nil {
		return false
	}
	if _, iface := t.Underlying().(*types.Interface); iface {
		return false
	}
	ms := types.NewMethodSet(t)
	for i := 0; i < ms.Len(); i++ {
		if routeRegistrars[objKey(ms.At(i).Obj())] {
			return true
		}
	}
	return false
}

// conversions reports every conversion of a mux to a registrar interface
// under root (rule b).
func (d *discoverer) conversions(s *site, root ast.Node, sig *types.Signature) {
	cv := &convScan{d: d, s: s, sigs: []*types.Signature{sig}}
	ast.Inspect(root, cv.visit)
}

type convScan struct {
	d     *discoverer
	s     *site
	sigs  []*types.Signature // enclosing function signatures (nil at package level)
	stack []ast.Node
}

func (cv *convScan) visit(n ast.Node) bool {
	if n == nil {
		if top := cv.stack[len(cv.stack)-1]; isFuncLit(top) {
			cv.sigs = cv.sigs[:len(cv.sigs)-1]
		}
		cv.stack = cv.stack[:len(cv.stack)-1]
		return false
	}
	cv.stack = append(cv.stack, n)
	if fl, ok := n.(*ast.FuncLit); ok {
		sig, _ := cv.s.info().TypeOf(fl).(*types.Signature)
		cv.sigs = append(cv.sigs, sig)
	}
	for _, p := range cv.targets(n) {
		cv.check(p.expr, p.target)
	}
	return true
}

func isFuncLit(n ast.Node) bool {
	_, ok := n.(*ast.FuncLit)
	return ok
}

type convPair struct {
	expr   ast.Expr
	target types.Type
}

// targets returns the expressions of n whose target type is statically known.
func (cv *convScan) targets(n ast.Node) []convPair {
	info := cv.s.info()
	switch x := n.(type) {
	case *ast.AssignStmt:
		return assignTargets(info, x)
	case *ast.ValueSpec:
		if x.Type == nil {
			return nil
		}
		var out []convPair
		for _, v := range x.Values {
			out = append(out, convPair{v, info.TypeOf(x.Type)})
		}
		return out
	case *ast.CallExpr:
		return callTargets(info, x)
	case *ast.ReturnStmt:
		return returnTargets(cv.sigs[len(cv.sigs)-1], x)
	case *ast.CompositeLit:
		return compositeTargets(info, x)
	case *ast.SendStmt:
		if ch, ok := info.TypeOf(x.Chan).Underlying().(*types.Chan); ok {
			return []convPair{{x.Value, ch.Elem()}}
		}
	}
	return nil
}

func assignTargets(info *types.Info, as *ast.AssignStmt) []convPair {
	if len(as.Lhs) != len(as.Rhs) {
		return nil
	}
	out := make([]convPair, 0, len(as.Rhs))
	for i, r := range as.Rhs {
		out = append(out, convPair{r, info.TypeOf(as.Lhs[i])})
	}
	return out
}

func callTargets(info *types.Info, call *ast.CallExpr) []convPair {
	if tv, ok := info.Types[call.Fun]; ok && tv.IsType() && len(call.Args) == 1 {
		return []convPair{{call.Args[0], tv.Type}} // explicit conversion reg(mux)
	}
	sig, ok := info.TypeOf(call.Fun).(*types.Signature)
	if !ok {
		return nil
	}
	var out []convPair
	params := sig.Params()
	for i, a := range call.Args {
		switch {
		case sig.Variadic() && i >= params.Len()-1 && call.Ellipsis == 0:
			if sl, ok := params.At(params.Len() - 1).Type().(*types.Slice); ok {
				out = append(out, convPair{a, sl.Elem()})
			}
		case i < params.Len():
			out = append(out, convPair{a, params.At(i).Type()})
		}
	}
	return out
}

func returnTargets(sig *types.Signature, ret *ast.ReturnStmt) []convPair {
	if sig == nil || sig.Results().Len() != len(ret.Results) {
		return nil
	}
	out := make([]convPair, 0, len(ret.Results))
	for i, r := range ret.Results {
		out = append(out, convPair{r, sig.Results().At(i).Type()})
	}
	return out
}

func compositeTargets(info *types.Info, cl *ast.CompositeLit) []convPair {
	t := info.TypeOf(cl)
	if t == nil {
		return nil
	}
	var out []convPair
	for i, el := range cl.Elts {
		val, key := el, ast.Expr(nil)
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			val, key = kv.Value, kv.Key
		}
		if target := elementType(t, key, i); target != nil {
			out = append(out, convPair{val, target})
		}
	}
	return out
}

// elementType is the target type of the i-th element (with key) of a
// composite literal of type t.
func elementType(t types.Type, key ast.Expr, i int) types.Type {
	switch u := t.Underlying().(type) {
	case *types.Struct:
		if id, ok := key.(*ast.Ident); ok {
			for j := 0; j < u.NumFields(); j++ {
				if u.Field(j).Name() == id.Name {
					return u.Field(j).Type()
				}
			}
			return nil
		}
		if key == nil && i < u.NumFields() {
			return u.Field(i).Type()
		}
	case *types.Slice:
		return u.Elem()
	case *types.Array:
		return u.Elem()
	case *types.Map:
		return u.Elem()
	case *types.Pointer: // &T{...} elided element types
		return elementType(u.Elem(), key, i)
	}
	return nil
}

func (cv *convScan) check(e ast.Expr, target types.Type) {
	if target == nil || !interfaceRegisters(target) || !holdsMuxRegistrar(cv.s.info().TypeOf(e)) {
		return
	}
	cv.d.add(Decl{Kind: KindRoute, Component: cv.s.comp, Key: "conversion@" + cv.s.encl, Pos: cv.d.pos(e.Pos()), Dynamic: true,
		Detail: cv.s.info().TypeOf(e).String() + " converted to registrar interface " + target.String()})
}
