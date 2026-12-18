package surface

import (
	"go/ast"
	"go/token"
	"go/types"
)

// Writes the JSON store tracer must not drop (discover_jsonstore.go states
// the rule). Each helper here closes a path through which a persisted value
// once reached a decode unseen, so the site came out not persisted with no
// declaration and no issue (discover_jsonstore_flow_test.go):
//
//   - a parameter carries its own assignments and fills as well as what its
//     callers pass;
//   - a package variable or struct field carries every assignment to it,
//     including the result of a tuple assignment or a tuple initializer,
//     every range assignment, every decode into it and every fill through
//     its address or a method in any function that mentions it;
//   - a local struct built from a literal carries the later writes to its
//     fields and, once its address or a reference-typed part of it escapes
//     (or it is copied by value while it holds one), every write to those
//     fields anywhere, and a slice field every fill through it;
//   - copy(dst, src) and a Read(p) method fill their buffer.
//
// A flow that cannot be followed soundly is unresolved, never not
// persisted: the address of a local stored anywhere but a call argument, or
// a local map copied into another variable.

// traceWrite traces one recorded write of a field or package variable.
func (ix *jsonIndex) traceWrite(w jsonFieldWrite, depth int, sel []string) []jorigin {
	c := &jctx{fn: w.fn, depth: depth}
	if call, ok := ast.Unparen(w.e).(*ast.CallExpr); ok && w.tuple {
		return ix.traceIdx(call, c, sel, w.idx)
	}
	return ix.trace(w.e, c, sel)
}

// assignWrite is the value lhs[i] receives: its own right-hand side, or one
// result of a single tuple-valued right-hand side.
func assignWrite(fn *jsonFunc, lhs, rhs []ast.Expr, i int) (jsonFieldWrite, bool) {
	switch {
	case len(lhs) == len(rhs):
		return jsonFieldWrite{fn: fn, e: rhs[i]}, true
	case len(rhs) == 1:
		return jsonFieldWrite{fn: fn, e: rhs[0], idx: i, tuple: true}, true
	}
	return jsonFieldWrite{}, false
}

// indexWrite records a write of a struct field (x.F, x.F[k]) or of a
// package variable (v, v[k]).
func (ix *jsonIndex) indexWrite(info *types.Info, lhs ast.Expr, w jsonFieldWrite) {
	if f := fieldOf(info, lhs); f != nil {
		ix.fieldSets[f] = append(ix.fieldSets[f], w)
		return
	}
	if v := pkgVarOf(info, lhs); v != nil {
		ix.fieldSets[v] = append(ix.fieldSets[v], w)
	}
}

func pkgVarOf(info *types.Info, lhs ast.Expr) types.Object {
	switch x := ast.Unparen(lhs).(type) {
	case *ast.Ident:
		if v, ok := identObj(info, x).(*types.Var); ok && isPkgVar(v) {
			return v
		}
	case *ast.IndexExpr:
		return pkgVarOf(info, x.X)
	}
	return nil
}

// indexRange records `for k, v = range x` into fields or package variables
// as writes of x's elements.
func (ix *jsonIndex) indexRange(fn *jsonFunc, rs *ast.RangeStmt) {
	if rs.Tok != token.ASSIGN {
		return
	}
	for _, k := range []ast.Expr{rs.Key, rs.Value} {
		if k != nil {
			ix.indexWrite(fn.pkg.TypesInfo, k, jsonFieldWrite{fn: fn, e: rs.X})
		}
	}
}

// indexGlobalUse records a function that mentions a package variable: a
// fill through its address or a method happens in one of them.
func (ix *jsonIndex) indexGlobalUse(fn *jsonFunc, id *ast.Ident) {
	v, ok := fn.pkg.TypesInfo.Uses[id].(*types.Var)
	if !ok || !isPkgVar(v) {
		return
	}
	if ix.globalUses[v] == nil {
		ix.globalUses[v] = map[*jsonFunc]bool{}
	}
	if !ix.globalUses[v][fn] {
		ix.globalUses[v][fn] = true
		ix.globalUseOrder[v] = append(ix.globalUseOrder[v], fn)
	}
}

// globalFills: decodes into a package variable and fills through its
// address or a method, in every function that mentions it.
func (ix *jsonIndex) globalFills(v *types.Var, depth int) []jorigin {
	var out []jorigin
	for _, dc := range ix.varDecoded[v] {
		out = append(out, ix.decodeSourceOrigins(dc)...)
	}
	for _, fn := range ix.globalUseOrder[v] {
		out = append(out, ix.addressOrigins(v, &jctx{fn: fn, depth: depth + 1})...)
	}
	return out
}

// paramWrites: a parameter's own assignments and fills in its function.
func (ix *jsonIndex) paramWrites(fn *jsonFunc, v *types.Var, c *jctx, sel []string) []jorigin {
	oc := c
	if c.fn.root != fn.root {
		oc = &jctx{fn: fn, depth: c.depth + 1}
	}
	return ix.localWrites(v, oc, sel)
}

// localPathWrites: writes to a field path of a local (v.F = e, v.F.G = e,
// v.F[k] = e, v.F, err = f()) that the selection sel reads. A write of the
// selected value or of a part of it contributes its origins.
func (ix *jsonIndex) localPathWrites(v *types.Var, c *jctx, sel []string) []jorigin {
	if len(sel) == 0 {
		return nil
	}
	info := ix.info(c)
	var out []jorigin
	ast.Inspect(c.fn.root, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, lhs := range as.Lhs {
			path, elem, ok := selectorPath(info, lhs, v)
			if !ok || len(path) == 0 || !pathOverlaps(path, sel) {
				continue
			}
			w, ok := assignWrite(c.fn, as.Lhs, as.Rhs, i)
			if !ok {
				continue
			}
			var rest []string
			if len(path) < len(sel) && !elem {
				rest = sel[len(path):]
			}
			out = append(out, ix.traceWrite(w, c.depth+1, rest)...)
		}
		return true
	})
	return out
}

// selectorPath returns the field path an expression rooted at the local v
// names (v.F.G is [F G]) and whether it passes through an element (v.F[k]).
func selectorPath(info *types.Info, e ast.Expr, v types.Object) (path []string, elem, ok bool) {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		return nil, false, identObj(info, x) == v
	case *ast.SelectorExpr:
		if s := info.Selections[x]; s == nil || s.Kind() != types.FieldVal {
			return nil, false, false
		}
		p, el, ok := selectorPath(info, x.X, v)
		return append(p, x.Sel.Name), el, ok
	case *ast.IndexExpr:
		p, _, ok := selectorPath(info, x.X, v)
		return p, true, ok
	case *ast.StarExpr:
		return selectorPath(info, x.X, v)
	case *ast.SliceExpr:
		return selectorPath(info, x.X, v) // a reslice shares v's backing array
	}
	return nil, false, false
}

// pathOverlaps reports whether one field path is a prefix of the other.
func pathOverlaps(a, b []string) bool {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// structAliased reports whether writes to the fields of the local struct v
// may happen through another name: v is a pointer, its address (or a
// field's) is taken, a pointer method is called on it, a map or pointer
// part of it is copied out, or it (or a struct part) is copied by value
// while it holds such a reference part (holdsRef).
func (ix *jsonIndex) structAliased(v *types.Var, c *jctx) bool {
	if isPointer(v.Type()) {
		return true // every copy of the pointer writes the same struct
	}
	info := ix.info(c)
	aliased := false
	var stack []ast.Node
	ast.Inspect(c.fn.root, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if e, ok := n.(ast.Expr); ok && !aliased && len(stack) > 0 {
			aliased = rootedEscape(info, e, v, stack[len(stack)-1])
		}
		stack = append(stack, n)
		return true
	})
	return aliased
}

// rootedEscape reports an expression rooted at v, with the given parent, as
// a way its fields can be written under another name.
func rootedEscape(info *types.Info, e ast.Expr, v types.Object, parent ast.Node) bool {
	if _, _, ok := selectorPath(info, e, v); !ok {
		return false
	}
	switch p := parent.(type) {
	case *ast.UnaryExpr:
		return p.Op == token.AND
	case *ast.SelectorExpr:
		if s := info.Selections[p]; s != nil && s.Kind() == types.MethodVal && p.X == e {
			// A pointer receiver gets e's address or a copy of the pointer
			// e; a value receiver gets a copy sharing e's reference parts.
			recv := s.Obj().Type().(*types.Signature).Recv().Type()
			return isPointer(recv) || holdsRef(recv)
		}
		return false
	case *ast.IndexExpr, *ast.StarExpr, *ast.ParenExpr:
		return false
	case *ast.AssignStmt:
		for _, l := range p.Lhs {
			if l == e {
				return false
			}
		}
	}
	if t := info.TypeOf(e); t != nil {
		switch u := t.Underlying().(type) {
		case *types.Map, *types.Pointer:
			return true // a reference to v's contents is copied out
		case *types.Struct, *types.Array:
			return holdsRef(u) // the copy shares v's reference parts
		}
	}
	return false
}

// holdsRef reports a type a copy of which shares memory with the original:
// a map, pointer, slice, channel, function or interface, or a struct or
// array with such a part at any depth.
func holdsRef(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Map, *types.Pointer, *types.Slice, *types.Chan, *types.Signature, *types.Interface:
		return true
	case *types.Array:
		return holdsRef(u.Elem())
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			if holdsRef(u.Field(i).Type()) {
				return true
			}
		}
	}
	return false
}

// isPointer reports a pointer type itself; under looks through one pointer
// to its element, so it cannot tell a pointer from what it points to.
func isPointer(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Pointer)
	return ok
}

// addressEscapes: the address of v stored anywhere but a call argument or
// an exec.Cmd output (both modelled) makes later writes through it
// invisible, so the value is unresolved.
func (ix *jsonIndex) addressEscapes(v *types.Var, c *jctx) []jorigin {
	info := ix.info(c)
	var out []jorigin
	var stack []ast.Node
	ast.Inspect(c.fn.root, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if e, ok := n.(ast.Expr); ok && isAddrOf(info, e, v) && len(stack) > 0 && !modelledAddrUse(info, e, stack[len(stack)-1]) {
			out = append(out, unresolved("address of %s escapes at %s", v.Name(), ix.d.pos(n.Pos()))...)
		}
		stack = append(stack, n)
		return true
	})
	return out
}

func modelledAddrUse(info *types.Info, e ast.Expr, parent ast.Node) bool {
	switch p := parent.(type) {
	case *ast.CallExpr:
		return p.Fun != e
	case *ast.AssignStmt:
		for i, r := range p.Rhs {
			if r == e && i < len(p.Lhs) && isExecOutput(info, p.Lhs[i]) {
				return true
			}
		}
	case *ast.KeyValueExpr:
		return p.Value == e && isExecOutput(info, p.Key)
	}
	return false
}

// mapAliases: a local map copied into another variable, a field, a
// composite literal or a return is written under another name; the value
// is unresolved.
func (ix *jsonIndex) mapAliases(v *types.Var, c *jctx) []jorigin {
	if _, ok := under(v.Type()).(*types.Map); !ok {
		return nil
	}
	info := ix.info(c)
	var out []jorigin
	ast.Inspect(c.fn.root, func(n ast.Node) bool {
		var vals []ast.Expr
		switch x := n.(type) {
		case *ast.AssignStmt:
			vals = x.Rhs
		case *ast.ValueSpec:
			vals = x.Values
		case *ast.ReturnStmt:
			vals = x.Results
		case *ast.CompositeLit:
			vals = compositeValues(x)
		}
		for _, e := range vals {
			if isVar(info, e, v) {
				out = append(out, unresolved("map %s is aliased at %s", v.Name(), ix.d.pos(e.Pos()))...)
			}
		}
		return true
	})
	return out
}

func compositeValues(cl *ast.CompositeLit) []ast.Expr {
	out := make([]ast.Expr, 0, len(cl.Elts))
	for _, el := range cl.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			out = append(out, kv.Value)
			continue
		}
		out = append(out, el)
	}
	return out
}

// copyFill: copy(dst, src) with dst rooted at v fills v from src.
func (ix *jsonIndex) copyFill(call *ast.CallExpr, v types.Object, c *jctx) []jorigin {
	info := ix.info(c)
	b, ok := callee(info, call).(*types.Builtin)
	if !ok || b.Name() != "copy" || len(call.Args) != 2 {
		return nil
	}
	if _, _, ok := selectorPath(info, call.Args[0], v); !ok {
		return nil
	}
	return ix.trace(call.Args[1], c, nil)
}

// readFill: r.Read(p) or r.ReadAt(p, off) with p rooted at v fills v from
// the reader r.
func (ix *jsonIndex) readFill(call *ast.CallExpr, o *types.Func, v types.Object, c *jctx) ([]jorigin, bool) {
	if o.Name() != "Read" && o.Name() != "ReadAt" || len(call.Args) == 0 {
		return nil, false
	}
	s, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	if _, _, ok := selectorPath(ix.info(c), call.Args[0], v); !ok {
		return nil, false
	}
	return ix.trace(s.X, c, nil), true
}
