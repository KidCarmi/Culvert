package surface

import (
	"go/ast"
	"go/types"
)

// Writes through a slice-typed struct field (discover_jsonstore_alias.go
// has the locals). A slice stored in a field shares its backing array with
// every later read of the field, so a fill or an element write through the
// field anywhere is a write of the stored slice and of the field:
//
//   - an element write x.F[k] = e;
//   - a fill of the field passed by value (or resliced): r.Read(x.F),
//     copy(x.F, src), io.ReadFull(r, x.F), or an analysed function that
//     writes through the receiving parameter;
//   - a fill through a local loaded from the field (b := x.F; r.Read(b)).

type jsonFieldFill struct {
	fn   *jsonFunc
	call *ast.CallExpr
	arg  int
}

type jsonFieldLoad struct {
	fn *jsonFunc
	v  *types.Var
}

// sliceField returns the slice-typed field e reads (x.F or a reslice).
func sliceField(info *types.Info, e ast.Expr) types.Object {
	switch x := ast.Unparen(e).(type) {
	case *ast.SliceExpr:
		return sliceField(info, x.X)
	case *ast.SelectorExpr:
		f := fieldOf(info, x)
		if f == nil {
			return nil
		}
		if _, ok := under(f.Type()).(*types.Slice); ok {
			return f
		}
	}
	return nil
}

// indexFieldElem records x.F[k] = e as an element write through F.
func (ix *jsonIndex) indexFieldElem(info *types.Info, lhs ast.Expr, w jsonFieldWrite) {
	if x, ok := ast.Unparen(lhs).(*ast.IndexExpr); ok {
		if f := sliceField(info, x.X); f != nil {
			ix.fieldElems[f] = append(ix.fieldElems[f], w)
		}
	}
}

// indexFieldLoad records b := x.F (or a reslice) into a local slice.
func (ix *jsonIndex) indexFieldLoad(fn *jsonFunc, lhs, rhs ast.Expr) {
	info := fn.pkg.TypesInfo
	v := localSlice(info, lhs)
	if v == nil {
		return
	}
	if f := sliceField(info, rhs); f != nil {
		ix.fieldLoads[f] = append(ix.fieldLoads[f], jsonFieldLoad{fn: fn, v: v})
	}
}

// indexFieldFills records a slice field passed by value to a call.
func (ix *jsonIndex) indexFieldFills(fn *jsonFunc, call *ast.CallExpr) {
	info := fn.pkg.TypesInfo
	for i, a := range call.Args {
		if f := sliceField(info, a); f != nil {
			ix.fieldFills[f] = append(ix.fieldFills[f], jsonFieldFill{fn: fn, call: call, arg: i})
		}
	}
}

// fieldThroughOrigins: every element write and fill through the slice
// field f, and through the locals loaded from it.
func (ix *jsonIndex) fieldThroughOrigins(f types.Object, depth int) []jorigin {
	if ix.fieldActive[f] {
		return nil // a cycle adds nothing new
	}
	if depth > jsonTraceDepth {
		return unresolved("trace bound reached at field %s", f.Name())
	}
	ix.fieldActive[f] = true
	defer delete(ix.fieldActive, f)
	var out []jorigin
	for _, w := range ix.fieldElems[f] {
		out = append(out, ix.traceWrite(w, depth+1, nil)...)
	}
	for _, fl := range ix.fieldFills[f] {
		out = append(out, ix.fieldFillOrigins(fl, f, &jctx{fn: fl.fn, depth: depth + 1})...)
	}
	for _, ld := range ix.fieldLoads[f] {
		c := &jctx{fn: ld.fn, depth: depth + 1}
		out = append(out, ix.throughWrites(ld.v, c)...)
		out = append(out, ix.addressOrigins(ld.v, c)...)
		out = append(out, ix.sliceAliasOrigins(ld.v, c)...)
	}
	return out
}

// fieldFillOrigins: what a call that receives the field by value writes
// into it.
func (ix *jsonIndex) fieldFillOrigins(fl jsonFieldFill, f types.Object, c *jctx) []jorigin {
	return ix.argWrites(fl.call, fl.arg, c, "field slice "+f.Name())
}
