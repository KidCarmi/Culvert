package surface

import (
	"go/ast"
	"go/token"
	"go/types"
)

// Aliases the JSON store tracer follows (discover_jsonstore_flow.go has the
// writes it follows directly). A value can be written under another name:
//
//   - a local slice copied or resliced into another local shares its backing
//     array, so a fill or element write through any member of that group is
//     a write of the slice; a member stored into a field or a composite
//     literal can be written anywhere, so the value is unresolved;
//   - a slice, map or pointer (or the address of a local) passed to an
//     analysed function is written there through the receiving parameter:
//     its element and pointee writes, fills and decodes, traced with the
//     call's arguments bound;
//   - the address of a struct field passed to a call is filled there: by a
//     modelled reader, by an analysed function as above, by a JSON decode
//     (fieldDecoded); any other call, or the address stored anywhere but a
//     call argument or an exec.Cmd output, makes the field unresolved.

// jsonFieldAddr is one place a field's address is taken: as argument arg of
// call, as an exec.Cmd output (exec), or neither (it escapes).
type jsonFieldAddr struct {
	fn   *jsonFunc
	at   *ast.UnaryExpr
	call *ast.CallExpr
	arg  int
	exec bool
}

type jsonAddrUse struct {
	call *ast.CallExpr
	arg  int
}

// indexAddrArgs records every &x argument of call, before the walk reaches
// the argument itself (indexFieldAddr).
func (ix *jsonIndex) indexAddrArgs(call *ast.CallExpr) {
	for i, a := range call.Args {
		if u, ok := ast.Unparen(a).(*ast.UnaryExpr); ok && u.Op == token.AND {
			ix.addrArg[u] = jsonAddrUse{call: call, arg: i}
		}
	}
}

// indexAddrExec records &x installed as an exec.Cmd output.
func (ix *jsonIndex) indexAddrExec(e ast.Expr) {
	if u, ok := ast.Unparen(e).(*ast.UnaryExpr); ok && u.Op == token.AND {
		ix.addrExec[u] = true
	}
}

// indexFieldAddr records &x.F (or &x.F[k]).
func (ix *jsonIndex) indexFieldAddr(fn *jsonFunc, u *ast.UnaryExpr) {
	if u.Op != token.AND {
		return
	}
	f := fieldOf(fn.pkg.TypesInfo, u.X)
	if f == nil {
		return
	}
	use, inCall := ix.addrArg[u]
	ix.fieldAddrs[f] = append(ix.fieldAddrs[f], jsonFieldAddr{fn: fn, at: u, call: use.call, arg: use.arg, exec: !inCall && ix.addrExec[u]})
}

// fieldAddrOrigins: what fills a field through its address.
func (ix *jsonIndex) fieldAddrOrigins(f types.Object, depth int) []jorigin {
	var out []jorigin
	for _, a := range ix.fieldAddrs[f] {
		switch {
		case a.exec:
			out = append(out, jorigin{kind: originExec})
		case a.call == nil:
			out = append(out, unresolved("address of field %s escapes at %s", f.Name(), ix.d.pos(a.at.Pos()))...)
		default:
			out = append(out, ix.fieldAddrCall(f, a, &jctx{fn: a.fn, depth: depth + 1})...)
		}
	}
	return out
}

func (ix *jsonIndex) fieldAddrCall(f types.Object, a jsonFieldAddr, c *jctx) []jorigin {
	info := ix.info(c)
	o, ok := callee(info, a.call).(*types.Func)
	if !ok {
		return unresolved("field %s is filled through its address by a call at %s that is not modelled", f.Name(), ix.d.pos(a.call.Pos()))
	}
	key := objKey(o)
	if isJSONDecodeFunc(key) {
		return nil // fieldDecoded carries the decode's source
	}
	if fl, ok := jsonFills[key]; ok && fl.dst == a.arg {
		if fl.kind != "" {
			return []jorigin{{kind: fl.kind}}
		}
		if fl.src >= 0 && fl.src < len(a.call.Args) {
			return ix.trace(a.call.Args[fl.src], c, nil)
		}
	}
	if target := ix.funcs[o]; target != nil && target.sig != nil && a.arg < target.sig.Params().Len() {
		return ix.calleeWrites(target, target.sig.Params().At(a.arg), ix.bindCall(target, a.call, c))
	}
	return unresolved("field %s is filled through its address by %s at %s", f.Name(), key, ix.d.pos(a.call.Pos()))
}

func isJSONDecodeFunc(key string) bool {
	return len(key) > 14 && key[:14] == "encoding/json." ||
		len(key) > 46 && key[:46] == "google.golang.org/protobuf/encoding/protojson."
}

// paramFill: v (a slice, map or pointer, or v's address) passed to an
// analysed function is written there through the receiving parameter.
func (ix *jsonIndex) paramFill(call *ast.CallExpr, o *types.Func, v types.Object, c *jctx) ([]jorigin, bool) {
	targets, iface := ix.fillTargets(o)
	sig, _ := o.Type().(*types.Signature)
	if sig == nil || (len(targets) == 0 && !iface) {
		return nil, false
	}
	info := ix.info(c)
	var out []jorigin
	found := false
	for i, a := range call.Args {
		if i >= sig.Params().Len() || !passesRef(info, a, v) {
			continue
		}
		found = true
		if c.depth > jsonTraceDepth {
			return unresolved("trace bound reached at %s", ix.d.pos(call.Pos())), true
		}
		if len(targets) == 0 {
			out = append(out, unresolved("%s at %s is passed to interface call %s: no analysed implementation", v.Name(), ix.d.pos(call.Pos()), objKey(o))...)
		}
		for _, t := range targets {
			if t.sig != nil && i < t.sig.Params().Len() {
				out = append(out, ix.calleeWrites(t, t.sig.Params().At(i), ix.bindCall(t, call, c))...)
			}
		}
	}
	return out, found
}

// fillTargets: the analysed bodies a call of o runs, o itself or, for a
// method of an interface declared in an analysed package (iface), every
// analysed implementation of it. Any other function is external.
func (ix *jsonIndex) fillTargets(o *types.Func) (targets []*jsonFunc, iface bool) {
	if t := ix.funcs[o]; t != nil && t.sig != nil {
		return []*jsonFunc{t}, false
	}
	sig, ok := o.Type().(*types.Signature)
	if !ok || sig.Recv() == nil || !types.IsInterface(sig.Recv().Type()) || o.Pkg() == nil || !ix.d.analyzed[o.Pkg().Path()] {
		return nil, false
	}
	return ix.implementations(o), true
}

// passesRef reports an argument through which the callee can write v: &v,
// or v (or a reslice of it) when v is a slice, map or pointer.
func passesRef(info *types.Info, a ast.Expr, v types.Object) bool {
	if isAddrOf(info, a, v) {
		return true
	}
	if _, elem, ok := selectorPath(info, a, v); !ok || elem || !isRefVar(v) {
		return false
	}
	switch ast.Unparen(a).(type) {
	case *ast.Ident, *ast.SliceExpr:
		return true
	}
	return false
}

func isRefVar(v types.Object) bool {
	switch under(v.Type()).(type) {
	case *types.Slice, *types.Map, *types.Pointer:
		return true
	}
	return false
}

// calleeWrites: the writes through parameter p inside target (element,
// pointee and field writes, fills, aliases of it) and the decodes into it,
// traced in the bound context bc.
func (ix *jsonIndex) calleeWrites(target *jsonFunc, p *types.Var, bc *jctx) []jorigin {
	var out []jorigin
	for _, dc := range ix.decodes {
		id, ok := ast.Unparen(dc.target).(*ast.Ident)
		if dc.fn != target || !ok || identObj(target.pkg.TypesInfo, id) != p {
			continue
		}
		if dc.source == nil {
			out = append(out, unresolved("decode at %s: %s", ix.d.pos(dc.call.Pos()), dc.why)...)
			continue
		}
		out = append(out, ix.trace(dc.source, bc, nil)...)
	}
	out = append(out, ix.throughWrites(p, bc)...)
	out = append(out, ix.addressOrigins(p, bc)...)
	out = append(out, ix.addressEscapes(p, bc)...)
	return append(out, ix.sliceAliasOrigins(p, bc)...)
}

// throughWrites: assignments that write through v (v[k] = e, *v = e,
// v.F = e), not to v itself.
func (ix *jsonIndex) throughWrites(v types.Object, c *jctx) []jorigin {
	info := ix.info(c)
	var out []jorigin
	ast.Inspect(c.fn.root, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, lhs := range as.Lhs {
			if _, isID := ast.Unparen(lhs).(*ast.Ident); isID {
				continue
			}
			if _, _, ok := selectorPath(info, lhs, v); !ok {
				continue
			}
			if w, ok := assignWrite(c.fn, as.Lhs, as.Rhs, i); ok {
				out = append(out, ix.traceWrite(w, c.depth+1, nil)...)
			}
		}
		return true
	})
	return out
}

// sliceAliasOrigins: the writes and fills through every other member of
// v's alias group (locals copied or resliced from one another), and an
// unresolved origin for a member stored into a field or composite literal.
func (ix *jsonIndex) sliceAliasOrigins(v *types.Var, c *jctx) []jorigin {
	if _, ok := under(v.Type()).(*types.Slice); !ok {
		return nil
	}
	group := sliceGroup(c.fn.root, ix.info(c), v)
	var out []jorigin
	for _, m := range group {
		if m != v {
			out = append(out, ix.throughWrites(m, c)...)
			out = append(out, ix.addressOrigins(m, c)...)
		}
		out = append(out, ix.sliceStores(m, c)...)
	}
	return out
}

// sliceGroup is v and every local slice connected to it by an assignment
// of one to (a reslice of) the other, in source order.
func sliceGroup(root ast.Node, info *types.Info, v *types.Var) []*types.Var {
	var edges [][2]*types.Var
	ast.Inspect(root, func(n ast.Node) bool {
		var lhs, rhs []ast.Expr
		switch x := n.(type) {
		case *ast.AssignStmt:
			lhs, rhs = x.Lhs, x.Rhs
		case *ast.ValueSpec:
			lhs, rhs = nameExprs(x.Names), x.Values
		default:
			return true
		}
		if len(lhs) != len(rhs) {
			return true
		}
		for i := range lhs {
			a, b := localSlice(info, lhs[i]), sliceRoot(info, rhs[i])
			if a != nil && b != nil && a != b {
				edges = append(edges, [2]*types.Var{a, b})
			}
		}
		return true
	})
	group := []*types.Var{v}
	in := map[*types.Var]bool{v: true}
	for grew := true; grew; {
		grew = false
		for _, e := range edges {
			for k := 0; k < 2; k++ {
				if in[e[k]] && !in[e[1-k]] {
					in[e[1-k]] = true
					group = append(group, e[1-k])
					grew = true
				}
			}
		}
	}
	return group
}

// localSlice returns the local slice variable e names.
func localSlice(info *types.Info, e ast.Expr) *types.Var {
	id, ok := ast.Unparen(e).(*ast.Ident)
	if !ok {
		return nil
	}
	v, ok := identObj(info, id).(*types.Var)
	if !ok || isPkgVar(v) {
		return nil
	}
	if _, ok := under(v.Type()).(*types.Slice); !ok {
		return nil
	}
	return v
}

// sliceRoot returns the local slice e is, or reslices.
func sliceRoot(info *types.Info, e ast.Expr) *types.Var {
	if s, ok := ast.Unparen(e).(*ast.SliceExpr); ok {
		return sliceRoot(info, s.X)
	}
	return localSlice(info, e)
}

// sliceStores: a member of the group stored into a struct field (x.F = m,
// T{F: m}) is written under the field's name: it carries every fill and
// element write through that field (fieldThroughOrigins). Stored anywhere
// else (a map or slice element, a slice or map literal) it can be written
// under a name the trace does not follow, so the value is unresolved.
func (ix *jsonIndex) sliceStores(m *types.Var, c *jctx) []jorigin {
	info := ix.info(c)
	var out []jorigin
	store := func(f types.Object, e ast.Expr) {
		if sliceRoot(info, e) != m {
			return
		}
		if f == nil {
			out = append(out, unresolved("slice %s is aliased at %s", m.Name(), ix.d.pos(e.Pos()))...)
			return
		}
		out = append(out, ix.fieldThroughOrigins(f, c.depth)...)
	}
	ast.Inspect(c.fn.root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) != len(x.Rhs) {
				return true
			}
			for i, l := range x.Lhs {
				if _, isID := ast.Unparen(l).(*ast.Ident); !isID {
					store(storedField(info, l), x.Rhs[i])
				}
			}
		case *ast.CompositeLit:
			for _, kv := range compositeFields(info, x) {
				store(kv.f, kv.e)
			}
		}
		return true
	})
	return out
}

// storedField is the field an assignment target is (x.F), or nil for an
// element or anything else.
func storedField(info *types.Info, lhs ast.Expr) types.Object {
	if s, ok := ast.Unparen(lhs).(*ast.SelectorExpr); ok {
		return fieldOf(info, s)
	}
	return nil
}

type jsonCompositeField struct {
	f types.Object
	e ast.Expr
}

// compositeFields pairs each element of a literal with the struct field it
// sets; elements of a slice, array or map literal have none.
func compositeFields(info *types.Info, cl *ast.CompositeLit) []jsonCompositeField {
	st, _ := under(info.TypeOf(cl)).(*types.Struct)
	out := make([]jsonCompositeField, 0, len(cl.Elts))
	for i, el := range cl.Elts {
		e, f := el, types.Object(nil)
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			e = kv.Value
			if k, ok := kv.Key.(*ast.Ident); ok && st != nil {
				f = info.Uses[k]
			}
		} else if st != nil && i < st.NumFields() {
			f = st.Field(i)
		}
		out = append(out, jsonCompositeField{f: f, e: e})
	}
	return out
}
