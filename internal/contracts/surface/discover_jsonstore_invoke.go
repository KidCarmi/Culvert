package surface

import (
	"go/ast"
	"go/types"
	"strconv"
)

// Invocations: every call that runs an analysed function, so a parameter's
// value can be traced to its arguments. A static call, a call through the
// variable, field or parameter the function value is stored in or passed to,
// and a call through an interface DECLARED IN THE ANALYSED PACKAGES that the
// function's receiver implements (class-hierarchy analysis) are followed. A
// value use the trace cannot follow, or an interface outside the analysed
// packages (the standard library can call io.Writer.Write), makes the list
// incomplete: the parameter is then unresolved.

// funcRef returns the analysed-or-not function a value expression names
// (f, pkg.F, x.Method as a method value), or nil.
func funcRef(info *types.Info, e ast.Expr) types.Object {
	var id *ast.Ident
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		id = x
	case *ast.SelectorExpr:
		id = x.Sel
	default:
		return nil
	}
	f, ok := info.Uses[id].(*types.Func)
	if !ok {
		return nil
	}
	return f
}

// assignedVar is the variable or field an assignment target names, or nil.
func assignedVar(info *types.Info, lhs ast.Expr) types.Object {
	switch x := ast.Unparen(lhs).(type) {
	case *ast.Ident:
		return identObj(info, x)
	case *ast.SelectorExpr:
		if f := fieldOf(info, x); f != nil {
			return f
		}
		return info.Uses[x.Sel]
	}
	return nil
}

// indexFuncValue records a function value (named or literal) stored into v.
func (ix *jsonIndex) indexFuncValue(fn *jsonFunc, v types.Object, rhs ast.Expr) {
	if v == nil {
		return
	}
	if lit, ok := ast.Unparen(rhs).(*ast.FuncLit); ok {
		ix.litUse[lit] = jsonLitUse{varObj: v, fn: fn}
		return
	}
	if f := funcRef(fn.pkg.TypesInfo, rhs); f != nil {
		ix.funcUses[f] = append(ix.funcUses[f], jsonLitUse{varObj: v, fn: fn})
	}
}

// indexExecWriter records the type of a value installed as exec.Cmd output:
// its Write method receives the subprocess's output.
func (ix *jsonIndex) indexExecWriter(info *types.Info, e ast.Expr) {
	if call, ok := ast.Unparen(e).(*ast.CallExpr); ok {
		if f, ok := callee(info, call).(*types.Func); ok && objKey(f) == "io.MultiWriter" {
			for _, a := range call.Args {
				ix.indexExecWriter(info, a)
			}
			return
		}
	}
	t := info.TypeOf(e)
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if n, ok := types.Unalias(t).(*types.Named); ok {
		ix.execOut[n] = true
	}
}

// invocations returns every call of fn the analysed packages show and, when
// some invocation may be invisible, why.
func (ix *jsonIndex) invocations(fn *jsonFunc) (calls []jsonCall, why string) {
	if fn.lit != nil {
		use, ok := ix.litUse[fn.lit]
		if !ok {
			return nil, "the function literal at " + ix.d.pos(fn.lit.Pos()) + " is used as a value"
		}
		return ix.useCalls(use)
	}
	if fn.obj == nil {
		return nil, "not a function"
	}
	calls = append([]jsonCall{}, ix.callers[fn.obj]...)
	uses := ix.funcUses[fn.obj]
	if ix.valueUses[fn.obj] > len(uses) {
		why = fn.encl + " is used as a value at " + ix.escapes[fn.obj]
	}
	for _, u := range uses {
		more, w := ix.useCalls(u)
		calls = append(calls, more...)
		if why == "" {
			why = w
		}
	}
	more, w := ix.interfaceCalls(fn)
	calls = append(calls, more...)
	if why == "" {
		why = w
	}
	return calls, why
}

// useCalls: the calls made through the variable a function value is stored
// in, or through the parameter of the analysed function it is passed to, and
// through every function-typed variable that variable is passed on to (at
// most jsonMaxForward hops).
func (ix *jsonIndex) useCalls(u jsonLitUse) (calls []jsonCall, why string) {
	return ix.useCallsDepth(u, 0)
}

func (ix *jsonIndex) useCallsDepth(u jsonLitUse, depth int) (calls []jsonCall, why string) {
	v := u.varObj
	if v == nil {
		o := callee(u.fn.pkg.TypesInfo, u.call)
		target := ix.funcs[o]
		if o == nil || target == nil || target.sig == nil || u.arg >= target.sig.Params().Len() {
			return nil, "a function value is passed to a call it cannot follow at " + ix.d.pos(u.call.Pos())
		}
		v = target.sig.Params().At(u.arg)
	}
	calls = append([]jsonCall{}, ix.callers[v]...)
	for _, p := range ix.varPass[v] {
		if depth >= jsonMaxForward {
			return calls, "a function value is passed on more than " + strconv.Itoa(jsonMaxForward) + " times, last at " + ix.d.pos(p.call.Pos())
		}
		more, w := ix.useCallsDepth(p, depth+1)
		calls = append(calls, more...)
		if why == "" {
			why = w
		}
	}
	if len(calls) == 0 && why == "" {
		return nil, "a function value stored in " + v.Name() + " is never called through it"
	}
	return calls, why
}

// interfaceCalls: calls through an interface the receiver implements.
func (ix *jsonIndex) interfaceCalls(fn *jsonFunc) (calls []jsonCall, why string) {
	if fn.sig == nil || fn.sig.Recv() == nil {
		return nil, ""
	}
	recv := fn.sig.Recv().Type()
	if _, ok := recv.(*types.Pointer); !ok {
		recv = types.NewPointer(recv)
	}
	for _, it := range ix.interfaces() {
		m := ifaceMethod(it.iface, fn.obj.Name())
		if m == nil || !types.Implements(recv, it.iface) {
			continue
		}
		if m.Pkg() == nil || !ix.d.analyzed[m.Pkg().Path()] {
			if why == "" {
				why = fn.encl + " is reachable through interface " + it.name + ", which code outside the analysed packages can call"
			}
			continue
		}
		calls = append(calls, ix.callers[m]...)
	}
	return calls, why
}

func ifaceMethod(it *types.Interface, name string) *types.Func {
	for i := 0; i < it.NumMethods(); i++ {
		if it.Method(i).Name() == name {
			return it.Method(i)
		}
	}
	return nil
}

// implementations returns the analysed methods an interface call can run:
// the method of every analysed named type that implements the interface.
func (ix *jsonIndex) implementations(m *types.Func) []*jsonFunc {
	sig, ok := m.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return nil
	}
	it, ok := sig.Recv().Type().Underlying().(*types.Interface)
	if !ok {
		return nil
	}
	var out []*jsonFunc
	for _, n := range ix.namedTypes() {
		var t types.Type = n
		if !types.Implements(t, it) {
			t = types.NewPointer(n)
			if !types.Implements(t, it) {
				continue
			}
		}
		obj, _, _ := types.LookupFieldOrMethod(t, true, m.Pkg(), m.Name())
		if impl := ix.funcs[obj]; impl != nil {
			out = append(out, impl)
		}
	}
	return out
}

// namedTypes lists the package-level non-interface named types of the
// analysed packages.
func (ix *jsonIndex) namedTypes() []*types.Named {
	if ix.named != nil {
		return ix.named
	}
	seen := map[*types.Package]bool{}
	ix.named = []*types.Named{}
	for _, fn := range ix.funcs {
		p := fn.pkg.Types
		if seen[p] {
			continue
		}
		seen[p] = true
		for _, name := range p.Scope().Names() {
			tn, ok := p.Scope().Lookup(name).(*types.TypeName)
			if !ok || tn.IsAlias() {
				continue
			}
			if n, ok := tn.Type().(*types.Named); ok && !types.IsInterface(n) && n.TypeParams() == nil {
				ix.named = append(ix.named, n)
			}
		}
	}
	return ix.named
}

// interfaceOrigins follows an interface call into every analysed
// implementation; an interface declared outside the analysed packages, or
// one no analysed type implements, is unresolved.
func (ix *jsonIndex) interfaceOrigins(m *types.Func, call *ast.CallExpr, c *jctx, sel []string, idx int) []jorigin {
	if m.Pkg() == nil || !ix.d.analyzed[m.Pkg().Path()] {
		return unresolved("interface call %s at %s (interface outside the analysed packages)", objKey(m), ix.d.pos(call.Pos()))
	}
	impls := ix.implementations(m)
	if len(impls) == 0 {
		return unresolved("interface call %s at %s: no analysed implementation", objKey(m), ix.d.pos(call.Pos()))
	}
	var out []jorigin
	for _, impl := range impls {
		out = append(out, ix.returnOrigins(impl, call, c, sel, idx)...)
	}
	return out
}

// varCallOrigins follows a call through a function-typed variable, field
// or parameter into every function value stored in it.
func (ix *jsonIndex) varCallOrigins(v *types.Var, call *ast.CallExpr, c *jctx, sel []string, idx int) []jorigin {
	vals, why := ix.funcValueWrites(v, c, 0)
	var out []jorigin
	if why != "" {
		out = unresolved("call through %s at %s: %s", v.Name(), ix.d.pos(call.Pos()), why)
	}
	for _, w := range vals {
		out = append(out, ix.funcValueOrigins(w, call, c, sel, idx)...)
	}
	return out // a variable nothing stores a function in is nil: the call never returns
}

// funcValueWrites returns the function values (literals or named functions)
// stored in v, following a value copied from another function-typed
// variable (at most jsonMaxForward hops), and why the set may be incomplete.
func (ix *jsonIndex) funcValueWrites(v *types.Var, c *jctx, depth int) (out []jsonFieldWrite, why string) {
	var vals []jsonFieldWrite
	switch {
	case c.bind[v].e != nil:
		vals = []jsonFieldWrite{{fn: c.bind[v].ctx.fn, e: c.bind[v].e}}
	case ix.owner[v] != nil && !ix.isResult(ix.owner[v], v):
		calls, w := ix.invocations(ix.owner[v])
		if w != "" {
			return nil, "parameter " + v.Name() + ": " + w
		}
		for _, cl := range calls {
			if a := ix.argFor(ix.owner[v], v, cl); a.e != nil {
				vals = append(vals, jsonFieldWrite{fn: cl.fn, e: a.e})
			}
		}
	case isPkgVar(v) || v.IsField():
		vals = ix.fieldSets[v]
	default:
		for _, r := range localRHS(c.fn.root, ix.info(c), v) {
			vals = append(vals, jsonFieldWrite{fn: c.fn, e: r.e})
		}
	}
	for _, w := range vals {
		src, ok := funcVar(w.fn.pkg.TypesInfo, w.e)
		if !ok {
			out = append(out, w)
			continue
		}
		if depth >= jsonMaxForward {
			return out, "a function value is copied more than " + strconv.Itoa(jsonMaxForward) + " times, last at " + ix.d.pos(w.e.Pos())
		}
		more, inner := ix.funcValueWrites(src, &jctx{fn: w.fn, depth: c.depth + 1}, depth+1)
		out = append(out, more...)
		if inner != "" {
			return out, inner
		}
	}
	return out, ""
}

// funcVar reports e when it reads a function-typed variable, field or
// parameter rather than naming a function or a literal.
func funcVar(info *types.Info, e ast.Expr) (*types.Var, bool) {
	var obj types.Object
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		obj = identObj(info, x)
	case *ast.SelectorExpr:
		if f := fieldOf(info, x); f != nil {
			obj = f
		} else {
			obj = info.Uses[x.Sel]
		}
	}
	v, ok := obj.(*types.Var)
	if !ok {
		return nil, false
	}
	_, isFunc := under(v.Type()).(*types.Signature)
	return v, isFunc
}

func (ix *jsonIndex) funcValueOrigins(w jsonFieldWrite, call *ast.CallExpr, c *jctx, sel []string, idx int) []jorigin {
	e := ast.Unparen(w.e)
	if lit, ok := e.(*ast.FuncLit); ok && ix.lits[lit] != nil {
		return ix.returnOrigins(ix.lits[lit], call, c, sel, idx)
	}
	f, ok := funcRef(w.fn.pkg.TypesInfo, e).(*types.Func)
	if !ok {
		return unresolved("call at %s through a function value from %s", ix.d.pos(call.Pos()), ix.d.pos(e.Pos()))
	}
	if r, ok := ix.stdlibOrigins(f, call, c); ok {
		return r
	}
	if target := ix.funcs[f]; target != nil {
		return ix.returnOrigins(target, call, c, sel, idx)
	}
	return unresolved("call at %s through %s, which is not modelled", ix.d.pos(call.Pos()), objKey(f))
}
