package surface

import (
	"go/ast"
	"go/token"
	"go/types"
)

// What a call writes into one of its arguments, when that argument passes
// a traced value by reference: its address, or a slice, map or pointer by
// value (which shares the backing storage). The call is followed where the
// tracer can model it:
//
//   - an analysed function or literal, called directly, through a
//     function variable, field or parameter (every function value stored
//     in it), or as an interface method of the analysed packages (every
//     analysed implementation): the receiving parameter's writes;
//   - a standard fill (jsonFills): the destination argument takes its
//     source's origin; a source argument is only read;
//   - r.Read(p) / r.ReadAt(p, off): p takes the reader's origin;
//   - a call that only reads its arguments (jsonReadOnly, a JSON decode).
//
// Any other call that receives the value can write it: unresolved, never
// silently not persisted.

// argWrites returns the origins call writes into its argument i; name
// says what the argument passes, for the issue text.
func (ix *jsonIndex) argWrites(call *ast.CallExpr, i int, c *jctx, name string) []jorigin {
	info := ix.info(c)
	if tv, ok := info.Types[call.Fun]; ok && tv.IsType() {
		return nil // a conversion
	}
	switch o := callee(info, call).(type) {
	case *types.Builtin:
		if o.Name() == "copy" && i == 0 && len(call.Args) == 2 {
			return ix.trace(call.Args[1], c, nil)
		}
		return nil // append, len, cap, clear, min, max, ... write no argument
	case *types.Var:
		return ix.funcVarArgWrites(call, o, i, c, name)
	case *types.Func:
		return ix.funcArgWrites(call, o, i, c, name)
	}
	if lit, ok := ast.Unparen(call.Fun).(*ast.FuncLit); ok && ix.lits[lit] != nil {
		return ix.targetArgWrites(call, []*jsonFunc{ix.lits[lit]}, i, c)
	}
	return unresolved("%s at %s is passed to a call the trace cannot resolve", name, ix.d.pos(call.Pos()))
}

// funcArgWrites: argument i of a call of the function or method o.
func (ix *jsonIndex) funcArgWrites(call *ast.CallExpr, o *types.Func, i int, c *jctx, name string) []jorigin {
	key := objKey(o.Origin())
	if (o.Name() == "Read" || o.Name() == "ReadAt") && i == 0 {
		if s, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
			return ix.trace(s.X, c, nil)
		}
	}
	if f, ok := jsonFills[key]; ok {
		return ix.standardFill(call, f, i, c)
	}
	if targets, iface := ix.fillTargets(o.Origin()); len(targets) > 0 || iface {
		if len(targets) == 0 {
			return unresolved("%s at %s is passed to interface call %s: no analysed implementation", name, ix.d.pos(call.Pos()), key)
		}
		return ix.targetArgWrites(call, targets, i, c)
	}
	if isJSONDecodeFunc(key) || jsonReadOnly[key] {
		return ix.readOnlyImplWrites(call, o, i, c)
	}
	if isAddress(call.Args[i]) {
		return unresolved("%s at %s is filled through its address by %s", name, ix.d.pos(call.Pos()), key)
	}
	return unresolved("%s at %s is passed to %s, which is not modelled", name, ix.d.pos(call.Pos()), key)
}

// readOnlyImplWrites: a read-only function writes nothing, but a read-only
// interface method (io.Writer.Write) can run an analysed implementation
// that breaks the contract: the argument takes whatever every analysed
// implementation writes into it.
func (ix *jsonIndex) readOnlyImplWrites(call *ast.CallExpr, o *types.Func, i int, c *jctx) []jorigin {
	sig, ok := o.Type().(*types.Signature)
	if !ok || sig.Recv() == nil || !types.IsInterface(sig.Recv().Type()) {
		return nil
	}
	impls := ix.implementations(o.Origin())
	key := jsonImplArg{m: o.Origin(), arg: i}
	if len(impls) == 0 || ix.implActive[key] {
		return nil // a wrapper forwarding to the same method adds no write
	}
	ix.implActive[key] = true
	defer delete(ix.implActive, key)
	return ix.targetArgWrites(call, impls, i, c)
}

// jsonImplArg is an argument of an interface method being followed into
// its implementations (the cycle guard of readOnlyImplWrites).
type jsonImplArg struct {
	m   *types.Func
	arg int
}

// standardFill: argument i of a standard fill takes the source's origin
// when it is the destination; a source argument is only read.
func (ix *jsonIndex) standardFill(call *ast.CallExpr, f jsonFill, i int, c *jctx) []jorigin {
	switch {
	case i != f.dst:
		return nil
	case f.kind != "":
		return []jorigin{{kind: f.kind}}
	case f.src >= 0 && f.src < len(call.Args):
		return ix.trace(call.Args[f.src], c, nil)
	}
	return nil
}

// funcVarArgWrites: argument i of a call through a function-typed
// variable, field or parameter, into every function value stored in it.
func (ix *jsonIndex) funcVarArgWrites(call *ast.CallExpr, dv *types.Var, i int, c *jctx, name string) []jorigin {
	if fn := ix.owner[dv]; fn != nil && isAddress(call.Args[i]) {
		if o, ok := ix.grpcHandlerParam(fn); ok {
			return []jorigin{o}
		}
	}
	vals, why := ix.funcValueWrites(dv, c, 0)
	var out []jorigin
	if why != "" {
		out = unresolved("%s at %s is passed to a call through %s: %s", name, ix.d.pos(call.Pos()), dv.Name(), why)
	}
	for _, w := range vals {
		e := ast.Unparen(w.e)
		if lit, ok := e.(*ast.FuncLit); ok && ix.lits[lit] != nil {
			out = append(out, ix.targetArgWrites(call, []*jsonFunc{ix.lits[lit]}, i, c)...)
			continue
		}
		if f, ok := funcRef(w.fn.pkg.TypesInfo, e).(*types.Func); ok {
			out = append(out, ix.funcArgWrites(call, f, i, c, name)...)
			continue
		}
		out = append(out, unresolved("%s at %s is passed to a call through a function value from %s", name, ix.d.pos(call.Pos()), ix.d.pos(e.Pos()))...)
	}
	return out // a variable nothing stores a function in is nil: the call never returns
}

// targetArgWrites: argument i is written as each analysed body writes the
// parameter that receives it.
func (ix *jsonIndex) targetArgWrites(call *ast.CallExpr, targets []*jsonFunc, i int, c *jctx) []jorigin {
	if c.depth > jsonTraceDepth {
		return unresolved("trace bound reached at %s", ix.d.pos(call.Pos()))
	}
	var out []jorigin
	for _, t := range targets {
		if p := argParam(t, i); p != nil {
			out = append(out, ix.calleeWrites(t, p, ix.bindCall(t, call, c))...)
		}
	}
	return out
}

// argParam is the parameter of t that receives argument i (the variadic
// parameter for every argument past it).
func argParam(t *jsonFunc, i int) *types.Var {
	if t.sig == nil || t.sig.Params().Len() == 0 {
		return nil
	}
	ps := t.sig.Params()
	if i >= ps.Len() {
		if !t.sig.Variadic() {
			return nil
		}
		i = ps.Len() - 1
	}
	return ps.At(i)
}

// refArgs: the arguments of call through which it can write v.
func refArgs(info *types.Info, call *ast.CallExpr, v types.Object) []int {
	var out []int
	for i, a := range call.Args {
		if passesRef(info, a, v) || isModelledDst(info, call, i, v) {
			out = append(out, i)
		}
	}
	return out
}

// isModelledDst: v (whatever its type) is the destination of a standard
// fill.
func isModelledDst(info *types.Info, call *ast.CallExpr, i int, v types.Object) bool {
	o, ok := callee(info, call).(*types.Func)
	if !ok {
		return false
	}
	f, ok := jsonFills[objKey(o.Origin())]
	return ok && f.dst == i && fillsArg(info, call, i, v)
}

// isAddress reports &x.
func isAddress(e ast.Expr) bool {
	u, ok := ast.Unparen(e).(*ast.UnaryExpr)
	return ok && u.Op == token.AND
}

// jsonReadOnly: functions outside the analysed packages that read their
// slice, map and pointer arguments and never write them.
// Each entry is a standard function whose documentation guarantees it;
// the list is what the product actually passes a decoded buffer to.
var jsonReadOnly = map[string]bool{
	"bytes.Equal":           true,
	"bytes.NewReader":       true,
	"bytes.Split":           true,
	"bytes.TrimFunc":        true,
	"bytes.TrimLeft":        true,
	"bytes.TrimSpace":       true,
	"crypto/ed25519.Verify": true,
	"crypto/sha256.Sum256":  true,
	"encoding/base64.(Encoding).EncodeToString": true,
	"io.(Writer).Write":                         true,
	"net/http.(ResponseWriter).Write":           true,
	"os.WriteFile":                              true,
	"unicode/utf8.Valid":                        true,
}
