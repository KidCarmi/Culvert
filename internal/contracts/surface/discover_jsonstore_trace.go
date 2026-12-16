package surface

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strings"
)

// Origin kinds of a decode source (discover_jsonstore.go states the rule).
const (
	originFile        = "file"
	originArchive     = "archive"
	originKV          = "kv_store"
	originAPI         = "api_request"
	originHTTP        = "http_response"
	originExec        = "subprocess_output"
	originConst       = "embedded_or_constant"
	originMarshal     = "in_process_round_trip"
	originWire        = "wire_message"
	originStdin       = "stdin"
	originEnv         = "environment_variable"
	originUnmarshaler = "custom_unmarshaler"
	originNoCaller    = "no_caller_in_product" // a parameter of a function nothing in the analysed product calls
	originUnresolved  = "unresolved"
)

// persistedOrigin reports whether an origin kind is persisted state.
func persistedOrigin(kind string) bool {
	return kind == originFile || kind == originArchive || kind == originKV
}

// jsonTraceDepth bounds how many calls, callers and field hops one trace
// follows; reaching it is an unresolved origin, never a silent stop.
const jsonTraceDepth = 14

// jorigin is one origin of a decode source.
type jorigin struct {
	kind   string
	store  string // persisted: the resolved store
	detail string // unresolved: why
}

// jctx is the function a trace is in and, when it was entered through a
// specific call, that call's arguments bound to its parameters.
type jctx struct {
	fn     *jsonFunc
	bind   map[types.Object]jarg
	parent *jctx
	depth  int
}

type jarg struct {
	e   ast.Expr
	ctx *jctx
	all []ast.Expr // a variadic parameter: every argument it collects
}

type jsonMemoKey struct {
	e   ast.Expr
	sel string
	ctx *jctx // nil for an unbound context
	idx int
}

func unresolved(format string, a ...any) []jorigin {
	return []jorigin{{kind: originUnresolved, detail: fmt.Sprintf(format, a...)}}
}

func (ix *jsonIndex) info(c *jctx) *types.Info { return c.fn.pkg.TypesInfo }

// trace returns the origins of the value of e in context c, projected
// through the pending field selection sel (outermost first).
func (ix *jsonIndex) trace(e ast.Expr, c *jctx, sel []string) []jorigin {
	return ix.traceIdx(e, c, sel, 0)
}

func (ix *jsonIndex) traceIdx(e ast.Expr, c *jctx, sel []string, idx int) []jorigin {
	if c.depth > jsonTraceDepth {
		return unresolved("trace bound reached at %s", ix.d.pos(e.Pos()))
	}
	key := jsonMemoKey{e: e, sel: strings.Join(sel, "."), idx: idx}
	if c.bind != nil {
		key.ctx = c
	}
	if r, ok := ix.memo[key]; ok {
		return r
	}
	if ix.active[key] {
		return nil // a cycle adds nothing new
	}
	ix.active[key] = true
	r := ix.traceExpr(ast.Unparen(e), c, sel, idx)
	delete(ix.active, key)
	ix.memo[key] = r
	return r
}

func (ix *jsonIndex) traceExpr(e ast.Expr, c *jctx, sel []string, idx int) []jorigin {
	info := ix.info(c)
	if tv, ok := info.Types[e]; ok && tv.Value != nil {
		return []jorigin{{kind: originConst}}
	}
	if o, ok := httpOrigin(info.TypeOf(e)); ok {
		return []jorigin{o}
	}
	switch x := e.(type) {
	case *ast.BasicLit:
		return []jorigin{{kind: originConst}}
	case *ast.CompositeLit:
		return ix.compositeOrigins(x, c, sel)
	case *ast.Ident:
		return ix.identOrigins(x, c, sel)
	case *ast.SelectorExpr:
		return ix.selectorOrigins(x, c, sel)
	case *ast.CallExpr:
		return ix.callOrigins(x, c, sel, idx)
	case *ast.IndexExpr:
		return ix.indexOrigins(x, c, sel)
	case *ast.SliceExpr:
		return ix.trace(x.X, c, sel)
	case *ast.StarExpr:
		return ix.trace(x.X, c, sel)
	case *ast.UnaryExpr:
		return ix.trace(x.X, c, sel)
	case *ast.TypeAssertExpr:
		return ix.trace(x.X, c, sel)
	case *ast.BinaryExpr:
		return append(ix.trace(x.X, c, sel), ix.trace(x.Y, c, sel)...)
	}
	return unresolved("expression %T at %s is not modelled", e, ix.d.pos(e.Pos()))
}

// httpOrigin: anything read from an HTTP request or response (its body, a
// header, a cookie, a form value) is that request or response.
func httpOrigin(t types.Type) (jorigin, bool) {
	switch typeName(t) {
	case "net/http.Request":
		return jorigin{kind: originAPI}, true
	case "net/http.Response":
		return jorigin{kind: originHTTP}, true
	}
	return jorigin{}, false
}

func (ix *jsonIndex) compositeOrigins(cl *ast.CompositeLit, c *jctx, sel []string) []jorigin {
	t := ix.info(c).TypeOf(cl)
	if st, ok := under(t).(*types.Struct); ok && len(sel) > 0 {
		for i, el := range cl.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == sel[0] {
					return ix.trace(kv.Value, c, sel[1:])
				}
				continue
			}
			if i < st.NumFields() && st.Field(i).Name() == sel[0] {
				return ix.trace(el, c, sel[1:])
			}
		}
		return []jorigin{{kind: originConst}} // the zero value
	}
	var out []jorigin
	for _, el := range cl.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			el = kv.Value
		}
		out = append(out, ix.trace(el, c, sel)...)
	}
	if len(out) == 0 {
		return []jorigin{{kind: originConst}}
	}
	return out
}

func under(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	if p, ok := t.Underlying().(*types.Pointer); ok {
		return p.Elem().Underlying()
	}
	return t.Underlying()
}

func (ix *jsonIndex) identOrigins(id *ast.Ident, c *jctx, sel []string) []jorigin {
	obj := identObj(ix.info(c), id)
	switch o := obj.(type) {
	case *types.Const, *types.Nil:
		return []jorigin{{kind: originConst}}
	case *types.Var:
		return ix.varOrigins(o, c, sel)
	case nil:
		return unresolved("identifier %s at %s has no object", id.Name, ix.d.pos(id.Pos()))
	}
	return unresolved("%s at %s is a function value", id.Name, ix.d.pos(id.Pos()))
}

func (ix *jsonIndex) varOrigins(v *types.Var, c *jctx, sel []string) []jorigin {
	fn := ix.owner[v]
	if a, ok := c.bind[v]; ok {
		out := ix.argOrigins(a, sel)
		if fn != nil {
			out = append(out, ix.paramWrites(fn, v, c, sel)...)
		}
		return out
	}
	if v.Pkg() != nil && v.Pkg().Path() == "os" && v.Name() == "Stdin" {
		return []jorigin{{kind: originStdin}}
	}
	if fn != nil && !ix.isResult(fn, v) {
		return append(ix.paramOrigins(fn, v, sel), ix.paramWrites(fn, v, c, sel)...)
	}
	if v.Parent() != nil && v.Pkg() != nil && v.Parent() == v.Pkg().Scope() {
		return ix.globalOrigins(v, c, sel)
	}
	return ix.localOrigins(v, c, sel)
}

func (ix *jsonIndex) isResult(fn *jsonFunc, v *types.Var) bool {
	if fn.sig == nil {
		return false
	}
	for i := 0; i < fn.sig.Results().Len(); i++ {
		if fn.sig.Results().At(i) == v {
			return true
		}
	}
	return false
}

func (ix *jsonIndex) argOrigins(a jarg, sel []string) []jorigin {
	if a.all != nil {
		var out []jorigin
		for _, e := range a.all {
			out = append(out, ix.trace(e, a.ctx, sel)...)
		}
		if len(out) == 0 {
			return []jorigin{{kind: originConst}}
		}
		return out
	}
	if a.e == nil {
		return unresolved("missing argument")
	}
	return ix.trace(a.e, a.ctx, sel)
}

func (ix *jsonIndex) globalOrigins(v *types.Var, c *jctx, sel []string) []jorigin {
	if ix.embedded[v] {
		return []jorigin{{kind: originConst}}
	}
	if v.Pkg() == nil || !ix.d.analyzed[v.Pkg().Path()] {
		return unresolved("package variable %s.%s outside the analysed packages", pkgPath(v), v.Name())
	}
	var out []jorigin
	for _, w := range ix.fieldSets[v] {
		out = append(out, ix.traceWrite(w, c.depth+1, sel)...)
	}
	out = append(out, ix.globalFills(v, c.depth)...)
	if len(out) == 0 {
		return []jorigin{{kind: originConst}} // never assigned or filled: the zero value
	}
	return out
}

func pkgPath(o types.Object) string {
	if o.Pkg() == nil {
		return ""
	}
	return o.Pkg().Path()
}

// localOrigins: every assignment, range, decode into and write through the
// address of a local variable.
func (ix *jsonIndex) localOrigins(v *types.Var, c *jctx, sel []string) []jorigin {
	out := ix.localWrites(v, c, sel)
	if len(out) == 0 {
		return []jorigin{{kind: originConst}} // declared, never assigned
	}
	return out
}

// localWrites is localOrigins without the zero value of a variable nothing
// writes: also a parameter's own writes (paramWrites).
func (ix *jsonIndex) localWrites(v *types.Var, c *jctx, sel []string) []jorigin {
	info := ix.info(c)
	var out []jorigin
	for _, r := range localRHS(c.fn.root, info, v) {
		if call, ok := ast.Unparen(r.e).(*ast.CallExpr); ok && r.tuple {
			out = append(out, ix.traceIdx(call, c, sel, r.idx)...)
			continue
		}
		out = append(out, ix.trace(r.e, c, sel)...)
	}
	for _, dc := range ix.varDecoded[v] {
		out = append(out, ix.decodeSourceOrigins(dc)...)
	}
	out = append(out, ix.addressOrigins(v, c)...)
	out = append(out, ix.localPathWrites(v, c, sel)...)
	out = append(out, ix.addressEscapes(v, c)...)
	return append(out, ix.mapAliases(v, c)...)
}

// decodeSourceOrigins: a value filled by a decode carries its source.
func (ix *jsonIndex) decodeSourceOrigins(dc *jsonDecode) []jorigin {
	if dc.source == nil {
		return unresolved("decode at %s: %s", ix.d.pos(dc.call.Pos()), dc.why)
	}
	return ix.trace(dc.source, &jctx{fn: dc.fn}, nil)
}

type jrhs struct {
	e     ast.Expr
	idx   int
	tuple bool
}

// localRHS is localAssignments with the result index of a tuple assignment
// and range statements (the ranged value is the element's origin).
func localRHS(root ast.Node, info *types.Info, v types.Object) []jrhs {
	var out []jrhs
	ast.Inspect(root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			out = append(out, assignRHS(info, v, x.Lhs, x.Rhs)...)
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(x.Names))
			for i, nm := range x.Names {
				lhs[i] = nm
			}
			out = append(out, assignRHS(info, v, lhs, x.Values)...)
		case *ast.RangeStmt:
			for _, k := range []ast.Expr{x.Key, x.Value} {
				if id, ok := k.(*ast.Ident); ok && identObj(info, id) == v {
					out = append(out, jrhs{e: x.X})
				}
			}
		}
		return true
	})
	return out
}

func assignRHS(info *types.Info, v types.Object, lhs, rhs []ast.Expr) []jrhs {
	var out []jrhs
	for i, l := range lhs {
		if ix, ok := ast.Unparen(l).(*ast.IndexExpr); ok {
			l = ix.X // m[k] = e writes an element of m
		}
		if s, ok := ast.Unparen(l).(*ast.StarExpr); ok {
			l = s.X // *p = e writes what p points to
		}
		id, ok := ast.Unparen(l).(*ast.Ident)
		if !ok || identObj(info, id) != v {
			continue
		}
		switch {
		case len(lhs) == len(rhs):
			out = append(out, jrhs{e: rhs[i]})
		case len(rhs) == 1:
			out = append(out, jrhs{e: rhs[0], idx: i, tuple: true})
		}
	}
	return out
}

// addressOrigins: writes through &v or v passed to a filling call.
func (ix *jsonIndex) addressOrigins(v *types.Var, c *jctx) []jorigin {
	info := ix.info(c)
	var out []jorigin
	ast.Inspect(c.fn.root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			out = append(out, ix.fillingCall(x, v, c)...)
			out = append(out, ix.copyFill(x, v, c)...)
		case *ast.AssignStmt:
			for i, r := range x.Rhs {
				if i < len(x.Lhs) && isAddrOf(info, r, v) && isExecOutput(info, x.Lhs[i]) {
					out = append(out, jorigin{kind: originExec})
				}
			}
		case *ast.KeyValueExpr:
			if isAddrOf(info, x.Value, v) && isExecOutput(info, x.Key) {
				out = append(out, jorigin{kind: originExec})
			}
		}
		return true
	})
	return out
}

func isAddrOf(info *types.Info, e ast.Expr, v types.Object) bool {
	u, ok := ast.Unparen(e).(*ast.UnaryExpr)
	if !ok || u.Op != token.AND {
		return false
	}
	id, ok := ast.Unparen(u.X).(*ast.Ident)
	return ok && identObj(info, id) == v
}

func isVar(info *types.Info, e ast.Expr, v types.Object) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	return ok && identObj(info, id) == v
}

// isExecOutput reports whether e is the Stdout or Stderr field of an
// exec.Cmd (a struct field write, or a key in an exec.Cmd literal).
func isExecOutput(info *types.Info, e ast.Expr) bool {
	var f types.Object
	switch x := ast.Unparen(e).(type) {
	case *ast.SelectorExpr:
		f = info.Uses[x.Sel]
	case *ast.Ident:
		f = info.Uses[x]
	}
	if f == nil || pkgPath(f) != "os/exec" {
		return false
	}
	return f.Name() == "Stdout" || f.Name() == "Stderr"
}

// fillingCall models standard calls that fill v from another value.
func (ix *jsonIndex) fillingCall(call *ast.CallExpr, v types.Object, c *jctx) []jorigin {
	info := ix.info(c)
	if dv, ok := callee(info, call).(*types.Var); ok {
		return ix.fillingVarCall(call, dv, v, c)
	}
	o, ok := callee(info, call).(*types.Func)
	if !ok {
		return nil
	}
	if r, ok := ix.readFill(call, o, v, c); ok {
		return r
	}
	if f, ok := jsonFills[objKey(o)]; ok && fillsArg(info, call, f.dst, v) {
		if f.kind != "" {
			return []jorigin{{kind: f.kind}}
		}
		if f.src < len(call.Args) {
			return ix.trace(call.Args[f.src], c, nil)
		}
	}
	if r, ok := ix.wrapperFill(call, o, v, c); ok {
		return r
	}
	for _, a := range call.Args {
		if !isAddrOf(info, a, v) {
			continue
		}
		if strings.HasPrefix(objKey(o), "encoding/json.") || strings.HasPrefix(objKey(o), "google.golang.org/protobuf/encoding/protojson.") {
			return nil // a decode target: varDecoded carries its source
		}
		return unresolved("%s at %s is filled through its address by %s", v.Name(), ix.d.pos(call.Pos()), objKey(o))
	}
	return nil
}

// jsonFill: a standard function that fills its argument dst (-1: the
// receiver) from its argument src, or with the fixed origin kind.
type jsonFill struct {
	dst, src int
	kind     string
}

var jsonFills = map[string]jsonFill{
	"io.Copy":                                    {dst: 0, src: 1},
	"io.CopyN":                                   {dst: 0, src: 1},
	"io.CopyBuffer":                              {dst: 0, src: 1},
	"io.ReadFull":                                {dst: 1, src: 0},
	"io.ReadAtLeast":                             {dst: 1, src: 0},
	"bytes.(Buffer).ReadFrom":                    {dst: -1, src: 0},
	"bytes.(Buffer).Write":                       {dst: -1, src: 0},
	"bytes.(Buffer).WriteString":                 {dst: -1, src: 0},
	"strings.(Builder).Write":                    {dst: -1, src: 0},
	"strings.(Builder).WriteString":              {dst: -1, src: 0},
	"encoding/json.NewEncoder":                   {dst: 0, src: -1, kind: originMarshal},
	"google.golang.org/grpc.(ClientConn).Invoke": {dst: 3, src: -1, kind: originWire},
	"google.golang.org/grpc.(ClientConnInterface).Invoke": {dst: 3, src: -1, kind: originWire},
}

// fillsArg reports whether call passes v (or its address) as argument i, or
// as the receiver when i is -1.
func fillsArg(info *types.Info, call *ast.CallExpr, i int, v types.Object) bool {
	if i < 0 {
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		return ok && (isVar(info, sel.X, v) || isAddrOf(info, sel.X, v))
	}
	return i < len(call.Args) && (isAddrOf(info, call.Args[i], v) || isVar(info, call.Args[i], v))
}

// wrapperFill: v's address is passed to an analysed function that decodes
// into the receiving parameter; v carries that decode's source, traced with
// this call's arguments bound.
func (ix *jsonIndex) wrapperFill(call *ast.CallExpr, o *types.Func, v types.Object, c *jctx) ([]jorigin, bool) {
	target := ix.funcs[o]
	if target == nil || target.sig == nil {
		return nil, false
	}
	info := ix.info(c)
	for i, a := range call.Args {
		if !isAddrOf(info, a, v) || i >= target.sig.Params().Len() {
			continue
		}
		p := target.sig.Params().At(i)
		var out []jorigin
		found := false
		for _, dc := range ix.decodes {
			id, ok := ast.Unparen(dc.target).(*ast.Ident)
			if dc.fn != target || !ok || identObj(target.pkg.TypesInfo, id) != p {
				continue
			}
			found = true
			if dc.source == nil {
				out = append(out, unresolved("decode at %s: %s", ix.d.pos(dc.call.Pos()), dc.why)...)
				continue
			}
			out = append(out, ix.trace(dc.source, ix.bindCall(target, call, c), nil)...)
		}
		if found {
			return out, true
		}
	}
	return nil, false
}

func (ix *jsonIndex) selectorOrigins(x *ast.SelectorExpr, c *jctx, sel []string) []jorigin {
	info := ix.info(c)
	s := info.Selections[x]
	if s == nil {
		return ix.identOrigins(x.Sel, c, sel) // a qualified identifier
	}
	if s.Kind() != types.FieldVal {
		return unresolved("method value %s at %s", x.Sel.Name, ix.d.pos(x.Pos()))
	}
	f := s.Obj()
	if o, ok := specialField(f, info.TypeOf(x.X)); ok {
		return []jorigin{o}
	}
	if isProtoMessage(info.TypeOf(x.X)) {
		return []jorigin{{kind: originWire}}
	}
	if f.Pkg() == nil || !ix.d.analyzed[f.Pkg().Path()] {
		// A field of a dependency's type carries the origin of the value it
		// was read from.
		return ix.trace(x.X, c, nil)
	}
	return ix.fieldOrigins(x, f, c, sel)
}

// specialField models fields of standard and dependency types.
func specialField(f types.Object, base types.Type) (jorigin, bool) {
	bt := typeName(base)
	switch {
	case bt == "net/http.Request":
		return jorigin{kind: originAPI}, true
	case bt == "net/http.Response":
		return jorigin{kind: originHTTP}, true
	case strings.HasPrefix(pkgPath(f), "go.etcd.io/etcd/api/v3/mvccpb") && f.Name() == "Value":
		return jorigin{kind: originKV, store: "etcd"}, true
	case bt == "os/exec.Cmd" && (f.Name() == "Stdout" || f.Name() == "Stderr"):
		return jorigin{kind: originExec}, true
	}
	return jorigin{}, false
}

// typeName is "pkg.Name" of a named type (behind one pointer), or "".
func typeName(t types.Type) string {
	if t == nil {
		return ""
	}
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := types.Unalias(t).(*types.Named)
	if !ok || n.Obj().Pkg() == nil {
		return ""
	}
	return n.Obj().Pkg().Path() + "." + n.Obj().Name()
}

// isProtoMessage reports a generated protobuf message: its fields are filled
// by the protobuf runtime from a wire message.
func isProtoMessage(t types.Type) bool {
	if t == nil {
		return false
	}
	if _, ok := t.(*types.Pointer); !ok {
		t = types.NewPointer(t)
	}
	m, _, _ := types.LookupFieldOrMethod(t, true, nil, "ProtoReflect")
	return m != nil
}

// fieldOrigins: a field of an analysed type. A local value built or decoded
// in this function is followed precisely; otherwise every write to the field
// anywhere and every decode whose schema contains it.
func (ix *jsonIndex) fieldOrigins(x *ast.SelectorExpr, f types.Object, c *jctx, sel []string) []jorigin {
	if v := ix.localStruct(x, c); v != nil {
		// A local built here: its own value, projected, with the writes to
		// the selected path (localPathWrites); every write to the field
		// anywhere too once another name can reach it.
		out := ix.trace(x.X, c, append([]string{f.Name()}, sel...))
		if !ix.structAliased(v, c) {
			return out
		}
		return append(out, ix.globalFieldOrigins(f, c, sel)...)
	}
	return ix.globalFieldOrigins(f, c, sel)
}

// localStruct returns the local variable x selects from when the trace can
// follow its value in this function.
func (ix *jsonIndex) localStruct(x *ast.SelectorExpr, c *jctx) *types.Var {
	info := ix.info(c)
	id, ok := ast.Unparen(x.X).(*ast.Ident)
	if !ok {
		return nil
	}
	v, ok := identObj(info, id).(*types.Var)
	if !ok || ix.owner[v] != nil || isPkgVar(v) || c.bind[v].e != nil {
		return nil
	}
	if len(ix.varDecoded[v]) == 0 && len(localRHS(c.fn.root, info, v)) == 0 {
		return nil
	}
	return v
}

// globalFieldOrigins: every write of the field, every decode that fills it.
func (ix *jsonIndex) globalFieldOrigins(f types.Object, c *jctx, sel []string) []jorigin {
	var out []jorigin
	for _, w := range ix.fieldSets[f] {
		out = append(out, ix.traceWrite(w, c.depth+1, sel)...)
	}
	for _, dc := range ix.fieldDecoded[f] {
		out = append(out, ix.decodeSourceOrigins(dc)...)
	}
	if len(out) == 0 {
		// Nothing in the analysed packages writes, fills through its address
		// or decodes the field: it holds its zero value.
		return []jorigin{{kind: originConst}}
	}
	return out
}

func isPkgVar(v *types.Var) bool {
	return v.Pkg() != nil && v.Parent() == v.Pkg().Scope()
}

func (ix *jsonIndex) indexOrigins(x *ast.IndexExpr, c *jctx, sel []string) []jorigin {
	out := ix.trace(x.X, c, sel)
	key, ok := constString(ix.info(c), x.Index)
	if !ok {
		return out
	}
	for i := range out {
		if out[i].kind == originArchive && out[i].store == "" {
			out[i].store = "archive:" + key
		}
	}
	return out
}

// fillingVarCall: v's address passed to a call through a function variable.
// The decoder parameter of a gRPC MethodHandler fills it from the wire; any
// other such call is unresolved.
func (ix *jsonIndex) fillingVarCall(call *ast.CallExpr, dv *types.Var, v types.Object, c *jctx) []jorigin {
	info := ix.info(c)
	for _, a := range call.Args {
		if !isAddrOf(info, a, v) {
			continue
		}
		if fn := ix.owner[dv]; fn != nil {
			if o, ok := ix.grpcHandlerParam(fn); ok {
				return []jorigin{o}
			}
		}
		return unresolved("%s at %s is filled through its address by a call through %s", v.Name(), ix.d.pos(call.Pos()), dv.Name())
	}
	return nil
}
