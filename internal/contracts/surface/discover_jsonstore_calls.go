package surface

import (
	"go/ast"
	"go/types"
	"regexp"
	"strings"
)

// jsonPassThrough maps standard-library functions whose result is derived
// from one argument (-1: from the receiver) to that argument.
var jsonPassThrough = map[string]int{
	"io.ReadAll": 0, "io/ioutil.ReadAll": 0, "io.LimitReader": 0, "io.NopCloser": 0, "io.TeeReader": 0,
	"bufio.NewReader": 0, "bufio.NewReaderSize": 0, "bufio.NewScanner": 0,
	"bytes.NewReader": 0, "bytes.NewBuffer": 0, "bytes.NewBufferString": 0, "strings.NewReader": 0,
	"bytes.TrimSpace": 0, "bytes.TrimPrefix": 0, "bytes.TrimSuffix": 0, "bytes.Trim": 0, "bytes.TrimLeft": 0,
	"bytes.TrimRight": 0, "bytes.TrimFunc": 0, "bytes.Clone": 0, "bytes.ReplaceAll": 0, "bytes.Split": 0, "bytes.SplitN": 0,
	"bytes.Fields": 0, "bytes.Join": 0, "bytes.ToLower": 0, "bytes.Lines": 0, "bytes.SplitSeq": 0, "bytes.Cut": 0,
	"strings.TrimSpace": 0, "strings.TrimPrefix": 0, "strings.TrimSuffix": 0, "strings.Trim": 0, "strings.Split": 0,
	"strings.SplitN": 0, "strings.Fields": 0, "strings.Join": 0, "strings.Cut": 0, "strings.Lines": 0, "strings.SplitSeq": 0,
	"strings.TrimRight": 0, "strings.TrimLeft": 0, "strings.ReplaceAll": 0, "strings.ToLower": 0,
	"compress/gzip.NewReader": 0, "compress/zlib.NewReader": 0, "compress/flate.NewReader": 0,
	"github.com/klauspost/compress/zstd.NewReader": 0, "github.com/klauspost/compress/gzip.NewReader": 0,
	"github.com/andybalholm/brotli.NewReader": 0,
	"net/http.MaxBytesReader":                 1, "encoding/hex.DecodeString": 0, "encoding/pem.Decode": 0,
	"encoding/base64.(Encoding).DecodeString": 0, "encoding/base32.(Encoding).DecodeString": 0,
	"bytes.(Buffer).Bytes": -1, "bytes.(Buffer).String": -1, "bufio.(Scanner).Bytes": -1, "bufio.(Scanner).Text": -1,
	"bufio.(Reader).ReadBytes": -1, "bufio.(Reader).ReadString": -1, "bufio.(Reader).ReadLine": -1,
	"bufio.(Reader).ReadSlice": -1, "strings.(Builder).String": -1, "bytes.(Reader).Bytes": -1,
	"slices.Clone": 0, "unicode/utf8.AppendRune": 0, "io.NewSectionReader": 0,
	"encoding/json.RawMessage": 0, "encoding/json.(Number).String": -1,
	"encoding/base64.(Encoding).EncodeToString": 0, "encoding/hex.EncodeToString": 0,
	"crypto/cipher.(AEAD).Open": 2, "net/url.(Values).Get": -1, "net/url.(URL).Query": -1,
	"net/http.(Header).Get": -1, "net/http.(Request).FormValue": -1, "net/http.(Request).PostFormValue": -1,
	"net/http.(Request).Cookie": -1, "net/url.ParseQuery": 0, "net/url.QueryUnescape": 0, "net/url.PathUnescape": 0,
}

// jsonFileOpeners read a file named by one argument.
var jsonFileOpeners = map[string]int{
	"os.ReadFile": 0, "io/ioutil.ReadFile": 0, "os.Open": 0, "os.OpenFile": 0,
	"os.(Root).ReadFile": 0, "os.(Root).Open": 0, "os.(Root).OpenFile": 0, "os.OpenInRoot": 1,
}

// jsonFixedOrigins are calls whose result has a fixed origin kind.
var jsonFixedOrigins = map[string]string{
	"os/exec.(Cmd).Output": originExec, "os/exec.(Cmd).CombinedOutput": originExec,
	"os/exec.(Cmd).StdoutPipe": originExec, "os/exec.(Cmd).StderrPipe": originExec,
	"encoding/json.Marshal": originMarshal, "encoding/json.MarshalIndent": originMarshal,
	"google.golang.org/protobuf/encoding/protojson.Marshal":                  originMarshal,
	"google.golang.org/protobuf/encoding/protojson.(MarshalOptions).Marshal": originMarshal,
	"embed.(FS).ReadFile":                      originConst,
	"embed.(FS).Open":                          originConst,
	"archive/tar.NewReader":                    originArchive,
	"archive/zip.(File).Open":                  originArchive,
	"archive/zip.NewReader":                    originArchive,
	"archive/zip.OpenReader":                   originArchive,
	"os.Getenv":                                originEnv,
	"os.LookupEnv":                             originEnv,
	"syscall.Getenv":                           originEnv,
	"net.Dial":                                 originWire,
	"net.DialTimeout":                          originWire,
	"net.(Dialer).DialContext":                 originWire,
	"crypto/tls.Dial":                          originWire,
	"crypto/tls.(Dialer).DialContext":          originWire,
	"net.(Listener).Accept":                    originWire,
	"net.(UnixListener).Accept":                originWire,
	"net.(TCPListener).Accept":                 originWire,
	"google.golang.org/protobuf/proto.Marshal": originMarshal,
}

// jsonStoreOrigins are external functions that return a value read from a
// named key-value store.
var jsonStoreOrigins = map[string]jorigin{
	"github.com/dgraph-io/badger/v4.(Item).ValueCopy": {kind: originKV, store: "badger"},
}

// jsonCallbackOrigins are external functions that call a function-literal
// argument with a value of a fixed origin.
var jsonCallbackOrigins = map[string]jorigin{
	"github.com/dgraph-io/badger/v4.(Item).Value": {kind: originKV, store: "badger"},
}

func (ix *jsonIndex) callOrigins(call *ast.CallExpr, c *jctx, sel []string, idx int) []jorigin {
	info := ix.info(c)
	if tv, ok := info.Types[call.Fun]; ok && tv.IsType() {
		if len(call.Args) == 1 {
			return ix.trace(call.Args[0], c, sel)
		}
		return unresolved("conversion at %s", ix.d.pos(call.Pos()))
	}
	if b, ok := calleeIdent(info, call.Fun).(*types.Builtin); ok {
		return ix.builtinOrigins(b, call, c, sel)
	}
	obj := callee(info, call)
	if v, ok := obj.(*types.Var); ok {
		return ix.varCallOrigins(v, call, c, sel, idx)
	}
	fn, ok := obj.(*types.Func)
	if !ok {
		return unresolved("dynamic call at %s", ix.d.pos(call.Pos()))
	}
	if r, ok := ix.stdlibOrigins(fn, call, c); ok {
		return r
	}
	if target := ix.funcs[fn]; target != nil {
		return ix.returnOrigins(target, call, c, sel, idx)
	}
	if isInterfaceMethod(fn) {
		return ix.interfaceOrigins(fn, call, c, sel, idx)
	}
	return unresolved("call to %s at %s is not modelled", objKey(fn), ix.d.pos(call.Pos()))
}

func isInterfaceMethod(fn *types.Func) bool {
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	_, ok = sig.Recv().Type().Underlying().(*types.Interface)
	return ok
}

func (ix *jsonIndex) builtinOrigins(b *types.Builtin, call *ast.CallExpr, c *jctx, sel []string) []jorigin {
	switch b.Name() {
	case "append", "min", "max":
		var out []jorigin
		for _, a := range call.Args {
			out = append(out, ix.trace(a, c, sel)...)
		}
		return out
	}
	return []jorigin{{kind: originConst}}
}

// stdlibOrigins models a standard-library or dependency call.
func (ix *jsonIndex) stdlibOrigins(fn *types.Func, call *ast.CallExpr, c *jctx) ([]jorigin, bool) {
	key := objKey(fn)
	if i, ok := jsonPassThrough[key]; ok {
		if i < 0 {
			if s, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
				return ix.trace(s.X, c, nil), true
			}
			return unresolved("receiver of %s", key), true
		}
		if i < len(call.Args) {
			return ix.trace(call.Args[i], c, nil), true
		}
	}
	if kind, ok := jsonFixedOrigins[key]; ok {
		return []jorigin{{kind: kind}}, true
	}
	if o, ok := jsonStoreOrigins[key]; ok {
		return []jorigin{o}, true
	}
	if i, ok := jsonFileOpeners[key]; ok && i < len(call.Args) {
		return ix.fileOrigins(call.Args[i], c), true
	}
	if key == "io/fs.ReadFile" && len(call.Args) == 2 {
		if typeName(ix.info(c).TypeOf(call.Args[0])) == "embed.FS" {
			return []jorigin{{kind: originConst}}, true
		}
		return ix.fileOrigins(call.Args[1], c), true
	}
	if key == "io.MultiReader" {
		var out []jorigin
		for _, a := range call.Args {
			out = append(out, ix.trace(a, c, nil)...)
		}
		return out, true
	}
	return nil, false
}

// fileOrigins: one origin per resolved path.
func (ix *jsonIndex) fileOrigins(path ast.Expr, c *jctx) []jorigin {
	var out []jorigin
	for _, p := range ix.paths(path, c, 0) {
		out = append(out, jorigin{kind: originFile, store: p})
	}
	return out
}

// returnOrigins follows a call into an analysed function with its arguments
// bound to the parameters.
func (ix *jsonIndex) returnOrigins(target *jsonFunc, call *ast.CallExpr, c *jctx, sel []string, idx int) []jorigin {
	nc := ix.bindCall(target, call, c)
	var out []jorigin
	n := 0
	ast.Inspect(target.body, func(node ast.Node) bool {
		switch x := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			n++
			out = append(out, ix.returnStmt(target, x, nc, sel, idx)...)
		}
		return true
	})
	if n == 0 {
		return unresolved("%s returns no value at %s", target.encl, ix.d.pos(call.Pos()))
	}
	return out
}

func (ix *jsonIndex) returnStmt(target *jsonFunc, r *ast.ReturnStmt, nc *jctx, sel []string, idx int) []jorigin {
	switch {
	case len(r.Results) == 0 && target.sig != nil && idx < target.sig.Results().Len():
		res := target.sig.Results().At(idx)
		return ix.localOrigins(res, nc, sel)
	case len(r.Results) == 1 && target.sig != nil && target.sig.Results().Len() > 1:
		return ix.traceIdx(r.Results[0], nc, sel, idx)
	case idx < len(r.Results):
		return ix.trace(r.Results[idx], nc, sel)
	}
	return unresolved("return at %s", ix.d.pos(r.Pos()))
}

// bindCall builds the context of target entered through call.
func (ix *jsonIndex) bindCall(target *jsonFunc, call *ast.CallExpr, c *jctx) *jctx {
	nc := &jctx{fn: target, bind: map[types.Object]jarg{}, parent: c, depth: c.depth + 1}
	if target.sig == nil {
		return nc
	}
	ps := target.sig.Params()
	for i := 0; i < ps.Len(); i++ {
		switch {
		case target.sig.Variadic() && i == ps.Len()-1 && !call.Ellipsis.IsValid():
			nc.bind[ps.At(i)] = jarg{ctx: c, all: append([]ast.Expr{}, argsFrom(call.Args, i)...)}
		case i < len(call.Args):
			nc.bind[ps.At(i)] = jarg{e: call.Args[i], ctx: c}
		}
	}
	if r := target.sig.Recv(); r != nil && target.obj != nil && callee(ix.info(c), call) == target.obj {
		if s, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
			nc.bind[r] = jarg{e: s.X, ctx: c}
		}
	}
	return nc
}

func argsFrom(args []ast.Expr, i int) []ast.Expr {
	if i >= len(args) {
		return []ast.Expr{}
	}
	return args[i:]
}

// paramOrigins: an unbound parameter takes its value from every invocation
// (invocations); an invocation the analysed packages may not show makes it
// unresolved.
func (ix *jsonIndex) paramOrigins(fn *jsonFunc, v *types.Var, sel []string) []jorigin {
	if fn.obj != nil && fn.sig != nil && fn.sig.Recv() != nil {
		switch name := fn.obj.Name(); {
		case name == "UnmarshalJSON" || name == "UnmarshalText":
			return []jorigin{{kind: originUnmarshaler}}
		case name == "Write" && ix.execOut[recvNamed(fn.sig)]:
			return []jorigin{{kind: originExec}}
		}
	}
	if o, ok := ix.grpcHandlerParam(fn); ok {
		return []jorigin{o}
	}
	if o, ok := ix.callbackParam(fn); ok {
		return []jorigin{o}
	}
	calls, why := ix.invocations(fn)
	var out []jorigin
	if why != "" {
		out = unresolved("parameter %s of %s: %s", v.Name(), fn.encl, why)
	}
	if len(calls) == 0 && why == "" {
		// Nothing in the analysed product calls fn, refers to it as a value
		// or calls it through an interface it could miss: the parameter
		// never holds a value. Wiring a caller in reclassifies the site.
		return []jorigin{{kind: originNoCaller}}
	}
	for _, cl := range calls {
		out = append(out, ix.argOrigins(ix.argFor(fn, v, cl), sel)...)
	}
	return out
}

// callbackParam: a function literal passed to an external function that
// calls it with a value of a fixed origin (jsonCallbackOrigins).
func (ix *jsonIndex) callbackParam(fn *jsonFunc) (jorigin, bool) {
	if fn.lit == nil {
		return jorigin{}, false
	}
	u, ok := ix.litUse[fn.lit]
	if !ok || u.call == nil {
		return jorigin{}, false
	}
	f, ok := callee(u.fn.pkg.TypesInfo, u.call).(*types.Func)
	if !ok {
		return jorigin{}, false
	}
	o, ok := jsonCallbackOrigins[objKey(f)]
	return o, ok
}

func recvNamed(sig *types.Signature) *types.Named {
	t := sig.Recv().Type()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, _ := types.Unalias(t).(*types.Named)
	return n
}

// grpcHandlerParam: a function literal of gRPC's MethodHandler shape (it
// takes a grpc.UnaryServerInterceptor) is called by gRPC; its decoder
// parameter fills its argument from the wire message.
func (ix *jsonIndex) grpcHandlerParam(fn *jsonFunc) (jorigin, bool) {
	if fn.lit == nil || fn.sig == nil {
		return jorigin{}, false
	}
	ps := fn.sig.Params()
	for i := 0; i < ps.Len(); i++ {
		if typeName(ps.At(i).Type()) == "google.golang.org/grpc.UnaryServerInterceptor" {
			return jorigin{kind: originWire}, true
		}
	}
	return jorigin{}, false
}

// argFor is the argument a call passes for parameter (or receiver) v.
func (ix *jsonIndex) argFor(fn *jsonFunc, v *types.Var, cl jsonCall) jarg {
	c := &jctx{fn: cl.fn}
	if fn.sig != nil && fn.sig.Recv() == v {
		if s, ok := ast.Unparen(cl.call.Fun).(*ast.SelectorExpr); ok && callee(cl.fn.pkg.TypesInfo, cl.call) == fn.obj {
			return jarg{e: s.X, ctx: c}
		}
		return jarg{}
	}
	i, ok := fn.params[v]
	if !ok {
		return jarg{}
	}
	if fn.sig != nil && fn.sig.Variadic() && i == fn.sig.Params().Len()-1 && !cl.call.Ellipsis.IsValid() {
		return jarg{ctx: c, all: append([]ast.Expr{}, argsFrom(cl.call.Args, i)...)}
	}
	if i < len(cl.call.Args) {
		return jarg{e: cl.call.Args[i], ctx: c}
	}
	return jarg{}
}

type namedIface struct {
	name  string
	iface *types.Interface
}

// interfaces lists every non-empty named interface of the analysed packages
// and everything they import.
func (ix *jsonIndex) interfaces() []namedIface {
	if ix.ifaceList != nil {
		return ix.ifaceList
	}
	seen := map[*types.Package]bool{}
	var walk func(p *types.Package)
	walk = func(p *types.Package) {
		if p == nil || seen[p] {
			return
		}
		seen[p] = true
		for _, name := range p.Scope().Names() {
			tn, ok := p.Scope().Lookup(name).(*types.TypeName)
			if !ok {
				continue
			}
			if it, ok := tn.Type().Underlying().(*types.Interface); ok && it.NumMethods() > 0 {
				ix.ifaceList = append(ix.ifaceList, namedIface{name: p.Path() + "." + name, iface: it})
			}
		}
		for _, imp := range p.Imports() {
			walk(imp)
		}
	}
	for _, fn := range ix.funcs {
		walk(fn.pkg.Types)
	}
	if ix.ifaceList == nil {
		ix.ifaceList = []namedIface{}
	}
	return ix.ifaceList
}

// paths resolves a path expression to its symbolic values (at most
// jsonMaxPaths); a part it cannot resolve is {?}.
func (ix *jsonIndex) paths(e ast.Expr, c *jctx, depth int) []string {
	if depth > jsonTraceDepth {
		return []string{"{?}"}
	}
	info := ix.info(c)
	e = ast.Unparen(e)
	if s, ok := constString(info, e); ok {
		return []string{s}
	}
	switch x := e.(type) {
	case *ast.Ident:
		return ix.identPaths(x, c, depth)
	case *ast.SelectorExpr:
		if s := info.Selections[x]; s != nil && s.Kind() == types.FieldVal {
			return []string{"{" + typeShort(info.TypeOf(x.X)) + "." + x.Sel.Name + "}"}
		}
		return ix.identPaths(x.Sel, c, depth)
	case *ast.BinaryExpr:
		return product(ix.paths(x.X, c, depth+1), ix.paths(x.Y, c, depth+1), "")
	case *ast.CallExpr:
		return ix.callPaths(x, c, depth)
	}
	return []string{"{?}"}
}

func typeShort(t types.Type) string {
	if t == nil {
		return "?"
	}
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if n, ok := types.Unalias(t).(*types.Named); ok {
		return n.Obj().Name()
	}
	return "?"
}

const jsonMaxPaths = 8

func product(a, b []string, sep string) []string {
	var out []string
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+sep+y)
		}
	}
	return capPaths(out)
}

func capPaths(ps []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range ps {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > jsonMaxPaths {
		return []string{"{?}"}
	}
	return out
}

func (ix *jsonIndex) identPaths(id *ast.Ident, c *jctx, depth int) []string {
	v, ok := identObj(ix.info(c), id).(*types.Var)
	if !ok {
		return []string{"{?}"}
	}
	if a, ok := c.bind[v]; ok && a.e != nil {
		return ix.paths(a.e, a.ctx, depth+1)
	}
	if isPkgVar(v) {
		return []string{"{" + v.Name() + "}"}
	}
	if fn := ix.owner[v]; fn != nil && !ix.isResult(fn, v) {
		return ix.paramPaths(fn, v, depth)
	}
	var out []string
	for _, r := range localRHS(c.fn.root, ix.info(c), v) {
		if r.tuple {
			out = append(out, "{"+v.Name()+"}")
			continue
		}
		out = append(out, ix.paths(r.e, c, depth+1)...)
	}
	if len(out) == 0 {
		return []string{"{" + v.Name() + "}"}
	}
	return capPaths(out)
}

func (ix *jsonIndex) paramPaths(fn *jsonFunc, v *types.Var, depth int) []string {
	calls, why := ix.invocations(fn)
	if why != "" || len(calls) == 0 {
		return []string{"{" + v.Name() + "}"}
	}
	var out []string
	for _, cl := range calls {
		if a := ix.argFor(fn, v, cl); a.e != nil {
			out = append(out, ix.paths(a.e, a.ctx, depth+1)...)
		}
	}
	return capPaths(out)
}

func (ix *jsonIndex) callPaths(call *ast.CallExpr, c *jctx, depth int) []string {
	info := ix.info(c)
	fn, ok := callee(info, call).(*types.Func)
	if !ok {
		if tv, ok := info.Types[call.Fun]; ok && tv.IsType() && len(call.Args) == 1 {
			return ix.paths(call.Args[0], c, depth+1)
		}
		return []string{"{?}"}
	}
	switch objKey(fn) {
	case "path/filepath.Join", "path.Join":
		acc := []string{""}
		for i, a := range call.Args {
			sep := "/"
			if i == 0 {
				sep = ""
			}
			acc = product(acc, ix.paths(a, c, depth+1), sep)
		}
		return acc
	case "path/filepath.Clean", "path.Clean", "path/filepath.FromSlash", "path/filepath.ToSlash", "strings.TrimSpace":
		return ix.paths(call.Args[0], c, depth+1)
	case "fmt.Sprintf":
		return ix.sprintfPaths(call, c, depth)
	case "os.Getenv":
		if s, ok := constString(info, call.Args[0]); ok {
			return []string{"{env:" + s + "}"}
		}
	}
	if target := ix.funcs[fn]; target != nil {
		return ix.returnPaths(target, call, c, depth)
	}
	return []string{"{?}"}
}

func (ix *jsonIndex) sprintfPaths(call *ast.CallExpr, c *jctx, depth int) []string {
	f, ok := constString(ix.info(c), call.Args[0])
	if !ok {
		return []string{"{?}"}
	}
	acc := []string{""}
	arg := 1
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 >= len(f) {
			acc = product(acc, []string{string(f[i])}, "")
			continue
		}
		i++
		if f[i] == '%' {
			acc = product(acc, []string{"%"}, "")
			continue
		}
		piece := []string{"{?}"}
		if arg < len(call.Args) && (f[i] == 's' || f[i] == 'v' || f[i] == 'd') {
			piece = ix.paths(call.Args[arg], c, depth+1)
		}
		arg++
		acc = product(acc, piece, "")
	}
	return acc
}

func (ix *jsonIndex) returnPaths(target *jsonFunc, call *ast.CallExpr, c *jctx, depth int) []string {
	nc := ix.bindCall(target, call, c)
	var out []string
	ast.Inspect(target.body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			if len(x.Results) > 0 {
				out = append(out, ix.paths(x.Results[0], nc, depth+1)...)
			}
		}
		return true
	})
	if len(out) == 0 {
		return []string{"{?}"}
	}
	return capPaths(out)
}

// storeOf names the store of a resolved path. In the final element a
// placeholder next to constant text is a family (v{n}.json is v*.json); a
// final element that is only {?} is the dynamic store of the decode site.
func storeOf(path, encl string) (string, bool) {
	dir, last := "", path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		dir, last = path[:i+1], path[i+1:]
	}
	if path == "" || last == "{?}" {
		return "dynamic@" + encl, true
	}
	if norm := placeholders.ReplaceAllString(last, ""); norm != "" && norm != last {
		last = placeholders.ReplaceAllString(last, "*")
	} else if strings.Contains(last, "{?}") {
		return "dynamic@" + encl, true
	}
	return storeKey(dir + last), false
}

var placeholders = regexp.MustCompile(`\{[^{}]*\}`)
