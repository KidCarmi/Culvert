package surface

import (
	"go/ast"
	"go/types"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Request bodies of uiRoutes handlers (legacy GUI channel, design §16.7):
// the top-level JSON keys each handler can decode, so a GUI that sends a key
// no handler reads is visible (RC4: accepted-but-ignored input).
//
// From the handler a uiRoutes row names, discovery follows every analysed
// function the request (the *http.Request, or its Body) is passed to, and
// records each encoding/json decode there: json.Unmarshal, (*json.Decoder).
// Decode, and a decode reached through an analysed wrapper whose interface
// parameter is the target (decodeJSON(r, &body)). The keys are those
// encoding/json accepts for the target struct: exported fields by json tag or
// name (matched case-insensitively, as encoding/json does), embedded structs
// flattened. The reading fails toward "cannot tell", never toward a finding:
// a target that is not a struct, a type with its own UnmarshalJSON, a form
// body, the request passed to code discovery does not analyse, or a raw body
// read with no JSON decode makes the route Opaque, and its keys unchecked.
//
// Bounds: the keys are the union over every method the handler serves and
// every decode the walk reaches (a decode of something other than the body
// on that path only adds keys); nested objects are not compared.

// RouteBody is what one uiRoutes handler decodes from a JSON request body.
type RouteBody struct {
	Handler string
	// Fields holds the lower-cased top-level JSON keys the handler decodes.
	Fields map[string]bool
	// Opaque, when set, is why the keys cannot be listed.
	Opaque string
	// Decodes counts the JSON decode sites the walk reached.
	Decodes int
}

// routeHandler is one uiRoutes row's handler, resolved after the scan.
type routeHandler struct {
	comp, path, name string
	pkg              *packages.Package
}

// funcSrc is an analysed function declaration and its package's type info.
type funcSrc struct {
	fd   *ast.FuncDecl
	info *types.Info
}

// maxBodyDepth bounds how far the request is followed through calls.
const maxBodyDepth = 6

// routeBodies resolves the request body of every uiRoutes handler of comp.
func (d *discoverer) routeBodies(comp string, reach []*packages.Package) {
	idx := map[types.Object]funcSrc{}
	for _, p := range reach {
		for _, f := range p.Syntax {
			for _, decl := range f.Decls {
				if fd, ok := decl.(*ast.FuncDecl); ok && fd.Body != nil {
					if o := p.TypesInfo.Defs[fd.Name]; o != nil {
						idx[o] = funcSrc{fd: fd, info: p.TypesInfo}
					}
				}
			}
		}
	}
	cur := map[string]*RouteBody{}
	for _, h := range d.handlers {
		if h.comp != comp {
			continue
		}
		rb := &RouteBody{Handler: h.name, Fields: map[string]bool{}}
		src, ok := idx[h.pkg.Types.Scope().Lookup(h.name)]
		if !ok {
			rb.Opaque = "handler " + h.name + " is not a function declaration discovery reads"
		} else {
			s := &bodyWalk{idx: idx, out: rb, seen: map[string]bool{}}
			s.walk(src, nil, 0)
			if rb.Opaque == "" && s.rawRead && rb.Decodes == 0 {
				rb.Opaque = "reads the request body raw (no JSON decode on the path discovery follows)"
			}
		}
		cur[comp+":"+h.path] = rb
	}
	d.mergeBodies(cur)
}

// mergeBodies records one variant's route bodies. The legacy GUI is served by
// every shipped build, so a route whose body differs between two variants
// (another handler, other keys, opaque in one only) cannot be checked against
// a single key set: that is a discovery issue, never a silent choice.
func (d *discoverer) mergeBodies(cur map[string]*RouteBody) {
	keys := make([]string, 0, len(cur))
	for k := range cur {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rb, prev := cur[k], d.bodies[k]
		if prev == nil {
			d.bodies[k] = rb
			continue
		}
		if !sameBody(prev, rb) {
			d.issue("route body of %s differs between build variants (handler %s, %d keys, opaque %q vs handler %s, %d keys, opaque %q)",
				k, prev.Handler, len(prev.Fields), prev.Opaque, rb.Handler, len(rb.Fields), rb.Opaque)
		}
	}
}

// sameBody reports whether two variants' readings of one route agree.
func sameBody(a, b *RouteBody) bool {
	if a.Handler != b.Handler || a.Opaque != b.Opaque || len(a.Fields) != len(b.Fields) {
		return false
	}
	for f := range a.Fields {
		if !b.Fields[f] {
			return false
		}
	}
	return true
}

// bodyWalk follows the request from one handler.
type bodyWalk struct {
	idx     map[types.Object]funcSrc
	out     *RouteBody
	seen    map[string]bool
	rawRead bool
}

func (s *bodyWalk) opaque(why string) {
	if s.out.Opaque == "" {
		s.out.Opaque = why
	}
}

// walk reads one function; bound maps an interface parameter to the
// concrete type its caller passed (the target of a decode wrapper).
func (s *bodyWalk) walk(src funcSrc, bound map[types.Object]types.Type, depth int) {
	key := strconv.Itoa(int(src.fd.Pos())) + boundKey(bound)
	if s.seen[key] || depth > maxBodyDepth {
		return
	}
	s.seen[key] = true
	ast.Inspect(src.fd.Body, func(n ast.Node) bool {
		if x, ok := n.(*ast.CallExpr); ok {
			s.call(src.info, x, bound, depth)
		}
		return true
	})
}

func boundKey(bound map[types.Object]types.Type) string {
	if len(bound) == 0 {
		return ""
	}
	parts := make([]string, 0, len(bound))
	for o, t := range bound {
		parts = append(parts, strconv.Itoa(int(o.Pos()))+"="+t.String())
	}
	sort.Strings(parts)
	return "|" + strings.Join(parts, ",")
}

// call classifies one call on the request's path.
func (s *bodyWalk) call(info *types.Info, call *ast.CallExpr, bound map[types.Object]types.Type, depth int) {
	fn, _ := callee(info, call).(*types.Func)
	passes, body := passesRequest(info, call)
	if body {
		// The body is read here (decoded, relayed or copied); a route whose
		// walk reads it and decodes nothing is opaque, not "decodes nothing".
		s.rawRead = true
	}
	passes = passes || (fn != nil && recvCarriesRequest(fn))
	switch {
	case fn == nil:
		if passes {
			s.opaque("the request is passed to a call discovery cannot resolve")
		}
	case isJSONDecode(fn, "Unmarshal") && len(call.Args) == 2:
		s.target(info, call.Args[1], bound)
	case isJSONDecode(fn, "Decode") && len(call.Args) == 1:
		s.target(info, call.Args[0], bound)
	case isFormRead(fn):
		s.opaque("reads a form body")
	default:
		s.follow(info, fn, call, bound, depth, passes)
	}
}

// follow walks an analysed callee the request (or a decode target) reaches;
// the request passed to anything else makes the reading opaque.
func (s *bodyWalk) follow(info *types.Info, fn *types.Func, call *ast.CallExpr, bound map[types.Object]types.Type, depth int, passes bool) {
	src, analysed := s.idx[fn]
	inner := bindInterfaces(info, fn, call, bound)
	switch {
	case analysed && (passes || len(inner) > 0):
		s.walk(src, inner, depth+1)
	case !passes:
	case isRawBodyRead(fn):
	case fn.Pkg() != nil && fn.Pkg().Path() == "encoding/json":
		// json.NewDecoder(r.Body): the Decode call is what records the keys.
	case fn.Pkg() != nil && fn.Pkg().Path() == "net/http" && fn.Name() != "ServeHTTP":
		// net/http's own helpers (Redirect, ServeContent, MaxBytesReader, …)
		// never decode JSON.
	default:
		s.opaque("the request is passed to " + fn.FullName() + ", which discovery does not analyse")
	}
}

// target records the keys a decode target accepts.
func (s *bodyWalk) target(info *types.Info, e ast.Expr, bound map[types.Object]types.Type) {
	s.out.Decodes++
	t := info.TypeOf(e)
	if id, ok := ast.Unparen(e).(*ast.Ident); ok {
		if bt, ok := bound[info.Uses[id]]; ok {
			t = bt
		}
	}
	if why := jsonKeys(t, s.out.Fields, 0); why != "" {
		s.opaque(why)
	}
}

// jsonKeys adds the top-level keys encoding/json accepts for t; it returns
// why they cannot be listed, or "".
func jsonKeys(t types.Type, into map[string]bool, depth int) string {
	if t == nil || depth > 8 {
		return "a decode target discovery cannot type"
	}
	for {
		p, ok := t.(*types.Pointer)
		if !ok {
			break
		}
		t = p.Elem()
	}
	if hasUnmarshalJSON(t) {
		return "decodes into " + t.String() + ", which has its own UnmarshalJSON"
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return "decodes into " + t.String() + ", not a struct"
	}
	for i := 0; i < st.NumFields(); i++ {
		if why := fieldKey(st.Field(i), st.Tag(i), into, depth); why != "" {
			return why
		}
	}
	return ""
}

func fieldKey(f *types.Var, rawTag string, into map[string]bool, depth int) string {
	tag, hasTag := lookupJSONTag(rawTag)
	name, _, _ := strings.Cut(tag, ",")
	if name == "-" && !strings.Contains(tag, ",") {
		return ""
	}
	if f.Embedded() && (!hasTag || name == "") {
		return jsonKeys(f.Type(), into, depth+1)
	}
	if !f.Exported() {
		return ""
	}
	if name == "" {
		name = f.Name()
	}
	into[strings.ToLower(name)] = true
	return ""
}

func lookupJSONTag(raw string) (string, bool) {
	return reflect.StructTag(raw).Lookup("json")
}

func hasUnmarshalJSON(t types.Type) bool {
	for _, x := range []types.Type{t, types.NewPointer(t)} {
		ms := types.NewMethodSet(x)
		for i := 0; i < ms.Len(); i++ {
			if ms.At(i).Obj().Name() == "UnmarshalJSON" {
				return true
			}
		}
	}
	return false
}

func isJSONDecode(fn *types.Func, name string) bool {
	return fn.Pkg() != nil && fn.Pkg().Path() == "encoding/json" && fn.Name() == name
}

func isFormRead(fn *types.Func) bool {
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil || sig.Recv() == nil || !isRequestPtr(sig.Recv().Type()) {
		return false
	}
	switch fn.Name() {
	case "FormValue", "PostFormValue", "ParseForm", "ParseMultipartForm", "FormFile", "MultipartReader":
		return true
	}
	return false
}

// isRawBodyRead: the body read into bytes (io.ReadAll and the like), already
// marked as a read; the bytes may still reach json.Unmarshal, which call()
// records.
func isRawBodyRead(fn *types.Func) bool {
	if fn.Pkg() == nil {
		return false
	}
	switch fn.Pkg().Path() + "." + fn.Name() {
	case "io.ReadAll", "io/ioutil.ReadAll", "io.LimitReader", "io.Copy", "io.CopyN", "bytes.ReadFrom":
		return true
	}
	return false
}

// passesRequest reports whether an argument is the *http.Request or its
// Body, and whether one is the Body.
func passesRequest(info *types.Info, call *ast.CallExpr) (passes, body bool) {
	for _, a := range call.Args {
		if isRequestPtr(info.TypeOf(a)) {
			passes = true
		}
		if sel, ok := ast.Unparen(a).(*ast.SelectorExpr); ok && sel.Sel.Name == "Body" && isRequestPtr(info.TypeOf(sel.X)) {
			passes, body = true, true
		}
	}
	return passes, body
}

// recvCarriesRequest: fn is a method of a struct that holds the request in
// a field (a := &attempt{r: r}; a.decode()), so the request reaches it.
func recvCarriesRequest(fn *types.Func) bool {
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil || sig.Recv() == nil {
		return false
	}
	t := sig.Recv().Type()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := 0; i < st.NumFields(); i++ {
		if isRequestPtr(st.Field(i).Type()) {
			return true
		}
	}
	return false
}

func isRequestPtr(t types.Type) bool {
	p, ok := t.(*types.Pointer)
	if !ok {
		return false
	}
	n, ok := p.Elem().(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "net/http" && n.Obj().Name() == "Request"
}

// bindInterfaces maps each interface parameter of fn to the concrete type
// the call passes (or the caller's own binding), so a decode wrapper's
// target resolves at its call site.
func bindInterfaces(info *types.Info, fn *types.Func, call *ast.CallExpr, bound map[types.Object]types.Type) map[types.Object]types.Type {
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil {
		return nil
	}
	var out map[types.Object]types.Type
	for i := 0; i < sig.Params().Len() && i < len(call.Args); i++ {
		p := sig.Params().At(i)
		if !types.IsInterface(p.Type()) {
			continue
		}
		t := info.TypeOf(call.Args[i])
		if id, ok := ast.Unparen(call.Args[i]).(*ast.Ident); ok {
			if bt, ok := bound[info.Uses[id]]; ok {
				t = bt
			}
		}
		if t == nil || types.IsInterface(t) {
			continue
		}
		if out == nil {
			out = map[types.Object]types.Type{}
		}
		out[p] = t
	}
	return out
}
