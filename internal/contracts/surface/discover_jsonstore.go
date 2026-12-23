package surface

// JSON persisted-store discovery (ADR-0066 §16.7, row "JSON configuration
// (AdminSettings, persisted stores)"). A JSON file the product writes and
// reads back, or that an operator may edit, is a management surface exactly
// like a YAML file: every key the product reads from it is a declaration.
// Most JSON decode sites are not persisted state (admin API bodies, cluster
// RPC, IdP metadata, feed downloads, MCP protocol), so the channel first
// CLASSIFIES every decode site by data flow it can check mechanically.
//
// The rule. A decode site is a call to encoding/json.Unmarshal,
// (*encoding/json.Decoder).Decode or protojson.Unmarshal in an analysed
// package (and, through a parameter of interface type, every static call of a
// function that forwards its target to one). Its SOURCE (the bytes or the
// reader) is traced backwards through local assignments, parameters (every
// static caller, or the binding of the call being followed), the returns of
// analysed functions, struct fields (every write to the field and every decode
// whose schema contains it) and a fixed table of standard-library pass-through
// functions, to its origins:
//
//   - persisted: a file read (os.ReadFile, os.Open/OpenFile, os.Root,
//     fs.ReadFile of a non-embedded file system), a member of an archive
//     (archive/zip, archive/tar) or a key-value store value (badger, etcd);
//   - not persisted, with the reason: an admin API request body
//     (*http.Request), an outbound HTTP response, subprocess output, an
//     embedded or constant document, an in-process json.Marshal round trip,
//     a network or protobuf wire message, standard input, an environment
//     variable, the input of a custom UnmarshalJSON method (part of its
//     enclosing decode's schema), or a parameter of a function nothing in
//     the analysed product calls, refers to as a value or reaches through an
//     interface (it never holds a value; wiring a caller reclassifies it);
//   - unresolved: anything else (a dynamic call, an external function the
//     table does not model, a function used as a value, a field nothing
//     writes, the trace bound).
//
// A function value is followed through the variable, field or parameter it
// is stored in and through each function-typed variable that is passed on or
// copied (at most jsonMaxForward hops); a value whose address goes to an
// analysed function that decodes into the receiving parameter carries that
// decode's source; anything read from an *http.Request is the request.
//
// A site with any persisted origin is persisted. A site whose origins are all
// classified non-persisted is not. Every other site is unresolved and is a
// discovery issue: nothing is silently dropped. The bound: decoders outside
// encoding/json and protojson are not modelled (DefaultDecoders covers YAML
// and TOML); a JSON-typed field the decoded type delegates to a custom
// UnmarshalJSON or UnmarshalText method is one leaf; and a JSON value the
// product stores inside another format (a TOML string) is that format's key.
//
// For a persisted site the store is the path the bytes were read from,
// resolved symbolically (constants, filepath.Join, Sprintf, "+", parameters
// through their callers, analysed functions' returns); a variable, flag or
// config field in the path is named in braces ({dataDir}, {Store.dir}), and a
// path with an unresolved final element is the dynamic store
// dynamic@<function>. Every json key of the decoded type (recursively through
// structs, slices, arrays, maps and embedded structs) becomes the declaration
// file:<component>:json:<store>:<key path>. A target with no static schema
// (any, map[string]any) is the declaration json:<store>:dynamic@<function>.
//
// Cross-check with configSurfaces (config_surfaces.go): a top-level field of a
// type a configSurfaces row binds (AdminSettings, configBackup,
// ConfigSnapshot; an alias binds the type it stands for) is governed by that row's surface declaration, which the
// manifest already has to claim. Every other persisted field must be claimed,
// or listed as an inventory expansion. The report lists both directions,
// including the configSurfaces bindings no persisted decode site reads.
//
// A field whose name says it carries secret material (a password, hash,
// token, key, TOTP seed, credential) or that a Sensitive configSurfaces row
// binds is marked secret: a capability that claims it must be of class
// secret.

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

// jsonStoreChannel names the channel in inventory expansions (expansions.go).
const jsonStoreChannel = "json_store"

// JSON decode-site classifications.
const (
	JSONPersisted    = "persisted"
	JSONNotPersisted = "not_persisted"
	JSONForwarded    = "forwarded"
	JSONUnresolved   = "unresolved"
)

// JSONSite is one JSON decode site and how discovery classified it.
type JSONSite struct {
	Pos    string
	Encl   string
	Class  string   // JSONPersisted, JSONNotPersisted, JSONForwarded or JSONUnresolved
	Reason string   // the non-persisted reasons, or why the site is unresolved
	Target string   // the decoded type
	Stores []string // persisted stores
	Via    string   // for a forwarded instance, the wrapper call position
}

// jsonFunc is an analysed function body: a declaration or a literal.
type jsonFunc struct {
	pkg    *packages.Package
	root   ast.Node // the top-level declaration that contains it
	body   *ast.BlockStmt
	sig    *types.Signature
	obj    types.Object // the declared function, nil for a literal
	lit    *ast.FuncLit
	params map[types.Object]int
	encl   string
}

// jsonCall is a static call of an analysed function.
type jsonCall struct {
	fn   *jsonFunc
	call *ast.CallExpr
}

// jsonIndex is the whole-program view the channel traces over.
type jsonIndex struct {
	d         *discoverer
	comp      string
	funcs     map[types.Object]*jsonFunc
	lits      map[*ast.FuncLit]*jsonFunc
	owner     map[types.Object]*jsonFunc // parameter -> function
	callers   map[types.Object][]jsonCall
	escapes   map[types.Object]string           // function referenced as a value: first position
	valueUses map[types.Object]int              // how often it is referenced as a value
	funcUses  map[types.Object][]jsonLitUse     // the value uses the trace can follow
	litUse    map[*ast.FuncLit]jsonLitUse       // how a literal is used
	varPass   map[types.Object][]jsonLitUse     // a function-typed variable passed on as an argument
	execOut   map[*types.Named]bool             // types installed as exec.Cmd Stdout/Stderr
	fieldSets map[types.Object][]jsonFieldWrite // field -> writes
	decodes   []*jsonDecode
	ifaceList []namedIface
	named     []*types.Named
	embedded  map[types.Object]bool // package variables initialised by //go:embed
	// globalUses and globalUseOrder are the functions that mention a
	// package variable (discover_jsonstore_flow.go).
	globalUses     map[types.Object]map[*jsonFunc]bool
	globalUseOrder map[types.Object][]*jsonFunc
	// addrArg, addrExec and fieldAddrs record where an address is taken:
	// as a call argument, as an exec.Cmd output, and for a struct field
	// every place (discover_jsonstore_alias.go).
	addrArg    map[*ast.UnaryExpr]jsonAddrUse
	addrExec   map[*ast.UnaryExpr]bool
	fieldAddrs map[types.Object][]jsonFieldAddr
	// fieldElems, fieldFills and fieldLoads are the writes through a
	// slice-typed field (discover_jsonstore_fieldfill.go).
	fieldElems  map[types.Object][]jsonFieldWrite
	fieldFills  map[types.Object][]jsonFieldFill
	fieldLoads  map[types.Object][]jsonFieldLoad
	fieldActive map[types.Object]bool
	implActive  map[jsonImplArg]bool
	// varDecoded and fieldDecoded map a variable or field to the decodes that
	// fill it (decode(src, &v), decode(src, &x.F)).
	varDecoded   map[types.Object][]*jsonDecode
	fieldDecoded map[types.Object][]*jsonDecode
	memo         map[jsonMemoKey][]jorigin
	active       map[jsonMemoKey]bool
	sites        []JSONSite
	surfaces     map[string]jsonSurfaceBinding // structKey+"."+field -> row
	persisted    map[string]bool               // the surfaces keys a persisted decode reads
	// registryInits are the configSurfaces initialisers; surfaceStructs the
	// structs their rows bind.
	registryInits  []jsonRegistry
	surfaceStructs map[string]bool // structKey of each bound struct
}

type jsonRegistry struct {
	pkg *packages.Package
	lit *ast.CompositeLit
}

// jsonLitUse records where a function literal goes: called through a
// variable, or passed as an argument.
type jsonLitUse struct {
	varObj types.Object
	call   *ast.CallExpr
	arg    int
	fn     *jsonFunc
}

// jsonFieldWrite is one write of a field or package variable: e, or result
// idx of the tuple-valued e.
type jsonFieldWrite struct {
	fn    *jsonFunc
	e     ast.Expr
	idx   int
	tuple bool
}

// jsonDecode is one static decode call.
type jsonDecode struct {
	fn     *jsonFunc
	call   *ast.CallExpr
	source ast.Expr // the bytes or the reader; nil when the decoder is not traceable
	target ast.Expr
	why    string // why source is nil
}

// jsonStores runs the channel over one product's analysed packages.
func (d *discoverer) jsonStores(comp string, reach []*packages.Package) {
	ix := &jsonIndex{d: d, comp: comp, funcs: map[types.Object]*jsonFunc{}, lits: map[*ast.FuncLit]*jsonFunc{},
		owner: map[types.Object]*jsonFunc{}, callers: map[types.Object][]jsonCall{}, escapes: map[types.Object]string{},
		valueUses: map[types.Object]int{}, funcUses: map[types.Object][]jsonLitUse{}, execOut: map[*types.Named]bool{},
		litUse: map[*ast.FuncLit]jsonLitUse{}, globalUses: map[types.Object]map[*jsonFunc]bool{},
		globalUseOrder: map[types.Object][]*jsonFunc{}, addrArg: map[*ast.UnaryExpr]jsonAddrUse{},
		addrExec: map[*ast.UnaryExpr]bool{}, fieldAddrs: map[types.Object][]jsonFieldAddr{},
		fieldElems: map[types.Object][]jsonFieldWrite{}, fieldFills: map[types.Object][]jsonFieldFill{},
		fieldLoads: map[types.Object][]jsonFieldLoad{}, fieldActive: map[types.Object]bool{}, implActive: map[jsonImplArg]bool{}, varPass: map[types.Object][]jsonLitUse{}, fieldSets: map[types.Object][]jsonFieldWrite{},
		embedded: map[types.Object]bool{}, varDecoded: map[types.Object][]*jsonDecode{},
		fieldDecoded: map[types.Object][]*jsonDecode{}, memo: map[jsonMemoKey][]jorigin{}, active: map[jsonMemoKey]bool{},
		persisted: map[string]bool{}}
	for _, p := range reach {
		ix.indexPackage(p)
	}
	ix.surfaces = ix.surfaceBindings()
	for _, dc := range ix.decodes {
		ix.indexTarget(dc)
	}
	for _, dc := range ix.decodes {
		ix.classify(dc)
	}
	ix.crossCheck()
	d.jsonSites = append(d.jsonSites, ix.sites...)
}

// uniqSites drops a site another build variant's load already reported
// identically (jsonStores runs once per variant). A site two variants
// classify differently stays twice, and an unresolved one is already an
// issue tagged with its variant.
func uniqSites(in []JSONSite) []JSONSite {
	seen := map[string]bool{}
	var out []JSONSite
	for i := range in {
		s := &in[i]
		k := strings.Join([]string{s.Pos, s.Encl, s.Class, s.Reason, s.Target, strings.Join(s.Stores, "\x00"), s.Via}, "\x01")
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, *s)
	}
	return out
}

func (ix *jsonIndex) indexPackage(p *packages.Package) {
	for _, f := range p.Syntax {
		for _, decl := range f.Decls {
			switch dd := decl.(type) {
			case *ast.FuncDecl:
				if dd.Body == nil {
					continue
				}
				obj := p.TypesInfo.Defs[dd.Name]
				fn := ix.newFunc(p, dd, dd.Body, dd.Type, obj, nil, enclosingName(p.Name, dd))
				if obj != nil {
					ix.funcs[obj] = fn
				}
				if dd.Recv != nil {
					ix.ownParams(fn, dd.Recv)
				}
				ix.indexBody(fn, dd)
			case *ast.GenDecl:
				fn := &jsonFunc{pkg: p, root: dd, encl: enclosingName(p.Name, nil), params: map[types.Object]int{}}
				ix.indexBody(fn, dd)
				ix.registryInit(p, dd)
			}
		}
	}
}

func (ix *jsonIndex) newFunc(p *packages.Package, root ast.Node, body *ast.BlockStmt, ft *ast.FuncType, obj types.Object, lit *ast.FuncLit, encl string) *jsonFunc {
	fn := &jsonFunc{pkg: p, root: root, body: body, obj: obj, lit: lit, encl: encl, params: paramIndex(p.TypesInfo, ft)}
	if obj != nil {
		fn.sig, _ = obj.Type().(*types.Signature)
	} else if lit != nil {
		fn.sig, _ = p.TypesInfo.TypeOf(lit).(*types.Signature)
	}
	ix.ownParams(fn, ft.Params)
	if ft.Results != nil {
		ix.ownParams(fn, ft.Results)
	}
	return fn
}

func (ix *jsonIndex) ownParams(fn *jsonFunc, fl *ast.FieldList) {
	for _, f := range fl.List {
		for _, n := range f.Names {
			if o := fn.pkg.TypesInfo.Defs[n]; o != nil {
				ix.owner[o] = fn
			}
		}
	}
}

// indexBody records, under root, every call, function value, function
// literal, field write and decode site, each attributed to its innermost
// function.
func (ix *jsonIndex) indexBody(outer *jsonFunc, root ast.Node) {
	callees := map[ast.Expr]bool{}
	stack := []*jsonFunc{outer}
	var visit func(n ast.Node) bool
	visit = func(n ast.Node) bool {
		cur := stack[len(stack)-1]
		switch x := n.(type) {
		case *ast.FuncLit:
			lit := ix.newFunc(outer.pkg, outer.root, x.Body, x.Type, nil, x, cur.encl)
			ix.lits[x] = lit
			stack = append(stack, lit)
			ast.Inspect(x.Body, visit)
			stack = stack[:len(stack)-1]
			return false
		case *ast.CallExpr:
			callees[ast.Unparen(x.Fun)] = true
			ix.indexCall(cur, x)
		case *ast.AssignStmt:
			ix.indexAssign(cur, x)
		case *ast.CompositeLit:
			ix.indexComposite(cur, x)
		case *ast.GenDecl:
			ix.indexPackageVars(cur, x)
		case *ast.RangeStmt:
			ix.indexRange(cur, x)
		case *ast.UnaryExpr:
			ix.indexFieldAddr(cur, x)
		case *ast.Ident:
			ix.indexValueUse(cur, x, callees)
			ix.indexGlobalUse(cur, x)
		case *ast.SelectorExpr:
			if callees[x] {
				callees[x.Sel] = true
			}
		case *ast.IndexExpr:
			if callees[x] {
				callees[ast.Unparen(x.X)] = true
			}
		case *ast.IndexListExpr:
			if callees[x] {
				callees[ast.Unparen(x.X)] = true
			}
		}
		return true
	}
	ast.Inspect(root, visit)
}

func (ix *jsonIndex) indexCall(fn *jsonFunc, call *ast.CallExpr) {
	info := fn.pkg.TypesInfo
	obj := callee(info, call)
	if obj != nil {
		ix.callers[obj] = append(ix.callers[obj], jsonCall{fn: fn, call: call})
	}
	ix.indexAddrArgs(call)
	ix.indexFieldFills(fn, call)
	for i, a := range call.Args {
		if lit, ok := ast.Unparen(a).(*ast.FuncLit); ok {
			ix.litUse[lit] = jsonLitUse{call: call, arg: i, fn: fn}
		}
		if f := funcRef(info, a); f != nil {
			ix.funcUses[f] = append(ix.funcUses[f], jsonLitUse{call: call, arg: i, fn: fn})
		}
		if v, ok := funcVar(info, a); ok {
			ix.varPass[v] = append(ix.varPass[v], jsonLitUse{call: call, arg: i, fn: fn})
		}
	}
	if v, ok := ix.callVar(info, call); ok {
		ix.callers[v] = append(ix.callers[v], jsonCall{fn: fn, call: call})
	}
	if dc := ix.decodeCall(fn, call, obj); dc != nil {
		ix.decodes = append(ix.decodes, dc)
	}
	ix.indexFieldFill(fn, call, obj)
}

// indexFieldFill records a write into a buffer field through a method or
// io.Copy (x.buf.Write(p), io.Copy(&x.buf, r)) as a write of the field.
func (ix *jsonIndex) indexFieldFill(fn *jsonFunc, call *ast.CallExpr, obj types.Object) {
	info := fn.pkg.TypesInfo
	f, ok := obj.(*types.Func)
	if !ok || len(call.Args) == 0 {
		return
	}
	switch objKey(f) {
	case "bytes.(Buffer).Write", "bytes.(Buffer).WriteString", "bytes.(Buffer).ReadFrom",
		"strings.(Builder).Write", "strings.(Builder).WriteString":
		if s, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
			if fld := fieldOf(info, s.X); fld != nil {
				ix.fieldSets[fld] = append(ix.fieldSets[fld], jsonFieldWrite{fn: fn, e: call.Args[0]})
			}
		}
	case "io.Copy", "io.CopyN", "io.CopyBuffer":
		if u, ok := ast.Unparen(call.Args[0]).(*ast.UnaryExpr); ok && len(call.Args) > 1 {
			if fld := fieldOf(info, u.X); fld != nil {
				ix.fieldSets[fld] = append(ix.fieldSets[fld], jsonFieldWrite{fn: fn, e: call.Args[1]})
			}
		}
	}
}

// callVar returns the variable a call goes through (f := func(...){}; f(x)).
func (ix *jsonIndex) callVar(info *types.Info, call *ast.CallExpr) (types.Object, bool) {
	id, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok {
		return nil, false
	}
	v, ok := info.Uses[id].(*types.Var)
	return v, ok
}

func (ix *jsonIndex) indexAssign(fn *jsonFunc, as *ast.AssignStmt) {
	info := fn.pkg.TypesInfo
	for i, lhs := range as.Lhs {
		w, ok := assignWrite(fn, as.Lhs, as.Rhs, i)
		if !ok {
			break
		}
		if !w.tuple {
			ix.indexFuncValue(fn, assignedVar(info, lhs), w.e)
			if isExecOutput(info, lhs) {
				ix.indexExecWriter(info, w.e)
				ix.indexAddrExec(w.e)
			}
		}
		ix.indexWrite(info, lhs, w)
		ix.indexFieldElem(info, lhs, w)
		if !w.tuple {
			ix.indexFieldLoad(fn, lhs, w.e)
		}
	}
}

// fieldOf returns the struct field an assignment target writes (x.F, x.F[k]).
func fieldOf(info *types.Info, lhs ast.Expr) types.Object {
	switch x := ast.Unparen(lhs).(type) {
	case *ast.SelectorExpr:
		if sel := info.Selections[x]; sel != nil && sel.Kind() == types.FieldVal {
			return sel.Obj()
		}
	case *ast.IndexExpr:
		return fieldOf(info, x.X)
	case *ast.StarExpr:
		return fieldOf(info, x.X)
	}
	return nil
}

func (ix *jsonIndex) indexComposite(fn *jsonFunc, cl *ast.CompositeLit) {
	info := fn.pkg.TypesInfo
	t := info.TypeOf(cl)
	if t == nil {
		return
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return
	}
	for i, el := range cl.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			ix.indexKeyedField(fn, info, kv)
			continue
		}
		if i < st.NumFields() {
			ix.fieldSets[st.Field(i)] = append(ix.fieldSets[st.Field(i)], jsonFieldWrite{fn: fn, e: el})
		}
	}
}

// indexKeyedField records a keyed composite-literal element as a write of
// its field.
func (ix *jsonIndex) indexKeyedField(fn *jsonFunc, info *types.Info, kv *ast.KeyValueExpr) {
	k, ok := kv.Key.(*ast.Ident)
	if !ok {
		return
	}
	if f := info.Uses[k]; f != nil {
		ix.fieldSets[f] = append(ix.fieldSets[f], jsonFieldWrite{fn: fn, e: kv.Value})
		ix.indexFuncValue(fn, f, kv.Value)
	}
	if isExecOutput(info, k) {
		ix.indexExecWriter(info, kv.Value)
		ix.indexAddrExec(kv.Value)
	}
}

// indexValueUse records an analysed function referenced other than as a
// callee: its parameters can then receive values no static call shows.
func (ix *jsonIndex) indexValueUse(fn *jsonFunc, id *ast.Ident, callees map[ast.Expr]bool) {
	if callees[id] {
		return
	}
	o, ok := fn.pkg.TypesInfo.Uses[id].(*types.Func)
	if !ok {
		return
	}
	if jsonDecoderAPI(o) {
		ix.issue(fn, id.Pos(), "JSON decoder %s used as a value: its decode sites cannot be traced", o.Name())
		return
	}
	if _, seen := ix.escapes[o]; !seen {
		ix.escapes[o] = ix.d.pos(id.Pos())
	}
	ix.valueUses[o]++
}

func (ix *jsonIndex) issue(fn *jsonFunc, at token.Pos, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	ix.d.issue("%s: JSON store channel (%s): %s", ix.d.pos(at), fn.encl, msg)
}

// jsonDecoderAPI reports whether o is a JSON decode entry point.
func jsonDecoderAPI(o *types.Func) bool {
	if o.Pkg() == nil {
		return false
	}
	switch objKey(o) {
	case "encoding/json.Unmarshal", "encoding/json.(Decoder).Decode", "encoding/json.NewDecoder",
		"google.golang.org/protobuf/encoding/protojson.Unmarshal",
		"google.golang.org/protobuf/encoding/protojson.(UnmarshalOptions).Unmarshal":
		return true
	}
	return false
}

// decodeCall recognises a decode site and splits it into source and target.
func (ix *jsonIndex) decodeCall(fn *jsonFunc, call *ast.CallExpr, obj types.Object) *jsonDecode {
	f, ok := obj.(*types.Func)
	if !ok || f.Pkg() == nil {
		return nil
	}
	switch objKey(f) {
	case "encoding/json.Unmarshal", "google.golang.org/protobuf/encoding/protojson.Unmarshal",
		"google.golang.org/protobuf/encoding/protojson.(UnmarshalOptions).Unmarshal":
		if len(call.Args) != 2 {
			return nil
		}
		return &jsonDecode{fn: fn, call: call, source: call.Args[0], target: call.Args[1]}
	case "encoding/json.(Decoder).Decode":
		if len(call.Args) != 1 {
			return nil
		}
		dc := &jsonDecode{fn: fn, call: call, target: call.Args[0]}
		if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
			dc.source, dc.why = ix.decoderSource(fn, sel.X)
		}
		return dc
	}
	return nil
}

// decoderSource finds the reader a *json.Decoder was built over.
func (ix *jsonIndex) decoderSource(fn *jsonFunc, e ast.Expr) (src ast.Expr, why string) {
	info := fn.pkg.TypesInfo
	switch x := ast.Unparen(e).(type) {
	case *ast.CallExpr:
		if o, ok := callee(info, x).(*types.Func); ok && objKey(o) == "encoding/json.NewDecoder" && len(x.Args) == 1 {
			return x.Args[0], ""
		}
		return nil, "decoder returned by a call"
	case *ast.Ident:
		v, ok := identObj(info, x).(*types.Var)
		if !ok || ix.owner[v] != nil {
			return nil, "decoder is a parameter"
		}
		var found ast.Expr
		n := 0
		for _, rhs := range localAssignments(fn.root, info, v) {
			if r, _ := ix.decoderSource(fn, rhs); r != nil {
				found = r
			}
			n++
		}
		if n == 1 && found != nil {
			return found, ""
		}
		return nil, "decoder variable is not assigned exactly one json.NewDecoder"
	}
	return nil, "decoder is not a local json.NewDecoder"
}

// localAssignments returns the right-hand sides assigned to v under root
// (v := e, v = e, var v = e); a tuple assignment from one call yields the call.
func localAssignments(root ast.Node, info *types.Info, v types.Object) []ast.Expr {
	var out []ast.Expr
	ast.Inspect(root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				id, ok := ast.Unparen(lhs).(*ast.Ident)
				if !ok || identObj(info, id) != v {
					continue
				}
				switch {
				case len(x.Lhs) == len(x.Rhs):
					out = append(out, x.Rhs[i])
				case len(x.Rhs) == 1:
					out = append(out, x.Rhs[0])
				}
			}
		case *ast.ValueSpec:
			for i, nm := range x.Names {
				if info.Defs[nm] != v {
					continue
				}
				switch {
				case len(x.Values) == len(x.Names):
					out = append(out, x.Values[i])
				case len(x.Values) == 1:
					out = append(out, x.Values[0])
				}
			}
		}
		return true
	})
	return out
}

// sortedSet returns the keys of a string set, sorted.
func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// storeKey makes a resolved path safe inside a declaration id.
func storeKey(p string) string {
	return strings.NewReplacer(":", "_", " ", "_", "\t", "_", "\n", "_").Replace(p)
}

// registryInit records the configSurfaces initialiser of a package-level
// declaration (the same table discover_registry.go reads row ids from).
func (ix *jsonIndex) registryInit(p *packages.Package, gd *ast.GenDecl) {
	for _, s := range gd.Specs {
		vs, ok := s.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, name := range vs.Names {
			if name.Name != registryConfigSurfaces || i >= len(vs.Values) || p.Types.Scope().Lookup(name.Name) != p.TypesInfo.Defs[name] {
				continue
			}
			if cl, ok := ast.Unparen(vs.Values[i]).(*ast.CompositeLit); ok {
				ix.registryInits = append(ix.registryInits, jsonRegistry{pkg: p, lit: cl})
			}
		}
	}
}
