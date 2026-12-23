package surface

import (
	"fmt"
	"go/ast"
	"go/types"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

// jsonMaxForward bounds how many wrapper levels a forwarded decode target is
// followed through; deeper is an unresolved instance.
const jsonMaxForward = 6

// jsonMaxStores is the most distinct stores one decode instance is reported
// under; more is the decode site's dynamic store.
const jsonMaxStores = 4

// indexPackageVars records package variables: their initialisers are writes,
// and a //go:embed variable is an embedded document.
func (ix *jsonIndex) indexPackageVars(fn *jsonFunc, gd *ast.GenDecl) {
	local := fn.obj != nil || fn.lit != nil // localRHS reads a local's value
	info := fn.pkg.TypesInfo
	for _, s := range gd.Specs {
		vs, ok := s.(*ast.ValueSpec)
		if !ok {
			continue
		}
		embed := hasEmbed(gd.Doc) || hasEmbed(vs.Doc)
		for i, nm := range vs.Names {
			o := info.Defs[nm]
			if o == nil {
				continue
			}
			if embed && !local {
				ix.embedded[o] = true
			}
			w, ok := assignWrite(fn, nameExprs(vs.Names), vs.Values, i)
			if !ok {
				continue
			}
			if !w.tuple {
				ix.indexFuncValue(fn, o, w.e)
				ix.indexFieldLoad(fn, nm, w.e) // var b = x.F, as b := x.F
			}
			if !local {
				ix.fieldSets[o] = append(ix.fieldSets[o], w)
			}
		}
	}
}

func nameExprs(ns []*ast.Ident) []ast.Expr {
	out := make([]ast.Expr, len(ns))
	for i, n := range ns {
		out[i] = n
	}
	return out
}

func hasEmbed(cg *ast.CommentGroup) bool {
	if cg == nil {
		return false
	}
	for _, c := range cg.List {
		if strings.HasPrefix(c.Text, "//go:embed") {
			return true
		}
	}
	return false
}

// indexTarget records the variable or field a decode fills, so a value read
// from it later carries the decode's source.
func (ix *jsonIndex) indexTarget(dc *jsonDecode) {
	info := dc.fn.pkg.TypesInfo
	e := ast.Unparen(dc.target)
	if u, ok := e.(*ast.UnaryExpr); ok {
		e = ast.Unparen(u.X)
	}
	switch x := e.(type) {
	case *ast.Ident:
		if v := identObj(info, x); v != nil {
			ix.varDecoded[v] = append(ix.varDecoded[v], dc)
		}
	case *ast.SelectorExpr:
		if f := fieldOf(info, x); f != nil {
			ix.fieldDecoded[f] = append(ix.fieldDecoded[f], dc)
		}
	}
	if t := info.TypeOf(dc.target); t != nil {
		ix.indexSchemaFields(t, dc, map[types.Type]bool{})
	}
}

// indexSchemaFields records every struct field a decode fills: a field read
// elsewhere carries the decode's source.
func (ix *jsonIndex) indexSchemaFields(t types.Type, dc *jsonDecode, seen map[types.Type]bool) {
	t = types.Unalias(t)
	if seen[t] {
		return
	}
	seen[t] = true
	switch tt := t.(type) {
	case *types.Pointer:
		ix.indexSchemaFields(tt.Elem(), dc, seen)
	case *types.Slice:
		ix.indexSchemaFields(tt.Elem(), dc, seen)
	case *types.Array:
		ix.indexSchemaFields(tt.Elem(), dc, seen)
	case *types.Map:
		ix.indexSchemaFields(tt.Elem(), dc, seen)
	case *types.Named:
		ix.indexSchemaFields(tt.Underlying(), dc, seen)
	case *types.Struct:
		for i := 0; i < tt.NumFields(); i++ {
			f := tt.Field(i)
			ix.fieldDecoded[f] = append(ix.fieldDecoded[f], dc)
			ix.indexSchemaFields(f.Type(), dc, seen)
		}
	}
}

// classify follows one decode site through every wrapper call that supplies
// its target, and records each instance.
func (ix *jsonIndex) classify(dc *jsonDecode) {
	if dc.source == nil {
		ix.recordUnresolved(dc, nil, dc.why)
		return
	}
	ix.instances(dc, nil)
}

func (ix *jsonIndex) instances(dc *jsonDecode, chain []jsonCall) {
	c := ix.chainCtx(dc, chain)
	t, param := ix.resolveTarget(dc.target, c)
	if param == nil {
		ix.record(dc, chain, t, ix.trace(dc.source, c, nil))
		return
	}
	head := ix.owner[param]
	if head == nil {
		ix.recordUnresolved(dc, chain, "decode target is a parameter with no owner")
		return
	}
	if len(chain) == 0 {
		ix.sites = append(ix.sites, JSONSite{Pos: ix.d.pos(dc.call.Pos()), Encl: dc.fn.encl, Class: JSONForwarded,
			Reason: "decode target is parameter " + param.Name() + " of " + head.encl + ": classified at each call"})
	}
	calls, why := ix.invocations(head)
	if why == "" {
		why = ix.forwardBlocked(chain, len(calls))
	}
	if why != "" {
		ix.recordUnresolved(dc, chain, "decode target is parameter "+param.Name()+" of "+head.encl+": "+why)
		return
	}
	for _, cl := range calls {
		if chainHas(chain, cl.call) {
			continue
		}
		ix.instances(dc, append([]jsonCall{cl}, chain...))
	}
}

func chainHas(chain []jsonCall, call *ast.CallExpr) bool {
	for _, c := range chain {
		if c.call == call {
			return true
		}
	}
	return false
}

// forwardBlocked says why the invocations of a forwarding function cannot
// be followed, or "".
func (ix *jsonIndex) forwardBlocked(chain []jsonCall, calls int) string {
	switch {
	case len(chain) >= jsonMaxForward:
		return fmt.Sprintf("forwarded through more than %d calls", jsonMaxForward)
	case calls == 0:
		return "it has no caller"
	}
	return ""
}

// chainCtx builds the innermost context of a call chain (outermost first).
func (ix *jsonIndex) chainCtx(dc *jsonDecode, chain []jsonCall) *jctx {
	if len(chain) == 0 {
		return &jctx{fn: dc.fn}
	}
	c := &jctx{fn: chain[0].fn}
	for k, cl := range chain {
		next := dc.fn
		if k+1 < len(chain) {
			next = chain[k+1].fn
		}
		c = ix.bindCall(next, cl.call, c)
	}
	return c
}

// resolveTarget returns the decoded type, or the unbound parameter of
// interface type the target comes from.
func (ix *jsonIndex) resolveTarget(e ast.Expr, c *jctx) (types.Type, *types.Var) {
	info := ix.info(c)
	id, ok := ast.Unparen(e).(*ast.Ident)
	if !ok {
		return info.TypeOf(e), nil
	}
	v, ok := identObj(info, id).(*types.Var)
	if !ok {
		return info.TypeOf(e), nil
	}
	if a, ok := c.bind[v]; ok && a.e != nil {
		return ix.resolveTarget(a.e, a.ctx)
	}
	if _, isIface := v.Type().Underlying().(*types.Interface); isIface && ix.owner[v] == c.fn && c.bind == nil {
		return nil, v
	}
	return info.TypeOf(e), nil
}

func (ix *jsonIndex) sitePos(dc *jsonDecode, chain []jsonCall) (pos, via string) {
	if len(chain) == 0 {
		return ix.d.pos(dc.call.Pos()), ""
	}
	return ix.d.pos(chain[0].call.Pos()), ix.d.pos(dc.call.Pos())
}

func (ix *jsonIndex) recordUnresolved(dc *jsonDecode, chain []jsonCall, why string) {
	pos, via := ix.sitePos(dc, chain)
	ix.sites = append(ix.sites, JSONSite{Pos: pos, Via: via, Encl: dc.fn.encl, Class: JSONUnresolved, Reason: why})
	where := pos
	if via != "" {
		where += " (decode at " + via + ")"
	}
	ix.d.issue("%s: JSON decode site not classified (persisted, not persisted, or unresolved by the JSON store rule): %s", where, why)
}

// record classifies one instance from its origins and emits the
// declarations of a persisted one.
func (ix *jsonIndex) record(dc *jsonDecode, chain []jsonCall, t types.Type, origins []jorigin) {
	pos, via := ix.sitePos(dc, chain)
	site := JSONSite{Pos: pos, Via: via, Encl: dc.fn.encl, Target: typeString(t)}
	stores, reasons, why := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, o := range origins {
		switch {
		case persistedOrigin(o.kind):
			stores[o.kind+"|"+o.store] = true
		case o.kind == originUnresolved:
			why[o.detail] = true
		default:
			reasons[o.kind] = true
		}
	}
	if len(stores) > jsonMaxStores {
		// The trace follows fields and shared helpers without telling their
		// instances apart: this many candidate files means the store is not
		// known, so it is the site's dynamic store.
		site.Reason = fmt.Sprintf("%d candidate stores", len(stores))
		stores = map[string]bool{originFile + "|{?}": true}
	}
	switch {
	case len(stores) > 0:
		site.Class = JSONPersisted
		for _, s := range sortedSet(stores) {
			site.Stores = append(site.Stores, ix.emit(dc, s, t, pos))
		}
	case len(why) > 0 || len(origins) == 0:
		if len(origins) == 0 {
			why["the source has no origin the trace can reach"] = true
		}
		ix.recordUnresolved(dc, chain, strings.Join(firstN(sortedSet(why), 3), "; "))
		return
	default:
		site.Class = JSONNotPersisted
		site.Reason = strings.Join(sortedSet(reasons), ",")
	}
	ix.sites = append(ix.sites, site)
}

func firstN(xs []string, n int) []string {
	if len(xs) > n {
		return append(xs[:n:n], fmt.Sprintf("and %d more", len(xs)-n))
	}
	return xs
}

func typeString(t types.Type) string {
	if t == nil {
		return "?"
	}
	return t.String()
}

// emit walks the decoded type of a persisted instance into declarations of
// one store and returns the store name.
func (ix *jsonIndex) emit(dc *jsonDecode, kindStore string, t types.Type, pos string) string {
	kind, path, _ := strings.Cut(kindStore, "|")
	store, dynamic := storeOf(path, dc.fn.encl)
	if kind == originKV || kind == originArchive {
		if path == "" {
			store, dynamic = kind+":dynamic@"+dc.fn.encl, true
		} else {
			store = storeKey(path)
		}
	}
	w := &jsonWalk{ix: ix, store: store, dynamic: dynamic, site: pos}
	elem := schemaRoot(t)
	if elem == nil {
		w.add("dynamic@"+dc.fn.encl, "decode target has no static schema ("+typeString(t)+")", "", false, true)
		return store
	}
	before := len(ix.d.decls)
	w.walk(elem, "", "", false, map[*types.Named]bool{})
	if len(ix.d.decls) == before {
		w.add("dynamic@"+dc.fn.encl, "decode target yields no key ("+typeString(t)+")", "", false, true)
	}
	return store
}

// schemaRoot is the type a decode fills: the element of a pointer target,
// or nil when the target is an interface or has no visible type.
func schemaRoot(t types.Type) types.Type {
	p, ok := types.Unalias(t).(*types.Pointer)
	if !ok {
		return nil
	}
	if _, isIface := p.Elem().Underlying().(*types.Interface); isIface {
		return nil
	}
	return p.Elem()
}

// jsonWalk emits one declaration per json key of a decoded type.
type jsonWalk struct {
	ix      *jsonIndex
	store   string
	dynamic bool
	site    string
}

func (w *jsonWalk) add(path, detail, gov string, secret, dynamic bool) {
	if path == "" {
		path = "$"
	}
	d := Decl{Kind: KindFile, Component: w.ix.comp, Key: "json:" + w.store + ":" + path, Pos: w.site,
		Dynamic: dynamic || w.dynamic, Detail: detail + "; JSON store " + w.store, Store: w.store, Governor: gov, Secret: secret}
	if secret {
		d.Detail += "; secret-bearing"
	}
	if gov != "" {
		d.Detail += "; governed by " + gov
	}
	w.ix.d.add(d)
}

func (w *jsonWalk) walk(t types.Type, prefix, gov string, secret bool, seen map[*types.Named]bool) {
	t = types.Unalias(t)
	switch tt := t.(type) {
	case *types.Pointer:
		w.walk(tt.Elem(), prefix, gov, secret, seen)
	case *types.Slice:
		if isByte(tt.Elem()) {
			w.add(prefix, t.String(), gov, secret, false)
			return
		}
		w.walk(tt.Elem(), prefix+"[]", gov, secret, seen)
	case *types.Array:
		w.walk(tt.Elem(), prefix+"[]", gov, secret, seen)
	case *types.Map:
		w.walk(tt.Elem(), prefix+".*", gov, secret, seen)
	case *types.Named:
		w.named(tt, prefix, gov, secret, seen)
	case *types.Struct:
		w.fields(tt, nil, prefix, gov, secret, seen)
	case *types.Interface:
		w.add(prefix, t.String()+" (no static schema below this key)", gov, secret, true)
	default:
		w.add(prefix, t.String(), gov, secret, false)
	}
}

func isByte(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.Byte
}

func (w *jsonWalk) named(n *types.Named, prefix, gov string, secret bool, seen map[*types.Named]bool) {
	if seen[n] || jsonLeafNamed(n) {
		w.add(prefix, n.String(), gov, secret, false)
		return
	}
	next := make(map[*types.Named]bool, len(seen)+1)
	for k, v := range seen {
		next[k] = v
	}
	next[n] = true
	switch u := n.Underlying().(type) {
	case *types.Struct:
		w.fields(u, n, prefix, gov, secret, next)
	case *types.Basic:
		w.add(prefix, n.String(), gov, secret, false)
	default:
		w.walk(u, prefix, gov, secret, next)
	}
}

// jsonLeafNamed reports a named type that decodes as one value: time types,
// json.RawMessage/Number, and any type with its own JSON or text decoder.
func jsonLeafNamed(n *types.Named) bool {
	switch typeName(n) {
	case "time.Time", "time.Duration", "encoding/json.RawMessage", "encoding/json.Number":
		return true
	}
	ms := types.NewMethodSet(types.NewPointer(n))
	for i := 0; i < ms.Len(); i++ {
		switch ms.At(i).Obj().Name() {
		case "UnmarshalJSON", "UnmarshalText":
			return true
		}
	}
	return false
}

func (w *jsonWalk) fields(st *types.Struct, owner *types.Named, prefix, gov string, secret bool, seen map[*types.Named]bool) {
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		name, opts, _ := strings.Cut(reflect.StructTag(st.Tag(i)).Get("json"), ",")
		if name == "-" && opts == "" {
			continue
		}
		if f.Embedded() && name == "" && isStructType(f.Type()) {
			w.walk(f.Type(), prefix, w.fieldGov(owner, f, gov), secret, seen)
			continue
		}
		if !f.Exported() {
			continue
		}
		implicit := name == ""
		if implicit {
			name = f.Name()
		}
		key := name
		if prefix != "" {
			key = prefix + "." + name
		}
		fg := w.fieldGov(owner, f, gov)
		fs := secret || w.ix.sensitive(owner, f) || (secretField(f.Name(), name) && jsonLeafValue(f.Type()))
		w.walk(f.Type(), key, fg, fs, seen)
	}
}

func isStructType(t types.Type) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	_, ok := t.Underlying().(*types.Struct)
	return ok
}

// fieldGov: a field of a struct a configSurfaces row binds is governed by
// that row's surface declaration; an unbound field of such a struct is not.
func (w *jsonWalk) fieldGov(owner *types.Named, f *types.Var, inherited string) string {
	if owner == nil || !w.ix.boundStruct(owner) {
		return inherited
	}
	key := structKey(owner) + "." + f.Name()
	b, ok := w.ix.surfaces[key]
	if !ok {
		return ""
	}
	w.ix.persisted[key] = true
	return KindSurface + ":" + w.ix.comp + ":" + b.row
}

// secretNames matches field names that carry secret material, in the spirit
// of gosec G101/G117: passwords, hashes, tokens, keys, TOTP seeds,
// credentials, private keys and session secrets.
var secretNames = regexp.MustCompile(`(?i)(passw(or)?d|passphrase|secret|token|credential|apikey|api_key|privatekey|private_key|totp|otp_?seed|recovery_?code|hmac|signing_?key|bind_?pw|pwhash|password_?hash|cookie_?key|(^|_)key$|[a-z]Key$|^key$)`)

// referenceNames are names that match secretNames but name a reference to,
// or metadata about, secret material rather than the material itself
// (token_endpoint, keyId, credential_profile, totp_last_counter).
var referenceNames = regexp.MustCompile(`(?i)(endpoint|_?ur[il]|_?ref|_?id|profiles?|_at|_by|state|counter|count)$`)

// secretField: a name match marks a field secret unless the name is a
// reference. It applies to the field's own value (jsonLeafValue); the fields
// of a struct-valued match are judged by their own names. A Sensitive
// configSurfaces row marks its whole subtree.
func secretField(goName, jsonName string) bool {
	match := func(n string) bool { return secretNames.MatchString(n) && !referenceNames.MatchString(n) }
	return match(goName) || match(jsonName)
}

// jsonLeafValue reports a type whose JSON value has no keys of its own: a
// scalar, []byte, a leaf named type, an interface, or a slice, array, map
// or pointer of one.
func jsonLeafValue(t types.Type) bool {
	for {
		switch tt := types.Unalias(t).(type) {
		case *types.Pointer:
			t = tt.Elem()
		case *types.Slice:
			t = tt.Elem()
		case *types.Array:
			t = tt.Elem()
		case *types.Map:
			t = tt.Elem()
		case *types.Named:
			if jsonLeafNamed(tt) {
				return true
			}
			t = tt.Underlying()
		case *types.Struct:
			return false
		default:
			return true
		}
	}
}

// jsonSurfaceBinding is one configSurfaces binding of a struct field.
type jsonSurfaceBinding struct {
	name      string // "Struct.Field" as the row spells it
	row       string
	sensitive bool
}

func (ix *jsonIndex) boundStruct(n *types.Named) bool {
	return ix.surfaceStructs[structKey(n)]
}

// structKey identifies a named type by its package and name.
func structKey(n *types.Named) string {
	if n.Obj().Pkg() == nil {
		return n.Obj().Name()
	}
	return n.Obj().Pkg().Path() + "." + n.Obj().Name()
}

// boundStructKey is the structKey of the type a row's Struct name stands for
// in the registry's package. An alias (a schema moved into an internal owner)
// stands for the type it names, so its fields stay bound. A name that does
// not resolve, or an alias of a generic instance (its key would bind every
// instance), keeps the registry package's own key, which binds nothing else.
func boundStructKey(pkg *types.Package, name string) string {
	if tn, ok := pkg.Scope().Lookup(name).(*types.TypeName); ok {
		if n, ok := types.Unalias(tn.Type()).(*types.Named); ok && n.TypeArgs().Len() == 0 {
			return structKey(n)
		}
	}
	return pkg.Path() + "." + name
}

func (ix *jsonIndex) sensitive(owner *types.Named, f *types.Var) bool {
	if owner == nil || !ix.boundStruct(owner) {
		return false
	}
	return ix.surfaces[structKey(owner)+"."+f.Name()].sensitive
}

// surfaceBindings reads the Struct/Field bindings of every configSurfaces
// row from its initialiser (the registry rows discover_registry.go reads).
func (ix *jsonIndex) surfaceBindings() map[string]jsonSurfaceBinding {
	out := map[string]jsonSurfaceBinding{}
	ix.surfaceStructs = map[string]bool{}
	for _, r := range ix.registryInits {
		for _, el := range r.lit.Elts {
			row, ok := el.(*ast.CompositeLit)
			if !ok {
				continue
			}
			ix.surfaceRow(r.pkg, keyed(row), out)
		}
	}
	return out
}

func (ix *jsonIndex) surfaceRow(pkg *packages.Package, fields map[string]ast.Expr, out map[string]jsonSurfaceBinding) {
	info := pkg.TypesInfo
	id, ok := constString(info, fields["ID"])
	if !ok {
		return
	}
	sens := false
	if s, ok := fields["Sensitive"].(*ast.Ident); ok && s.Name == "true" {
		sens = true
	}
	bl, ok := fields["Bindings"].(*ast.CompositeLit)
	if !ok {
		return
	}
	for _, b := range bl.Elts {
		bc, ok := b.(*ast.CompositeLit)
		if !ok {
			continue
		}
		bf := keyed(bc)
		st, ok1 := constString(info, bf["Struct"])
		fd, ok2 := constString(info, bf["Field"])
		if !ok1 || !ok2 {
			continue
		}
		key := boundStructKey(pkg.Types, st)
		ix.surfaceStructs[key] = true
		out[key+"."+fd] = jsonSurfaceBinding{name: st + "." + fd, row: id, sensitive: sens}
	}
}

// crossCheck records the configSurfaces bindings no persisted decode reads.
func (ix *jsonIndex) crossCheck() {
	var unread []string
	for _, k := range sortedMapKeys(ix.surfaces) {
		if !ix.persisted[k] {
			unread = append(unread, ix.surfaces[k].name+" (row "+ix.surfaces[k].row+")")
		}
	}
	ix.d.jsonUnread = append(ix.d.jsonUnread, unread...)
}

// JSONStoreNotes summarises the JSON store channel for the report: decode
// sites by classification, the stores and their declarations, the
// configSurfaces cross-check in both directions and the secret-bearing keys.
func JSONStoreNotes(inv *Inventory) []string {
	if inv == nil || len(inv.JSONSites) == 0 {
		return nil
	}
	byClass := map[string]int{}
	reasons := map[string]int{}
	for _, s := range inv.JSONSites {
		byClass[s.Class]++
		if s.Class == JSONNotPersisted {
			for _, r := range strings.Split(s.Reason, ",") {
				reasons[r]++
			}
		}
	}
	out := []string{fmt.Sprintf("JSON store channel: %d decode sites (%s); not persisted by reason: %s",
		len(inv.JSONSites), countList(byClass), countList(reasons))}
	return append(out, jsonStoreLines(inv)...)
}

func jsonStoreLines(inv *Inventory) []string {
	type agg struct{ decls, governed, secret int }
	stores := map[string]*agg{}
	for i := range inv.Decls {
		d := &inv.Decls[i]
		if d.Store == "" {
			continue
		}
		a := stores[d.Component+" "+d.Store]
		if a == nil {
			a = &agg{}
			stores[d.Component+" "+d.Store] = a
		}
		a.decls++
		if d.Governor != "" {
			a.governed++
		}
		if d.Secret {
			a.secret++
		}
	}
	var out []string
	keys := sortedMapKeys(stores)
	for _, k := range keys {
		a := stores[k]
		out = append(out, fmt.Sprintf("JSON store %s: %d declarations, %d governed by configSurfaces rows, %d secret-bearing", k, a.decls, a.governed, a.secret))
	}
	sort.Strings(inv.JSONUnread)
	for _, u := range inv.JSONUnread {
		out = append(out, "configSurfaces binding read by no persisted JSON decode site: "+u)
	}
	return out
}
