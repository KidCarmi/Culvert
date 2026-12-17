package surface

import (
	"go/ast"
	"go/types"
	"reflect"
	"strings"

	"golang.org/x/tools/go/packages"
)

// site is the context of one declaration scan: the product, the package and
// the enclosing top-level declaration.
type site struct {
	comp   string
	pkg    *packages.Package
	encl   string
	fobj   types.Object         // enclosing function, or nil at package level
	params map[types.Object]int // its parameters, or nil
}

func (s *site) info() *types.Info { return s.pkg.TypesInfo }

// flagDefs maps a flag-definition function or method to the index of its
// flag-name argument.
var flagDefs = map[string]int{
	"String": 0, "Bool": 0, "Int": 0, "Int64": 0, "Uint": 0, "Uint64": 0, "Float64": 0, "Duration": 0,
	"Func": 0, "BoolFunc": 0,
	"StringVar": 1, "BoolVar": 1, "IntVar": 1, "Int64Var": 1, "UintVar": 1, "Uint64Var": 1,
	"Float64Var": 1, "DurationVar": 1, "Var": 1, "TextVar": 1,
}

// routeRegistrars register an HTTP pattern as their first argument.
var routeRegistrars = map[string]bool{
	"net/http.(ServeMux).HandleFunc": true, "net/http.(ServeMux).Handle": true,
	"net/http.HandleFunc": true, "net/http.Handle": true,
}

func (d *discoverer) scan(comp string, p *packages.Package) {
	for _, f := range p.Syntax {
		for _, decl := range f.Decls {
			switch dd := decl.(type) {
			case *ast.FuncDecl:
				if dd.Body == nil {
					continue
				}
				s := &site{comp: comp, pkg: p, encl: enclosingName(p.Name, dd), fobj: p.TypesInfo.Defs[dd.Name], params: paramIndex(p.TypesInfo, dd.Type)}
				d.scanCalls(s, dd.Body)
				d.aliases(s, dd.Body)
				var sig *types.Signature
				if s.fobj != nil {
					sig, _ = s.fobj.Type().(*types.Signature)
				}
				d.conversions(s, dd.Body, sig)
			case *ast.GenDecl:
				s := &site{comp: comp, pkg: p, encl: enclosingName(p.Name, nil)}
				d.scanCalls(s, dd)
				d.aliases(s, dd)
				d.conversions(s, dd, nil)
				d.registryRows(comp, p, dd)
			}
		}
	}
}

func (d *discoverer) scanCalls(s *site, root ast.Node) {
	ast.Inspect(root, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			d.call(s, call)
		}
		return true
	})
}

func (d *discoverer) call(s *site, call *ast.CallExpr) {
	obj := callee(s.info(), call)
	if obj == nil {
		return
	}
	key := objKey(obj)
	if d.envCall(s, call, obj) || d.expandEnvCall(s, call, key) || d.environCall(s, call, key) {
		return
	}
	d.flagCall(s, call, obj, key)
	d.routeCall(s, call, obj, key)
	d.decoderCall(s, call, obj)
}

func (d *discoverer) flagCall(s *site, call *ast.CallExpr, obj types.Object, key string) {
	if obj.Pkg() == nil || obj.Pkg().Path() != "flag" {
		return
	}
	if obj.Name() == "NewFlagSet" && len(call.Args) > 0 && d.flagSets != nil {
		// The subcommand a FlagSet serves (installer channel): its flags
		// are keyed by the enclosing function.
		if name, ok := constString(s.info(), call.Args[0]); ok {
			k := d.variant + "|" + s.comp + ":" + name
			d.flagSets[k] = uniqSorted(append(d.flagSets[k], s.encl))
		}
		return
	}
	i, ok := flagDefs[obj.Name()]
	if !ok || i >= len(call.Args) {
		return
	}
	set := "default"
	if strings.Contains(key, "(FlagSet)") {
		set = s.encl
	}
	if name, ok := constString(s.info(), call.Args[i]); ok {
		d.add(Decl{Kind: KindFlag, Component: s.comp, Key: set + ":-" + name, Pos: d.pos(call.Pos())})
		if boolFlagDef(s.info(), obj, call) {
			d.boolFlag(s.comp, set, name)
		}
		return
	}
	d.add(Decl{Kind: KindFlag, Component: s.comp, Key: set + ":dynamic@" + s.encl, Pos: d.pos(call.Pos()), Dynamic: true})
}

// boolFlag records a boolean flag of the variant being loaded: a default-set
// one for the deployment view (bools), one of any set for the installer view
// (setBools).
func (d *discoverer) boolFlag(comp, set, name string) {
	if set == "default" && d.bools != nil {
		d.bools[d.variant+"|"+comp+":"+name] = true
	}
	if d.setBools != nil {
		d.setBools[d.variant+"|"+comp+":"+set+":-"+name] = true
	}
}

// boolFlagDef reports whether a flag definition makes a flag Go's flag
// package reads as boolean (a "-name" token never takes the next token as
// its value): Bool, BoolVar, BoolFunc, and a Var whose value has an
// IsBoolFlag method. A Var whose value is an interface without one may hold
// a boolean value at run time, so it counts as boolean too: the deployment
// analyser then refuses "-name value" instead of guessing.
func boolFlagDef(info *types.Info, obj types.Object, call *ast.CallExpr) bool {
	switch obj.Name() {
	case "Bool", "BoolVar", "BoolFunc":
		return true
	case "Var":
		t := info.TypeOf(call.Args[0])
		if t == nil {
			return true
		}
		if m, _, _ := types.LookupFieldOrMethod(t, true, nil, "IsBoolFlag"); m != nil {
			return true
		}
		_, isIface := t.Underlying().(*types.Interface)
		return isIface
	}
	return false
}

func (d *discoverer) routeCall(s *site, call *ast.CallExpr, obj types.Object, key string) {
	if (!routeRegistrars[key] && !isInterfaceRegistrar(obj)) || len(call.Args) == 0 {
		return
	}
	if pattern, ok := constString(s.info(), call.Args[0]); ok {
		d.add(Decl{Kind: KindRoute, Component: s.comp, Key: pattern, Pos: d.pos(call.Pos())})
		return
	}
	d.add(Decl{Kind: KindRoute, Component: s.comp, Key: "dynamic@" + s.encl, Pos: d.pos(call.Pos()), Dynamic: true})
}

// decoderTag returns the struct tag of a decoder function or method, or "".
func (d *discoverer) decoderTag(o types.Object) string {
	fn, ok := o.(*types.Func)
	if !ok || fn.Pkg() == nil {
		return ""
	}
	tag, ok := d.decoders[fn.Pkg().Path()]
	if !ok || (!strings.HasPrefix(fn.Name(), "Decode") && !strings.HasPrefix(fn.Name(), "Unmarshal")) {
		return ""
	}
	return tag
}

// decoderCall: every decode site is a declaration. A struct target (named,
// anonymous or behind a type alias) is walked to its leaf keys; any other
// target (a map, an interface, a value whose type is not visible) has no
// static schema, so the SITE becomes a dynamic declaration the manifest must
// claim (ASTRA rounds 1 and 2).
func (d *discoverer) decoderCall(s *site, call *ast.CallExpr, obj types.Object) {
	tag := d.decoderTag(obj)
	if tag == "" {
		return
	}
	walked := false
	for _, a := range call.Args {
		ptr, ok := s.info().TypeOf(a).(*types.Pointer)
		if !ok {
			continue
		}
		if _, ok := types.Unalias(ptr.Elem()).Underlying().(*types.Struct); !ok {
			continue
		}
		before := len(d.decls)
		w := &schemaWalk{d: d, comp: s.comp, tag: tag, site: d.pos(call.Pos())}
		w.walk(ptr.Elem(), "", map[*types.Named]bool{})
		// Fail closed: a walk that yields no key (an empty struct, a shape the
		// walker does not model) leaves the site dynamic.
		walked = walked || len(d.decls) > before
	}
	if !walked {
		d.add(Decl{Kind: KindFile, Component: s.comp, Key: tag + ":dynamic@" + s.encl, Pos: d.pos(call.Pos()), Dynamic: true,
			Detail: "decode target has no static struct schema"})
	}
}

// schemaWalk emits a file declaration for each leaf key of a decoded type.
type schemaWalk struct {
	d    *discoverer
	comp string
	tag  string
	site string
}

func (w *schemaWalk) leaf(prefix string, t types.Type) {
	if prefix != "" {
		w.d.add(Decl{Kind: KindFile, Component: w.comp, Key: w.tag + ":" + prefix, Pos: w.site, Detail: t.String()})
	}
}

func (w *schemaWalk) walk(t types.Type, prefix string, seen map[*types.Named]bool) {
	t = types.Unalias(t) // `type Config = struct{...}` (ASTRA round 2)
	switch tt := t.(type) {
	case *types.Pointer:
		w.walk(tt.Elem(), prefix, seen)
	case *types.Slice:
		w.walk(tt.Elem(), prefix+"[]", seen)
	case *types.Array:
		w.walk(tt.Elem(), prefix+"[]", seen)
	case *types.Map:
		w.walk(tt.Elem(), prefix+".*", seen)
	case *types.Named:
		w.named(tt, prefix, seen)
	case *types.Struct:
		w.fields(tt, prefix, seen)
	default:
		w.leaf(prefix, t)
	}
}

func (w *schemaWalk) named(n *types.Named, prefix string, seen map[*types.Named]bool) {
	if seen[n] || isLeafNamed(n) {
		w.leaf(prefix, n)
		return
	}
	next := make(map[*types.Named]bool, len(seen)+1)
	for k, v := range seen {
		next[k] = v
	}
	next[n] = true
	switch u := n.Underlying().(type) {
	case *types.Struct:
		w.fields(u, prefix, next)
	case *types.Basic:
		w.leaf(prefix, n)
	default:
		// A named slice, map or pointer (`type Rules []Rule`) decodes through
		// its structure: walking it keeps the element's keys visible.
		w.walk(u, prefix, next)
	}
}

func (w *schemaWalk) fields(st *types.Struct, prefix string, seen map[*types.Named]bool) {
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		if !f.Exported() {
			continue
		}
		raw := reflect.StructTag(st.Tag(i)).Get(w.tag)
		name, opts, _ := strings.Cut(raw, ",")
		if name == "-" && opts == "" {
			continue
		}
		if strings.Contains(opts, "inline") || (f.Embedded() && raw == "") {
			w.walk(f.Type(), prefix, seen)
			continue
		}
		implicit := name == ""
		if implicit {
			name = strings.ToLower(f.Name())
		}
		key := name
		if prefix != "" {
			key = prefix + "." + name
		}
		before := len(w.d.decls)
		w.walk(f.Type(), key, seen)
		if implicit {
			for j := before; j < len(w.d.decls); j++ {
				w.d.decls[j].Detail += " (implicit key: no " + w.tag + " tag on " + f.Name() + ")"
			}
		}
	}
}

// isLeafNamed reports whether a named type decodes as a scalar.
func isLeafNamed(n *types.Named) bool {
	if n.Obj().Pkg() != nil {
		switch n.Obj().Pkg().Path() + "." + n.Obj().Name() {
		case "time.Duration", "time.Time":
			return true
		}
	}
	ms := types.NewMethodSet(types.NewPointer(n))
	for i := 0; i < ms.Len(); i++ {
		switch ms.At(i).Obj().Name() {
		case "UnmarshalText", "UnmarshalYAML", "UnmarshalTOML":
			return true
		}
	}
	return false
}
