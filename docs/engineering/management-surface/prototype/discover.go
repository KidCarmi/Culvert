package main

// Discovery: find every management-relevant DECLARATION POINT in the product
// binaries without relying on anyone registering it. Everything here is
// type-checked (go/packages + go/types), never regex:
//
//   env      calls to os.Getenv / os.LookupEnv / syscall.Getenv, and to any
//            function that forwards one of its string parameters to such a
//            call (fixed point), with the name constant-folded by go/types.
//   environ  os.Environ / syscall.Environ (whole-environment enumeration).
//   flag     flag.* and (*flag.FlagSet).* definitions, name constant-folded.
//   file     every leaf key of every struct type decoded by a YAML or TOML
//            decoder (the config-file schema), following nested structs,
//            pointers, slices and maps, honouring tags and ,inline.
//   route    mux.HandleFunc/Handle patterns (constant-folded) and the
//            uiRoutes metadata table entries.
//   surface  config_surfaces.go row IDs (the persisted/rollback/sync rows).
//
// A declaration whose key is not a compile-time constant is reported as a
// DYNAMIC site; the contract must claim the site itself, so a non-constant
// name is a reviewed exception, never invisible.

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Decl is one discovered declaration point.
type Decl struct {
	Kind      string // env | environ | flag | file | route | surface | main
	Component string // product binary that contains it
	Key       string // canonical key, e.g. "CULVERT_DATA_DIR", "resume_interrupted_gate"
	Pos       string // file:line relative to the repo
	Dynamic   bool   // key not a compile-time constant: the site is the key
	Detail    string
}

// ID is the stable identity a manifest claims.
func (d Decl) ID() string { return d.Kind + ":" + d.Component + ":" + d.Key }

// Product describes one module and its product binaries.
type Product struct {
	Component string // short name used in IDs
	ModuleDir string // relative to repo
	MainPkg   string // import path of the product main package
}

type discoverer struct {
	repo  string
	fset  *token.FileSet
	pkgs  map[string]*packages.Package // all loaded, by path
	decls []Decl
	sinks map[types.Object]map[int]bool // env-reading funcs → param index
	// analyzed holds the product packages whose bodies discovery reads. A
	// value passed into a function OUTSIDE this set (os.Expand(s, os.Getenv))
	// is never followed, so it must count as an alias (ASTRA round 3).
	analyzed map[string]bool
	isSink   func(types.Object) (map[int]bool, bool)
	issues   []string
}

func discover(repo string, products []Product) ([]Decl, []string, error) {
	// Positions are reported relative to the repository, so resolve it first:
	// filepath.Rel fails between a relative root and absolute file names.
	if abs, err := filepath.Abs(repo); err == nil {
		repo = abs
	}
	d := &discoverer{repo: repo, fset: token.NewFileSet(), pkgs: map[string]*packages.Package{}}
	for _, p := range products {
		cfg := &packages.Config{
			Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes |
				packages.NeedTypesInfo | packages.NeedImports | packages.NeedDeps | packages.NeedModule,
			Dir:  filepath.Join(repo, p.ModuleDir),
			Fset: d.fset,
		}
		loaded, err := packages.Load(cfg, "./...")
		if err != nil {
			return nil, nil, fmt.Errorf("load %s: %w", p.ModuleDir, err)
		}
		for _, lp := range loaded {
			for _, e := range lp.Errors {
				d.issues = append(d.issues, fmt.Sprintf("load error %s: %v", lp.PkgPath, e))
			}
		}
		reach, external := reachable(loaded, p.MainPkg, d.repo)
		for mod, v := range external {
			d.add(Decl{Kind: "module", Component: p.Component, Key: mod, Pos: "go.mod", Detail: v})
		}
		if len(reach) == 0 {
			return nil, nil, fmt.Errorf("product main %q not found in %s", p.MainPkg, p.ModuleDir)
		}
		if d.analyzed == nil {
			d.analyzed = map[string]bool{}
		}
		for _, rp := range reach {
			d.analyzed[rp.PkgPath] = true
		}
		d.findSinks(reach)
		d.checkRegistriesReadOnly(p.Component, reach)
		for _, lp := range reach {
			d.scan(p.Component, lp)
		}
		// Every package main in the module must be a declared product or a
		// declared tool; record them so the checker can enforce that.
		for _, lp := range loaded {
			if lp.Name == "main" {
				d.add(Decl{Kind: "main", Component: p.Component, Key: lp.PkgPath, Pos: d.rel(lp.GoFiles)})
			}
		}
	}
	sort.Slice(d.decls, func(i, j int) bool { return d.decls[i].ID() < d.decls[j].ID() })
	return dedupe(d.decls), d.issues, nil
}

func (d *discoverer) rel(files []string) string {
	if len(files) == 0 {
		return "?"
	}
	r, _ := filepath.Rel(d.repo, filepath.Dir(files[0]))
	return r
}

func dedupe(in []Decl) []Decl {
	var out []Decl
	for i, x := range in {
		if i > 0 && x.ID() == in[i-1].ID() {
			out[len(out)-1].Pos += ", " + x.Pos
			continue
		}
		out = append(out, x)
	}
	return out
}

// reachable returns the packages discovery must ANALYSE: every package
// transitively imported by main whose source lives inside the checkout,
// whatever module it belongs to. Scoping by module path let a PR move a reader
// into a local module (`replace example.com/knobs => ./knobs`) and out of the
// inspection boundary (ASTRA round 4). Packages from OUTSIDE the checkout
// (the module cache, or a replace pointing outside the repository) execute in
// the product but are not analysed: they are returned as modules, and each
// becomes a declaration the manifest must claim.
func reachable(loaded []*packages.Package, main, repo string) ([]*packages.Package, map[string]string) {
	var root *packages.Package
	for _, p := range loaded {
		if p.PkgPath == main {
			root = p
		}
	}
	if root == nil || root.Module == nil {
		return nil, nil
	}
	inRepo := func(p *packages.Package) bool {
		for _, f := range append(append([]string{}, p.GoFiles...), p.CompiledGoFiles...) {
			if rel, err := filepath.Rel(repo, f); err == nil && !strings.HasPrefix(rel, "..") {
				return true
			}
		}
		return false
	}
	seen := map[string]*packages.Package{}
	external := map[string]string{}
	var walk func(*packages.Package)
	walk = func(p *packages.Package) {
		if seen[p.PkgPath] != nil {
			return
		}
		if p.Module == nil { // standard library
			return
		}
		if !inRepo(p) {
			v := p.Module.Version
			if p.Module.Replace != nil {
				v = "replace " + p.Module.Replace.Path + " " + p.Module.Replace.Version
			}
			external[p.Module.Path] = v
			return
		}
		seen[p.PkgPath] = p
		for _, imp := range p.Imports {
			walk(imp)
		}
	}
	walk(root)
	out := make([]*packages.Package, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PkgPath < out[j].PkgPath })
	return out, external
}

func (d *discoverer) add(x Decl) { d.decls = append(d.decls, x) }

func (d *discoverer) pos(p token.Pos) string {
	pp := d.fset.Position(p)
	r, err := filepath.Rel(d.repo, pp.Filename)
	if err != nil {
		r = pp.Filename
	}
	return r + ":" + strconv.Itoa(pp.Line)
}

// callee returns the static callee of call (function or method), or nil.
func callee(info *types.Info, call *ast.CallExpr) types.Object {
	switch f := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return info.Uses[f]
	case *ast.SelectorExpr:
		if sel := info.Selections[f]; sel != nil {
			return sel.Obj()
		}
		return info.Uses[f.Sel]
	}
	return nil
}

func objKey(o types.Object) string {
	if o == nil || o.Pkg() == nil {
		return ""
	}
	if fn, ok := o.(*types.Func); ok {
		if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
			t := sig.Recv().Type()
			if p, ok := t.(*types.Pointer); ok {
				t = p.Elem()
			}
			if n, ok := t.(*types.Named); ok {
				return o.Pkg().Path() + ".(" + n.Obj().Name() + ")." + o.Name()
			}
		}
	}
	return o.Pkg().Path() + "." + o.Name()
}

var baseEnvSinks = map[string]bool{"os.Getenv": true, "os.LookupEnv": true, "syscall.Getenv": true}

// findSinks computes the fixed point of "functions that read the environment
// variable named by one of their string parameters".
func (d *discoverer) findSinks(pkgs []*packages.Package) {
	if d.sinks == nil {
		d.sinks = map[types.Object]map[int]bool{}
	}
	isSink := func(o types.Object) (map[int]bool, bool) {
		if baseEnvSinks[objKey(o)] {
			return map[int]bool{0: true}, true
		}
		m, ok := d.sinks[o]
		return m, ok
	}
	sinkValue := func(info *types.Info, e ast.Expr) bool {
		var id *ast.Ident
		switch x := ast.Unparen(e).(type) {
		case *ast.Ident:
			id = x
		case *ast.SelectorExpr:
			id = x.Sel
		default:
			return false
		}
		_, ok := isSink(info.Uses[id])
		return ok
	}
	mark := func(o types.Object) bool {
		if o == nil {
			return false
		}
		if d.sinks[o] == nil {
			d.sinks[o] = map[int]bool{0: true}
			return true
		}
		return false
	}
	for changed := true; changed; {
		changed = false
		for _, p := range pkgs {
			for _, f := range p.Syntax {
				// An env reader passed as an argument binds the callee's
				// function-typed parameter; assigned to a variable, binds it.
				ast.Inspect(f, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.CallExpr:
						fn, ok := callee(p.TypesInfo, x).(*types.Func)
						if !ok {
							return true
						}
						sig := fn.Type().(*types.Signature)
						for j, a := range x.Args {
							if j < sig.Params().Len() && sinkValue(p.TypesInfo, a) {
								if mark(sig.Params().At(j)) {
									changed = true
								}
							}
						}
					case *ast.ValueSpec:
						for j, v := range x.Values {
							if j < len(x.Names) && sinkValue(p.TypesInfo, v) && mark(p.TypesInfo.Defs[x.Names[j]]) {
								changed = true
							}
						}
					case *ast.AssignStmt:
						for j, v := range x.Rhs {
							if j < len(x.Lhs) && sinkValue(p.TypesInfo, v) {
								if id, ok := x.Lhs[j].(*ast.Ident); ok {
									o := p.TypesInfo.Uses[id]
									if o == nil {
										o = p.TypesInfo.Defs[id]
									}
									if mark(o) {
										changed = true
									}
								}
							}
						}
					}
					return true
				})
				for _, decl := range f.Decls {
					fd, ok := decl.(*ast.FuncDecl)
					if !ok || fd.Body == nil {
						continue
					}
					fobj := p.TypesInfo.Defs[fd.Name]
					params := paramIndex(p.TypesInfo, fd)
					ast.Inspect(fd.Body, func(n ast.Node) bool {
						call, ok := n.(*ast.CallExpr)
						if !ok {
							return true
						}
						idx, ok := isSink(callee(p.TypesInfo, call))
						if !ok {
							return true
						}
						for i := range idx {
							if i >= len(call.Args) {
								continue
							}
							id, ok := ast.Unparen(call.Args[i]).(*ast.Ident)
							if !ok {
								continue
							}
							if pi, ok := params[p.TypesInfo.Uses[id]]; ok {
								if d.sinks[fobj] == nil {
									d.sinks[fobj] = map[int]bool{}
								}
								if !d.sinks[fobj][pi] {
									d.sinks[fobj][pi] = true
									changed = true
								}
							}
						}
						return true
					})
				}
			}
		}
	}
	d.isSink = isSink
}

func paramIndex(info *types.Info, fd *ast.FuncDecl) map[types.Object]int {
	m := map[types.Object]int{}
	i := 0
	for _, fl := range fd.Type.Params.List {
		if len(fl.Names) == 0 {
			i++
			continue
		}
		for _, n := range fl.Names {
			m[info.Defs[n]] = i
			i++
		}
	}
	return m
}

func constString(info *types.Info, e ast.Expr) (string, bool) {
	tv, ok := info.Types[e]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

var flagDefs = map[string]int{ // name → index of the flag-name argument
	"String": 0, "Bool": 0, "Int": 0, "Int64": 0, "Uint": 0, "Uint64": 0, "Float64": 0, "Duration": 0,
	"Func": 0, "BoolFunc": 0,
	"StringVar": 1, "BoolVar": 1, "IntVar": 1, "Int64Var": 1, "UintVar": 1, "Uint64Var": 1,
	"Float64Var": 1, "DurationVar": 1, "Var": 1, "TextVar": 1,
}

var decoderPkgs = []string{"github.com/goccy/go-yaml", "github.com/BurntSushi/toml", "gopkg.in/yaml.v3", "gopkg.in/yaml.v2", "sigs.k8s.io/yaml"}

func (d *discoverer) scan(comp string, p *packages.Package) {
	info := p.TypesInfo
	for _, f := range p.Syntax {
		var enclosing string
		params := map[types.Object]int{}
		for _, decl := range f.Decls {
			switch dd := decl.(type) {
			case *ast.FuncDecl:
				enclosing = p.Name + "." + dd.Name.Name
				params = paramIndex(info, dd)
				fobj := info.Defs[dd.Name]
				if dd.Body != nil {
					ast.Inspect(dd.Body, func(n ast.Node) bool {
						if call, ok := n.(*ast.CallExpr); ok {
							d.call(comp, p, call, enclosing, fobj, params)
						}
						return true
					})
					d.aliases(comp, p, dd.Body, enclosing)
				}
			case *ast.GenDecl:
				enclosing = p.Name + ".<pkg-var>"
				ast.Inspect(dd, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok {
						d.call(comp, p, call, enclosing, nil, nil)
					}
					return true
				})
				d.aliases(comp, p, dd, enclosing)
				d.uiRoutes(comp, p, dd)
				d.surfaceRows(comp, p, dd)
			}
		}
	}
}

func (d *discoverer) call(comp string, p *packages.Package, call *ast.CallExpr, encl string, fobj types.Object, params map[types.Object]int) {
	info := p.TypesInfo
	obj := callee(info, call)
	if obj == nil {
		return
	}
	key := objKey(obj)
	// env
	if idx, ok := d.isSink(obj); ok {
		for i := range idx {
			if i >= len(call.Args) {
				continue
			}
			arg := call.Args[i]
			if id, ok := ast.Unparen(arg).(*ast.Ident); ok {
				if _, fwd := params[info.Uses[id]]; fwd && d.sinks[fobj] != nil {
					continue // forwarding site inside a wrapper; its callers are the declarations
				}
			}
			if s, ok := constString(info, arg); ok {
				d.add(Decl{Kind: "env", Component: comp, Key: s, Pos: d.pos(call.Pos()), Detail: "via " + key})
			} else {
				d.add(Decl{Kind: "env", Component: comp, Key: "dynamic@" + encl, Pos: d.pos(call.Pos()), Dynamic: true, Detail: "via " + key})
			}
		}
		return
	}
	// os.ExpandEnv reads every $NAME / ${NAME} in its argument (ASTRA round 3).
	if key == "os.ExpandEnv" && len(call.Args) == 1 {
		if s, ok := constString(info, call.Args[0]); ok {
			os.Expand(s, func(name string) string {
				d.add(Decl{Kind: "env", Component: comp, Key: name, Pos: d.pos(call.Pos()), Detail: "via os.ExpandEnv"})
				return ""
			})
		} else {
			d.add(Decl{Kind: "env", Component: comp, Key: "dynamic@" + encl, Pos: d.pos(call.Pos()), Dynamic: true, Detail: "via os.ExpandEnv"})
		}
		return
	}
	if key == "os.Environ" || key == "syscall.Environ" || key == "os/exec.(Cmd).Environ" {
		d.add(Decl{Kind: "environ", Component: comp, Key: encl, Pos: d.pos(call.Pos()), Dynamic: true})
		return
	}
	// flags
	if obj.Pkg() != nil && obj.Pkg().Path() == "flag" {
		if i, ok := flagDefs[obj.Name()]; ok && i < len(call.Args) {
			set := "default"
			if strings.Contains(key, "(FlagSet)") {
				set = encl
			}
			if s, ok := constString(info, call.Args[i]); ok {
				d.add(Decl{Kind: "flag", Component: comp, Key: set + ":-" + s, Pos: d.pos(call.Pos())})
			} else {
				d.add(Decl{Kind: "flag", Component: comp, Key: set + ":dynamic@" + encl, Pos: d.pos(call.Pos()), Dynamic: true})
			}
		}
	}
	// http routes registered on a mux outside the uiRoutes table
	if key == "net/http.(ServeMux).HandleFunc" || key == "net/http.(ServeMux).Handle" ||
		key == "net/http.HandleFunc" || key == "net/http.Handle" {
		if s, ok := constString(info, call.Args[0]); ok {
			d.add(Decl{Kind: "route", Component: comp, Key: s, Pos: d.pos(call.Pos())})
		} else {
			d.add(Decl{Kind: "route", Component: comp, Key: "dynamic@" + encl, Pos: d.pos(call.Pos()), Dynamic: true})
		}
	}
	// config-file decoders
	for _, dp := range decoderPkgs {
		if obj.Pkg() != nil && obj.Pkg().Path() == dp && (strings.HasPrefix(obj.Name(), "Decode") || strings.HasPrefix(obj.Name(), "Unmarshal")) {
			format := "yaml"
			if strings.Contains(dp, "toml") {
				format = "toml"
			}
			// Every decode site is a declaration. A struct target (named or
			// anonymous) is walked to its leaf keys; any other target (a map,
			// an interface, a value whose type is not visible here) has no
			// static schema, so the SITE becomes a dynamic declaration the
			// manifest must claim (ASTRA round 1: anonymous-struct targets
			// were skipped).
			walked := false
			for _, a := range call.Args {
				ptr, ok := info.TypeOf(a).(*types.Pointer)
				if !ok {
					continue
				}
				if _, ok := types.Unalias(ptr.Elem()).Underlying().(*types.Struct); ok {
					before := len(d.decls)
					d.walkSchema(comp, format, ptr.Elem(), "", map[*types.Named]bool{}, d.pos(call.Pos()))
					// Fail closed: a walk that yields no key (an alias the
					// walker missed, an empty struct) leaves the site dynamic
					// (ASTRA round 2).
					walked = walked || len(d.decls) > before
				}
			}
			if !walked {
				d.add(Decl{Kind: "file", Component: comp, Key: format + ":dynamic@" + encl, Pos: d.pos(call.Pos()), Dynamic: true,
					Detail: "decode target has no static struct schema"})
			}
		}
	}
}

// walkSchema emits a "file" declaration for each leaf key of a decoded type.
func (d *discoverer) walkSchema(comp, format string, t types.Type, prefix string, seen map[*types.Named]bool, site string) {
	t = types.Unalias(t) // `type Config = struct{...}` (ASTRA round 2)
	switch tt := t.(type) {
	case *types.Pointer:
		d.walkSchema(comp, format, tt.Elem(), prefix, seen, site)
		return
	case *types.Slice:
		d.walkSchema(comp, format, tt.Elem(), prefix+"[]", seen, site)
		return
	case *types.Array:
		d.walkSchema(comp, format, tt.Elem(), prefix+"[]", seen, site)
		return
	case *types.Map:
		d.walkSchema(comp, format, tt.Elem(), prefix+".*", seen, site)
		return
	case *types.Named:
		if seen[tt] || isLeafNamed(tt) {
			if prefix != "" {
				d.add(Decl{Kind: "file", Component: comp, Key: format + ":" + prefix, Pos: site, Detail: tt.String()})
			}
			return
		}
		st, ok := tt.Underlying().(*types.Struct)
		if !ok {
			if prefix != "" {
				d.add(Decl{Kind: "file", Component: comp, Key: format + ":" + prefix, Pos: site, Detail: tt.String()})
			}
			return
		}
		seen = copySeen(seen)
		seen[tt] = true
		d.walkStruct(comp, format, st, prefix, seen, site)
		return
	case *types.Struct:
		d.walkStruct(comp, format, tt, prefix, seen, site)
		return
	}
	if prefix != "" {
		d.add(Decl{Kind: "file", Component: comp, Key: format + ":" + prefix, Pos: site, Detail: t.String()})
	}
}

func copySeen(m map[*types.Named]bool) map[*types.Named]bool {
	c := make(map[*types.Named]bool, len(m)+1)
	for k, v := range m {
		c[k] = v
	}
	return c
}

func (d *discoverer) walkStruct(comp, format string, st *types.Struct, prefix string, seen map[*types.Named]bool, site string) {
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		if !f.Exported() {
			continue
		}
		tag := reflect.StructTag(st.Tag(i)).Get(format)
		name, opts, _ := strings.Cut(tag, ",")
		if name == "-" {
			continue
		}
		implicit := false
		if name == "" {
			name = strings.ToLower(f.Name())
			implicit = true
		}
		if strings.Contains(opts, "inline") || (f.Embedded() && tag == "") {
			d.walkSchema(comp, format, f.Type(), prefix, seen, site)
			continue
		}
		key := name
		if prefix != "" {
			key = prefix + "." + name
		}
		before := len(d.decls)
		d.walkSchema(comp, format, f.Type(), key, seen, site)
		if implicit {
			for j := before; j < len(d.decls); j++ {
				d.decls[j].Detail += " (implicit key: no " + format + " tag on " + f.Name() + ")"
			}
		}
	}
}

func isLeafNamed(n *types.Named) bool {
	switch n.Obj().Pkg().Path() + "." + n.Obj().Name() {
	case "time.Duration", "time.Time":
		return true
	}
	// A type with its own text/YAML/TOML unmarshaller decodes as a scalar.
	ms := types.NewMethodSet(types.NewPointer(n))
	for i := 0; i < ms.Len(); i++ {
		switch ms.At(i).Obj().Name() {
		case "UnmarshalText", "UnmarshalYAML", "UnmarshalTOML":
			return true
		}
	}
	return false
}

// uiRoutes extracts entries of `var uiRoutes = []uiRouteMetadata{...}`.
func (d *discoverer) uiRoutes(comp string, p *packages.Package, gd *ast.GenDecl) {
	for _, s := range gd.Specs {
		vs, ok := s.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "uiRoutes" || len(vs.Values) != 1 {
			continue
		}
		cl, ok := vs.Values[0].(*ast.CompositeLit)
		if !ok {
			continue
		}
		for _, el := range cl.Elts {
			row, ok := el.(*ast.CompositeLit)
			if !ok {
				d.issues = append(d.issues, "uiRoutes: non-literal element at "+d.pos(el.Pos()))
				continue
			}
			pathV, methods := "", []string{}
			for _, kv := range row.Elts {
				kve, ok := kv.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				switch kve.Key.(*ast.Ident).Name {
				case "Path":
					pathV, _ = constString(p.TypesInfo, kve.Value)
				case "Methods":
					if ml, ok := kve.Value.(*ast.CompositeLit); ok {
						for _, m := range ml.Elts {
							if mcl, ok := m.(*ast.CompositeLit); ok {
								for _, mkv := range mcl.Elts {
									if e, ok := mkv.(*ast.KeyValueExpr); ok && e.Key.(*ast.Ident).Name == "Method" {
										mv, _ := constString(p.TypesInfo, e.Value)
										methods = append(methods, mv)
									}
								}
							}
						}
					}
				}
			}
			for _, m := range methods {
				d.add(Decl{Kind: "route", Component: comp, Key: m + " " + pathV, Pos: d.pos(row.Pos()), Detail: "uiRoutes"})
			}
		}
	}
}

// surfaceRows extracts the IDs of `var configSurfaces = []configSurfaceRow{...}`.
func (d *discoverer) surfaceRows(comp string, p *packages.Package, gd *ast.GenDecl) {
	for _, s := range gd.Specs {
		vs, ok := s.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "configSurfaces" || len(vs.Values) != 1 {
			continue
		}
		cl, ok := vs.Values[0].(*ast.CompositeLit)
		if !ok {
			continue
		}
		for _, el := range cl.Elts {
			row, ok := el.(*ast.CompositeLit)
			if !ok {
				continue
			}
			id, kind := "", ""
			for _, kv := range row.Elts {
				if kve, ok := kv.(*ast.KeyValueExpr); ok {
					switch kve.Key.(*ast.Ident).Name {
					case "ID":
						id, _ = constString(p.TypesInfo, kve.Value)
					case "Kind":
						if id, ok := kve.Value.(*ast.Ident); ok {
							kind = id.Name
						}
					}
				}
			}
			d.add(Decl{Kind: "surface", Component: comp, Key: id, Pos: d.pos(row.Pos()), Detail: kind})
		}
	}
}

// aliases reports every use of an env-reading function AS A VALUE (assigned to
// a variable, passed as an argument, stored in a struct): calls made through
// the alias cannot be resolved statically, so the alias site itself becomes a
// declaration the contract must claim.
func (d *discoverer) aliases(comp string, p *packages.Package, root ast.Node, encl string) {
	called := map[ast.Expr]bool{}
	sel := map[*ast.Ident]bool{}
	ast.Inspect(root, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			called[ast.Unparen(c.Fun)] = true
		}
		if s, ok := n.(*ast.SelectorExpr); ok {
			sel[s.Sel] = true
		}
		// Values the fixed point already followed (argument of a static
		// call, initialiser of a named variable) are resolved, not aliases.
		switch x := n.(type) {
		case *ast.CallExpr:
			if fn, ok := callee(p.TypesInfo, x).(*types.Func); ok && fn.Pkg() != nil && d.analyzed[fn.Pkg().Path()] {
				for _, a := range x.Args {
					called[ast.Unparen(a)] = true
				}
			}
		case *ast.ValueSpec:
			for _, v := range x.Values {
				called[ast.Unparen(v)] = true
			}
		case *ast.AssignStmt:
			for j, v := range x.Rhs {
				if j < len(x.Lhs) {
					if _, ok := x.Lhs[j].(*ast.Ident); ok {
						called[ast.Unparen(v)] = true
					}
				}
			}
		}
		return true
	})
	callee := map[ast.Expr]bool{}
	ast.Inspect(root, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			callee[ast.Unparen(c.Fun)] = true
		}
		return true
	})
	ast.Inspect(root, func(n ast.Node) bool {
		var id *ast.Ident
		var whole ast.Expr
		switch x := n.(type) {
		case *ast.SelectorExpr:
			id, whole = x.Sel, x
		case *ast.Ident:
			if sel[x] {
				return true
			}
			id, whole = x, x
		default:
			return true
		}
		o := p.TypesInfo.Uses[id]
		if o == nil {
			return true
		}
		// A route or flag registrar used as a value (`register :=
		// mux.HandleFunc`, `define := flag.String`) hides every later
		// registration made through it. Unlike env readers, those calls are
		// not followed, so any non-call use is a declaration (ASTRA round 1).
		if kind := registrarKind(o); kind != "" && !callee[whole] {
			d.add(Decl{Kind: kind, Component: comp, Key: "alias@" + encl + ":" + o.Name(), Pos: d.pos(id.Pos()), Dynamic: true,
				Detail: kind + " registrar used as a value"})
			return true
		}
		if called[whole] {
			return true
		}
		if _, ok := d.isSink(o); ok {
			d.add(Decl{Kind: "env", Component: comp, Key: "alias@" + encl + ":" + o.Name(), Pos: d.pos(id.Pos()), Dynamic: true, Detail: "env reader used as a value"})
		}
		return true
	})
}

// registrarKind reports whether o is a flag-definition or route-registration
// function or method, and which declaration kind it produces.
func registrarKind(o types.Object) string {
	switch objKey(o) {
	case "net/http.(ServeMux).HandleFunc", "net/http.(ServeMux).Handle", "net/http.HandleFunc", "net/http.Handle":
		return "route"
	}
	if fn, ok := o.(*types.Func); ok && fn.Pkg() != nil && fn.Pkg().Path() == "flag" {
		if _, ok := flagDefs[fn.Name()]; ok {
			return "flag"
		}
	}
	// Decoder functions and methods (`decode := yaml.Unmarshal`, ASTRA round
	// 2). The rule is closed-world: every reference to a declaration API that
	// is not a direct call is itself a declaration, whatever the API.
	if fn, ok := o.(*types.Func); ok && fn.Pkg() != nil && isDecoderFunc(fn) {
		return "file"
	}
	return ""
}

func isDecoderFunc(fn *types.Func) bool {
	for _, dp := range decoderPkgs {
		if fn.Pkg().Path() == dp && (strings.HasPrefix(fn.Name(), "Decode") || strings.HasPrefix(fn.Name(), "Unmarshal")) {
			return true
		}
	}
	return false
}

// registryNames are the package-level tables discovery READS (route metadata,
// config-surface rows). Whatever the gate extracts from their initialisers
// must be what the program uses, so every use must be provably a read
// (ASTRA round 3: `func init() { configSurfaces = append(configSurfaces, ...) }`
// added a row the gate never saw). A function returning a literal satisfies
// this by construction; a variable must pass this proof.
var registryNames = map[string]bool{"uiRoutes": true, "configSurfaces": true}

// checkRegistriesReadOnly proves that every use of each registry variable is a
// read. Aliases (a local bound to the slice or to &elem) and the parameters of
// product functions it is passed to are tracked with the same rule. Anything
// the proof cannot classify counts as a write: an issue fails the gate.
func (d *discoverer) checkRegistriesReadOnly(comp string, pkgs []*packages.Package) {
	parents := map[ast.Node]ast.Node{}
	type site struct {
		p  *packages.Package
		id *ast.Ident
	}
	uses := map[types.Object][]site{}
	funcByObj := map[types.Object]*ast.FuncDecl{}
	var roots []types.Object
	for _, p := range pkgs {
		for _, f := range p.Syntax {
			var stack []ast.Node
			ast.Inspect(f, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return false
				}
				if len(stack) > 0 {
					parents[n] = stack[len(stack)-1]
				}
				stack = append(stack, n)
				switch x := n.(type) {
				case *ast.Ident:
					if o := p.TypesInfo.Uses[x]; o != nil {
						uses[o] = append(uses[o], site{p, x})
					}
				case *ast.FuncDecl:
					if o := p.TypesInfo.Defs[x.Name]; o != nil {
						funcByObj[o] = x
					}
				case *ast.ValueSpec:
					for _, nm := range x.Names {
						if registryNames[nm.Name] && p.Types.Scope().Lookup(nm.Name) == p.TypesInfo.Defs[nm] {
							roots = append(roots, p.TypesInfo.Defs[nm])
						}
					}
				}
				return true
			})
		}
	}
	isRef := sharesMemory
	for _, root := range roots {
		seen := map[types.Object]bool{}
		work := []types.Object{root}
		for len(work) > 0 {
			o := work[0]
			work = work[1:]
			if seen[o] {
				continue
			}
			seen[o] = true
			for _, s := range uses[o] {
				why, alias := d.classifyUse(s.p, s.id, parents, funcByObj, isRef)
				if why != "" {
					// A proof failure is a DECLARATION, keyed by registry and
					// enclosing function: an existing one sits in the frozen
					// baseline, a new one is unclaimed and fails, and fixing
					// one shrinks the debt (ASTRA round 4).
					encl := s.p.Name + ".<pkg-var>"
					for n := ast.Node(s.id); n != nil; n = parents[n] {
						if fd, ok := n.(*ast.FuncDecl); ok {
							encl = s.p.Name + "." + fd.Name.Name
							break
						}
					}
					d.add(Decl{Kind: "proof", Component: comp, Key: root.Name() + "@" + encl, Pos: d.pos(s.id.Pos()), Dynamic: true,
						Detail: "registry " + root.Name() + " not provably read-only: " + why})
				}
				work = append(work, alias...)
			}
		}
	}
}

// classifyUse returns why a use of a tracked object may write it ("" for a
// read) and any objects that now alias it.
func (d *discoverer) classifyUse(p *packages.Package, id *ast.Ident, parents map[ast.Node]ast.Node,
	funcByObj map[types.Object]*ast.FuncDecl, isRef func(types.Type) bool) (string, []types.Object) {
	info := p.TypesInfo
	var cur ast.Node = id
	// Climb the expression rooted at the use: x[i], x.f, x[a:b], (x), *x.
	for {
		par := parents[cur]
		switch x := par.(type) {
		case *ast.IndexExpr:
			if x.X == cur {
				cur = x
				continue
			}
		case *ast.SelectorExpr:
			if x.X == cur {
				if sel := info.Selections[x]; sel != nil && sel.Kind() == types.MethodVal {
					if _, ptr := sel.Obj().Type().(*types.Signature).Recv().Type().(*types.Pointer); ptr {
						return "pointer-receiver method " + x.Sel.Name, nil
					}
				}
				cur = x
				continue
			}
		case *ast.SliceExpr:
			if x.X == cur {
				cur = x
				continue
			}
		case *ast.ParenExpr, *ast.StarExpr:
			cur = x
			continue
		}
		break
	}
	expr, _ := cur.(ast.Expr)
	// A value that shares no memory with the registry (a string field, a
	// copied scalar struct) cannot write it, wherever it flows.
	if expr != nil && !isRef(info.TypeOf(expr)) {
		if as, ok := parents[cur].(*ast.AssignStmt); ok {
			for _, l := range as.Lhs {
				if l == cur {
					return "assigned", nil
				}
			}
		}
		if _, ok := parents[cur].(*ast.IncDecStmt); ok {
			return "incremented/decremented", nil
		}
		if u, ok := parents[cur].(*ast.UnaryExpr); !ok || u.Op.String() != "&" {
			return "", nil
		}
	}
	switch x := parents[cur].(type) {
	case *ast.AssignStmt:
		for _, l := range x.Lhs {
			if l == cur {
				return "assigned", nil
			}
		}
		// Right-hand side: a reference-typed value bound to a name aliases it.
		for j, r := range x.Rhs {
			if r == cur && expr != nil && isRef(info.TypeOf(expr)) {
				if j < len(x.Lhs) {
					if lid, ok := x.Lhs[j].(*ast.Ident); ok {
						if lo := info.Defs[lid]; lo != nil {
							return "", []types.Object{lo}
						}
						if lo := info.Uses[lid]; lo != nil {
							return "", []types.Object{lo}
						}
					}
				}
				return "aliased into a non-variable", nil
			}
		}
		return "", nil
	case *ast.ValueSpec:
		for j, v := range x.Values {
			if v == cur && expr != nil && isRef(info.TypeOf(expr)) && j < len(x.Names) {
				return "", []types.Object{info.Defs[x.Names[j]]}
			}
		}
		return "", nil
	case *ast.IncDecStmt:
		return "incremented/decremented", nil
	case *ast.UnaryExpr:
		if x.Op.String() == "&" {
			// &reg[i]: the pointer must itself be bound to a tracked name.
			if as, ok := parents[x].(*ast.AssignStmt); ok {
				for j, r := range as.Rhs {
					if r == x && j < len(as.Lhs) {
						if lid, ok := as.Lhs[j].(*ast.Ident); ok {
							if lo := info.Defs[lid]; lo != nil {
								return "", []types.Object{lo}
							}
						}
					}
				}
			}
			return "address taken and not bound to a tracked name", nil
		}
		return "", nil
	case *ast.CallExpr:
		if x.Fun == cur {
			return "", nil
		}
		fn := callee(info, x)
		if b, ok := fn.(*types.Builtin); ok {
			switch b.Name() {
			case "len", "cap":
				return "", nil
			}
			return "passed to builtin " + b.Name(), nil
		}
		f, ok := fn.(*types.Func)
		if !ok || f.Pkg() == nil || !d.analyzed[f.Pkg().Path()] {
			return "passed to a function outside the product (cannot prove it only reads)", nil
		}
		fd := funcByObj[f]
		if fd == nil {
			return "passed to a function without a body", nil
		}
		// Track the matching parameter with the same rule.
		idx := -1
		for j, a := range x.Args {
			if a == cur {
				idx = j
			}
		}
		i := 0
		for _, fl := range fd.Type.Params.List {
			for _, n := range fl.Names {
				if i == idx {
					return "", []types.Object{info.Defs[n]}
				}
				i++
			}
			if len(fl.Names) == 0 {
				i++
			}
		}
		// The parameter belongs to a function of another package: its Defs
		// live there. Look it up through the function's signature.
		if sig, ok := f.Type().(*types.Signature); ok && idx >= 0 && idx < sig.Params().Len() {
			return "", []types.Object{sig.Params().At(idx)}
		}
		return "passed in an unanalysable position", nil
	case *ast.RangeStmt:
		// `for _, r := range reg { r.Methods[0] = ... }`: the copied element
		// still shares the backing storage of its reference fields (ASTRA
		// round 4). Track the iteration variables that share memory.
		var al []types.Object
		for _, e := range []ast.Expr{x.Key, x.Value} {
			if id, ok := e.(*ast.Ident); ok && id.Name != "_" {
				if o := info.Defs[id]; o != nil && isRef(o.Type()) {
					al = append(al, o)
				} else if o := info.Uses[id]; o != nil && isRef(o.Type()) {
					al = append(al, o)
				}
			}
		}
		return "", al
	case *ast.ReturnStmt:
		return "returned (callers would alias it)", nil
	case *ast.CompositeLit, *ast.KeyValueExpr:
		return "stored inside a composite value", nil
	}
	return "", nil
}

// sharesMemory reports whether a value of type t can alias the memory it was
// read from: reference types, and aggregates containing one. Strings are
// immutable and count as values.
func sharesMemory(t types.Type) bool {
	return sharesMemoryDepth(t, 0)
}

func sharesMemoryDepth(t types.Type, depth int) bool {
	if t == nil || depth > 8 {
		return true
	}
	switch u := types.Unalias(t).Underlying().(type) {
	case *types.Slice, *types.Map, *types.Pointer, *types.Chan, *types.Signature, *types.Interface:
		return true
	case *types.Array:
		return sharesMemoryDepth(u.Elem(), depth+1)
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			if sharesMemoryDepth(u.Field(i).Type(), depth+1) {
				return true
			}
		}
	}
	return false
}
