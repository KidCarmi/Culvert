package surface

import (
	"go/ast"
	"go/types"
	"os"
	"sort"

	"golang.org/x/tools/go/packages"
)

// baseEnvSinks are the standard-library functions whose first argument names
// the environment variable read. TestASTRA3_StdEnvAccessorsArePinned computes
// the standard library's caller-chosen env accessors and fails when a Go
// upgrade adds one this list (or explicitlyHandled) does not cover.
var baseEnvSinks = map[string]bool{"os.Getenv": true, "os.LookupEnv": true, "syscall.Getenv": true}

// environReaders enumerate the whole environment.
var environReaders = map[string]bool{"os.Environ": true, "syscall.Environ": true, "os/exec.(Cmd).Environ": true}

const expandEnv = "os.ExpandEnv"

// isSink reports whether o reads the env var named by some of its parameters,
// and which ones.
func (d *discoverer) isSink(o types.Object) (map[int]bool, bool) {
	if baseEnvSinks[objKey(o)] {
		return map[int]bool{0: true}, true
	}
	m, ok := d.sinks[o]
	return m, ok
}

// sinkValue reports whether e denotes an env reader used as a value.
func (d *discoverer) sinkValue(info *types.Info, e ast.Expr) bool {
	var id *ast.Ident
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		id = x
	case *ast.SelectorExpr:
		id = x.Sel
	default:
		return false
	}
	_, ok := d.isSink(info.Uses[id])
	return ok
}

// markValueSink records that o (a variable or parameter) holds an env reader.
func (d *discoverer) markValueSink(o types.Object) bool {
	if o == nil || d.sinks[o] != nil {
		return false
	}
	d.sinks[o] = map[int]bool{0: true}
	return true
}

// findSinks computes the fixed point of "functions that read the environment
// variable named by one of their string parameters", plus function-typed
// parameters and variables bound to such a reader.
func (d *discoverer) findSinks(pkgs []*packages.Package) {
	for changed := true; changed; {
		changed = false
		for _, p := range pkgs {
			for _, f := range p.Syntax {
				if d.bindValueSinks(p.TypesInfo, f) {
					changed = true
				}
				if d.bindForwarders(p.TypesInfo, f) {
					changed = true
				}
			}
		}
	}
}

// bindValueSinks marks function-typed parameters that receive an env reader as
// an argument, and variables assigned one.
func (d *discoverer) bindValueSinks(info *types.Info, f *ast.File) bool {
	changed := false
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			changed = d.bindArgSinks(info, x) || changed
		case *ast.ValueSpec:
			for j, v := range x.Values {
				if j < len(x.Names) && d.sinkValue(info, v) && d.markValueSink(info.Defs[x.Names[j]]) {
					changed = true
				}
			}
		case *ast.AssignStmt:
			for j, v := range x.Rhs {
				if j >= len(x.Lhs) || !d.sinkValue(info, v) {
					continue
				}
				if id, ok := x.Lhs[j].(*ast.Ident); ok && d.markValueSink(identObj(info, id)) {
					changed = true
				}
			}
		}
		return true
	})
	return changed
}

func (d *discoverer) bindArgSinks(info *types.Info, call *ast.CallExpr) bool {
	fn, ok := callee(info, call).(*types.Func)
	if !ok {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok {
		return false
	}
	changed := false
	for j, a := range call.Args {
		if j < sig.Params().Len() && d.sinkValue(info, a) && d.markValueSink(sig.Params().At(j)) {
			changed = true
		}
	}
	return changed
}

// bindForwarders marks functions that pass one of their parameters as the
// name argument of an env reader.
func (d *discoverer) bindForwarders(info *types.Info, f *ast.File) bool {
	changed := false
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		fobj := info.Defs[fd.Name]
		params := paramIndex(info, fd.Type)
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok && d.markForwarder(info, call, fobj, params) {
				changed = true
			}
			return true
		})
	}
	return changed
}

func (d *discoverer) markForwarder(info *types.Info, call *ast.CallExpr, fobj types.Object, params map[types.Object]int) bool {
	idx, ok := d.isSink(callee(info, call))
	if !ok || fobj == nil {
		return false
	}
	changed := false
	for i := range idx {
		if i >= len(call.Args) {
			continue
		}
		id, ok := ast.Unparen(call.Args[i]).(*ast.Ident)
		if !ok {
			continue
		}
		pi, ok := params[info.Uses[id]]
		if !ok {
			continue
		}
		if d.sinks[fobj] == nil {
			d.sinks[fobj] = map[int]bool{}
		}
		if !d.sinks[fobj][pi] {
			d.sinks[fobj][pi] = true
			changed = true
		}
	}
	return changed
}

func identObj(info *types.Info, id *ast.Ident) types.Object {
	if o := info.Uses[id]; o != nil {
		return o
	}
	return info.Defs[id]
}

// envCall reports the env declarations of a call to an env reader. It returns
// false when the call is not one.
func (d *discoverer) envCall(s *site, call *ast.CallExpr, obj types.Object) bool {
	idx, ok := d.isSink(obj)
	if !ok {
		return false
	}
	via := "via " + objKey(obj)
	if objKey(obj) == "" {
		via = "via " + obj.Name()
	}
	for _, i := range sortedKeys(idx) {
		if i >= len(call.Args) {
			continue
		}
		arg := call.Args[i]
		if id, ok := ast.Unparen(arg).(*ast.Ident); ok {
			if _, fwd := s.params[s.info().Uses[id]]; fwd && d.sinks[s.fobj] != nil {
				continue // forwarding site inside a wrapper: its callers are the declarations
			}
		}
		if name, ok := constString(s.info(), arg); ok {
			d.add(Decl{Kind: KindEnv, Component: s.comp, Key: name, Pos: d.pos(call.Pos()), Detail: via})
		} else {
			d.add(Decl{Kind: KindEnv, Component: s.comp, Key: "dynamic@" + s.encl, Pos: d.pos(call.Pos()), Dynamic: true, Detail: via})
		}
	}
	return true
}

// expandEnvCall reports every $NAME / ${NAME} of a constant os.ExpandEnv
// argument; a non-constant argument is a dynamic site (ASTRA round 3).
func (d *discoverer) expandEnvCall(s *site, call *ast.CallExpr, key string) bool {
	if key != expandEnv || len(call.Args) != 1 {
		return false
	}
	text, ok := constString(s.info(), call.Args[0])
	if !ok {
		d.add(Decl{Kind: KindEnv, Component: s.comp, Key: "dynamic@" + s.encl, Pos: d.pos(call.Pos()), Dynamic: true, Detail: "via " + expandEnv})
		return true
	}
	os.Expand(text, func(name string) string {
		d.add(Decl{Kind: KindEnv, Component: s.comp, Key: name, Pos: d.pos(call.Pos()), Detail: "via " + expandEnv})
		return ""
	})
	return true
}

func (d *discoverer) environCall(s *site, call *ast.CallExpr, key string) bool {
	if !environReaders[key] {
		return false
	}
	d.add(Decl{Kind: KindEnviron, Component: s.comp, Key: s.encl, Pos: d.pos(call.Pos()), Dynamic: true, Detail: "via " + key})
	return true
}

func sortedKeys(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
