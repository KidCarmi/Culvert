package surface

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"
)

// The read-only proof (ASTRA rounds 3 and 4): every use of each registry
// variable discovery reads must provably be a read. Aliases (a local bound to
// the slice, to &elem, a range variable whose type shares memory) and the
// parameters of analysed functions it is passed to are tracked under the same
// rule. A value that shares no memory with the registry (a copied string
// field) is a read. Anything the proof cannot classify counts as a write and
// becomes a proof declaration keyed by registry and enclosing function: an
// existing one sits in the frozen baseline, a new one is unclaimed and fails,
// and fixing one shrinks the debt.

type useSite struct {
	p  *packages.Package
	id *ast.Ident
}

type proofIndex struct {
	parents   map[ast.Node]ast.Node
	uses      map[types.Object][]useSite
	funcByObj map[types.Object]*ast.FuncDecl
	roots     []types.Object
}

func (d *discoverer) indexForProof(pkgs []*packages.Package) *proofIndex {
	ix := &proofIndex{parents: map[ast.Node]ast.Node{}, uses: map[types.Object][]useSite{}, funcByObj: map[types.Object]*ast.FuncDecl{}}
	for _, p := range pkgs {
		for _, f := range p.Syntax {
			var stack []ast.Node
			ast.Inspect(f, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return false
				}
				if len(stack) > 0 {
					ix.parents[n] = stack[len(stack)-1]
				}
				stack = append(stack, n)
				ix.record(p, n)
				return true
			})
		}
	}
	return ix
}

func (ix *proofIndex) record(p *packages.Package, n ast.Node) {
	switch x := n.(type) {
	case *ast.Ident:
		if o := p.TypesInfo.Uses[x]; o != nil {
			ix.uses[o] = append(ix.uses[o], useSite{p, x})
		}
	case *ast.FuncDecl:
		if o := p.TypesInfo.Defs[x.Name]; o != nil {
			ix.funcByObj[o] = x
		}
	case *ast.ValueSpec:
		for _, nm := range x.Names {
			if registryNames[nm.Name] && p.Types.Scope().Lookup(nm.Name) == p.TypesInfo.Defs[nm] {
				ix.roots = append(ix.roots, p.TypesInfo.Defs[nm])
			}
		}
	}
}

func (d *discoverer) checkRegistriesReadOnly(comp string, pkgs []*packages.Package) {
	ix := d.indexForProof(pkgs)
	for _, root := range ix.roots {
		seen := map[types.Object]bool{}
		work := []types.Object{root}
		for len(work) > 0 {
			o := work[0]
			work = work[1:]
			if o == nil || seen[o] {
				continue
			}
			seen[o] = true
			for _, s := range ix.uses[o] {
				pc := &proofCtx{d: d, ix: ix, info: s.p.TypesInfo}
				why, alias := pc.classify(s.id)
				if why != "" {
					d.add(Decl{Kind: KindProof, Component: comp, Key: root.Name() + "@" + ix.enclosing(s), Pos: d.pos(s.id.Pos()), Dynamic: true,
						Detail: "registry " + root.Name() + " not provably read-only: " + why})
				}
				work = append(work, alias...)
			}
		}
	}
}

func (ix *proofIndex) enclosing(s useSite) string {
	for n := ast.Node(s.id); n != nil; n = ix.parents[n] {
		if fd, ok := n.(*ast.FuncDecl); ok {
			return enclosingName(s.p.Name, fd)
		}
	}
	return enclosingName(s.p.Name, nil)
}

type proofCtx struct {
	d    *discoverer
	ix   *proofIndex
	info *types.Info
}

// climb returns the largest expression rooted at the use that still denotes
// (part of) the tracked value: x[i], x.f, x[a:b], (x), *x. A method selected
// on it ends the climb: see method.
func (pc *proofCtx) climb(id *ast.Ident) (top ast.Node, why string, aliases []types.Object) {
	var cur ast.Node = id
	for {
		switch x := pc.ix.parents[cur].(type) {
		case *ast.IndexExpr:
			if x.X != cur {
				return cur, "", nil
			}
		case *ast.SelectorExpr:
			if x.X != cur {
				return cur, "", nil
			}
			if why, aliases, ok := pc.method(x); ok {
				return x, why, aliases
			}
		case *ast.SliceExpr:
			if x.X != cur {
				return cur, "", nil
			}
		case *ast.ParenExpr, *ast.StarExpr:
		default:
			return cur, "", nil
		}
		cur = pc.ix.parents[cur]
	}
}

// method classifies a method selected on the tracked value (ok is false when
// x is a field). A pointer receiver can write it. A value receiver gets a
// copy that still shares any slice, map or pointer inside it, so its receiver
// is tracked like a parameter, which needs the method's body.
func (pc *proofCtx) method(x *ast.SelectorExpr) (why string, aliases []types.Object, ok bool) {
	sel := pc.info.Selections[x]
	if sel == nil || sel.Kind() != types.MethodVal {
		return "", nil, false
	}
	f, isFunc := sel.Obj().(*types.Func)
	sig, isSig := sel.Obj().Type().(*types.Signature)
	if !isFunc || !isSig || sig.Recv() == nil {
		return "method of unknown shape", nil, true
	}
	recv := sig.Recv()
	if _, ptr := recv.Type().(*types.Pointer); ptr {
		return "pointer-receiver method " + x.Sel.Name, nil, true
	}
	if !sharesMemory(recv.Type()) {
		return "", nil, true
	}
	if f.Pkg() == nil || !pc.d.analyzed[f.Pkg().Path()] || pc.ix.funcByObj[f] == nil {
		return "value-receiver method " + x.Sel.Name + " shares memory and cannot be analysed", nil, true
	}
	return "", []types.Object{recv}, true
}

// classify returns why a use of a tracked object may write it ("" for a read)
// and any objects that now alias it.
func (pc *proofCtx) classify(id *ast.Ident) (why string, aliases []types.Object) {
	cur, why, aliases := pc.climb(id)
	if why != "" || aliases != nil {
		return why, aliases
	}
	if sel, ok := cur.(*ast.SelectorExpr); ok && pc.info.Selections[sel] != nil && pc.info.Selections[sel].Kind() == types.MethodVal {
		return "", nil // a method call on a value that shares no memory
	}
	expr, _ := cur.(ast.Expr)
	parent := pc.ix.parents[cur]
	if expr != nil && !sharesMemory(pc.info.TypeOf(expr)) {
		return pc.classifyValue(cur, parent)
	}
	return pc.classifyRef(cur, expr, parent)
}

// classifyValue handles a use whose value shares no memory with the registry:
// only writing it in place, or taking its address, can change the registry.
func (pc *proofCtx) classifyValue(cur, parent ast.Node) (string, []types.Object) {
	switch x := parent.(type) {
	case *ast.AssignStmt:
		for _, l := range x.Lhs {
			if l == cur {
				return "assigned", nil
			}
		}
	case *ast.IncDecStmt:
		return "incremented/decremented", nil
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return pc.classifyRef(cur, cur.(ast.Expr), parent)
		}
	}
	return "", nil
}

func (pc *proofCtx) classifyRef(cur ast.Node, expr ast.Expr, parent ast.Node) (string, []types.Object) {
	switch x := parent.(type) {
	case *ast.AssignStmt:
		return pc.assigned(cur, expr, x)
	case *ast.ValueSpec:
		for j, v := range x.Values {
			if v == cur && expr != nil && sharesMemory(pc.info.TypeOf(expr)) && j < len(x.Names) {
				return "", []types.Object{pc.info.Defs[x.Names[j]]}
			}
		}
		return "", nil
	case *ast.IncDecStmt:
		return "incremented/decremented", nil
	case *ast.UnaryExpr:
		return pc.addressOf(x)
	case *ast.CallExpr:
		return pc.passed(cur, x)
	case *ast.RangeStmt:
		return "", pc.rangeAliases(x)
	case *ast.ReturnStmt:
		return "returned (callers would alias it)", nil
	case *ast.CompositeLit, *ast.KeyValueExpr:
		return "stored inside a composite value", nil
	}
	return "", nil
}

func (pc *proofCtx) assigned(cur ast.Node, expr ast.Expr, as *ast.AssignStmt) (string, []types.Object) {
	for _, l := range as.Lhs {
		if l == cur {
			return "assigned", nil
		}
	}
	for j, r := range as.Rhs {
		if r != cur || expr == nil || !sharesMemory(pc.info.TypeOf(expr)) {
			continue
		}
		if j < len(as.Lhs) {
			if lid, ok := as.Lhs[j].(*ast.Ident); ok {
				if lo := identDefOrUse(pc.info, lid); lo != nil {
					return "", []types.Object{lo}
				}
			}
		}
		return "aliased into a non-variable", nil
	}
	return "", nil
}

func identDefOrUse(info *types.Info, id *ast.Ident) types.Object {
	if o := info.Defs[id]; o != nil {
		return o
	}
	return info.Uses[id]
}

// addressOf: &reg[i] must itself be bound to a tracked name.
func (pc *proofCtx) addressOf(u *ast.UnaryExpr) (string, []types.Object) {
	if u.Op != token.AND {
		return "", nil
	}
	if as, ok := pc.ix.parents[u].(*ast.AssignStmt); ok {
		for j, r := range as.Rhs {
			if r != u || j >= len(as.Lhs) {
				continue
			}
			if lid, ok := as.Lhs[j].(*ast.Ident); ok {
				if lo := pc.info.Defs[lid]; lo != nil {
					return "", []types.Object{lo}
				}
			}
		}
	}
	return "address taken and not bound to a tracked name", nil
}

// passed tracks a registry value passed to a call: only an analysed function
// with a body can be followed; its parameter is tracked with the same rule.
func (pc *proofCtx) passed(cur ast.Node, call *ast.CallExpr) (why string, aliases []types.Object) {
	if call.Fun == cur {
		return "", nil
	}
	fn := callee(pc.info, call)
	if b, ok := fn.(*types.Builtin); ok {
		if b.Name() == "len" || b.Name() == "cap" {
			return "", nil
		}
		return "passed to builtin " + b.Name(), nil
	}
	f, ok := fn.(*types.Func)
	if !ok || f.Pkg() == nil || !pc.d.analyzed[f.Pkg().Path()] {
		return "passed to a function outside the product (cannot prove it only reads)", nil
	}
	if pc.ix.funcByObj[f] == nil {
		return "passed to a function without a body", nil
	}
	return pc.parameterFor(cur, call, f)
}

// parameterFor returns the parameter of f that receives cur, to be tracked.
// A variadic position is not followed: the value lands inside a new slice.
func (pc *proofCtx) parameterFor(cur ast.Node, call *ast.CallExpr, f *types.Func) (why string, aliases []types.Object) {
	idx := -1
	for j, a := range call.Args {
		if a == cur {
			idx = j
		}
	}
	sig, ok := f.Type().(*types.Signature)
	if !ok || idx < 0 || idx >= sig.Params().Len() || (sig.Variadic() && idx >= sig.Params().Len()-1) {
		return "passed in an unanalysable position", nil
	}
	return "", []types.Object{sig.Params().At(idx)}
}

// rangeAliases: `for _, r := range reg { r.Methods[0] = ... }` writes through
// the iteration copy's shared slice storage (ASTRA round 4), so iteration
// variables whose type shares memory are tracked.
func (pc *proofCtx) rangeAliases(rs *ast.RangeStmt) []types.Object {
	var al []types.Object
	for _, e := range []ast.Expr{rs.Key, rs.Value} {
		id, ok := e.(*ast.Ident)
		if !ok || id.Name == "_" {
			continue
		}
		if o := identDefOrUse(pc.info, id); o != nil && sharesMemory(o.Type()) {
			al = append(al, o)
		}
	}
	return al
}

// sharesMemory reports whether a value of type t can alias the memory it was
// read from: reference types, and aggregates containing one. Strings are
// immutable and count as values. Unknown types are treated as sharing.
func sharesMemory(t types.Type) bool { return sharesMemoryDepth(t, 0) }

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
