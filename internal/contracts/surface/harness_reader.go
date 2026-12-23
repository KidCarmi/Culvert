package surface

import (
	"go/ast"
	"go/token"
	"strings"
)

// The engine reader rule (review finding 4): Reload, ReloadState and Audited
// decide the persists and audit phases, so a fault-aware one (reading a
// harness variable the fault arming sets, or the live owner instead of the
// reloaded one) would make a phase pass whatever the product does. They are
// held to the accessor rule's read and write rules (harness_accessor.go,
// rules 1 and 2) with these differences:
//
//   - No owner may be read: Reload and ReloadState see only what they load
//     from the state files, Audited only the audit entry. They may build a
//     fresh owner: a call into, or a composite literal of a type of, a
//     module-internal package (internal/...), and use such a package.
//   - Returns (rule 3) derive from those roots instead of the owner:
//     Reload and ReloadState from a local only ever assigned a fresh owner,
//     Audited from its first parameter (the entry), combined with constants
//     and its other parameters (the probe).
//
// What it does not prove: that the fresh owner reads the state files it is
// given (the product's Load), or that an audit predicate is selective
// (`e != nil || ...` derives from the entry). The base comparison
// (harness_compare.go) fingerprints each reader's statements, and the
// behavioural self-test's drop-persist and drop-audit faults fail a reader
// that ignores its input.

// readerFields are the engine reader fields held to the reader rule.
var readerFields = []string{"Reload", "ReloadState", "Audited"}

func checkReaders(hs *harnessSrc, ctor *ast.FuncDecl, consts map[string]bool, id string, fields map[string]ast.Expr) []string {
	var p []string
	for _, name := range readerFields {
		where := id + ": Engine." + name
		e := fields[name]
		if e == nil {
			p = append(p, where+" is missing from "+ctor.Name.Name+": every bound engine must read back what it persisted and audited")
			continue
		}
		a := &accessorScan{hs: hs, file: hs.fileOf[ctor], consts: consts, where: where, reader: name}
		a.field(e)
		p = append(p, a.problems...)
	}
	return p
}

// auditRoots: Audited's entry parameter is the root, the others neutral.
func auditRoots(ft *ast.FuncType) (roots, neutral map[string]bool) {
	roots, neutral = map[string]bool{}, map[string]bool{}
	first := true
	for _, f := range ft.Params.List {
		for _, n := range f.Names {
			if first {
				roots[n.Name] = true
				first = false
				continue
			}
			neutral[n.Name] = true
		}
	}
	return roots, neutral
}

// readerPackage reports whether a reader may use package path: a
// module-internal package (a fresh owner's).
func (a *accessorScan) readerPackage(path string) bool {
	return a.reader != "" && strings.Contains(path, "/internal/")
}

// freshType reports whether a reader may construct a value of type t: a
// type of a module-internal package.
func (a *accessorScan) freshType(t ast.Expr) bool {
	if a.reader == "" {
		return false
	}
	if st, ok := t.(*ast.StarExpr); ok {
		t = st.X
	}
	sel, ok := t.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || a.locals[pkg.Name] {
		return false
	}
	return a.readerPackage(imports(a.file)[pkg.Name])
}

// isFreshOwner reports whether e builds a fresh owner: a call of a
// module-internal package function, or a (pointer to a) composite literal
// of a module-internal type.
func (a *accessorScan) isFreshOwner(e ast.Expr) bool {
	switch x := unparenExpr(e).(type) {
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		return ok && !a.locals[pkg.Name] && a.readerPackage(imports(a.file)[pkg.Name])
	case *ast.UnaryExpr:
		return x.Op == token.AND && a.isFreshOwner(x.X)
	case *ast.CompositeLit:
		return x.Type != nil && a.freshType(x.Type)
	}
	return false
}

// freshRoots are the locals of a Reload or ReloadState only ever assigned a
// fresh owner.
func (a *accessorScan) freshRoots(params map[string]bool, sources map[string][]ast.Expr) map[string]bool {
	out := map[string]bool{}
	for name, srcs := range sources {
		ok := !params[name] && len(srcs) > 0
		for _, s := range srcs {
			ok = ok && s != nil && a.isFreshOwner(s)
		}
		if ok {
			out[name] = true
		}
	}
	return out
}

// helperDerives reports whether a harness helper's results all derive from
// its parameters (review finding 6, A15: a helper that ignores the owner
// value it is passed and returns a constant).
func (a *accessorScan) helperDerives(fd *ast.FuncDecl) bool {
	if a.derives == nil {
		a.derives = map[*ast.FuncDecl]bool{}
	}
	if v, seen := a.derives[fd]; seen {
		return v
	}
	a.derives[fd] = false // in progress: recursion derives nothing new
	if fd.Body == nil {
		return false
	}
	h := &accessorScan{hs: a.hs, file: a.hs.fileOf[fd], consts: map[string]bool{}, where: a.where,
		helper: fd.Name.Name, pure: a.pure, derives: a.derives, roots: map[string]bool{}}
	h.locals = localNames(fd.Type, fd.Body)
	addFieldNames(h.roots, fd.Type.Params)
	t := newTaint(h, fd.Type, fd.Body)
	derived, refused := t.returnVerdict()
	a.derives[fd] = derived && len(refused) == 0
	return a.derives[fd]
}

// declares reports whether the harness declares name at package level.
func (hs *harnessSrc) declares(name string) bool {
	_, isConst := hs.consts[name]
	return isConst || hs.vars[name] || hs.types[name] || hs.funcs[name] != nil
}
