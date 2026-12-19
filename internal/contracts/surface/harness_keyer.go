package surface

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
)

// defSite is one place a local of a function is given a value.
type defSite struct {
	at     token.Pos // the defining identifier (its own occurrence renders this site)
	end    token.Pos // a use after this sees the value
	render func(k *keyer) string
}

// defSites indexes every assignment of every local of one function.
type defSites struct {
	locals map[string]bool
	byName map[string][]defSite
}

func newDefSites(fd *ast.FuncDecl) *defSites {
	ds := &defSites{locals: localNames(fd.Type, fd.Body), byName: map[string][]defSite{}}
	param := func(k *keyer) string { return "parameter" }
	addParams := func(fl *ast.FieldList, end token.Pos) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			for _, n := range f.Names {
				ds.locals[n.Name] = true
				ds.byName[n.Name] = append(ds.byName[n.Name], defSite{at: n.Pos(), end: end, render: param})
			}
		}
	}
	addParams(fd.Recv, fd.Type.Pos())
	addParams(fd.Type.Params, fd.Type.End())
	addParams(fd.Type.Results, fd.Type.End())
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			addParams(x.Type.Params, x.Type.End())
		case *ast.AssignStmt:
			ds.assign(x)
		case *ast.ValueSpec:
			ds.valueSpec(x)
		case *ast.RangeStmt:
			for i, e := range []ast.Expr{x.Key, x.Value} {
				id, ok := e.(*ast.Ident)
				if !ok {
					continue
				}
				kind, rng := []string{"range key ", "range value "}[i], x.X
				ds.byName[id.Name] = append(ds.byName[id.Name], defSite{at: id.Pos(), end: x.X.End(), render: func(k *keyer) string {
					return kind + k.n.expr(rng)
				}})
			}
		}
		return true
	})
	return ds
}

func (ds *defSites) assign(x *ast.AssignStmt) {
	for i, l := range x.Lhs {
		id, ok := l.(*ast.Ident)
		if !ok || id.Name == "_" {
			continue
		}
		tok, rhs, suffix := x.Tok.String(), ast.Expr(nil), ""
		if len(x.Lhs) == len(x.Rhs) {
			rhs = x.Rhs[i]
		} else {
			rhs, suffix = x.Rhs[0], " #"+strconv.Itoa(i)
		}
		ds.byName[id.Name] = append(ds.byName[id.Name], defSite{at: id.Pos(), end: x.End(), render: func(k *keyer) string {
			return tok + " " + k.n.expr(rhs) + suffix
		}})
	}
}

func (ds *defSites) valueSpec(x *ast.ValueSpec) {
	for i, id := range x.Names {
		var rhs ast.Expr
		suffix := ""
		switch {
		case len(x.Values) == len(x.Names):
			rhs = x.Values[i]
		case len(x.Values) == 1:
			rhs, suffix = x.Values[0], " #"+strconv.Itoa(i)
		}
		typ := x.Type
		ds.byName[id.Name] = append(ds.byName[id.Name], defSite{at: id.Pos(), end: x.End(), render: func(k *keyer) string {
			if rhs == nil {
				return "zero " + k.n.expr(typ)
			}
			return "= " + k.n.expr(rhs) + suffix
		}})
	}
}

// reaching returns the assignment an occurrence of name at pos sees: its own
// when pos is the defining identifier, else the last one that ends before
// pos (the first one when none does, e.g. a use in a loop before its
// assignment).
func (ds *defSites) reaching(name string, pos token.Pos) (defSite, bool) {
	sites := ds.byName[name]
	if len(sites) == 0 {
		return defSite{}, false
	}
	for _, s := range sites {
		if s.at == pos {
			return s, true
		}
	}
	best, found := sites[0], false
	for _, s := range sites {
		if s.end <= pos && (!found || s.end >= best.end) {
			best, found = s, true
		}
	}
	return best, true
}

// keyer renders one atom: locals renamed by first occurrence and followed to
// their reaching assignment, constants as their values.
type keyer struct {
	b     *fpBuilder
	fd    *ast.FuncDecl
	ds    *defSites
	n     *normalizer
	alpha map[string]string
	defs  []string
	depth int
	// maxDepth bounds how far locals are followed (default maxDefDepth).
	maxDepth int
}

func (b *fpBuilder) keyer(fd *ast.FuncDecl, ds *defSites) *keyer {
	k := &keyer{b: b, fd: fd, ds: ds, alpha: map[string]string{}, maxDepth: maxDefDepth}
	k.n = &normalizer{ident: k.ident}
	return k
}

func (k *keyer) ident(id *ast.Ident) string {
	name := id.Name
	if v, ok := k.b.subst[name]; ok {
		return v // a phase parameter bound by this specialisation
	}
	if !k.ds.locals[name] || name == "_" {
		if v := k.b.hs.consts[name]; v != "" {
			return v
		}
		return name
	}
	if a, ok := k.alpha[name]; ok {
		return a
	}
	a := "$" + strconv.Itoa(len(k.alpha)+1)
	k.alpha[name] = a
	site, ok := k.ds.reaching(name, id.Pos())
	if !ok {
		return a
	}
	slot := len(k.defs)
	k.defs = append(k.defs, a+" …")
	if k.depth < k.maxDepth {
		k.depth++
		k.defs[slot] = a + " " + site.render(k)
		k.depth--
	}
	return a
}

// guards renders the control context of the last node of stack.
func (k *keyer) guards(stack []ast.Node) []string {
	var out []string
	for i := 0; i+1 < len(stack); i++ {
		out = append(out, k.guard(stack, i)...)
	}
	return out
}

func (k *keyer) guard(stack []ast.Node, i int) []string {
	c := stack[i+1]
	if g, ok := k.bodyGuard(stack[i], c); ok {
		return []string{g}
	}
	switch x := stack[i].(type) {
	case *ast.IfStmt:
		switch c {
		case x.Body:
			return []string{"if " + k.cond(x.Init, x.Cond)}
		case x.Else:
			return []string{"else " + k.cond(x.Init, x.Cond)}
		}
	case *ast.CaseClause:
		g := "default"
		if x.List != nil {
			g = "case " + k.n.list(x.List)
		}
		return append([]string{g}, k.exits(x.Body, c)...)
	case *ast.CommClause:
		return append([]string{"select " + k.n.stmt(x.Comm)}, k.exits(x.Body, c)...)
	case *ast.BlockStmt:
		return k.exits(x.List, c)
	case *ast.FuncLit:
		return []string{k.funcLit(stack, i)}
	}
	return nil
}

// bodyGuard renders the guard of a loop or switch whose body holds c.
func (k *keyer) bodyGuard(n, c ast.Node) (string, bool) {
	switch x := n.(type) {
	case *ast.ForStmt:
		return "for " + k.n.stmt(x.Init) + "; " + k.n.expr(x.Cond) + "; " + k.n.stmt(x.Post), c == x.Body
	case *ast.RangeStmt:
		return "range " + k.n.expr(x.X), c == x.Body
	case *ast.SwitchStmt:
		return "switch " + k.cond(x.Init, x.Tag), c == x.Body
	case *ast.TypeSwitchStmt:
		return "typeswitch " + k.n.stmt(x.Assign), c == x.Body
	}
	return "", false
}

func (k *keyer) cond(init ast.Stmt, cond ast.Expr) string {
	if init == nil {
		return k.n.expr(cond)
	}
	return k.n.stmt(init) + "; " + k.n.expr(cond)
}

// funcLit renders where a function literal runs.
func (k *keyer) funcLit(stack []ast.Node, i int) string {
	lit := stack[i]
	if i == 0 {
		return "in a function literal"
	}
	if call, ok := stack[i-1].(*ast.CallExpr); ok {
		if call.Fun == lit {
			return "in a function literal called in place"
		}
		return "in a function literal passed to " + k.n.expr(call.Fun)
	}
	return "in a function literal held as a value"
}

// exits renders the statements before child in list that can leave the
// block without failing (review finding 2: found recursively, so a return
// nested in a switch, select, loop or block, and a skip, runtime.Goexit,
// os.Exit or recover anywhere in the statement, are guards too). A
// t.Fatal, t.FailNow or panic is not one: it fails the test.
func (k *keyer) exits(list []ast.Stmt, child ast.Node) []string {
	var out []string
	for _, s := range list {
		if ast.Node(s) == child {
			break
		}
		why := k.leaves(s)
		if why == "" {
			continue
		}
		switch x := s.(type) {
		case *ast.ReturnStmt, *ast.BranchStmt:
			out = append(out, "after "+k.n.stmt(s))
		case *ast.IfStmt:
			out = append(out, "after leaving if "+k.cond(x.Init, x.Cond))
		default:
			out = append(out, fmt.Sprintf("after leaving %s (%s)", stmtKind(s), why))
		}
	}
	return out
}

// leaves reports why statement s can leave the statement list it is in
// without failing, or "".
func (k *keyer) leaves(s ast.Stmt) string {
	if k.fd == nil || k.fd.Body == nil {
		return ""
	}
	e := k.b.newEffectScan(k.fd, map[string]bool{})
	e.run(s)
	return e.exit
}

// stmtKind names a statement's kind for a guard.
func stmtKind(s ast.Stmt) string {
	switch s.(type) {
	case *ast.SwitchStmt:
		return "switch"
	case *ast.TypeSwitchStmt:
		return "type switch"
	case *ast.SelectStmt:
		return "select"
	case *ast.ForStmt, *ast.RangeStmt:
		return "loop"
	case *ast.BlockStmt:
		return "block"
	case *ast.LabeledStmt:
		return "labeled statement"
	case *ast.DeferStmt:
		return "defer"
	}
	return "statement"
}
