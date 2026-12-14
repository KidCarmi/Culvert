package surface

import (
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"strings"
)

// Absolute harness rules (head only, whatever the base): each closes a way
// to make the registered tests prove less that no base comparison can see
// on a first landing or in a function nothing compares.
//
//   - No test may end without failing: nothing reachable from the
//     registered tests calls t.Skip, t.Skipf, t.SkipNow, runtime.Goexit,
//     os.Exit or recover.
//   - A registered test that ranges over the binding table leaves no
//     statement early (review finding 2: switch{default:return},
//     select{default:return}, for range 1{return}, nested blocks, a
//     continue in a row switch were all invisible): every return, break,
//     continue and goto in it, at any depth and in its function literals,
//     is either the secret-row skip (`if X.Secret { continue }` or
//     `if !X.Secret { continue }`, alone in its if) or directly follows a
//     testing failure (it fails first).
//   - Only the assertion record's own methods and its constructor write the
//     record's fields, and nothing writes a field of a binding row or of
//     its engine: a statement at the producer's tail (harness_compare.go)
//     may then neither rewrite the record nor change what requireSound
//     requires (b.Engine.Synced = false). No harness code assigns through a
//     dereferenced pointer, or imports reflect or unsafe.
//   - No harness file carries a build constraint (//go:build or
//     // +build), and no harness file name carries a further underscore
//     element (a GOOS or GOARCH suffix): a constraint would drop the
//     harness, or the self-test, from a lane while the fingerprint still
//     reads it.

// rules applies the absolute rules to the head harness.
func (b *fpBuilder) rules(roots []*ast.FuncDecl) {
	b.fileRules()
	for _, fd := range b.sortedReach() {
		if fd.Body != nil {
			b.noSilentEnd(fd)
		}
	}
	for _, fd := range roots {
		if fd.Body != nil && funcCallsDecl(fd, bindingFunc) {
			b.rootShape(fd)
		}
	}
	protected := b.structFields("binding")
	for name := range b.structFields("mgmtEngine") {
		protected[name] = true
	}
	recordFields := b.recordFields()
	for _, fd := range b.allDecls() {
		if fd.Body != nil {
			b.fieldWrites(fd, protected, recordFields)
		}
	}
}

func (b *fpBuilder) allDecls() []*ast.FuncDecl {
	var out []*ast.FuncDecl
	for _, name := range sortedMapKeys(b.hs.funcs) {
		out = append(out, b.hs.funcs[name])
	}
	for _, name := range sortedMapKeys(b.hs.methods) {
		out = append(out, b.hs.methods[name]...)
	}
	return out
}

func (b *fpBuilder) fileRules() {
	for _, f := range b.hs.files {
		name := b.hs.names[f]
		if mid := strings.TrimSuffix(strings.TrimPrefix(name, "mgmt_surface_"), "_test.go"); strings.Contains(mid, "_") {
			b.problems = append(b.problems, "harness file "+name+" has more than one name element between mgmt_surface_ and _test.go: a GOOS or GOARCH element is a build constraint")
		}
		for _, c := range headerComments(b.hs.src[f]) {
			if constraint.IsGoBuild(c) || constraint.IsPlusBuild(c) {
				b.problems = append(b.problems, fmt.Sprintf("harness file %s has a build constraint (%s): a lane built without it would not run the evidence the fingerprint reads", name, c))
			}
		}
		for path := range invertImports(imports(f)) {
			if path == "reflect" || path == "unsafe" {
				b.problems = append(b.problems, "harness file "+name+" imports "+path+": it can write what no syntactic rule follows")
			}
		}
	}
}

// headerComments lists the comments before the package clause (the harness
// itself is parsed without comments).
func headerComments(src []byte) []string {
	f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.PackageClauseOnly|parser.ParseComments)
	if err != nil {
		return nil
	}
	var out []string
	for _, cg := range f.Comments {
		if cg.Pos() > f.Package {
			break
		}
		for _, c := range cg.List {
			out = append(out, c.Text)
		}
	}
	return out
}

func invertImports(m map[string]string) map[string]bool {
	out := map[string]bool{}
	for _, p := range m {
		out[p] = true
	}
	return out
}

// noSilentEnd refuses calls that end a test without failing it.
func (b *fpBuilder) noSilentEnd(fd *ast.FuncDecl) {
	e := b.newEffectScan(fd, map[string]bool{})
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		e.exit = ""
		b.silentEnd(fd, e, call)
		if e.exit != "" {
			b.problems = append(b.problems, fmt.Sprintf("%s (%s) %s: a registered %s test could end without failing and without running its evidence",
				funcKey(fd), b.hs.pos(call), e.exit, HarnessContract))
		}
		return true
	})
}

// silentEnd sets e.exit when call ends a test without failing it: a skip,
// recover, runtime.Goexit or os.Exit.
func (b *fpBuilder) silentEnd(fd *ast.FuncDecl, e *effectScan, call *ast.CallExpr) {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		if f.Name == "recover" && !e.locals[f.Name] && b.hs.funcs[f.Name] == nil {
			e.setExit("recovers a panic")
		}
	case *ast.SelectorExpr:
		if skipCalls[f.Sel.Name] && !b.isImport(fd, f.X) {
			e.setExit("calls " + exprText(f))
			return
		}
		id, ok := f.X.(*ast.Ident)
		if !ok || e.locals[id.Name] {
			return
		}
		if pkg := firstNonEmpty(e.imp[id.Name], id.Name); pkg == "runtime" || pkg == "os" {
			e.stdCall(pkg, f.Sel.Name, call)
		}
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// funcCallsDecl reports whether fd's body calls the top-level function name.
func funcCallsDecl(fd *ast.FuncDecl, name string) bool {
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == name {
				found = true
			}
		}
		return !found
	})
	return found
}

// rootShape refuses every early exit of a table-driven registered test
// except the secret-row skip and an exit that directly follows a failure.
func (b *fpBuilder) rootShape(fd *ast.FuncDecl) {
	var stack []ast.Node
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		switch x := n.(type) {
		case *ast.ReturnStmt, *ast.BranchStmt:
			if x, ok := x.(*ast.BranchStmt); ok && x.Tok == token.FALLTHROUGH {
				return true
			}
			if !secretSkip(n, stack) && !afterFailure(n.(ast.Stmt), stack) {
				b.problems = append(b.problems, fmt.Sprintf("%s (%s) leaves early (%s): a registered table-driven test may skip only a secret row or exit after a failure",
					fd.Name.Name, b.hs.pos(n), (&normalizer{}).stmt(n.(ast.Stmt))))
			}
		}
		return true
	})
}

// secretSkip: `if X.Secret { continue }` or `if !X.Secret { continue }`.
func secretSkip(n ast.Node, stack []ast.Node) bool {
	br, ok := n.(*ast.BranchStmt)
	if !ok || br.Tok != token.CONTINUE || br.Label != nil || len(stack) < 3 {
		return false
	}
	ifs, ok := stack[len(stack)-3].(*ast.IfStmt)
	if !ok || ifs.Init != nil || ifs.Else != nil || len(ifs.Body.List) != 1 || ifs.Body.List[0] != br {
		return false
	}
	cond := ifs.Cond
	if u, ok := cond.(*ast.UnaryExpr); ok && u.Op == token.NOT {
		cond = u.X
	}
	sel, ok := cond.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Secret"
}

// afterFailure: the statement directly before n in its block is a testing
// failure.
func afterFailure(n ast.Stmt, stack []ast.Node) bool {
	if len(stack) < 2 {
		return false
	}
	var list []ast.Stmt
	switch p := stack[len(stack)-2].(type) {
	case *ast.BlockStmt:
		list = p.List
	case *ast.CaseClause:
		list = p.Body
	case *ast.CommClause:
		list = p.Body
	}
	for i := 1; i < len(list); i++ {
		if list[i] != n {
			continue
		}
		es, ok := list[i-1].(*ast.ExprStmt)
		if !ok {
			return false
		}
		call, ok := es.X.(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		return ok && testingFailures[sel.Sel.Name]
	}
	return false
}

// fieldWrites refuses writes to the record's fields outside its methods and
// constructor, to binding and engine fields anywhere, and through a
// dereferenced pointer.
func (b *fpBuilder) fieldWrites(fd *ast.FuncDecl, protected, recordFields map[string]bool) {
	ownsRecord := recvName(fd) == b.record || b.buildsRecordLiteral(fd)
	report := func(n ast.Node, lhs ast.Expr) {
		if lhs == nil {
			return
		}
		if _, star := unparenExpr(lhs).(*ast.StarExpr); star {
			b.problems = append(b.problems, fmt.Sprintf("%s (%s) writes through the pointer %s: the harness may not write through a dereference", funcKey(fd), b.hs.pos(n), exprText(lhs)))
		}
		for _, f := range selectorChain(lhs) {
			switch {
			case protected[f]:
				b.problems = append(b.problems, fmt.Sprintf("%s (%s) writes %s: a binding row and its engine are read-only (the conformance proof reads them after the run)", funcKey(fd), b.hs.pos(n), exprText(lhs)))
			case recordFields[f] && !ownsRecord:
				b.problems = append(b.problems, fmt.Sprintf("%s (%s) writes %s: only the assertion record's methods may write it", funcKey(fd), b.hs.pos(n), exprText(lhs)))
			}
		}
	}
	imp := imports(b.hs.fileOf[fd])
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		for _, lhs := range writtenExprs(n, imp) {
			report(n, lhs)
		}
		return true
	})
}

// writtenExprs are the expressions a node writes: assignment and
// inc/dec targets, range targets, an operand whose address is taken, the
// first argument of delete, clear and copy, and the first argument of a
// standard-library function that mutates it in place (stdMutators), resolved
// through the file's imports imp.
func writtenExprs(n ast.Node, imp map[string]string) []ast.Expr {
	switch x := n.(type) {
	case *ast.AssignStmt:
		if x.Tok == token.DEFINE {
			return nil
		}
		return x.Lhs
	case *ast.IncDecStmt:
		return []ast.Expr{x.X}
	case *ast.RangeStmt:
		if x.Tok == token.ASSIGN {
			return []ast.Expr{x.Key, x.Value}
		}
	case *ast.UnaryExpr:
		if _, lit := x.X.(*ast.CompositeLit); x.Op == token.AND && !lit {
			return []ast.Expr{x.X}
		}
	case *ast.CallExpr:
		if callMutatesFirstArg(x, imp) {
			return x.Args[:1]
		}
	}
	return nil
}

// callMutatesFirstArg reports whether x is delete, clear or copy, or a
// standard-library function that mutates its first argument (stdMutators),
// resolved through the file's imports imp.
func callMutatesFirstArg(x *ast.CallExpr, imp map[string]string) bool {
	if len(x.Args) == 0 {
		return false
	}
	switch f := x.Fun.(type) {
	case *ast.Ident:
		return f.Name == "delete" || f.Name == "clear" || f.Name == "copy"
	case *ast.SelectorExpr:
		pkg, ok := f.X.(*ast.Ident)
		return ok && imp[pkg.Name] != "" && stdMutators[imp[pkg.Name]+"."+f.Sel.Name]
	}
	return false
}

// selectorChain lists the field names an lvalue selects through
// (rec.failures[p] -> failures).
func selectorChain(e ast.Expr) []string {
	var out []string
	for e != nil {
		switch x := e.(type) {
		case *ast.SelectorExpr:
			out = append(out, x.Sel.Name)
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.IndexListExpr:
			e = x.X
		case *ast.SliceExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		default:
			return out
		}
	}
	return out
}

func unparenExpr(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

// buildsRecordLiteral reports whether fd builds a record composite literal
// (the record constructor).
func (b *fpBuilder) buildsRecordLiteral(fd *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if cl, ok := n.(*ast.CompositeLit); ok && cl.Type != nil && b.isRecordType(cl.Type) {
			found = true
		}
		return !found
	})
	return found
}
