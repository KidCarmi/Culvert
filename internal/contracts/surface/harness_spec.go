package surface

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
	"strconv"
	"strings"

	"github.com/KidCarmi/Culvert/internal/contracts"
)

// Roots and phase specialisation of the harness fingerprint.
//
// Roots. The fingerprint reaches the harness only from MGT-001's registered
// tests (contracts/registry.yaml), never from every Test function: a
// registered test hollowed out, its body moved to another Test function
// that skips, has left the fingerprint, so its evidence is reported as
// removed. The base side is reached from the union of the base's and the
// head's registered tests (as declared in the base harness), so a test the
// head stops registering still has its base evidence compared.
//
// Phase parameters. A harness function may take the phase it records as a
// parameter (mgmtConvergePhase(..., phase, ...)). A parameter is a phase
// parameter when the function passes it as the first argument of an
// assertion-record method, or on to another function's phase parameter.
// Each call that binds it to a phase constant specialises the function: its
// fingerprint is computed once per bound phase, with the parameter replaced
// by the constant's value, and the call renders without that argument. So
// parameterising a phase that was a constant, or calling a phased function
// for a new phase, keeps every base atom and statement; a call switched to
// another phase changes the specialisation that call runs, which is
// compared (harness_compare.go).

// rootRef is one registered test of MGT-001.
type rootRef struct {
	file, name string
}

// registeredRoots returns MGT-001's registered tests in a registry, or a
// problem when the registry is absent, does not parse or registers none.
func registeredRoots(reg []byte) (roots []rootRef, problem string) {
	if reg == nil {
		return nil, "no " + RegistryPath + ": " + HarnessContract + "'s registered tests, the roots of the harness fingerprint, are unknown"
	}
	r, err := contracts.Parse(reg)
	if err != nil {
		return nil, RegistryPath + " does not parse: " + HarnessContract + "'s registered tests, the roots of the harness fingerprint, are unknown"
	}
	var out []rootRef
	for i := range r.Contracts {
		if r.Contracts[i].ID != HarnessContract {
			continue
		}
		for _, t := range r.Contracts[i].Tests {
			out = append(out, rootRef{file: t.File, name: t.Name})
		}
	}
	if len(out) == 0 {
		return nil, HarnessContract + " registers no test in " + RegistryPath + ": the harness fingerprint has no root"
	}
	return out, ""
}

// unionRoots returns a's roots followed by b's roots not in a.
func unionRoots(a, b []rootRef) []rootRef {
	seen := map[rootRef]bool{}
	var out []rootRef
	for _, r := range append(append([]rootRef{}, a...), b...) {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// rootDecls resolves the roots against the harness: each registered test
// must be a top-level function of the harness file it is registered in.
func (b *fpBuilder) rootDecls(strict bool) []*ast.FuncDecl {
	var out []*ast.FuncDecl
	for _, r := range b.roots {
		fd := b.hs.funcs[r.name]
		if fd != nil && b.hs.names[b.hs.fileOf[fd]] == r.file {
			out = append(out, fd)
			b.rootSet[fd] = true
			continue
		}
		if strict {
			b.problems = append(b.problems, fmt.Sprintf("registered %s test %s is not a top-level function of the harness file %s: its evidence is not reached", HarnessContract, r.name, r.file))
		}
	}
	return out
}

// fnSpec is one specialisation of a reachable harness function.
type fnSpec struct {
	fd    *ast.FuncDecl
	subst map[string]string // phase parameter name -> phase constant value (quoted)
	key   string            // function key plus the bound phases
}

func funcKey(fd *ast.FuncDecl) string {
	if r := recvName(fd); r != "" {
		return r + "." + fd.Name.Name
	}
	return fd.Name.Name
}

func specKey(fd *ast.FuncDecl, subst map[string]string) string {
	if len(subst) == 0 {
		return funcKey(fd)
	}
	var parts []string
	for _, k := range sortedMapKeys(subst) {
		parts = append(parts, k+"="+subst[k])
	}
	return funcKey(fd) + "[" + strings.Join(parts, ",") + "]"
}

// paramNames lists a function's parameter names by position ("" for an
// unnamed or blank parameter).
func paramNames(ft *ast.FuncType) []string {
	var out []string
	for _, f := range ft.Params.List {
		if len(f.Names) == 0 {
			out = append(out, "")
			continue
		}
		for _, n := range f.Names {
			out = append(out, n.Name)
		}
	}
	return out
}

// calleeDecl resolves a call's function to the one harness declaration it
// names: a top-level function, or a method whose name is declared once.
func (b *fpBuilder) calleeDecl(fd *ast.FuncDecl, fun ast.Expr) *ast.FuncDecl {
	switch f := fun.(type) {
	case *ast.Ident:
		return b.hs.funcs[f.Name]
	case *ast.SelectorExpr:
		if ms := b.hs.methods[f.Sel.Name]; len(ms) == 1 && !b.isImport(fd, f.X) {
			return ms[0]
		}
	}
	return nil
}

// findPhaseParams marks, to a fixpoint, the phase parameters of every
// reachable function (by parameter position).
func (b *fpBuilder) findPhaseParams() {
	for changed := true; changed; {
		changed = false
		for _, fd := range b.sortedReach() {
			if fd.Body == nil {
				continue
			}
			params := paramNames(fd.Type)
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				for _, arg := range b.phaseArgs(fd, call) {
					if id, ok := arg.(*ast.Ident); ok {
						changed = b.markPhaseParam(fd, params, id.Name) || changed
					}
				}
				return true
			})
		}
	}
}

// phaseArgs are the arguments of call that sit in a phase position: the
// first argument of a record method, or a callee's phase parameter.
func (b *fpBuilder) phaseArgs(fd *ast.FuncDecl, call *ast.CallExpr) []ast.Expr {
	if _, ok := b.recordCall(fd, call); ok {
		if len(call.Args) > 0 {
			return call.Args[:1]
		}
		return nil
	}
	callee := b.calleeDecl(fd, call.Fun)
	var out []ast.Expr
	for i := range b.phaseParams[callee] {
		if i < len(call.Args) {
			out = append(out, call.Args[i])
		}
	}
	return out
}

func (b *fpBuilder) markPhaseParam(fd *ast.FuncDecl, params []string, name string) bool {
	for i, p := range params {
		if p == name && p != "" && p != "_" {
			if b.phaseParams[fd] == nil {
				b.phaseParams[fd] = map[int]string{}
			}
			if _, done := b.phaseParams[fd][i]; done {
				return false
			}
			b.phaseParams[fd][i] = p
			return true
		}
	}
	return false
}

// phaseValue resolves a phase argument under a caller's substitution: a
// harness constant (its quoted value; its name joins the phases) or a bound
// phase parameter of the caller.
func (b *fpBuilder) phaseValue(arg ast.Expr, subst map[string]string) (string, bool) {
	id, ok := arg.(*ast.Ident)
	if !ok {
		return "", false
	}
	if v, ok := subst[id.Name]; ok {
		return v, true
	}
	if v := b.hs.consts[id.Name]; v != "" {
		b.phases[id.Name] = true
		return v, true
	}
	return "", false
}

// calleeSubst is the specialisation a call binds for its callee: nil when
// the callee has no phase parameter, or when one of them is not bound to a
// phase constant (the callee is then fingerprinted unspecialised).
func (b *fpBuilder) calleeSubst(callee *ast.FuncDecl, call *ast.CallExpr, subst map[string]string) map[string]string {
	pp := b.phaseParams[callee]
	if len(pp) == 0 {
		return nil
	}
	out := map[string]string{}
	for i, name := range pp {
		if i >= len(call.Args) {
			return nil
		}
		v, ok := b.phaseValue(call.Args[i], subst)
		if !ok {
			return nil
		}
		out[name] = v
	}
	return out
}

// findSpecs computes every specialisation reachable from the roots: a call
// of a phased function binds its phases; any other reference (a function
// used as a value, a method matched by name) reaches it unspecialised.
func (b *fpBuilder) findSpecs(roots []*ast.FuncDecl) {
	seen := map[string]bool{}
	var queue []*fnSpec
	push := func(fd *ast.FuncDecl, subst map[string]string) {
		sp := &fnSpec{fd: fd, subst: subst, key: specKey(fd, subst)}
		if !seen[sp.key] {
			seen[sp.key] = true
			queue = append(queue, sp)
		}
	}
	for _, fd := range roots {
		push(fd, nil)
	}
	for len(queue) > 0 {
		sp := queue[0]
		queue = queue[1:]
		b.specs = append(b.specs, sp)
		if sp.fd.Body == nil {
			continue
		}
		called := map[ast.Expr]bool{}
		ast.Inspect(sp.fd.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if _, ok := b.recordCall(sp.fd, call); ok && len(call.Args) > 0 {
				b.phaseValue(call.Args[0], sp.subst)
			}
			callee := b.calleeDecl(sp.fd, call.Fun)
			if callee == nil || len(b.phaseParams[callee]) == 0 {
				return true
			}
			called[call.Fun] = true
			push(callee, b.calleeSubst(callee, call, sp.subst))
			return true
		})
		for _, r := range b.refsExcept(sp.fd, called) {
			push(r, nil)
		}
	}
	sort.Slice(b.specs, func(i, j int) bool { return b.specs[i].key < b.specs[j].key })
}

// refsExcept is refs without the call positions already specialised.
func (b *fpBuilder) refsExcept(fd *ast.FuncDecl, skip map[ast.Expr]bool) []*ast.FuncDecl {
	var out []*ast.FuncDecl
	imp := imports(b.hs.fileOf[fd])
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok && skip[e] {
			if sel, ok := e.(*ast.SelectorExpr); ok {
				ast.Inspect(sel.X, func(m ast.Node) bool { out = append(out, b.refNode(imp, m)...); return true })
			}
			return false
		}
		out = append(out, b.refNode(imp, n)...)
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && imp[id.Name] != "" {
				return false
			}
		}
		return true
	})
	return out
}

func (b *fpBuilder) refNode(imp map[string]string, n ast.Node) []*ast.FuncDecl {
	switch x := n.(type) {
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok && imp[id.Name] != "" {
			return nil
		}
		return b.hs.methods[x.Sel.Name]
	case *ast.Ident:
		if d := b.hs.funcs[x.Name]; d != nil {
			return []*ast.FuncDecl{d}
		}
	}
	return nil
}

// unquote returns a quoted constant value's text.
func unquote(v string) string {
	if s, err := strconv.Unquote(v); err == nil {
		return s
	}
	return v
}

// constNames are the harness's top-level constant names.
func constNames(hs *harnessSrc) map[string]bool {
	out := map[string]bool{}
	for name := range hs.consts {
		out[name] = true
	}
	return out
}

// isRecordType reports whether t is the record type or a pointer to it.
func (b *fpBuilder) isRecordType(t ast.Expr) bool {
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	id, ok := t.(*ast.Ident)
	return ok && b.record != "" && id.Name == b.record
}

// recordFields are the record struct's field names.
func (b *fpBuilder) recordFields() map[string]bool {
	return b.structFields(b.record)
}

// structFields returns the field names of a harness struct type.
func (b *fpBuilder) structFields(name string) map[string]bool {
	out := map[string]bool{}
	for _, f := range b.hs.files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, sp := range gd.Specs {
				ts := sp.(*ast.TypeSpec)
				st, ok := ts.Type.(*ast.StructType)
				if !ok || ts.Name.Name != name {
					continue
				}
				for _, fl := range st.Fields.List {
					for _, n := range fl.Names {
						out[n.Name] = true
					}
				}
			}
		}
	}
	return out
}
