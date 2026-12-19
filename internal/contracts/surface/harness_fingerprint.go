package surface

import (
	"fmt"
	"go/ast"
	"sort"
	"strings"

	"github.com/KidCarmi/Culvert/internal/contracts"
)

// The harness fingerprint (design §16.6, "Removed assertions or a modified
// harness").
//
// The harness files are MGT-001's code paths. Their fingerprint is a multiset
// of evidence atoms, computed from the source alone:
//
//   - site: a call of an assertion-record method (the record is the receiver
//     type of requireSound; its methods are the assertion helpers) with its
//     phase, receiver and checked arguments (a trailing format string and
//     its variadic arguments are messages and are left out), or a testing
//     failure (t.Error, Errorf, Fatal, Fatalf, Fail, FailNow);
//   - call / ref: a call of, or a reference to, an evidence function (one
//     that contains a site, transitively), with its arguments;
//   - lit / elt: a composite literal, or a list element, that names a phase
//     (the self-test's fault-to-phase table);
//   - helper: the token stream of each assertion helper and of every harness
//     function it reaches (requiredPhases), so a helper emptied in place is
//     a change, not a pass;
//   - row: each binding row's scalar fields outside the probe vectors
//     (Writer, Write, Method, Secret, SeedSecret, ...) and each engine flag
//     set to true (Synced: the convergence phase and the publish faults).
//
// Every site, call, ref and literal atom carries its guards: the enclosing
// if/else, for, range, switch case and select conditions, the function
// literal it runs in (and where that literal is passed), and every earlier
// statement in an enclosing block that can leave it (return, break,
// continue, goto, or an if whose block does). A local in a checked
// expression or guard is renamed by first occurrence ($1, $2, ...) and
// followed to the assignment that reaches it (up to three levels), so
// renaming a local does not churn but `got := v` in place of
// `got := b.Engine.Effective(v)` does. Only functions reachable by name from
// a harness Test function count (methods are matched by name, an
// over-approximation): an assertion moved into a function nothing calls, or
// into a file outside HarnessGlob, has left the fingerprint.
//
// Rule: every atom of the base must still be in the head, as many times.
// Additions are free. A shrink needs a NEW amended/retired MGT-001 record
// in contracts/registry.yaml (the impact gate's own record rule,
// contracts.NewRecords), approved by an owner signature over
// HarnessRecordDigest: the record and the exact base and head fingerprints,
// as every other weakening of this contract (design §16.2).
//
// Absolute rules, at head, whatever the base: there is exactly one
// requireSound and each assertion-helper name is declared once (a
// same-named stand-in is refused), TestManagementSurfaceConformance calls
// requireSound (a phase with zero executed assertions fails), and at least
// one phased site exists.
//
// Granularity: formatting, comments, message text, local renames, the order
// of functions and files, moving a function between harness files and
// adding statements that do not leave a block are not changes. Renaming a
// top-level helper, phase-independent restructuring that moves a site under
// a different guard, and any edit of an assertion helper's body are
// reported, and need a record.
//
// What it cannot see: control flow it does not model (a panic, os.Exit, a
// goroutine, a loop over a list emptied elsewhere, a value neutralised in a
// function the checked expression calls that is not an assertion helper),
// semantics behind a call that is not inlined, and anything outside the
// harness files (product code the harness drives). The behavioural
// self-test (TestManagementSurfaceHarness_SelfTest, whose sites are in this
// fingerprint) fails a harness that stops detecting each injected fault,
// and the race lane fails a registered test that skips.

const (
	// harnessAnchor is the assertion record's soundness method: its receiver
	// type is the record, and the conformance test must call it.
	harnessAnchor = "requireSound"
	// maxDefDepth bounds how far a local is followed to its assignment.
	maxDefDepth = 3
	// maxReported bounds the atoms listed as removed.
	maxReported = 40
)

var testingFailures = map[string]bool{"Error": true, "Errorf": true, "Fatal": true, "Fatalf": true, "Fail": true, "FailNow": true}

// fpBuilder computes one revision's fingerprint.
type fpBuilder struct {
	hs            *harnessSrc
	record        string
	recordMethods map[string]bool
	helpers       map[*ast.FuncDecl]bool
	reach         map[*ast.FuncDecl]bool
	evidence      map[*ast.FuncDecl]bool
	phasedEv      map[*ast.FuncDecl]bool // evidence that reaches a phased record-method site
	engines       map[*ast.FuncDecl]bool // engine constructors (plumbing, see harnessFingerprint)
	phases        map[string]bool        // constants passed in a phase position (harness_spec.go)
	phased        int                    // site atoms with a resolved phase
	atoms         []string
	problems      []string
	// roots are MGT-001's registered tests; rootSet their declarations.
	roots   []rootRef
	rootSet map[*ast.FuncDecl]bool
	// baseConsts are the base harness's constant names (nil at the base):
	// a case-list constant the base lacks is a new fault (harness_trace.go).
	baseConsts map[string]bool
	// phaseParams are the phase parameters of each function, by position;
	// specs every reachable specialisation, subst the one being rendered.
	phaseParams map[*ast.FuncDecl]map[int]string
	specs       []*fnSpec
	subst       map[string]string
	// fnEffect and fnExit summarise every harness function
	// (harness_effect.go).
	fnEffect, fnExit map[*ast.FuncDecl]bool
}

// harnessPrint is one revision's harness fingerprint: the evidence atoms,
// the statement traces and the absolute-rule problems.
type harnessPrint struct {
	fb       *fpBuilder
	atoms    []string
	traces   []*fnTrace
	problems []string
}

// lines is the fingerprint as the record digest binds it.
func (p *harnessPrint) lines() []string {
	return append(append([]string{}, p.atoms...), traceLines(p.traces)...)
}

// harnessFingerprint computes the fingerprint of a harness file set reached
// from roots (MGT-001's registered tests). baseConsts is nil at the base and
// the base's constant names at the head; strict reports roots the harness
// does not declare.
func harnessFingerprint(files map[string][]byte, roots []rootRef, baseConsts map[string]bool, strict bool) *harnessPrint {
	hs, problems := parseHarness(files)
	b := &fpBuilder{hs: hs, recordMethods: map[string]bool{}, helpers: map[*ast.FuncDecl]bool{},
		reach: map[*ast.FuncDecl]bool{}, evidence: map[*ast.FuncDecl]bool{}, phasedEv: map[*ast.FuncDecl]bool{},
		engines: map[*ast.FuncDecl]bool{}, phases: map[string]bool{}, roots: roots, rootSet: map[*ast.FuncDecl]bool{},
		baseConsts: baseConsts, phaseParams: map[*ast.FuncDecl]map[int]string{},
		fnEffect: map[*ast.FuncDecl]bool{}, fnExit: map[*ast.FuncDecl]bool{}}
	if len(hs.files) == 0 {
		return &harnessPrint{fb: b, problems: append(problems, "no harness files ("+HarnessGlob+"): the behavioural evidence of "+HarnessContract+" is gone")}
	}
	b.findEngines()
	b.findRecord()
	b.closeHelpers()
	rootDecls := b.rootDecls(strict)
	b.reachable(rootDecls)
	b.findPhaseParams()
	b.findPhases()
	b.findSpecs(rootDecls)
	b.findEvidence()
	b.summarize()
	for _, sp := range b.specs {
		if !b.helpers[sp.fd] && !b.engines[sp.fd] {
			b.subst = sp.subst
			b.declAtoms(sp.fd)
		}
	}
	b.subst = nil
	b.rowAtoms()
	b.absolute()
	if strict {
		b.rules(rootDecls)
	}
	sort.Strings(b.atoms)
	return &harnessPrint{fb: b, atoms: b.atoms, traces: b.traces(), problems: append(problems, b.problems...)}
}

func recvName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// findEngines marks the binding rows' engine constructors. They are
// plumbing: their accessors are held to the accessor rule, their fault seams
// to the self-test, and a new engine field must not churn the fingerprint of
// the harness that calls it. Their true flags are row atoms.
func (b *fpBuilder) findEngines() {
	_, rows := tableRows(b.hs.bindingFile())
	for _, row := range rows {
		if ctor, msg := b.hs.engineCtor(keyed(row)["Engine"]); msg == "" {
			b.engines[ctor] = true
		}
	}
}

func (b *fpBuilder) findRecord() {
	anchors := b.hs.methods[harnessAnchor]
	if len(anchors) != 1 {
		b.problems = append(b.problems, fmt.Sprintf("the harness declares %d %s methods, want exactly 1: the assertion record cannot be identified", len(anchors), harnessAnchor))
		return
	}
	b.record = recvName(anchors[0])
	for _, name := range sortedMapKeys(b.hs.methods) {
		for _, fd := range b.hs.methods[name] {
			if recvName(fd) == b.record {
				b.recordMethods[name] = true
			}
		}
	}
	for _, name := range sortedMapKeys(b.recordMethods) {
		if n := len(b.hs.methods[name]); n != 1 {
			b.problems = append(b.problems, fmt.Sprintf("assertion helper %s is declared %d times in the harness: a same-named method could stand in for it", name, n))
		}
	}
}

// refs returns the harness declarations a body refers to by name.
func (b *fpBuilder) refs(fd *ast.FuncDecl) []*ast.FuncDecl {
	var out []*ast.FuncDecl
	if fd.Body == nil {
		return nil
	}
	imp := imports(b.hs.fileOf[fd])
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && imp[id.Name] != "" {
				return false
			}
			out = append(out, b.hs.methods[x.Sel.Name]...)
		case *ast.Ident:
			if d := b.hs.funcs[x.Name]; d != nil {
				out = append(out, d)
			}
		}
		return true
	})
	return out
}

func (b *fpBuilder) closeHelpers() {
	var queue []*ast.FuncDecl
	for name := range b.recordMethods {
		queue = append(queue, b.hs.methods[name]...)
	}
	for len(queue) > 0 {
		fd := queue[0]
		queue = queue[1:]
		if b.helpers[fd] {
			continue
		}
		b.helpers[fd] = true
		queue = append(queue, b.refs(fd)...)
	}
}

func (b *fpBuilder) reachable(roots []*ast.FuncDecl) {
	queue := append([]*ast.FuncDecl{}, roots...)
	for len(queue) > 0 {
		fd := queue[0]
		queue = queue[1:]
		if b.reach[fd] {
			continue
		}
		b.reach[fd] = true
		queue = append(queue, b.refs(fd)...)
	}
}

func (b *fpBuilder) sortedReach() []*ast.FuncDecl {
	out := make([]*ast.FuncDecl, 0, len(b.reach))
	for fd := range b.reach {
		out = append(out, fd)
	}
	sort.Slice(out, func(i, j int) bool { return b.hs.pos(out[i]) < b.hs.pos(out[j]) })
	return out
}

// recordCall reports whether call invokes an assertion-record method.
func (b *fpBuilder) recordCall(fd *ast.FuncDecl, call *ast.CallExpr) (*ast.SelectorExpr, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !b.recordMethods[sel.Sel.Name] || b.isImport(fd, sel.X) {
		return nil, false
	}
	return sel, true
}

// failureCall reports whether call is a testing failure (t.Errorf, ...).
func (b *fpBuilder) failureCall(fd *ast.FuncDecl, call *ast.CallExpr) (*ast.SelectorExpr, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !testingFailures[sel.Sel.Name] {
		return nil, false
	}
	if _, isIdent := sel.X.(*ast.Ident); !isIdent || b.isImport(fd, sel.X) {
		return nil, false
	}
	return sel, true
}

func (b *fpBuilder) isImport(fd *ast.FuncDecl, e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && imports(b.hs.fileOf[fd])[id.Name] != ""
}

func (b *fpBuilder) findPhases() {
	for fd := range b.reach {
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			if _, ok := b.recordCall(fd, call); ok {
				if id, ok := call.Args[0].(*ast.Ident); ok && isConstName(b.hs, id.Name) {
					b.phases[id.Name] = true
				}
			}
			return true
		})
	}
}

// hasSite reports whether fd contains a site; phased: a record-method site.
func (b *fpBuilder) hasSite(fd *ast.FuncDecl, phased bool) bool {
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			_, rc := b.recordCall(fd, call)
			_, fc := b.failureCall(fd, call)
			found = found || rc || (fc && !phased)
		}
		return !found
	})
	return found
}

func (b *fpBuilder) findEvidence() {
	b.closeEvidence(b.evidence, false)
	b.closeEvidence(b.phasedEv, true)
}

// closeEvidence marks the reachable functions holding a site and, to a
// fixpoint, those referring to one already marked.
func (b *fpBuilder) closeEvidence(set map[*ast.FuncDecl]bool, phased bool) {
	for fd := range b.reach {
		if !b.helpers[fd] && !b.engines[fd] && fd.Body != nil && b.hasSite(fd, phased) {
			set[fd] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for fd := range b.reach {
			if set[fd] || b.helpers[fd] || b.engines[fd] || fd.Body == nil {
				continue
			}
			for _, r := range b.refs(fd) {
				if set[r] {
					set[fd] = true
					changed = true
					break
				}
			}
		}
	}
}

// evidenceMethod reports whether a method name resolves to evidence, and to
// phased evidence.
func (b *fpBuilder) evidenceMethod(name string) (evidence, phased bool) {
	for _, fd := range b.hs.methods[name] {
		evidence = evidence || b.evidence[fd]
		phased = phased || b.phasedEv[fd]
	}
	return evidence, phased
}

// declAtoms adds the atoms of one reachable function.
func (b *fpBuilder) declAtoms(fd *ast.FuncDecl) {
	if fd.Body == nil {
		return
	}
	ds := newDefSites(fd)
	var stack []ast.Node
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		switch x := n.(type) {
		case *ast.CallExpr:
			b.callAtom(fd, ds, x, stack)
		case *ast.CompositeLit:
			b.literalAtoms(fd, ds, x, stack)
		case *ast.Ident:
			b.refAtom(fd, ds, x, stack)
		}
		return true
	})
}

func (b *fpBuilder) callAtom(fd *ast.FuncDecl, ds *defSites, call *ast.CallExpr, stack []ast.Node) {
	k := b.keyer(fd, ds)
	if sel, ok := b.recordCall(fd, call); ok {
		phase := b.sitePhase(call)
		args := call.Args[:min(len(call.Args), b.checkedArgs(sel.Sel.Name))]
		b.add(k, "site ["+phase+"] "+k.n.expr(sel.X)+"."+sel.Sel.Name+"("+k.n.list(args)+")", stack)
		return
	}
	if sel, ok := b.failureCall(fd, call); ok {
		// An infrastructure or vacuity failure: its guard matters, the
		// plumbing behind the guard's locals only one level deep.
		k.maxDepth = 1
		b.add(k, "site [-] "+k.n.expr(sel.X)+"."+sel.Sel.Name, stack)
		return
	}
	name, evidence, phased := b.callee(fd, call.Fun)
	switch {
	case phased:
		// Its arguments carry the record and the values it checks; a phase
		// argument selects the specialisation, whose own atoms carry it.
		b.add(k, "call "+k.n.expr(call.Fun)+"("+k.n.list(b.nonPhaseArgs(fd, call))+")", stack)
	case evidence:
		// It holds only failures: where it runs matters, not its arguments.
		k.maxDepth = 1
		b.add(k, "call "+name, stack)
	}
}

// sitePhase is the phase an assertion site names: its first argument, a
// phase parameter bound in this specialisation or a phase constant ("-"
// when it names none).
func (b *fpBuilder) sitePhase(call *ast.CallExpr) string {
	if len(call.Args) == 0 {
		return "-"
	}
	id, isID := call.Args[0].(*ast.Ident)
	if !isID {
		return "-"
	}
	if v, bound := b.subst[id.Name]; bound {
		b.phased++
		return unquote(v)
	}
	if b.phases[id.Name] {
		b.phased++
		return unquote(b.hs.consts[id.Name])
	}
	return "-"
}

// nonPhaseArgs are a call's arguments outside its callee's phase
// parameters.
func (b *fpBuilder) nonPhaseArgs(fd *ast.FuncDecl, call *ast.CallExpr) []ast.Expr {
	pp := b.phaseParams[b.calleeDecl(fd, call.Fun)]
	if len(pp) == 0 {
		return call.Args
	}
	var out []ast.Expr
	for i, a := range call.Args {
		if _, phase := pp[i]; !phase {
			out = append(out, a)
		}
	}
	return out
}

// callee resolves a call's function to a harness evidence function.
func (b *fpBuilder) callee(fd *ast.FuncDecl, fun ast.Expr) (name string, evidence, phased bool) {
	switch f := fun.(type) {
	case *ast.Ident:
		if d := b.hs.funcs[f.Name]; d != nil {
			return f.Name, b.evidence[d], b.phasedEv[d]
		}
	case *ast.SelectorExpr:
		if !b.isImport(fd, f.X) {
			evidence, phased = b.evidenceMethod(f.Sel.Name)
			return "." + f.Sel.Name, evidence, phased
		}
	}
	return "", false, false
}

// checkedArgs is how many leading arguments of a record method are checked:
// all, unless it ends in a format string and its variadic arguments.
func (b *fpBuilder) checkedArgs(name string) int {
	fd := b.hs.methods[name][0]
	var types []ast.Expr
	for _, f := range fd.Type.Params.List {
		for range max(1, len(f.Names)) {
			types = append(types, f.Type)
		}
	}
	n := len(types)
	if n >= 2 {
		_, variadic := types[n-1].(*ast.Ellipsis)
		if id, ok := types[n-2].(*ast.Ident); variadic && ok && id.Name == "string" {
			return n - 2
		}
	}
	return n
}

// refAtom records an evidence function used as a value (passed, stored).
func (b *fpBuilder) refAtom(fd *ast.FuncDecl, ds *defSites, id *ast.Ident, stack []ast.Node) {
	d := b.hs.funcs[id.Name]
	if d == nil || !b.evidence[d] || len(stack) < 2 {
		return
	}
	if call, ok := stack[len(stack)-2].(*ast.CallExpr); ok && call.Fun == id {
		return // a call: callAtom records it
	}
	b.add(b.keyer(fd, ds), "ref "+id.Name, stack)
}

// literalAtoms records phase-naming literals: each element of a list
// literal, or a whole struct literal that is not itself an element.
func (b *fpBuilder) literalAtoms(fd *ast.FuncDecl, ds *defSites, lit *ast.CompositeLit, stack []ast.Node) {
	if !b.namesPhase(lit) {
		return
	}
	switch lit.Type.(type) {
	case *ast.ArrayType, *ast.MapType:
		for _, el := range lit.Elts {
			if b.namesPhase(el) {
				k := b.keyer(fd, ds)
				b.add(k, "elt "+k.n.expr(lit.Type)+": "+k.n.expr(el), stack)
			}
		}
		return
	}
	if len(stack) >= 2 {
		switch stack[len(stack)-2].(type) {
		case *ast.CompositeLit, *ast.KeyValueExpr:
			return // covered by the enclosing list element
		}
	}
	k := b.keyer(fd, ds)
	b.add(k, "lit "+k.n.expr(lit), stack)
}

func (b *fpBuilder) namesPhase(n ast.Node) bool {
	found := false
	ast.Inspect(n, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && b.phases[id.Name] {
			found = true
		}
		return !found
	})
	return found
}

// add renders an atom: head | guards | definitions of the locals in both.
func (b *fpBuilder) add(k *keyer, head string, stack []ast.Node) {
	guards := k.guards(stack[:len(stack)-1])
	b.atoms = append(b.atoms, head+" | "+strings.Join(guards, " ; ")+" | "+strings.Join(k.defs, " ; "))
}

// rowAtoms records each binding row's scalar fields outside the probe
// vectors and its engine's true flags.
func (b *fpBuilder) rowAtoms() {
	ids, rows := tableRows(b.hs.bindingFile())
	vectors := map[string]bool{"Capability": true, "Path": true, "Valid": true, "Invalid": true, "Direct": true, "Engine": true}
	n := &normalizer{}
	for _, id := range ids {
		fields := keyed(rows[id])
		for _, key := range sortedMapKeys(fields) {
			switch v := fields[key].(type) {
			case *ast.Ident, *ast.BasicLit, *ast.SelectorExpr, *ast.UnaryExpr:
				if !vectors[key] {
					b.atoms = append(b.atoms, "row "+id+" "+key+"="+n.expr(v))
				}
			}
		}
		if lit, _, _, msg := b.hs.engineLiteral(rows[id]); msg == "" {
			ef := keyed(lit)
			for _, key := range sortedMapKeys(ef) {
				if v, ok := ef[key].(*ast.Ident); ok && v.Name == "true" {
					b.atoms = append(b.atoms, "row "+id+" Engine."+key+"=true")
				}
			}
		}
	}
}

func (b *fpBuilder) absolute() {
	conf := b.hs.funcs[harnessConformity]
	called := false
	if conf != nil && conf.Body != nil {
		ast.Inspect(conf.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == harnessAnchor {
					called = true
				}
			}
			return !called
		})
	}
	if !called {
		b.problems = append(b.problems, harnessConformity+" does not call "+harnessAnchor+": a capability whose phase executed no assertion would pass (design §16.6)")
	}
	if b.phased == 0 {
		b.problems = append(b.problems, "the harness has no assertion site in any phase: the behavioural proof would be vacuous")
	}
}

// CheckHarness applies the absolute fingerprint rules to the head harness,
// reached from the head registry's MGT-001 tests.
func CheckHarness(h *HarnessInput) []string {
	if h == nil {
		h = &HarnessInput{}
	}
	roots, problem := registeredRoots(h.RegistryHead)
	p := harnessFingerprint(h.Head, roots, nil, true)
	if problem != "" {
		p.problems = append(p.problems, problem)
	}
	return uniqSorted(p.problems)
}

// HarnessRecordDigest is the content digest an owner signs to let one MGT-001
// record excuse a harness fingerprint shrink: the record and the exact base
// and head fingerprints, so the signature excuses this transition and
// nothing further.
func HarnessRecordDigest(r contracts.Record, base, head []string) string {
	return digestOf(struct {
		Kind       string
		ID, Reason string
		Base, Head []string
	}{"harness-record", r.ID, r.Reason, base, head})
}

// harnessPrints computes the base and head fingerprints the comparison
// uses: the base reached from the union of both registries' MGT-001 tests,
// the head from its own.
func harnessPrints(h *HarnessInput) (base, head *harnessPrint) {
	headRoots, _ := registeredRoots(h.RegistryHead)
	baseRoots, _ := registeredRoots(h.RegistryBase)
	base = harnessFingerprint(h.Base, unionRoots(baseRoots, headRoots), nil, false)
	head = harnessFingerprint(h.Head, headRoots, constNames(base.fb.hs), false)
	return base, head
}

// CompareHarness compares the head harness fingerprint with the base: every
// base atom must remain, and every base statement trace must be kept with
// only free additions (harness_compare.go), unless a new MGT-001 record in
// the registry is approved over HarnessRecordDigest.
func CompareHarness(h *HarnessInput, approved map[string]bool) []string {
	base, head := harnessPrints(h)
	// Trace problems first: each names the function whose statements were
	// rewritten (a hollowed registered test, a neutered phase), which is the
	// cause; the atoms it took with it follow. The report is capped at
	// maxReported, so the cause must not be the part that is cut.
	removed := renderTraceProblems(compareTraces(base, head))
	for _, r := range shrink(base.atoms, head.atoms) {
		removed = append(removed, HarnessContract+" harness evidence removed or rewritten: "+r)
	}
	if len(removed) == 0 {
		return nil
	}
	note, excused := harnessRecords(h, base.lines(), head.lines(), approved)
	if excused {
		return nil
	}
	var p []string
	for i, r := range removed {
		if i == maxReported {
			p = append(p, fmt.Sprintf("%s harness evidence: %d more removed, rewritten or refused change(s) (%s)", HarnessContract, len(removed)-maxReported, note))
			break
		}
		p = append(p, fmt.Sprintf("%s (%s)", r, note))
	}
	return p
}

// shrink lists the base atoms the head has fewer of.
func shrink(base, head []string) []string {
	count := map[string]int{}
	for _, a := range head {
		count[a]++
	}
	var out []string
	for _, a := range base {
		if count[a] > 0 {
			count[a]--
			continue
		}
		out = append(out, a)
	}
	return out
}

// harnessRecords evaluates the MGT-001 records the head registry adds: one
// approved over HarnessRecordDigest excuses the shrink.
func harnessRecords(h *HarnessInput, base, head []string, approved map[string]bool) (note string, excused bool) {
	if h.RegistryHead == nil {
		return "no " + RegistryPath + " at head, so no record can excuse it", false
	}
	hr, err := contracts.Parse(h.RegistryHead)
	if err != nil {
		return RegistryPath + " does not parse, so no record can excuse it", false
	}
	var br *contracts.Registry
	if h.RegistryBase != nil {
		br, _ = contracts.Parse(h.RegistryBase)
	}
	var unsigned []string
	for _, r := range contracts.NewRecords(br, hr) {
		if r.ID != HarnessContract || strings.TrimSpace(r.Reason) == "" {
			continue
		}
		d := HarnessRecordDigest(r, base, head)
		if approved[d] {
			return "", true
		}
		unsigned = append(unsigned, d)
	}
	if len(unsigned) == 0 {
		return "no new amended/retired " + HarnessContract + " record in " + RegistryPath, false
	}
	return "its new " + HarnessContract + " record is not approved: an owner signature is needed over digest " + strings.Join(unsigned, ", "), false
}
