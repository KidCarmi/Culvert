package surface

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io"
	"strings"
)

// The effective-state accessor rule (design §16.6, "Incorrect effective-state
// accessor").
//
// A binding row proves the data path enforces a value only if its engine reads
// that value back through the capability's data-path owner. The manifest names
// the owner per capability (owner_accessor: package-level variables of the
// product's root package, each typed or initialised from a module-internal
// package such as internal/scanner). For every managed capability with a
// binding row, each effective-state accessor of its engine (accessorFields)
// must satisfy, statically:
//
//  1. Shape. The engine is `Engine: ctor()`, ctor a harness function without
//     parameters whose body is constant declarations and `return
//     mgmtEngine{...}`; each accessor field is a function literal, a
//     top-level harness function, or a method value of an owner variable.
//     Any other shape is refused (fail closed), so no constructor-local
//     state can be captured.
//  2. Reads. Inside the accessor, an identifier that is not local must be
//     one of: a declared owner variable; a constant; a builtin; a pure
//     standard-library package (pureStdlib); or a pure harness helper, a
//     top-level harness function that obeys the same rules but may not read
//     any owner (it can only transform what it is given). Harness package
//     variables (test-local state), every other product identifier, every
//     other package (a fresh scanner.New, os, net/http, ...) and any value
//     of a non-builtin type constructed locally (composite literal, var,
//     new, make, conversion) are refused. Only plain locals are assigned
//     (an element, field or pointer target can be owner memory or alias a
//     result), no address of a local is taken, no call is deferred, no
//     function literal or function value is called, no in-place or
//     writing standard-library function (stdMutators, stdWriters, copy,
//     clear, delete) is used, and no goroutine is started (review finding
//     6, A1 to A22).
//  3. Returns. Every result the accessor returns is owner-derived: a read or
//     call rooted at an owner variable, a local all of whose assignments are
//     owner-derived or constant, or a pure helper, builtin or standard
//     library call whose arguments are all owner-derived or constant (at
//     least one owner-derived); a pure helper only when its own results
//     all derive from its parameters (A15). The probe parameter, a probe-dependent value
//     and a constant cannot be returned, except the zero values "", 0,
//     false and nil.
//
// What it proves: every value an accessor returns is computed from a read
// through the declared owner variables, transformed only by side-effect-free
// code, with no test-local state, no other product state and no locally
// built owner in between.
//
// What it cannot prove (bounds, each covered elsewhere or recorded):
//   - that the declared owner variable is the one the data path enforces
//     with: owner_accessor is a manifest decision; once in the base, changing
//     it is a weakening that needs an owner-approved record (base.go), and
//     the behavioural self-test's drop-apply fault (the handler mutates an
//     un-enforced copy) fails a harness whose accessor reads anything the
//     handler still updates;
//   - that an owner method is a read rather than a write: an accessor that
//     itself puts the probe in force fails the behavioural rbac phase
//     (`Effective(v) != v` after every refused write);
//   - that an owner-rooted call does not echo its probe argument (an owner
//     method is product code, reviewed as such);
//   - semantics through reflection, unsafe, interfaces or method values held
//     in variables, which no syntactic rule follows;
//   - a NEW row's first owner_accessor: declaring one is not signed. It must
//     still name an existing module-internal-typed product variable,
//     declared in a product file every build compiles (no build constraint,
//     no GOOS or GOARCH file-name element) and not declared by the harness
//     (review finding 8).
//
// Reload, ReloadState and Audited are held to the reader rule
// (harness_reader.go). The other engine fields (Install, Shadow, Hold, Wipe,
// Persist and any added later) build, swap or fault owners by design; the
// statement trace (harness_compare.go) fingerprints every engine
// constructor's body, theirs included.

// accessorFields are the engine fields that read the live owner's effective
// state. A row's engine must define each of them.
var accessorFields = []string{"Effective", "State", "Fingerprint"}

// pureStdlib are the standard-library packages an accessor or helper may call
// whole: pure functions of their arguments, no I/O, no global state. maps,
// slices and sort are not here: each has functions that mutate an argument in
// place, so only the functions in pureStdFuncs are pure, and any other one
// (including one a later Go release adds) is refused. fmt's writers are
// refused separately (stdWriters).
var pureStdlib = map[string]bool{
	"bytes": true, "cmp": true, "errors": true, "fmt": true, "path": true,
	"strconv": true, "strings": true, "unicode": true, "unicode/utf8": true,
}

// pureStdFuncs are the functions of maps, slices and sort that only read
// their arguments or return new memory.
var pureStdFuncs = map[string]bool{
	"maps.All": true, "maps.Clone": true, "maps.Collect": true, "maps.Equal": true, "maps.EqualFunc": true,
	"maps.Keys": true, "maps.Values": true,
	"slices.All": true, "slices.Backward": true, "slices.BinarySearch": true, "slices.BinarySearchFunc": true,
	"slices.Chunk": true, "slices.Clip": true, "slices.Clone": true, "slices.Collect": true, "slices.Compare": true,
	"slices.CompareFunc": true, "slices.Concat": true, "slices.Contains": true, "slices.ContainsFunc": true,
	"slices.Equal": true, "slices.EqualFunc": true, "slices.Index": true, "slices.IndexFunc": true,
	"slices.IsSorted": true, "slices.IsSortedFunc": true, "slices.Max": true, "slices.MaxFunc": true,
	"slices.Min": true, "slices.MinFunc": true, "slices.Repeat": true, "slices.Sorted": true,
	"slices.SortedFunc": true, "slices.SortedStableFunc": true, "slices.Values": true,
	"sort.Search": true, "sort.SearchInts": true, "sort.SearchStrings": true, "sort.SearchFloat64s": true,
	"sort.IsSorted": true, "sort.SliceIsSorted": true, "sort.IntsAreSorted": true,
	"sort.StringsAreSorted": true, "sort.Float64sAreSorted": true,
}

// pureStd reports whether pkgPath.name is a pure standard-library function.
func pureStd(pkgPath, name string) bool {
	return pureStdlib[pkgPath] || pureStdFuncs[pkgPath+"."+name]
}

var universeConsts = map[string]bool{"true": true, "false": true, "nil": true, "iota": true}

var universeTypes = map[string]bool{
	"any": true, "bool": true, "byte": true, "comparable": true, "complex64": true, "complex128": true, "error": true,
	"float32": true, "float64": true, "int": true, "int8": true, "int16": true, "int32": true, "int64": true, "rune": true,
	"string": true, "uint": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true, "uintptr": true,
}

var universeFuncs = map[string]bool{
	"append": true, "cap": true, "clear": true, "complex": true, "copy": true, "delete": true, "imag": true, "len": true,
	"make": true, "max": true, "min": true, "new": true, "panic": true, "real": true, "recover": true,
}

// CheckAccessors applies the effective-state accessor rule to every managed
// capability bound in the binding table (bindings), against the harness
// sources h.
func CheckAccessors(head *Manifest, bindings []byte, h *HarnessInput) []string {
	hs, problems := parseHarness(h.Head)
	bf := hs.bindingFile()
	if bf == nil && bindings != nil {
		// The binding table outside the harness file set (only possible
		// when -bindings names another file): read it on its own.
		f, err := parser.ParseFile(hs.fset, "bindings.go", bindings, parser.SkipObjectResolution)
		if err != nil {
			return problems // CheckBindings reports it
		}
		bf = f
		hs.files = append(hs.files, f)
		hs.src[f], hs.names[f] = bindings, "bindings.go"
		hs.index(f)
	}
	ids, rows := tableRows(bf)
	owners := newOwnerIndex(h.Product, hs.pkg)
	byID := head.capabilityByID()
	for _, id := range ids {
		c := byID[id]
		problems = append(problems, secretFlag(c, rows[id])...)
		if c == nil || !isManaged(c.Class) {
			continue // unknown or unbound class: CheckBindings reports it
		}
		problems = append(problems, checkRowAccessors(hs, owners, c, rows[id])...)
	}
	return uniqSorted(problems)
}

// secretFlag refuses a row marked Secret whose capability the manifest
// does not class secret: the conformance test skips a Secret row (secrets
// are crawled, not written), so a managed row marked Secret would prove
// nothing. The flag must be a literal.
func secretFlag(c *Capability, row *ast.CompositeLit) []string {
	if c == nil {
		return nil // CheckBindings reports an unknown capability
	}
	v, set := keyed(row)["Secret"]
	if !set {
		return nil
	}
	id, isIdent := v.(*ast.Ident)
	switch {
	case !isIdent || id.Name != "true" && id.Name != "false":
		return []string{fmt.Sprintf("%s: binding row Secret is %s, not the literal true or false: the conformance test's skip cannot be checked", c.ID, exprText(v))}
	case id.Name == "true" && c.Class != ClassSecret:
		return []string{fmt.Sprintf("%s: binding row is marked Secret but the manifest classes it %s: the conformance test would skip it", c.ID, c.Class)}
	}
	return nil
}

func checkRowAccessors(hs *harnessSrc, owners *ownerIndex, c *Capability, row *ast.CompositeLit) []string {
	if len(c.OwnerAccessor) == 0 {
		return []string{c.ID + ": managed capability with a binding row has no owner_accessor in the manifest: its effective-state accessors cannot be checked against its data-path owner"}
	}
	var p []string
	declared := map[string]bool{}
	for _, name := range c.OwnerAccessor {
		if hs.declares(name) {
			p = append(p, fmt.Sprintf("%s: owner_accessor %s is also declared by the harness: the accessors would read the harness stand-in wherever the product declaration is not built", c.ID, name))
			continue
		}
		if why := owners.check(name); why != "" {
			p = append(p, fmt.Sprintf("%s: owner_accessor %s %s", c.ID, name, why))
			continue
		}
		declared[name] = true
	}
	if len(declared) == 0 {
		return p
	}
	lit, ctor, consts, msg := hs.engineLiteral(row)
	if msg != "" {
		return append(p, c.ID+": "+msg+": the effective-state accessors cannot be checked (an unrecognised shape is refused)")
	}
	fields := keyed(lit)
	for _, name := range accessorFields {
		where := fmt.Sprintf("%s: Engine.%s", c.ID, name)
		e := fields[name]
		if e == nil {
			p = append(p, where+" is missing from "+ctor.Name.Name+": every bound engine must read its owner's effective state")
			continue
		}
		a := &accessorScan{hs: hs, file: hs.fileOf[ctor], owners: declared, consts: consts, where: where}
		a.field(e)
		p = append(p, a.problems...)
	}
	return append(p, checkReaders(hs, ctor, consts, c.ID, fields)...)
}

// accessorScan checks one accessor (or pure helper) body.
type accessorScan struct {
	hs     *harnessSrc
	file   *ast.File       // the file whose imports apply
	owners map[string]bool // the declared owner variables (nil inside a pure helper)
	consts map[string]bool // the engine constructor's constants
	locals map[string]bool
	where  string
	// helper is the pure helper being scanned ("" for the accessor itself).
	helper   string
	problems []string
	// pure memoizes pure-helper verdicts across the scan (shared with
	// nested scans).
	pure map[*ast.FuncDecl]bool
	// reader is the engine reader field being scanned under the reader rule
	// (harness_reader.go): "" for an accessor or a pure helper.
	reader string
	// roots are the names a value is derived from in place of the owner
	// (a reader's fresh owner or audit entry; a helper's parameters), and
	// neutral the parameters a reader may combine with them (its probe).
	roots, neutral map[string]bool
	// derives memoizes whether a harness helper's results derive from its
	// parameters (shared with nested scans).
	derives map[*ast.FuncDecl]bool
}

func (a *accessorScan) bad(format string, args ...any) {
	msg := a.where
	if a.helper != "" {
		msg += " (through helper " + a.helper + ")"
	}
	a.problems = append(a.problems, msg+": "+fmt.Sprintf(format, args...))
}

// field checks an accessor field's value (rule 1 shapes).
func (a *accessorScan) field(e ast.Expr) {
	switch x := e.(type) {
	case *ast.FuncLit:
		a.function(x.Type, x.Body)
	case *ast.Ident:
		fd := a.hs.funcs[x.Name]
		if fd == nil || fd.Body == nil {
			a.bad("%s is not a function literal, a top-level harness function or a method value of the owner (unrecognised accessor shape)", x.Name)
			return
		}
		a.file = a.hs.fileOf[fd]
		a.function(fd.Type, fd.Body)
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok && a.owners[id.Name] {
			return // a method value of the owner: owner-derived by construction
		}
		a.bad("%s is not a method value of the declared owner (unrecognised accessor shape)", exprText(x))
	default:
		a.bad("%T is not a function literal, a top-level harness function or a method value of the owner (unrecognised accessor shape)", e)
	}
}

// function scans an accessor body (rules 2 and 3).
func (a *accessorScan) function(ft *ast.FuncType, body *ast.BlockStmt) {
	a.locals = localNames(ft, body)
	a.walk(body)
	if a.helper != "" {
		return
	}
	if a.reader == "Audited" {
		a.roots, a.neutral = auditRoots(ft)
	}
	t := newTaint(a, ft, body)
	t.checkReturns()
}

// localNames collects every name declared inside a function: parameters,
// results, := and var declarations, range variables, nested function literal
// parameters and type-switch symbols.
func localNames(ft *ast.FuncType, body ast.Node) map[string]bool {
	out := map[string]bool{"_": true}
	addFieldNames(out, ft.Params)
	addFieldNames(out, ft.Results)
	ast.Inspect(body, func(n ast.Node) bool {
		for _, id := range declaredIdents(n) {
			out[id.Name] = true
		}
		if fl, ok := n.(*ast.FuncLit); ok {
			addFieldNames(out, fl.Type.Params)
			addFieldNames(out, fl.Type.Results)
		}
		return true
	})
	return out
}

func addFieldNames(out map[string]bool, fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, f := range fl.List {
		for _, n := range f.Names {
			out[n.Name] = true
		}
	}
}

// declaredIdents are the identifiers node n itself declares: := targets,
// var names, range variables and a type-switch symbol.
func declaredIdents(n ast.Node) []*ast.Ident {
	var exprs []ast.Expr
	switch x := n.(type) {
	case *ast.AssignStmt:
		if x.Tok == token.DEFINE {
			exprs = x.Lhs
		}
	case *ast.ValueSpec:
		return x.Names
	case *ast.RangeStmt:
		if x.Tok == token.DEFINE {
			exprs = []ast.Expr{x.Key, x.Value}
		}
	case *ast.TypeSwitchStmt:
		if as, ok := x.Assign.(*ast.AssignStmt); ok && len(as.Lhs) == 1 {
			exprs = as.Lhs
		}
	}
	var out []*ast.Ident
	for _, e := range exprs {
		if id, ok := e.(*ast.Ident); ok {
			out = append(out, id)
		}
	}
	return out
}

// walk applies rule 2 to every node of body.
func (a *accessorScan) walk(n ast.Node) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch x := n.(type) {
		case nil:
			return false
		case *ast.FuncLit:
			a.walk(x.Body) // its parameter types are given, not constructed
			return false
		case *ast.UnaryExpr:
			if _, lit := unparenExpr(x.X).(*ast.CompositeLit); x.Op == token.AND && !lit {
				a.bad("takes the address of %s: a write through the pointer is not followed", exprText(x.X))
			}
			return true
		case *ast.CompositeLit:
			a.requireBuiltinType(x.Type, "constructs a composite literal of type")
			for _, el := range x.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					a.walk(kv.Value)
					continue
				}
				a.walk(el)
			}
			return false
		case *ast.CallExpr:
			return a.call(x)
		case *ast.TypeAssertExpr:
			a.walk(x.X) // asserting a type reads, it constructs nothing
			return false
		case *ast.SelectorExpr:
			a.selector(x)
			return false
		case *ast.Ident:
			a.ident(x)
		default:
			return a.stmt(n)
		}
		return true
	})
}

// stmt applies the statement rules; it reports whether to descend.
func (a *accessorScan) stmt(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.GoStmt:
		a.bad("starts a goroutine")
		return false
	case *ast.DeferStmt:
		a.bad("defers a call: a deferred function can rewrite a result after the return the rule reads")
		return true
	case *ast.BranchStmt:
		return false // its label is not a read
	case *ast.LabeledStmt:
		a.walk(x.Stmt)
		return false
	case *ast.AssignStmt:
		if x.Tok != token.DEFINE {
			for _, l := range x.Lhs {
				a.requireLocal(l)
			}
		}
	case *ast.IncDecStmt:
		a.requireLocal(x.X)
	case *ast.RangeStmt:
		if x.Tok == token.ASSIGN {
			a.requireLocal(x.Key)
			a.requireLocal(x.Value)
		}
	case *ast.ValueSpec:
		a.requireBuiltinType(x.Type, "declares a variable of type")
		for _, v := range x.Values {
			a.walk(v)
		}
		return false
	case *ast.TypeSpec:
		a.bad("declares a type")
		return false
	}
	return true
}

func (a *accessorScan) call(x *ast.CallExpr) bool {
	switch f := unparenExpr(x.Fun).(type) {
	case *ast.FuncLit:
		a.bad("calls a function literal: its result is not followed")
	case *ast.Ident:
		switch {
		case a.locals[f.Name]:
			a.bad("calls the function value %s: its result is not followed", f.Name)
		case f.Name == "copy" || f.Name == "clear" || f.Name == "delete":
			a.bad("calls %s, which writes its argument in place (owner memory is not the accessor's)", f.Name)
		}
	}
	if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "new" || id.Name == "make") && !a.locals[id.Name] && len(x.Args) > 0 {
		a.requireBuiltinType(x.Args[0], "allocates a value of type")
		for _, arg := range x.Args[1:] {
			a.walk(arg)
		}
		return false
	}
	switch x.Fun.(type) {
	case *ast.ArrayType, *ast.MapType, *ast.StarExpr, *ast.FuncType, *ast.ChanType, *ast.InterfaceType:
		a.requireBuiltinType(x.Fun, "converts to type")
		for _, arg := range x.Args {
			a.walk(arg)
		}
		return false
	}
	return true
}

// requireLocal refuses an assignment to anything but a plain local: an
// element, field or pointer target can be owner memory or alias the result.
func (a *accessorScan) requireLocal(e ast.Expr) {
	if e == nil {
		return
	}
	_, plain := unparenExpr(e).(*ast.Ident)
	switch id := rootIdent(e); {
	case id != nil && !a.locals[id.Name]:
		a.bad("assigns to %s, which is not local to the accessor", exprText(e))
	case plain:
	default:
		a.bad("assigns to %s: an accessor may assign only plain locals (an element, field or pointer target can be owner memory)", exprText(e))
	}
}

// requireBuiltinType refuses a locally constructed value of a type that is
// not built from builtin types only (a fresh owner, a harness or product
// type, a type of another package).
func (a *accessorScan) requireBuiltinType(t ast.Expr, what string) {
	if t != nil && !builtinOnlyType(t, a.locals) && !a.freshType(t) {
		a.bad("%s %s: an accessor may build only values of builtin types (a fresh owner or a harness type would be test-local state)", what, exprText(t))
	}
}

func builtinOnlyType(t ast.Expr, locals map[string]bool) bool {
	switch x := t.(type) {
	case *ast.Ident:
		return universeTypes[x.Name] && !locals[x.Name]
	case *ast.MapType:
		return builtinOnlyType(x.Key, locals) && builtinOnlyType(x.Value, locals)
	case *ast.InterfaceType:
		return x.Methods == nil || len(x.Methods.List) == 0
	case *ast.FuncType:
		return true // a function value holds nothing until assigned
	case *ast.StructType:
		for _, f := range x.Fields.List {
			if !builtinOnlyType(f.Type, locals) {
				return false
			}
		}
		return true
	}
	if elt := wrappedTypeExpr(t); elt != nil {
		return builtinOnlyType(elt, locals)
	}
	return false
}

// wrappedTypeExpr is the one type a composite type expression wraps (array,
// slice, pointer, channel, variadic or parenthesised), or nil.
func wrappedTypeExpr(t ast.Expr) ast.Expr {
	switch x := t.(type) {
	case *ast.ArrayType:
		return x.Elt
	case *ast.StarExpr:
		return x.X
	case *ast.ChanType:
		return x.Value
	case *ast.Ellipsis:
		return x.Elt
	case *ast.ParenExpr:
		return x.X
	}
	return nil
}

// selector checks pkg.Name and x.field/x.method.
func (a *accessorScan) selector(x *ast.SelectorExpr) {
	if id, ok := x.X.(*ast.Ident); ok && !a.locals[id.Name] {
		if pkgPath, isPkg := imports(a.file)[id.Name]; isPkg {
			a.packageUse(id.Name, pkgPath, x.Sel.Name)
			return
		}
	}
	a.walk(x.X)
}

// packageUse checks a use of name from the package imported as local.
func (a *accessorScan) packageUse(local, pkgPath, name string) {
	if stdMutators[pkgPath+"."+name] || stdWriters[pkgPath+"."+name] {
		a.bad("uses %s.%s, which writes through its arguments", local, name)
	}
	if !pureStd(pkgPath, name) && !a.readerPackage(pkgPath) {
		a.bad("uses %s.%s: package %s is neither a pure standard-library package nor read through the declared owner %s",
			local, name, pkgPath, ownerList(a.owners))
	}
}

func isConstName(hs *harnessSrc, name string) bool {
	_, ok := hs.consts[name]
	return ok
}

// ident classifies a free identifier (rule 2).
func (a *accessorScan) ident(x *ast.Ident) {
	name := x.Name
	switch {
	case a.locals[name], universeConsts[name], universeFuncs[name], universeTypes[name]:
	case a.consts[name], isConstName(a.hs, name):
	case a.owners[name]:
	case a.hs.funcs[name] != nil:
		a.requirePure(a.hs.funcs[name])
	case a.hs.vars[name]:
		a.bad("reads harness package variable %s: test-local state is not the data path (owner_accessor %s)", name, ownerList(a.owners))
	case a.hs.types[name]:
		a.bad("uses harness type %s outside a parameter type: an accessor may not build or convert to harness types", name)
	default:
		a.bad("reads %s, which is neither local, a constant, a pure helper nor the declared owner %s", name, ownerList(a.owners))
	}
}

// requirePure checks a harness helper reached from an accessor: the same
// read rules, with no owner (a helper only transforms its arguments).
func (a *accessorScan) requirePure(fd *ast.FuncDecl) {
	if a.pure == nil {
		a.pure = map[*ast.FuncDecl]bool{}
	}
	if _, seen := a.pure[fd]; seen {
		return
	}
	a.pure[fd] = true // in progress: recursion is fine, it adds no new reads
	h := &accessorScan{hs: a.hs, file: a.hs.fileOf[fd], consts: map[string]bool{}, where: a.where,
		helper: fd.Name.Name, pure: a.pure}
	if fd.Body == nil {
		a.bad("calls %s, which has no body", fd.Name.Name)
		return
	}
	h.function(fd.Type, fd.Body)
	a.problems = append(a.problems, h.problems...)
}

func ownerList(owners map[string]bool) string {
	if len(owners) == 0 {
		return "(none: a helper may not read an owner)"
	}
	return "[" + strings.Join(sortedMapKeys(owners), ", ") + "]"
}

// rootIdent returns the identifier an expression is rooted at
// (x.f[i].g() -> x), or nil.
func rootIdent(e ast.Expr) *ast.Ident {
	for {
		switch x := e.(type) {
		case *ast.Ident:
			return x
		case *ast.SelectorExpr:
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
		case *ast.CallExpr:
			e = x.Fun
		case *ast.TypeAssertExpr:
			e = x.X
		default:
			return nil
		}
	}
}

// ── Owner declarations ─────────────────────────────────────────────────────

// ownerIndex resolves owner_accessor names against the head product package.
type ownerIndex struct {
	files  map[string][]byte
	pkg    string
	parsed map[string]*ast.File
	fset   *token.FileSet
}

func newOwnerIndex(files map[string][]byte, pkg string) *ownerIndex {
	return &ownerIndex{files: files, pkg: pkg, parsed: map[string]*ast.File{}, fset: token.NewFileSet()}
}

// candidates parses (once) the product files that mention name.
func (o *ownerIndex) candidates(name string) []*ast.File {
	var out []*ast.File
	for _, fn := range sortedMapKeys(o.files) {
		if !bytes.Contains(o.files[fn], []byte(name)) {
			continue
		}
		f, ok := o.parsed[fn]
		if !ok {
			f, _ = parser.ParseFile(o.fset, fn, o.files[fn], parser.SkipObjectResolution)
			o.parsed[fn] = f
		}
		if f != nil && (o.pkg == "" || f.Name.Name == o.pkg) {
			out = append(out, f)
		}
	}
	return out
}

// check returns why name is not an acceptable owner, or "".
func (o *ownerIndex) check(name string) string {
	constrained := ""
	for _, f := range o.candidates(name) {
		if fn := o.fset.Position(f.Package).Filename; !builtEverywhere(fn, o.files[fn]) {
			if fileDeclaresVar(f, name) {
				constrained = fn
			}
			continue
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == name {
				return "is a function, not a package-level variable: name the variable the data path reads"
			}
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			if spec, i := findVar(gd, name); spec != nil {
				if origin := o.varOrigin(f, spec, i); strings.Contains(origin, "/internal/") {
					return ""
				}
				return "is not owned by a data-path package: its declaration neither types nor initialises it from a module-internal package (internal/...)"
			}
		}
	}
	if constrained != "" {
		return "is declared only in " + constrained + ", which has a build constraint: a build without it would compile the accessors against whatever else declares the name"
	}
	return "is not a package-level variable of the product's root package (non-test files)"
}

func fileDeclaresVar(f *ast.File, name string) bool {
	for _, d := range f.Decls {
		if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.VAR {
			if spec, _ := findVar(gd, name); spec != nil {
				return true
			}
		}
	}
	return false
}

// builtEverywhere reports whether a product file is compiled in every
// build (review finding 8): no //go:build or +build line, and go/build
// matches its name for two unrelated GOOS/GOARCH pairs (no _GOOS or
// _GOARCH file-name element). An owner declared only under a constraint
// can be swapped for a stand-in declared under the complementary one.
func builtEverywhere(name string, src []byte) bool {
	for _, c := range headerComments(src) {
		if constraint.IsGoBuild(c) || constraint.IsPlusBuild(c) {
			return false
		}
	}
	for _, target := range [][2]string{{"linux", "amd64"}, {"windows", "arm64"}} {
		ctx := build.Default
		ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = target[0], target[1], false
		ctx.OpenFile = func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(src)), nil }
		if ok, err := ctx.MatchFile(".", name[strings.LastIndex(name, "/")+1:]); err != nil || !ok {
			return false
		}
	}
	return true
}

func findVar(gd *ast.GenDecl, name string) (spec *ast.ValueSpec, index int) {
	for _, sp := range gd.Specs {
		vs := sp.(*ast.ValueSpec)
		for i, n := range vs.Names {
			if n.Name == name {
				return vs, i
			}
		}
	}
	return nil, 0
}

// varOrigin returns the import path a variable's type or initialiser comes
// from ("" when it cannot be read syntactically).
func (o *ownerIndex) varOrigin(f *ast.File, vs *ast.ValueSpec, i int) string {
	if vs.Type != nil {
		return o.typeOrigin(f, vs.Type, 0)
	}
	if len(vs.Values) != len(vs.Names) {
		return ""
	}
	switch v := vs.Values[i].(type) {
	case *ast.CallExpr:
		if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
			if pkg, ok := sel.X.(*ast.Ident); ok {
				return imports(f)[pkg.Name]
			}
		}
	case *ast.UnaryExpr:
		if lit, ok := v.X.(*ast.CompositeLit); ok && v.Op == token.AND {
			return o.typeOrigin(f, lit.Type, 0)
		}
	case *ast.CompositeLit:
		return o.typeOrigin(f, v.Type, 0)
	}
	return ""
}

// typeOrigin follows a type expression (through root-package aliases) to the
// package that declares it.
func (o *ownerIndex) typeOrigin(f *ast.File, t ast.Expr, depth int) string {
	if depth > 4 {
		return ""
	}
	switch x := t.(type) {
	case *ast.StarExpr:
		return o.typeOrigin(f, x.X, depth+1)
	case *ast.SelectorExpr:
		if pkg, ok := x.X.(*ast.Ident); ok {
			return imports(f)[pkg.Name]
		}
	case *ast.Ident:
		return o.aliasOrigin(x.Name, depth)
	}
	return ""
}

func (o *ownerIndex) aliasOrigin(name string, depth int) string {
	for _, f := range o.candidates(name) {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, sp := range gd.Specs {
				ts := sp.(*ast.TypeSpec)
				if ts.Name.Name == name && ts.Assign.IsValid() {
					return o.typeOrigin(f, ts.Type, depth+1)
				}
			}
		}
	}
	return ""
}

// exprText renders an expression for messages.
func exprText(e ast.Expr) string {
	if e == nil {
		return ""
	}
	return (&normalizer{}).expr(e)
}
