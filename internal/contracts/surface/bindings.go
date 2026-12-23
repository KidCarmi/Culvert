package surface

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// The behavioural harness (PR-3, product contract MGT-001) is driven by a
// binding table. The gate reads the table itself rather than trusting that a
// registered test exercises it (ASTRA round 1), and the table must be
// immutable by construction (ASTRA round 2): a function returning a single
// composite literal, consumed by both registered harness tests.
const (
	// BindingsPath is where the binding table lives, relative to the
	// repository root. The enforcing gate reads it here, from the base
	// checker, so a pull request cannot point the gate at another file or
	// none (ADR-0066 W-PR2); renaming or moving it fails the gate.
	BindingsPath = "mgmt_surface_bindings_test.go"

	bindingFunc       = "mgmtBindings"
	harnessConformity = "TestManagementSurfaceConformance"
	harnessCrawler    = "TestSecretNonDisclosureCrawler"
)

type probeVectors struct {
	path           string
	valid, invalid []string // source text of each literal element
	direct         bool
	traffic        bool
}

// BindingRow is one capability's row of the binding table, as the gate reads
// it: the route path, the literal probe vectors, Direct and Traffic.
type BindingRow struct {
	Path           string
	Valid, Invalid []string
	Direct         bool
	Traffic        bool
}

// parseRows reads the binding rows of a binding-table source (nil when src is
// nil or does not parse).
func parseRows(src []byte) map[string]BindingRow {
	if src == nil {
		return nil
	}
	f, err := parser.ParseFile(token.NewFileSet(), "bindings.go", src, 0)
	if err != nil {
		return nil
	}
	out := map[string]BindingRow{}
	for id, v := range bindingVectors(src, f) {
		out[id] = BindingRow{Path: v.path, Valid: v.valid, Invalid: v.invalid, Direct: v.direct, Traffic: v.traffic}
	}
	return out
}

type bindingRow struct {
	id, path string
}

// CheckBindings ties the manifest to the binding table in the Go file src
// (named name in messages). Every managed capability whose "applies" test is
// not recorded debt needs exactly one row with its id and its api_write path;
// every secret needs a row unless its "redacted" test is debt; a row may not
// name an unknown capability or an unbound class; probe vectors must make the
// validation proof non-vacuous.
func CheckBindings(head *Manifest, name string, src []byte) []string {
	f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
	if err != nil {
		return []string{"bindings file does not parse: " + err.Error()}
	}
	table, msg := bindingTable(f)
	if msg != "" {
		return []string{msg}
	}
	var p []string
	for _, h := range []string{harnessConformity, harnessCrawler} {
		if !funcCalls(f, h, bindingFunc) {
			p = append(p, h+" does not range over "+bindingFunc+"(): the table would not be exercised")
		}
	}
	rows, rowProblems := bindingRows(table)
	p = append(p, rowProblems...)
	p = append(p, checkRowTargets(head, rows)...)
	p = append(p, checkRequiredRows(head, rows, bindingVectors(src, f))...)
	return uniqSorted(p)
}

// bindingTable finds `func mgmtBindings() []binding { return []binding{...} }`.
// A package variable can be reassigned after the gate read its initialiser
// (`func init() { bindings = nil }`), so variable tables are refused.
func bindingTable(f *ast.File) (table *ast.CompositeLit, problem string) {
	for _, d := range f.Decls {
		switch x := d.(type) {
		case *ast.GenDecl:
			if declaresVar(x, bindingFunc, "bindings") {
				return nil, "binding table is a variable: declare it as func " + bindingFunc +
					"() []binding { return []binding{...} } so it cannot be reassigned"
			}
		case *ast.FuncDecl:
			if x.Recv != nil || x.Name.Name != bindingFunc {
				continue
			}
			lit, msg := singleLiteralReturn(x)
			if msg != "" {
				return nil, msg
			}
			table = lit
		}
	}
	if table == nil {
		return nil, "binding table func " + bindingFunc + " not found"
	}
	return table, ""
}

func declaresVar(gd *ast.GenDecl, names ...string) bool {
	for _, sp := range gd.Specs {
		if vs, ok := sp.(*ast.ValueSpec); ok {
			for _, n := range vs.Names {
				if contains(names, n.Name) {
					return true
				}
			}
		}
	}
	return false
}

func singleLiteralReturn(fd *ast.FuncDecl) (lit *ast.CompositeLit, problem string) {
	const want = "func " + bindingFunc + " must be a single return of a composite literal"
	if fd.Body == nil || len(fd.Body.List) != 1 {
		return nil, want
	}
	ret, ok := fd.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil, want
	}
	lit, ok = ret.Results[0].(*ast.CompositeLit)
	if !ok {
		return nil, want
	}
	return lit, ""
}

func bindingRows(table *ast.CompositeLit) (rows map[string][]string, p []string) {
	rows = map[string][]string{}
	for _, el := range table.Elts {
		row, ok := el.(*ast.CompositeLit)
		if !ok {
			p = append(p, "binding table: non-literal row (rows must be static so the gate can read them)")
			continue
		}
		r := readRow(row)
		if r.id == "" {
			p = append(p, "binding table: row without a literal Capability id")
			continue
		}
		rows[r.id] = append(rows[r.id], r.path)
	}
	return rows, p
}

func readRow(row *ast.CompositeLit) bindingRow {
	var r bindingRow
	for k, v := range keyed(row) {
		lit, ok := v.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			continue
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			continue
		}
		switch k {
		case "Capability":
			r.id = s
		case "Path":
			r.path = s
		}
	}
	return r
}

func checkRowTargets(head *Manifest, rows map[string][]string) []string {
	var p []string
	byID := head.capabilityByID()
	for _, id := range sortedMapKeys(rows) {
		c := byID[id]
		switch {
		case c == nil:
			p = append(p, fmt.Sprintf("binding row names unknown capability %q", id))
		case !isManaged(c.Class) && c.Class != ClassSecret:
			p = append(p, fmt.Sprintf("binding row for %s capability %s: only managed capabilities and secrets are bound", c.Class, id))
		case len(rows[id]) > 1:
			p = append(p, fmt.Sprintf("capability %s has %d binding rows, want 1", id, len(rows[id])))
		}
	}
	return p
}

func checkRequiredRows(head *Manifest, rows map[string][]string, vec map[string]probeVectors) []string {
	var p []string
	debt := head.debtByCapability()
	for i := range head.Capabilities {
		c := &head.Capabilities[i]
		_, bound := rows[c.ID]
		switch {
		case c.Class == ClassSecret:
			// The non-disclosure crawler seeds its sentinels from the rows,
			// so an unbound secret is never checked (ASTRA round 2).
			if !debt[c.ID]["tests.redacted"] && !bound {
				p = append(p, c.ID+": secret has no binding row: the non-disclosure crawler would not seed it")
			}
		case !isManaged(c.Class) || debt[c.ID]["tests.applies"]:
		case !bound:
			p = append(p, c.ID+": no behavioural binding row: the harness would not exercise it")
		default:
			p = append(p, managedRow(c, rows[c.ID][0], vec[c.ID])...)
		}
	}
	return p
}

func managedRow(c *Capability, path string, v probeVectors) []string {
	var p []string
	// Probe vectors are contract: an empty Invalid list makes the validation
	// proof vacuous (ASTRA round 3).
	if len(v.valid) < 2 || len(v.invalid) < 1 {
		p = append(p, fmt.Sprintf("%s: binding needs >= 2 Valid and >= 1 Invalid literal values (has %d, %d): the validation proof would be vacuous",
			c.ID, len(v.valid), len(v.invalid)))
	}
	if w := c.Surfaces[SurfaceAPIWrite]; w != "" {
		want := w[strings.Index(w, " ")+1:]
		if path != want {
			p = append(p, fmt.Sprintf("%s: binding path %q is not the api_write route %q", c.ID, path, want))
		}
	}
	return p
}

// funcCalls reports whether the top-level function name in f calls callee.
func funcCalls(f *ast.File, name, callee string) bool {
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != name || fd.Body == nil {
			continue
		}
		found := false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == callee {
					found = true
				}
			}
			return !found
		})
		return found
	}
	return false
}

// bindingVectors returns, per capability id, the literal probe vectors of its
// binding row.
func bindingVectors(src []byte, f *ast.File) map[string]probeVectors {
	out := map[string]probeVectors{}
	text := func(n ast.Node) string { return string(src[n.Pos()-f.FileStart : n.End()-f.FileStart]) }
	ast.Inspect(f, func(n ast.Node) bool {
		row, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if id, v := rowVectors(row, text); id != "" {
			out[id] = v
		}
		return true
	})
	return out
}

func rowVectors(row *ast.CompositeLit, text func(ast.Node) string) (string, probeVectors) {
	var v probeVectors
	id := ""
	for k, val := range keyed(row) {
		switch k {
		case "Capability":
			if lit, ok := val.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				id, _ = strconv.Unquote(lit.Value)
			}
		case "Valid":
			v.valid = literalElems(val, text)
		case "Invalid":
			v.invalid = literalElems(val, text)
		case "Direct":
			b, ok := val.(*ast.Ident)
			v.direct = ok && b.Name == "true"
		case "Traffic":
			b, ok := val.(*ast.Ident)
			v.traffic = ok && b.Name == "true"
		case "Path":
			if lit, ok := val.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				v.path, _ = strconv.Unquote(lit.Value)
			}
		}
	}
	return id, v
}

func literalElems(e ast.Expr, text func(ast.Node) string) []string {
	cl, ok := e.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(cl.Elts))
	for _, el := range cl.Elts {
		out = append(out, text(el))
	}
	return out
}

// CompareBindingVectors checks the probe vectors against the base: a capability's probe vectors may
// grow but not lose a value, and Direct and Traffic (the data-path probe
// through the real proxy, design §16.6) may not be switched off, unless the
// capability has a new amended record whose digest the owner signed
// (ASTRA rounds 3 and 5): recorded holds only approved records.
func CompareBindingVectors(baseSrc, headSrc []byte, recorded map[string]bool) []string {
	parse := func(src []byte) map[string]probeVectors {
		f, err := parser.ParseFile(token.NewFileSet(), "bindings.go", src, 0)
		if err != nil {
			return nil
		}
		return bindingVectors(src, f)
	}
	base, head := parse(baseSrc), parse(headSrc)
	var p []string
	for _, id := range sortedMapKeys(base) {
		if recorded[id] {
			continue
		}
		b, h := base[id], head[id]
		if gone := missingFrom(b.invalid, h.invalid); len(gone) > 0 {
			p = append(p, fmt.Sprintf("%s: Invalid probe values removed: %s (no approved amended record)", id, strings.Join(gone, ", ")))
		}
		if gone := missingFrom(b.valid, h.valid); len(gone) > 0 {
			p = append(p, fmt.Sprintf("%s: Valid probe values removed: %s (no approved amended record)", id, strings.Join(gone, ", ")))
		}
		if b.direct && !h.direct {
			p = append(p, id+": Direct switched off: the host path would no longer be proven (no approved amended record)")
		}
		if b.traffic && !h.traffic {
			p = append(p, id+": Traffic switched off: the data path would no longer be probed through the real proxy (no approved amended record)")
		}
	}
	return p
}
