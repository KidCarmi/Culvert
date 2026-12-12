package surface

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Behavioural evidence protection (design §16.6, ADR-0066 requirement 4).
//
// The behavioural harness of product contract MGT-001 is Go test code in the
// product's root package: the binding table (bindings.go reads it), the
// generic harness, its self-test and the secret crawler. Two static checks
// read those files as data, from the base-built checker, so a pull request
// cannot quietly make the harness prove less:
//
//   - harness_accessor.go: every bound managed capability's effective-state
//     accessors read the data-path owner the manifest names in
//     owner_accessor, and nothing else;
//   - harness_fingerprint.go: the harness's assertion sites per phase, the
//     helpers that implement them and the per-row evidence flags are
//     compared with the base; removing or rewriting one needs a new,
//     owner-approved MGT-001 record in contracts/registry.yaml.
//
// Both are syntactic (go/parser only, no type checking and nothing run), so
// each documents what it can and cannot prove next to its rules.

const (
	// HarnessGlob selects the harness files, relative to the repository
	// root: every file of the behavioural harness is named after it. A file
	// renamed out of the pattern leaves the harness, so its assertions are
	// reported as removed.
	HarnessGlob = "mgmt_surface_*_test.go"
	// HarnessContract is the product contract whose amended/retired records
	// in contracts/registry.yaml may excuse a fingerprint shrink.
	HarnessContract = "MGT-001"
	// RegistryPath is the product contracts registry.
	RegistryPath = "contracts/registry.yaml"
)

// HarnessInput is the behavioural harness's source at head and base, the
// head product package that declares the data-path owners, and the product
// contracts registry at head and base (its new MGT-001 records may excuse a
// fingerprint shrink).
type HarnessInput struct {
	// Head and Base map each harness file (HarnessGlob, repository-relative)
	// to its content; Base is nil when the base has no harness.
	Head, Base map[string][]byte
	// Product maps each non-test Go file of the head's root package to its
	// content: the owner_accessor variables must be declared there.
	Product map[string][]byte
	// RegistryHead and RegistryBase are contracts/registry.yaml (nil when
	// absent).
	RegistryHead, RegistryBase []byte
	// Problems are refusals found while reading the head (a harness file that
	// is not a regular file).
	Problems []string
}

// ReadHarnessTree reads the head side of a HarnessInput from the working tree
// repo: the harness files, the root package's non-test Go files and the
// registry. A harness file that is not a regular file is refused (reported
// in Problems), never followed.
func ReadHarnessTree(repo string) (*HarnessInput, error) {
	in := &HarnessInput{Head: map[string][]byte{}, Product: map[string][]byte{}}
	entries, err := os.ReadDir(repo)
	if err != nil {
		return nil, fmt.Errorf("surface: read the repository root: %w", err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		harness, _ := filepath.Match(HarnessGlob, name)
		if !harness && strings.HasSuffix(name, "_test.go") {
			continue
		}
		if !e.Type().IsRegular() {
			if harness {
				in.Problems = append(in.Problems, "harness file "+name+" is not a regular file: it is refused, not followed")
			}
			continue
		}
		b, err := os.ReadFile(filepath.Join(repo, name)) // #nosec G304 -- a regular file directly in the checkout root
		if err != nil {
			return nil, fmt.Errorf("surface: read %s: %w", name, err)
		}
		if harness {
			in.Head[name] = b
		} else {
			in.Product[name] = b
		}
	}
	reg, err := os.ReadFile(filepath.Join(repo, RegistryPath)) // #nosec G304 -- a fixed path in the checkout
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("surface: read %s: %w", RegistryPath, err)
	}
	in.RegistryHead = reg
	return in, nil
}

// harnessSrc is the parsed harness file set: every top-level declaration by
// name, so references resolve the way the Go compiler would within one
// package (methods by name: a conservative over-approximation).
type harnessSrc struct {
	fset    *token.FileSet
	src     map[*ast.File][]byte
	names   map[*ast.File]string
	files   []*ast.File // sorted by name
	pkg     string
	funcs   map[string]*ast.FuncDecl   // top-level functions (no receiver)
	methods map[string][]*ast.FuncDecl // methods by name
	fileOf  map[*ast.FuncDecl]*ast.File
	consts  map[string]string // top-level constants -> literal text ("" when not a single literal)
	vars    map[string]bool
	types   map[string]bool
}

// parseHarness parses the harness files. A file that does not parse is a
// problem: an unreadable harness proves nothing.
func parseHarness(files map[string][]byte) (hs *harnessSrc, problems []string) {
	hs = &harnessSrc{fset: token.NewFileSet(), src: map[*ast.File][]byte{}, names: map[*ast.File]string{},
		funcs: map[string]*ast.FuncDecl{}, methods: map[string][]*ast.FuncDecl{}, fileOf: map[*ast.FuncDecl]*ast.File{},
		consts: map[string]string{}, vars: map[string]bool{}, types: map[string]bool{}}
	for _, name := range sortedMapKeys(files) {
		f, err := parser.ParseFile(hs.fset, name, files[name], parser.SkipObjectResolution)
		if err != nil {
			problems = append(problems, "harness file "+name+" does not parse: "+err.Error())
			continue
		}
		if hs.pkg == "" {
			hs.pkg = f.Name.Name
		} else if f.Name.Name != hs.pkg {
			problems = append(problems, fmt.Sprintf("harness file %s is in package %s, not %s: the harness must be one package", name, f.Name.Name, hs.pkg))
			continue
		}
		hs.files = append(hs.files, f)
		hs.src[f], hs.names[f] = files[name], name
		hs.index(f)
	}
	return hs, problems
}

func (hs *harnessSrc) index(f *ast.File) {
	for _, d := range f.Decls {
		switch x := d.(type) {
		case *ast.FuncDecl:
			hs.fileOf[x] = f
			if x.Recv == nil {
				hs.funcs[x.Name.Name] = x
			} else {
				hs.methods[x.Name.Name] = append(hs.methods[x.Name.Name], x)
			}
		case *ast.GenDecl:
			hs.indexGen(x)
		}
	}
}

func (hs *harnessSrc) indexGen(gd *ast.GenDecl) {
	for _, sp := range gd.Specs {
		switch s := sp.(type) {
		case *ast.TypeSpec:
			hs.types[s.Name.Name] = true
		case *ast.ValueSpec:
			for i, n := range s.Names {
				if gd.Tok != token.CONST {
					hs.vars[n.Name] = true
					continue
				}
				hs.consts[n.Name] = ""
				if len(s.Values) == len(s.Names) {
					if lit, ok := s.Values[i].(*ast.BasicLit); ok {
						hs.consts[n.Name] = lit.Value
					}
				}
			}
		}
	}
}

// imports maps a file's import names to their paths.
func imports(f *ast.File) map[string]string {
	out := map[string]string{}
	for _, im := range f.Imports {
		p, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			continue
		}
		name := p[strings.LastIndex(p, "/")+1:]
		if im.Name != nil {
			name = im.Name.Name
		}
		out[name] = p
	}
	return out
}

// pos renders a node's position as file:line.
func (hs *harnessSrc) pos(n ast.Node) string {
	p := hs.fset.Position(n.Pos())
	return fmt.Sprintf("%s:%d", p.Filename, p.Line)
}

// bindingFile returns the harness file that declares the binding table.
func (hs *harnessSrc) bindingFile() *ast.File {
	if fd := hs.funcs[bindingFunc]; fd != nil {
		return hs.fileOf[fd]
	}
	return nil
}

// tableRows returns the binding table's row literals by capability id, in
// table order (nil when the table cannot be read; CheckBindings reports why).
func tableRows(f *ast.File) (ids []string, rows map[string]*ast.CompositeLit) {
	if f == nil {
		return nil, nil
	}
	table, msg := bindingTable(f)
	if msg != "" {
		return nil, nil
	}
	rows = map[string]*ast.CompositeLit{}
	for _, el := range table.Elts {
		row, ok := el.(*ast.CompositeLit)
		if !ok {
			continue
		}
		if id := readRow(row).id; id != "" && rows[id] == nil {
			ids = append(ids, id)
			rows[id] = row
		}
	}
	sort.Strings(ids)
	return ids, rows
}

// engineLiteral resolves a row's Engine to the composite literal its
// constructor returns. The only recognised shape is a call, without
// arguments, of a top-level harness function whose body is constant
// declarations followed by `return <composite literal>`: anything else could
// carry state the accessors close over, so it is refused (fail closed).
func (hs *harnessSrc) engineLiteral(row *ast.CompositeLit) (lit *ast.CompositeLit, ctor *ast.FuncDecl, consts map[string]bool, problem string) {
	ctor, problem = hs.engineCtor(keyed(row)["Engine"])
	if problem != "" {
		return nil, nil, nil, problem
	}
	stmts := ctor.Body.List
	consts, ok := ctorConsts(stmts)
	if !ok {
		return nil, nil, nil, "Engine constructor " + ctor.Name.Name + " has a statement other than constant declarations before its return"
	}
	if lit, ok = lastReturnLiteral(stmts); !ok {
		return nil, nil, nil, "Engine constructor " + ctor.Name.Name + " does not end in `return <composite literal>`"
	}
	return lit, ctor, consts, ""
}

// engineCtor resolves `Engine: name()`.
func (hs *harnessSrc) engineCtor(e ast.Expr) (ctor *ast.FuncDecl, problem string) {
	if e == nil {
		return nil, "the row has no Engine"
	}
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return nil, "Engine is not a call of an engine constructor without arguments"
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok {
		return nil, "Engine is not a call of an engine constructor without arguments"
	}
	ctor = hs.funcs[id.Name]
	if ctor == nil || ctor.Body == nil || len(ctor.Type.Params.List) != 0 {
		return nil, "Engine constructor " + id.Name + " is not a top-level harness function without parameters"
	}
	return ctor, ""
}

// ctorConsts returns the constants declared before a constructor's final
// statement, and false when any other statement precedes it.
func ctorConsts(stmts []ast.Stmt) (map[string]bool, bool) {
	consts := map[string]bool{}
	for i := 0; i+1 < len(stmts); i++ {
		ds, ok := stmts[i].(*ast.DeclStmt)
		if !ok {
			return nil, false
		}
		gd, ok := ds.Decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			return nil, false
		}
		for _, sp := range gd.Specs {
			for _, n := range sp.(*ast.ValueSpec).Names {
				consts[n.Name] = true
			}
		}
	}
	return consts, true
}

func lastReturnLiteral(stmts []ast.Stmt) (*ast.CompositeLit, bool) {
	if len(stmts) == 0 {
		return nil, false
	}
	ret, ok := stmts[len(stmts)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil, false
	}
	lit, ok := ret.Results[0].(*ast.CompositeLit)
	return lit, ok
}
