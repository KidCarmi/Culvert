package main

// mgmt_surface_invariants_test.go — the internal-invariant non-disclosure
// crawler of the Management Surface Contract (ADR-0066 §5.1, product contract
// MGT-001). The internal_invariant class forbids an api_read surface: a value
// only code writes must not be returned by an admin read. The gate checks that
// statically (no declared read route, no configSurfaces door); this test checks
// it behaviourally, so an existing route that returns such a value fails with
// no declaration anywhere.
//
// It reads contracts/management-surface.yaml at test time and seeds every
// `surface:` claim of every internal_invariant capability with a fresh,
// distinctive value written into the field's real owner through the claim's
// configSurfaces bindings (the live ConfigSnapshot through the HA replication
// door, admin_settings.json through the production load). It then crawls the
// whole admin read surface with the secret crawler's machinery
// (mgmt_surface_crawler_test.go: every uiRoutes GET, the no-input diagnose
// verbs, a downloaded and unpacked support bundle) and fails on any response
// carrying a seeded value in its JSON-encoded or text form. A claim it cannot
// seed fails the test; nothing is skipped.

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/contracts/surface"
	"github.com/KidCarmi/Culvert/internal/provenance"
)

// mgmtInvariantField is one seeded field: a configSurfaces binding of an
// internal_invariant claim (or of the detector control).
type mgmtInvariantField struct {
	claim      string // the manifest claim, surface:proxy:<row id>
	capability string // the claiming capability; mgmtInvariantControlCap for the control
	structName string // the binding's owner struct
	field      string // the binding's Go field
	jsonKey    string // the field's JSON key in its owner's encoding
	goType     string // the field's declared Go type
	value      json.RawMessage
	canary     mgmtCanary
}

const (
	// mgmtInvariantControlCap labels a detector control (mgmtInvariantControls).
	mgmtInvariantControlCap = "detector control"
	// mgmtInvariantMinFetched is a floor under the crawl's size, beside the
	// exact route-table count requireMgmtCrawlCoverage checks.
	mgmtInvariantMinFetched = 150
)

// mgmtInvariantControls names one detector control per seeded owner struct: a
// field that is NOT an internal invariant and that an admin read is known to
// return. It is seeded and crawled like an invariant, and the crawl must find
// it, so a manifest with no internal_invariant claim (or a broken resolution,
// seed, crawl or match for that owner) cannot pass vacuously.
var mgmtInvariantControls = map[string]string{
	// GET /api/cluster/convergence reports it as cp_version.
	"ConfigSnapshot": "surface:proxy:snapshot_version",
	// GET /api/decryption/redaction and /api/traffic/redaction report it.
	"AdminSettings": "surface:proxy:traffic_key_rotation_seq",
}

// mgmtInvariantSeeders writes each owner struct's seeded fields into the
// owner and registers their restoration; mgmtInvariantReaders reads the
// owner's current encodings back (the positive control). A binding struct
// with no entry cannot be seeded generically and fails the test.
var (
	mgmtInvariantSeeders = map[string]func(*testing.T, []*mgmtInvariantField){
		"ConfigSnapshot": mgmtSeedSnapshotInvariants,
		"AdminSettings":  mgmtSeedAdminSettingsInvariants,
	}
	mgmtInvariantReaders = map[string]func() (map[string][]byte, error){
		"ConfigSnapshot": mgmtReadSnapshotInvariants,
		"AdminSettings":  mgmtReadAdminSettingsInvariants,
	}
	// mgmtInvariantSeedable refuses a field whose seed in the owner would not
	// reach every reader of its value.
	mgmtInvariantSeedable = map[string]func(*mgmtInvariantField) error{
		"ConfigSnapshot": mgmtSnapshotCapturable,
	}
)

// TestInternalInvariantNonDisclosureCrawler fails when any admin read surface
// returns the value of a field classified internal_invariant in
// contracts/management-surface.yaml.
func TestInternalInvariantNonDisclosureCrawler(t *testing.T) {
	claims, fields := mgmtInvariantFields(t)
	fields = append(fields, mgmtInvariantControlFields(t, fields)...)
	s := newMgmtSession(t)
	s.isolate(t)
	mgmtSeedInvariants(t, fields)
	mgmtRequireInvariantsLive(t, fields, "before the crawl")
	run := mgmtCrawlInvariants(t, s, fields)
	requireMgmtCrawlCoverage(t, run, nil)
	if len(run.fetched) < mgmtInvariantMinFetched {
		t.Errorf("crawled %d requests, at least %d expected: the crawl proves too little", len(run.fetched), mgmtInvariantMinFetched)
	}
	mgmtRequireInvariantsLive(t, fields, "after the crawl")
	for _, f := range run.findings {
		if strings.HasPrefix(f.what, mgmtInvariantControlCap+" ") {
			t.Logf("detector control found, as expected: %s carries %s", f.where, f.what)
			continue
		}
		t.Errorf("internal invariant disclosed: %s carries %s", f.where, f.what)
	}
	mgmtRequireControlsFound(t, run.findings)
	t.Logf("crawled %d requests for %d internal_invariant surface claim(s) (%d seeded field(s) with the control); %d finding(s)",
		len(run.fetched), claims, len(fields), len(run.findings))
}

// mgmtInvariantFields reads the manifest and resolves every surface claim of
// every internal_invariant capability to its seeded fields. It returns the
// number of such claims. A claim that cannot be resolved or seeded fails the
// test (and is left out of the crawl, which still runs).
func mgmtInvariantFields(t *testing.T) (claims int, fields []*mgmtInvariantField) {
	t.Helper()
	data, err := os.ReadFile(surface.ManifestPath)
	if err != nil {
		t.Fatalf("read the manifest: %v", err)
	}
	m, err := surface.ParseManifest(data)
	if err != nil {
		t.Fatalf("parse the manifest: %v", err)
	}
	for i := range m.Capabilities {
		c := &m.Capabilities[i]
		if c.Class != surface.ClassInternalInvariant {
			continue
		}
		for _, claim := range c.Claims {
			kind, _, _ := strings.Cut(claim, ":")
			if kind != surface.KindSurface {
				t.Logf("%s: %s is not a surface claim: this crawler seeds configSurfaces rows only", c.ID, claim)
				continue
			}
			claims++
			fields = append(fields, mgmtResolveInvariant(t, c.ID, claim)...)
		}
	}
	return claims, fields
}

// mgmtInvariantControlFields returns the detector controls' fields, leaving out
// one the manifest already classifies (its finding is then a failure, and the
// control is met by it). Every seeded owner struct must have a control.
func mgmtInvariantControlFields(t *testing.T, fields []*mgmtInvariantField) []*mgmtInvariantField {
	t.Helper()
	classified := map[string]bool{}
	for _, f := range fields {
		classified[f.claim] = true
	}
	var out []*mgmtInvariantField
	for name := range mgmtInvariantSeeders {
		claim := mgmtInvariantControls[name]
		if claim == "" {
			t.Errorf("%s has a seeder but no detector control: nothing proves its seeds reach the crawl", name)
			continue
		}
		if classified[claim] {
			continue
		}
		control := mgmtResolveInvariant(t, mgmtInvariantControlCap, claim)
		for _, f := range control {
			if f.structName != name {
				t.Errorf("the detector control %s is bound to %s, not %s", claim, f.structName, name)
			}
		}
		out = append(out, control...)
	}
	return out
}

// mgmtRequireControlsFound fails for a detector control no finding carries. A
// control is met by its own canary or, when the manifest classifies it, by that
// invariant's (a failure of its own).
func mgmtRequireControlsFound(t *testing.T, findings []mgmtCrawlFinding) {
	t.Helper()
	for name, claim := range mgmtInvariantControls {
		found := false
		for _, f := range findings {
			found = found || strings.Contains(f.what, " "+claim+" (")
		}
		if !found {
			t.Errorf("the %s detector control %s was not found in any crawled response: its resolution, seed, crawl or match is broken (or no route returns it any more: choose another control)", name, claim)
		}
	}
}

// mgmtResolveInvariant resolves one surface claim through its configSurfaces
// row to one seeded field per binding.
func mgmtResolveInvariant(t *testing.T, capability, claim string) []*mgmtInvariantField {
	t.Helper()
	parts := strings.SplitN(claim, ":", 3)
	if len(parts) != 3 || parts[1] != "proxy" {
		t.Errorf("%s: %s: only proxy configSurfaces rows can be seeded", capability, claim)
		return nil
	}
	row := mgmtSurfaceRowByID(parts[2])
	if row == nil {
		t.Errorf("%s: %s names no configSurfaces row", capability, claim)
		return nil
	}
	if len(row.Bindings) == 0 {
		t.Errorf("%s: %s has no binding: there is no owner to seed", capability, claim)
		return nil
	}
	var out []*mgmtInvariantField
	for _, b := range row.Bindings {
		f := &mgmtInvariantField{claim: claim, capability: capability, structName: b.Struct, field: b.Field}
		if err := mgmtDescribeInvariant(f); err != nil {
			t.Errorf("%s: %s cannot be seeded generically: %v", capability, claim, err)
			continue
		}
		out = append(out, f)
	}
	return out
}

func mgmtSurfaceRowByID(id string) *configSurfaceRow {
	for i := range configSurfaces {
		if configSurfaces[i].ID == id {
			return &configSurfaces[i]
		}
	}
	return nil
}

// mgmtDescribeInvariant fills the field's JSON key and Go type (from the
// owner struct's declaration) and a fresh sentinel for it.
func mgmtDescribeInvariant(f *mgmtInvariantField) error {
	if mgmtInvariantSeeders[f.structName] == nil {
		return fmt.Errorf("binding %s.%s: no seeder writes %s", f.structName, f.field, f.structName)
	}
	decl, err := mgmtStructDecl(f.structName)
	if err != nil {
		return err
	}
	gf, ok := decl[f.field]
	if !ok {
		return fmt.Errorf("binding %s.%s: %s declares no field %s", f.structName, f.field, f.structName, f.field)
	}
	if gf.jsonKey == "" {
		return fmt.Errorf("binding %s.%s is not JSON-encoded (json:\"-\")", f.structName, f.field)
	}
	f.jsonKey, f.goType = gf.jsonKey, gf.goType
	if check := mgmtInvariantSeedable[f.structName]; check != nil {
		if err := check(f); err != nil {
			return err
		}
	}
	return mgmtInvariantSentinel(f)
}

// mgmtGoField is one field of a struct declaration.
type mgmtGoField struct {
	jsonKey, goType string
}

// mgmtPkgSrc indexes this package's non-test source (go/parser; the harness
// may not import reflect): struct declarations, top-level functions, and
// aliases of a type another package declares.
type mgmtPkgSrc struct {
	structs map[string]*ast.StructType
	funcs   map[string]*ast.FuncDecl
	aliases map[string]mgmtTypeAlias
}

// mgmtTypeAlias is the target of `type X = pkg.Name`.
type mgmtTypeAlias struct {
	importPath, name string
}

const mgmtModulePath = "github.com/KidCarmi/Culvert/"

var mgmtPkg *mgmtPkgSrc

func mgmtPackageSource() (*mgmtPkgSrc, error) {
	if mgmtPkg != nil {
		return mgmtPkg, nil
	}
	pkg, err := mgmtParsePackage(".")
	if err != nil {
		return nil, err
	}
	mgmtPkg = pkg
	return pkg, nil
}

// mgmtParsePackage indexes the non-test source of the package in dir.
func mgmtParsePackage(dir string) (*mgmtPkgSrc, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, fmt.Errorf("list the package in %s: %w", dir, err)
	}
	pkg := &mgmtPkgSrc{structs: map[string]*ast.StructType{}, funcs: map[string]*ast.FuncDecl{}, aliases: map[string]mgmtTypeAlias{}}
	fset := token.NewFileSet()
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", p, err)
		}
		for _, d := range file.Decls {
			mgmtIndexDecl(pkg, file, d)
		}
	}
	return pkg, nil
}

func mgmtIndexDecl(pkg *mgmtPkgSrc, file *ast.File, d ast.Decl) {
	switch x := d.(type) {
	case *ast.FuncDecl:
		if x.Recv == nil {
			pkg.funcs[x.Name.Name] = x
		}
	case *ast.GenDecl:
		for _, sp := range x.Specs {
			if ts, ok := sp.(*ast.TypeSpec); ok {
				mgmtIndexType(pkg, file, ts)
			}
		}
	}
}

func mgmtIndexType(pkg *mgmtPkgSrc, file *ast.File, ts *ast.TypeSpec) {
	switch x := ts.Type.(type) {
	case *ast.StructType:
		pkg.structs[ts.Name.Name] = x
	case *ast.SelectorExpr:
		id, ok := x.X.(*ast.Ident)
		if ok && ts.Assign.IsValid() {
			pkg.aliases[ts.Name.Name] = mgmtTypeAlias{importPath: mgmtImportPath(file, id.Name), name: x.Sel.Name}
		}
	}
}

// mgmtImportPath is the import path file knows as name, "" when none is.
func mgmtImportPath(file *ast.File, name string) string {
	for _, im := range file.Imports {
		path, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			continue
		}
		local := path[strings.LastIndex(path, "/")+1:]
		if im.Name != nil {
			local = im.Name.Name
		}
		if local == name {
			return path
		}
	}
	return ""
}

// mgmtStructDecl returns the fields of a struct the root package declares, or
// aliases from another package of this module (AdminSettings is
// adminsettings.Settings), with each field's JSON key as encoding/json
// computes it.
func mgmtStructDecl(name string) (map[string]mgmtGoField, error) {
	pkg, err := mgmtPackageSource()
	if err != nil {
		return nil, err
	}
	if st, ok := pkg.structs[name]; ok {
		return mgmtStructFieldsOf(st), nil
	}
	alias, ok := pkg.aliases[name]
	if !ok {
		return nil, fmt.Errorf("no declaration of struct %s in package main", name)
	}
	dir, ok := strings.CutPrefix(alias.importPath, mgmtModulePath)
	if !ok {
		return nil, fmt.Errorf("%s is %s.%s, which this module does not declare", name, alias.importPath, alias.name)
	}
	owner, err := mgmtParsePackage(filepath.FromSlash(dir))
	if err != nil {
		return nil, err
	}
	st, ok := owner.structs[alias.name]
	if !ok {
		return nil, fmt.Errorf("%s is %s.%s, and that package declares no such struct", name, alias.importPath, alias.name)
	}
	return mgmtStructFieldsOf(st), nil
}

// mgmtSnapshotCapture is the function that builds a ConfigSnapshot from the
// live owners. A field it fills is a copy of another owner's value (the
// policy store's version, the HA epoch, the cluster CA's fingerprint): a
// route can return that value from its source, or from a fresh capture as
// POST /api/diagnose/config does, without reading the snapshot, so a seed in
// the snapshot proves nothing about it.
const mgmtSnapshotCapture = "CurrentConfigSnapshot"

// mgmtSnapshotCapturable refuses a ConfigSnapshot field the capture fills.
func mgmtSnapshotCapturable(f *mgmtInvariantField) error {
	captured, err := mgmtCapturedSnapshotFields()
	if err != nil {
		return err
	}
	if captured[f.field] {
		return fmt.Errorf("%s fills ConfigSnapshot.%s from a live owner its binding does not name, so a route reading that owner or a fresh capture would not be crawled against a seed in the snapshot (seed that owner here before classifying it)", mgmtSnapshotCapture, f.field)
	}
	return nil
}

// mgmtCapturedSnapshotFields lists the ConfigSnapshot fields the capture
// fills: keys of a ConfigSnapshot literal and assignments to a field of a
// ConfigSnapshot variable or parameter, in the capture and in every package
// function it calls that takes a *ConfigSnapshot or ConfigSnapshot. It is
// syntactic and over-approximates (a field set anywhere in that reach counts),
// which fails closed.
func mgmtCapturedSnapshotFields() (map[string]bool, error) {
	pkg, err := mgmtPackageSource()
	if err != nil {
		return nil, err
	}
	root := pkg.funcs[mgmtSnapshotCapture]
	if root == nil {
		return nil, fmt.Errorf("no function %s: the capture's fields are unknown", mgmtSnapshotCapture)
	}
	out := map[string]bool{}
	seen := map[*ast.FuncDecl]bool{}
	queue := []*ast.FuncDecl{root}
	for len(queue) > 0 {
		fd := queue[0]
		queue = queue[1:]
		if seen[fd] || fd.Body == nil {
			continue
		}
		seen[fd] = true
		queue = append(queue, mgmtCaptureFieldsIn(pkg, fd, out)...)
	}
	return out, nil
}

// mgmtCaptureFieldsIn records the fields fd fills and returns the package
// functions it calls that take a snapshot.
func mgmtCaptureFieldsIn(pkg *mgmtPkgSrc, fd *ast.FuncDecl, out map[string]bool) []*ast.FuncDecl {
	snaps := map[string]bool{}
	for _, p := range fd.Type.Params.List {
		if mgmtIsSnapshotType(p.Type) {
			for _, n := range p.Names {
				snaps[n.Name] = true
			}
		}
	}
	var callees []*ast.FuncDecl
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			mgmtLiteralKeys(x, out)
		case *ast.ValueSpec:
			if x.Type != nil && mgmtIsSnapshotType(x.Type) {
				for _, id := range x.Names {
					snaps[id.Name] = true
				}
			}
		case *ast.AssignStmt:
			mgmtAssignedFields(x, snaps, out)
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && pkg.funcs[id.Name] != nil && mgmtTakesSnapshot(pkg.funcs[id.Name]) {
				callees = append(callees, pkg.funcs[id.Name])
			}
		}
		return true
	})
	return callees
}

func mgmtIsSnapshotType(e ast.Expr) bool {
	if st, ok := e.(*ast.StarExpr); ok {
		e = st.X
	}
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "ConfigSnapshot"
}

func mgmtTakesSnapshot(fd *ast.FuncDecl) bool {
	for _, p := range fd.Type.Params.List {
		if mgmtIsSnapshotType(p.Type) {
			return true
		}
	}
	return false
}

func mgmtLiteralKeys(cl *ast.CompositeLit, out map[string]bool) {
	if cl.Type == nil || !mgmtIsSnapshotType(cl.Type) {
		return
	}
	for _, e := range cl.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok {
				out[id.Name] = true
			}
		}
	}
}

// mgmtAssignedFields records snap.Field on the left of an assignment, and
// makes a variable defined from a ConfigSnapshot literal a snapshot variable.
func mgmtAssignedFields(as *ast.AssignStmt, snaps, out map[string]bool) {
	for i, lhs := range as.Lhs {
		if sel, ok := lhs.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && snaps[id.Name] {
				out[sel.Sel.Name] = true
			}
			continue
		}
		id, ok := lhs.(*ast.Ident)
		if !ok || i >= len(as.Rhs) {
			continue
		}
		rhs := as.Rhs[i]
		if u, ok := rhs.(*ast.UnaryExpr); ok && u.Op == token.AND {
			rhs = u.X
		}
		if cl, ok := rhs.(*ast.CompositeLit); ok && cl.Type != nil && mgmtIsSnapshotType(cl.Type) {
			snaps[id.Name] = true
		}
	}
}

func mgmtStructFieldsOf(st *ast.StructType) map[string]mgmtGoField {
	out := map[string]mgmtGoField{}
	for _, fl := range st.Fields.List {
		typ := types.ExprString(fl.Type)
		for _, n := range fl.Names {
			out[n.Name] = mgmtGoField{jsonKey: mgmtJSONKey(n.Name, fl.Tag), goType: typ}
		}
	}
	return out
}

// mgmtJSONKey is the key encoding/json gives a field: its json tag's name,
// the field name when the tag names none, "" when the tag is "-".
func mgmtJSONKey(field string, tag *ast.BasicLit) string {
	if tag == nil {
		return field
	}
	raw, err := strconv.Unquote(tag.Value)
	if err != nil {
		return field
	}
	for raw != "" {
		raw = strings.TrimLeft(raw, " ")
		key, rest, ok := strings.Cut(raw, ":")
		if !ok || rest == "" || rest[0] != '"' {
			break
		}
		end := strings.Index(rest[1:], `"`)
		if end < 0 {
			break
		}
		if key == "json" {
			name, _, _ := strings.Cut(rest[1:1+end], ",")
			switch name {
			case "-":
				return ""
			case "":
				return field
			}
			return name
		}
		raw = rest[2+end:]
	}
	return field
}

// mgmtInvariantSentinel gives the field a fresh value nothing else carries,
// shaped for its type so the owner's readers accept it: a 16-digit number for
// an integer, an RFC 3339 instant centuries ahead for a timestamp (a string
// field named ...At), random hex otherwise (sized for a store mirror, see
// mgmtSnapshotMirrors). The forms are what a disclosure could look like.
func mgmtInvariantSentinel(f *mgmtInvariantField) error {
	label := f.capability + " " + f.claim + " (" + f.structName + "." + f.field + ")"
	switch {
	case f.goType == "int" || f.goType == "int64":
		n := 4_000_000_000_000_000 + mgmtRandInt(1_000_000_000_000_000)
		f.value = json.RawMessage(strconv.FormatInt(n, 10))
		f.canary = mgmtCanary{capability: label, forms: map[string]string{"json": string(f.value)}}
	case f.goType == "string" && strings.HasSuffix(f.field, "At"):
		at := time.Date(int(2400+mgmtRandInt(500)), time.Month(1+mgmtRandInt(12)), int(1+mgmtRandInt(28)),
			int(mgmtRandInt(24)), int(mgmtRandInt(60)), int(mgmtRandInt(60)), int(1+mgmtRandInt(999_999_998)), time.UTC)
		text := at.Format(time.RFC3339Nano)
		f.value = json.RawMessage(strconv.Quote(text)) // ASCII: strconv and encoding/json quote it alike
		f.canary = mgmtCanary{capability: label, forms: map[string]string{"json": string(f.value), "rfc3339 seconds": text[:19]}}
	case f.goType == "string":
		size := 32
		if m, ok := mgmtSnapshotMirrors[f.field]; ok && f.structName == "ConfigSnapshot" {
			size = m.size
		}
		raw := make([]byte, size)
		if _, err := rand.Read(raw); err != nil {
			return fmt.Errorf("sentinel: %w", err)
		}
		text := hex.EncodeToString(raw)
		f.value = json.RawMessage(strconv.Quote(text))
		f.canary = mgmtCanary{capability: label, key: raw, forms: map[string]string{
			"hex":       text,
			"base64":    base64.RawStdEncoding.EncodeToString(raw),
			"base64url": base64.RawURLEncoding.EncodeToString(raw),
		}}
	default:
		return fmt.Errorf("binding %s.%s has type %q: no distinctive sentinel shape for it (add one here)", f.structName, f.field, f.goType)
	}
	return nil
}

func mgmtRandInt(n int64) int64 {
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	return v.Int64()
}

// mgmtSeedInvariants seeds every field, grouped by owner struct.
func mgmtSeedInvariants(t *testing.T, fields []*mgmtInvariantField) {
	t.Helper()
	byStruct := mgmtFieldsByStruct(fields)
	for _, name := range mgmtSortedStructs(byStruct) {
		mgmtInvariantSeeders[name](t, byStruct[name])
	}
}

func mgmtFieldsByStruct(fields []*mgmtInvariantField) map[string][]*mgmtInvariantField {
	out := map[string][]*mgmtInvariantField{}
	for _, f := range fields {
		out[f.structName] = append(out[f.structName], f)
	}
	return out
}

func mgmtSortedStructs(m map[string][]*mgmtInvariantField) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// mgmtRequireInvariantsLive is the positive control: each seeded value sits
// in its owner's current encoding, so the crawl ran against it. A seed the
// owner dropped or rewrote fails here instead of passing vacuously.
func mgmtRequireInvariantsLive(t *testing.T, fields []*mgmtInvariantField, when string) {
	t.Helper()
	byStruct := mgmtFieldsByStruct(fields)
	for _, name := range mgmtSortedStructs(byStruct) {
		views, err := mgmtInvariantReaders[name]()
		if err != nil {
			t.Errorf("%s: read %s back: %v", when, name, err)
			continue
		}
		for _, view := range mgmtSortedViewNames(views) {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(views[view], &m); err != nil {
				t.Errorf("%s: decode %s: %v", when, view, err)
				continue
			}
			for _, f := range byStruct[name] {
				if !bytes.Equal(m[f.jsonKey], f.value) {
					t.Errorf("%s: %s %s holds %s, not the seeded %s: the crawl would prove nothing for %s",
						when, view, f.jsonKey, m[f.jsonKey], f.value, f.claim)
				}
			}
		}
	}
}

func mgmtSortedViewNames(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// mgmtPatchJSON sets each field's JSON key to its seeded value in an encoded
// object (an empty base is an empty object).
func mgmtPatchJSON(base []byte, fields []*mgmtInvariantField) ([]byte, error) {
	m := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(base)) > 0 {
		if err := json.Unmarshal(base, &m); err != nil {
			return nil, fmt.Errorf("decode: %w", err)
		}
	}
	for _, f := range fields {
		m[f.jsonKey] = f.value
	}
	out, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	return out, nil
}

// ── ConfigSnapshot ─────────────────────────────────────────────────────────

// mgmtSnapshotMirror is a ConfigSnapshot field whose served value the store
// derives from its own commit record rather than the snapshot: the seed
// installs the sentinel there too, so a route reading the served copy is
// crawled against it.
type mgmtSnapshotMirror struct {
	size    int
	install func(st *ConfigStore, raw []byte)
}

var mgmtSnapshotMirrors = map[string]mgmtSnapshotMirror{
	// The commit stamps Lineage from the lineage the store holds.
	"Lineage": {size: len(ancestry.Lineage{}), install: func(st *ConfigStore, raw []byte) {
		var l ancestry.Lineage
		copy(l[:], raw)
		st.mu.Lock()
		st.lineage = l
		st.mu.Unlock()
	}},
	"Digest": {size: provenance.DigestSize, install: func(st *ConfigStore, raw []byte) {
		var d [provenance.DigestSize]byte
		copy(d[:], raw)
		st.mu.Lock()
		st.digest = d
		st.mu.Unlock()
	}},
	"ProvenanceTag": {size: provenance.TagSize, install: func(st *ConfigStore, raw []byte) {
		var tg [provenance.TagSize]byte
		copy(tg[:], raw)
		st.mu.Lock()
		st.tag, st.tagged = tg, true
		if st.digest == ([provenance.DigestSize]byte{}) {
			// A tag is served only beside a digest.
			st.digest = [provenance.DigestSize]byte{0x4d, 0x47, 0x54}
		}
		st.mu.Unlock()
	}},
}

// mgmtSeedSnapshotInvariants installs the seeded values in the live
// committed snapshot through the HA replication door (seedReplicatedSnapshot
// takes a leader's snapshot verbatim, meta fields included, and folds its
// version into the store's counter), then each field's store mirror. The
// store is the fresh one isolate installed, restored by its cleanup.
func mgmtSeedSnapshotInvariants(t *testing.T, fields []*mgmtInvariantField) {
	t.Helper()
	st := globalConfigStore
	base, err := json.Marshal(st.Get())
	if err != nil {
		t.Fatalf("encode the committed snapshot: %v", err)
	}
	patched, err := mgmtPatchJSON(base, fields)
	if err != nil {
		t.Fatalf("seed the committed snapshot: %v", err)
	}
	var snap ConfigSnapshot
	if err := json.Unmarshal(patched, &snap); err != nil {
		t.Fatalf("decode the seeded snapshot: %v", err)
	}
	st.seedReplicatedSnapshot(snap)
	for _, f := range fields {
		if m, ok := mgmtSnapshotMirrors[f.field]; ok {
			m.install(st, f.canary.key)
		}
	}
}

// mgmtReadSnapshotInvariants returns the committed snapshot and the served
// copy (what GetConfig serves), each encoded.
func mgmtReadSnapshotInvariants() (map[string][]byte, error) {
	st := globalConfigStore
	committed, err := json.Marshal(st.Get())
	if err != nil {
		return nil, fmt.Errorf("encode the committed snapshot: %w", err)
	}
	served, err := json.Marshal(st.servedSnapshot())
	if err != nil {
		return nil, fmt.Errorf("encode the served snapshot: %w", err)
	}
	return map[string][]byte{"the committed snapshot": committed, "the served snapshot": served}, nil
}

// ── AdminSettings ──────────────────────────────────────────────────────────

// mgmtSeedAdminSettingsInvariants writes the seeded values into
// <dataDir>/admin_settings.json, the production layout every file reader
// (backup, support bundle) uses, on top of the production rebuild of the live
// state, and loads it through the production boot door (LoadAdminSettings),
// so the in-memory holders take them too. The cleanup writes the unseeded
// rebuild back and loads it again.
func mgmtSeedAdminSettingsInvariants(t *testing.T, fields []*mgmtInvariantField) {
	t.Helper()
	if dataDir == "" {
		t.Fatal("no data directory: admin_settings.json has no place to be seeded")
	}
	path := filepath.Join(dataDir, "admin_settings.json")
	withAdminSettingsDurableState(t)
	swapAdminSettingsPath(t, path)
	if err := SaveAdminSettings(); err != nil {
		t.Fatalf("write the live admin settings: %v", err)
	}
	base, err := os.ReadFile(path) // #nosec G304 -- the per-test data directory
	if err != nil {
		t.Fatalf("read the live admin settings: %v", err)
	}
	t.Cleanup(func() {
		adminSettingsSaveWG.Wait()
		if err := os.WriteFile(path, base, 0o600); err != nil { // #nosec G703 -- the per-test data directory
			t.Errorf("restore admin settings: %v", err)
			return
		}
		LoadAdminSettings(path)
	})
	patched, err := mgmtPatchJSON(base, fields)
	if err != nil {
		t.Fatalf("seed admin settings: %v", err)
	}
	if err := os.WriteFile(path, patched, 0o600); err != nil { // #nosec G703 -- the per-test data directory
		t.Fatalf("write the seeded admin settings: %v", err)
	}
	LoadAdminSettings(path)
}

// mgmtReadAdminSettingsInvariants returns admin_settings.json as it is now.
func mgmtReadAdminSettingsInvariants() (map[string][]byte, error) {
	adminSettingsSaveWG.Wait()
	path := currentAdminSettingsPath()
	data, err := os.ReadFile(path) // #nosec G304 -- the per-test data directory
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return map[string][]byte{"admin_settings.json": data}, nil
}

// ── Crawl ──────────────────────────────────────────────────────────────────

// mgmtCrawlInvariants crawls the whole admin read surface once with every
// seeded value in place, with the secret crawler's own targets, fetcher and
// scanner: the read-like exports (which also create and approve the support
// bundle) and then every uiRoutes path that admits GET.
func mgmtCrawlInvariants(t *testing.T, s *mgmtSession, fields []*mgmtInvariantField) *mgmtCrawlRun {
	t.Helper()
	run := &mgmtCrawlRun{fetched: map[string]int{}}
	for _, f := range fields {
		run.canaries = append(run.canaries, f.canary)
	}
	c := newMgmtCrawler(s, s.fx.loginAs(e2eAdminUser, e2eAdminPass))
	ctx := t.Context()
	bundleID := run.exports(ctx, c)
	for _, tg := range mgmtCrawlGETTargets(bundleID) {
		run.do(ctx, c, tg.method, tg.path, nil)
	}
	return run
}
