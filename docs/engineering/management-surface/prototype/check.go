package main

// The Management Surface Contract checker (prototype).
//
// Inputs: the head manifest, the BASE manifest (from the merge base, read by
// the trusted workflow), the discovered declarations of the head tree, the
// live route table (discovered) and, optionally, an approvals file the
// trusted workflow builds from GitHub reviews. Class requirements live in
// THIS CODE (built from the base branch), never in the manifest, so a pull
// request cannot introduce a laxer class.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

type TestRef struct {
	File string `yaml:"file"`
	Name string `yaml:"name"`
}

type Capability struct {
	ID        string             `yaml:"id"`
	Class     string             `yaml:"class"`
	Owner     string             `yaml:"owner"`
	Claims    []string           `yaml:"claims"`
	Surfaces  map[string]string  `yaml:"surfaces"`
	Tests     map[string]TestRef `yaml:"tests"`
	Rationale string             `yaml:"rationale"`
	Doc       string             `yaml:"doc"`
	// ApprovalExpires is the last date the owner's signature may be USED to
	// enter a low-requirement class. It is part of the signed digest, so an
	// archived signature cannot be replayed after it (ASTRA round 1).
	ApprovalExpires string `yaml:"approval_expires"`
}

type Debt struct {
	Capability string   `yaml:"capability"`
	Missing    []string `yaml:"missing"`
	RootCause  string   `yaml:"root_cause"`
}

type Exemption struct {
	ID      string   `yaml:"id"`
	Claims  []string `yaml:"claims"`
	Reason  string   `yaml:"reason"`
	Owner   string   `yaml:"owner"`
	Expires string   `yaml:"expires"`
}

type Tool struct {
	Path   string `yaml:"path"`
	Reason string `yaml:"reason"`
}

type Record struct {
	ID     string `yaml:"id"`
	Reason string `yaml:"reason"`
}

type Manifest struct {
	Version      int          `yaml:"version"`
	Owners       []string     `yaml:"owners"`
	Tools        []Tool       `yaml:"tools"`
	Capabilities []Capability `yaml:"capabilities"`
	Debt         []Debt       `yaml:"debt"`
	Exemptions   []Exemption  `yaml:"exemptions"`
	Amended      []Record     `yaml:"amended"`
	Retired      []Record     `yaml:"retired"`
}

// classRule is the fixed, code-owned policy for one class.
type classRule struct {
	requiredSurfaces  []string
	forbiddenSurfaces []string
	requiredTests     []string
	claimKinds        []string // allowed declaration kinds; empty = any
	needRationale     bool
	needDoc           bool
}

var classes = map[string]classRule{
	"customer_managed": {
		requiredSurfaces: []string{"api_read", "api_write", "gui", "effective_state"},
		requiredTests:    []string{"applies", "rbac", "audit", "persists", "invalid", "gui"},
	},
	"advanced_admin": {
		requiredSurfaces: []string{"api_read", "api_write", "effective_state"},
		requiredTests:    []string{"applies", "rbac", "audit", "persists", "invalid"},
	},
	"bootstrap": {
		forbiddenSurfaces: []string{"api_write", "gui"},
		requiredSurfaces:  []string{"effective_state"},
		claimKinds:        []string{"env", "flag", "file"},
		needDoc:           true,
	},
	"internal_invariant": {
		forbiddenSurfaces: []string{"api_read", "api_write", "gui"},
		needRationale:     true,
	},
	"secret": {
		forbiddenSurfaces: []string{"api_read", "gui"},
		requiredTests:     []string{"redacted"},
		needDoc:           true,
	},
	"break_glass": {
		forbiddenSurfaces: []string{"api_write", "gui"},
		requiredSurfaces:  []string{"effective_state"},
		requiredTests:     []string{"surfaced"},
		claimKinds:        []string{"env", "flag"},
		needRationale:     true,
		needDoc:           true,
	},
	"readonly_state": {
		requiredSurfaces:  []string{"api_read"},
		forbiddenSurfaces: []string{"api_write"},
		claimKinds:        []string{"route"}, // a setting is never "status" (ASTRA round 1)
	},
	// dependency claims a module that executes in a product binary but lies
	// outside the checkout, so discovery does not analyse it (ASTRA round 4).
	// It is a low-requirement class: adding one needs a signed approval.
	"dependency": {
		claimKinds:    []string{"module"},
		needRationale: true,
	},
	// unclassified is the migration class: it exists only to carry the
	// baseline of declarations that predate the contract. It may never be
	// introduced (compareBase rejects a new or grown unclassified entry) and
	// carries no requirements; reclassifying out of it is always allowed.
	"unclassified": {},
	"operational_action": {
		requiredSurfaces: []string{"api_write"},
		requiredTests:    []string{"rbac", "audit"},
		claimKinds:       []string{"route"},
	},
}

const maxExemptionDays = 180

func parseManifest(b []byte) (*Manifest, error) {
	var m Manifest
	if err := yaml.UnmarshalWithOptions(b, &m, yaml.DisallowUnknownField()); err != nil {
		return nil, err
	}
	return &m, nil
}

type routeInfo struct{ method, path string }

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	repo := fs.String("repo", ".", "head tree")
	manifestPath := fs.String("manifest", "contracts/management-surface.yaml", "relative to repo")
	baseRev := fs.String("base", "", "git revision of the base manifest (optional)")
	approvals := fs.String("approvals", "", "file of approved exemption digests, one per line (built by the trusted workflow)")
	feFile := fs.String("frontend", "", "frontend extractor TSV (optional)")
	bindFile := fs.String("bindings", "", "Go file holding the behavioural binding table (var mgmtBindings or bindings); absolute or repo-relative")
	spec := fs.String("openapi", "api/openapi/openapi.yaml", "OpenAPI spec, relative to repo ('' to skip)")
	today := fs.String("today", time.Now().UTC().Format("2006-01-02"), "date for expiry checks")
	_ = fs.Parse(args)

	mp := *manifestPath
	if !filepath.IsAbs(mp) {
		mp = filepath.Join(*repo, mp)
	}
	headB, err := os.ReadFile(mp)
	if err != nil {
		fmt.Println("FAIL manifest missing:", err)
		return 1
	}
	head, err := parseManifest(headB)
	if err != nil {
		fmt.Println("FAIL manifest does not parse:", err)
		return 1
	}
	var base *Manifest
	if *baseRev != "" {
		out, err := exec.CommandContext(context.Background(), "git", "-C", *repo, "show", *baseRev+":"+*manifestPath).Output()
		if err == nil {
			base, err = parseManifest(out)
			if err != nil {
				fmt.Println("FAIL base manifest does not parse:", err)
				return 1
			}
		}
	}
	decls, issues, err := discover(*repo, defaultProducts)
	if err != nil {
		fmt.Println("FAIL discovery:", err)
		return 1
	}
	for _, i := range issues {
		fmt.Println("FAIL discovery incomplete:", i)
	}
	approved := map[string]bool{}
	if *approvals != "" {
		b, _ := os.ReadFile(*approvals)
		for _, l := range strings.Fields(string(b)) {
			approved[l] = true
		}
	}
	problems := check(head, base, decls, os.DirFS(*repo), approved, *today)
	if *feFile != "" {
		fe, err := loadFrontend(*feFile)
		if err != nil {
			fmt.Println("FAIL frontend extract:", err)
			return 1
		}
		feTests = fe.tests
		problems = append(problems, checkFrontend(fe, head, decls)...)
		problems = append(problems, recheckTSTests(head)...)
	}
	if *bindFile != "" {
		bf := *bindFile
		if !filepath.IsAbs(bf) {
			bf = filepath.Join(*repo, bf)
		}
		problems = append(problems, checkBindings(head, bf)...)
		if base != nil && *baseRev != "" && !filepath.IsAbs(*bindFile) {
			baseSrc, err := exec.CommandContext(context.Background(), "git", "-C", *repo, "show", *baseRev+":"+*bindFile).Output()
			headSrc, herr := os.ReadFile(bf)
			if err == nil && herr == nil {
				problems = append(problems, compareBindingVectors(baseSrc, headSrc, newRecordIDs(base, head))...)
			}
		}
	}
	if *spec != "" {
		problems = append(problems, checkOpenAPI(os.DirFS(*repo), *spec, head)...)
	}
	if len(issues) > 0 {
		problems = append(problems, "discovery reported load errors")
	}
	for _, p := range problems {
		fmt.Println("FAIL", p)
	}
	if len(problems) > 0 {
		fmt.Printf("%d problem(s)\n", len(problems))
		return 1
	}
	fmt.Printf("management surface contract: %d declarations, %d capabilities, %d debt entries, sound\n",
		len(decls), len(head.Capabilities), len(head.Debt))
	return 0
}

func check(head, base *Manifest, decls []Decl, tree fsFS, approved map[string]bool, today string) []string {
	var p []string
	bad := func(f string, a ...any) { p = append(p, fmt.Sprintf(f, a...)) }
	if head.Version != 1 {
		bad("manifest version %d unsupported", head.Version)
	}
	// Owners and tool list are read from the BASE when there is one: a PR
	// cannot make itself an owner, or reclassify a product binary as a tool.
	ref := head
	if base != nil {
		ref = base
	}
	owners := set(ref.Owners)
	tools := map[string]bool{}
	for _, t := range ref.Tools {
		tools[t.Path] = true
	}

	// Index declarations.
	declByID := map[string]Decl{}
	routes := map[string]bool{}
	for _, d := range decls {
		declByID[d.ID()] = d
		if d.Kind == "route" {
			routes[d.Component+":"+d.Key] = true
		}
	}
	claimedBy := map[string]string{}
	claim := func(owner string, ids []string) {
		for _, id := range ids {
			if prev, ok := claimedBy[id]; ok {
				bad("%s: declaration %s already claimed by %s", owner, id, prev)
			}
			claimedBy[id] = owner
			if _, ok := declByID[id]; !ok {
				bad("%s: claims %s, which no longer exists in the product (stale claim)", owner, id)
			}
		}
	}

	debtFor := map[string]map[string]bool{}
	for _, d := range head.Debt {
		debtFor[d.Capability] = set(d.Missing)
	}

	seenCap := map[string]bool{}
	for i := range head.Capabilities {
		c := &head.Capabilities[i]
		if seenCap[c.ID] {
			bad("%s: duplicate capability", c.ID)
		}
		seenCap[c.ID] = true
		rule, ok := classes[c.Class]
		if !ok {
			bad("%s: class %q is not a known class", c.ID, c.Class)
			continue
		}
		if !owners[c.Owner] {
			bad("%s: owner %q is not an accountable owner listed in the base manifest", c.ID, c.Owner)
		}
		if len(c.Claims) == 0 && c.Class != "operational_action" && c.Class != "readonly_state" {
			bad("%s: claims no declaration", c.ID)
		}
		claim(c.ID, c.Claims)
		for _, cl := range c.Claims {
			if len(rule.claimKinds) > 0 && !set(rule.claimKinds)[strings.SplitN(cl, ":", 2)[0]] {
				bad("%s: class %s may not be declared through %s", c.ID, c.Class, cl)
			}
		}
		debt := debtFor[c.ID]
		for _, s := range rule.requiredSurfaces {
			if c.Surfaces[s] == "" && !debt[s] {
				bad("%s: %s capability has no %s surface", c.ID, c.Class, s)
			}
		}
		for _, s := range rule.forbiddenSurfaces {
			if c.Surfaces[s] != "" {
				bad("%s: %s capability must not have a %s surface (exposure of an internal or secret control)", c.ID, c.Class, s)
			}
		}
		for name, s := range c.Surfaces {
			if strings.HasPrefix(name, "api_") || name == "effective_state" {
				if !routes[s] {
					bad("%s: surface %s names route %q, which is not registered", c.ID, name, s)
				}
			}
		}
		for _, t := range rule.requiredTests {
			if _, ok := c.Tests[t]; !ok && !debt["tests."+t] {
				bad("%s: %s capability has no %q behavioural test", c.ID, c.Class, t)
			}
		}
		for kind, t := range c.Tests {
			if msg := checkTest(tree, t); msg != "" {
				bad("%s: test %s: %s", c.ID, kind, msg)
			}
		}
		if rule.needRationale && strings.TrimSpace(c.Rationale) == "" {
			bad("%s: %s capability needs a rationale", c.ID, c.Class)
		}
		if rule.needDoc {
			if c.Doc == "" {
				bad("%s: %s capability needs an operator doc reference", c.ID, c.Class)
			} else if _, err := fsStat(tree, strings.SplitN(c.Doc, "#", 2)[0]); err != nil {
				bad("%s: doc %q does not exist", c.ID, c.Doc)
			}
		}
	}
	for _, d := range head.Debt {
		if !seenCap[d.Capability] {
			bad("debt for unknown capability %s", d.Capability)
		}
	}

	// Classes with few or no surface requirements are exemptions in
	// disguise: entering one (new capability, class change, or new claims)
	// needs the same owner approval as an exemption, bound to the content.
	if base != nil {
		bc := map[string]*Capability{}
		for i := range base.Capabilities {
			bc[base.Capabilities[i].ID] = &base.Capabilities[i]
		}
		for i := range head.Capabilities {
			c := &head.Capabilities[i]
			if !exemptingClasses[c.Class] {
				continue
			}
			b := bc[c.ID]
			grew := b == nil || b.Class != c.Class
			if b != nil {
				for _, cl := range c.Claims {
					if !set(b.Claims)[cl] {
						grew = true
					}
				}
			}
			if !grew {
				continue
			}
			if msg := approvalWindow(c.ApprovalExpires, today); msg != "" {
				bad("%s: entering low-requirement class %s: approval_expires %s", c.ID, c.Class, msg)
			}
			if !approved[capabilityDigest(c)] {
				bad("%s: entering low-requirement class %s needs an owner approval bound to digest %s", c.ID, c.Class, capabilityDigest(c))
			}
		}
	}
	// An internal invariant cannot be one that operators are told to set.
	for i := range head.Capabilities {
		c := &head.Capabilities[i]
		if c.Class != "internal_invariant" {
			continue
		}
		for _, cl := range c.Claims {
			if where := operatorMentions(tree, leafKey(cl)); where != "" {
				bad("%s: %s is documented to operators in %s, so it is not an internal invariant", c.ID, cl, where)
			}
		}
	}

	// Exemptions: bounded, owned, approved.
	for _, e := range head.Exemptions {
		claim(e.ID, e.Claims)
		if strings.TrimSpace(e.Reason) == "" || !owners[e.Owner] {
			bad("%s: exemption needs a reason and an accountable owner from the base manifest", e.ID)
		}
		exp, err := time.Parse("2006-01-02", e.Expires)
		now, _ := time.Parse("2006-01-02", today)
		switch {
		case err != nil:
			bad("%s: exemption expiry %q is not a date", e.ID, e.Expires)
		case !exp.After(now):
			bad("%s: exemption expired on %s", e.ID, e.Expires)
		case exp.Sub(now) > maxExemptionDays*24*time.Hour:
			bad("%s: exemption expiry beyond the %d-day horizon", e.ID, maxExemptionDays)
		}
		if base != nil && !containsExemption(base.Exemptions, e) && !approved[exemptionDigest(e)] {
			bad("%s: new or changed exemption without an owner approval bound to digest %s", e.ID, exemptionDigest(e))
		}
	}

	// Every discovered declaration must be claimed. uiRoutes entries are
	// governed by the existing route-classification gate; the mux line that
	// serves a uiRoutes path is claimed by it too.
	uiPaths := map[string]bool{}
	for _, d := range decls {
		if d.Kind == "route" && d.Detail == "uiRoutes" {
			uiPaths[d.Component+":"+strings.SplitN(d.Key, " ", 2)[1]] = true
		}
	}
	for _, d := range decls {
		if _, ok := claimedBy[d.ID()]; ok {
			continue
		}
		switch {
		case d.Kind == "route" && (d.Detail == "uiRoutes" || uiPaths[d.Component+":"+d.Key]):
			continue
		case d.Kind == "main":
			if d.Key == mainPkgOf(d.Component) || tools[d.Key] {
				continue
			}
			bad("unclassified binary %s (%s): list it as a product or a tool", d.Key, d.Pos)
		default:
			bad("unclassified %s %q at %s: add it to a capability or the debt baseline", d.Kind, d.Component+":"+d.Key, d.Pos)
		}
	}

	if base != nil {
		p = append(p, compareBase(base, head, tree)...)
	}
	sort.Strings(p)
	return p
}

func mainPkgOf(comp string) string {
	for _, pr := range defaultProducts {
		if pr.Component == comp {
			return pr.MainPkg
		}
	}
	return ""
}

// compareBase: the base manifest is the reference. Coverage may grow freely;
// any weakening needs a NEW amended/retired record; debt may only shrink.
func compareBase(base, head *Manifest, tree fsFS) []string {
	var p []string
	bad := func(f string, a ...any) { p = append(p, fmt.Sprintf(f, a...)) }
	inBase := map[Record]bool{}
	for _, r := range append(append([]Record{}, base.Amended...), base.Retired...) {
		inBase[r] = true
	}
	recorded := map[string]bool{}
	for _, r := range append(append([]Record{}, head.Amended...), head.Retired...) {
		if !inBase[r] && strings.TrimSpace(r.Reason) != "" {
			recorded[r.ID] = true
		}
	}
	hc := map[string]*Capability{}
	for i := range head.Capabilities {
		hc[head.Capabilities[i].ID] = &head.Capabilities[i]
	}
	for i := range base.Capabilities {
		b := &base.Capabilities[i]
		h := hc[b.ID]
		var why []string
		if h == nil {
			why = append(why, "capability removed")
		} else {
			if b.Class != h.Class {
				why = append(why, fmt.Sprintf("class changed %s -> %s", b.Class, h.Class))
			}
			for s, v := range b.Surfaces {
				if h.Surfaces[s] != v {
					why = append(why, fmt.Sprintf("surface %s changed or removed (%q -> %q)", s, v, h.Surfaces[s]))
				}
			}
			for k, t := range b.Tests {
				if h.Tests[k] != t {
					why = append(why, fmt.Sprintf("test %s changed or removed", k))
				}
				if msg := checkTest(tree, t); msg != "" {
					why = append(why, "base-registered test "+k+": "+msg)
				}
			}
			for _, c := range b.Claims {
				if !set(h.Claims)[c] {
					why = append(why, "claim "+c+" moved off this capability")
				}
			}
		}
		if b.Class == "unclassified" && h != nil {
			// Leaving the baseline (reclassification) is always allowed;
			// within it, claims may only be removed.
			kept := why[:0]
			for _, w := range why {
				if !strings.HasPrefix(w, "class changed unclassified") && !strings.HasPrefix(w, "claim ") {
					kept = append(kept, w)
				}
			}
			why = kept
		}
		if b.Class == "unclassified" && h == nil {
			why = nil // fully reclassified elsewhere; stale claims are caught by discovery
		}
		if len(why) > 0 && !recorded[b.ID] {
			for _, w := range why {
				bad("%s: %s (no new amended/retired record)", b.ID, w)
			}
		}
	}
	bc := map[string]*Capability{}
	for i := range base.Capabilities {
		bc[base.Capabilities[i].ID] = &base.Capabilities[i]
	}
	for i := range head.Capabilities {
		h := &head.Capabilities[i]
		if h.Class != "unclassified" {
			continue
		}
		b := bc[h.ID]
		if b == nil || b.Class != "unclassified" {
			bad("%s: the unclassified baseline may not gain entries: classify the new declaration", h.ID)
			continue
		}
		for _, c := range h.Claims {
			if !set(b.Claims)[c] {
				bad("%s: the unclassified baseline may not gain claims (%s)", h.ID, c)
			}
		}
	}
	// Debt may only shrink.
	bd := map[string]map[string]bool{}
	for _, d := range base.Debt {
		bd[d.Capability] = set(d.Missing)
	}
	for _, d := range head.Debt {
		for _, m := range d.Missing {
			if !bd[d.Capability][m] {
				bad("%s: debt grew: %q was not missing in the base (new capabilities must be complete)", d.Capability, m)
			}
		}
	}
	return p
}

func containsExemption(list []Exemption, e Exemption) bool {
	for _, x := range list {
		if exemptionDigest(x) == exemptionDigest(e) {
			return true
		}
	}
	return false
}

// exemptionDigest binds an approval to the exact exemption content. The
// content is JSON-encoded, not joined with separators: a claim containing the
// separator must not collide with two claims (ASTRA round 1).
func exemptionDigest(e Exemption) string {
	return digestOf(struct {
		Kind                   string
		ID                     string
		Claims                 []string
		Reason, Owner, Expires string
	}{"exemption", e.ID, e.Claims, e.Reason, e.Owner, e.Expires})
}

func digestOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // plain structs of strings always marshal
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

// approvalWindow checks that an approval use-by date is set, in the future
// and within the horizon.
func approvalWindow(date, today string) string {
	exp, err := time.Parse("2006-01-02", date)
	now, _ := time.Parse("2006-01-02", today)
	switch {
	case err != nil:
		return fmt.Sprintf("%q is not a date (required)", date)
	case !exp.After(now):
		return "has passed (" + date + "): the signature can no longer be used"
	case exp.Sub(now) > maxExemptionDays*24*time.Hour:
		return fmt.Sprintf("is beyond the %d-day horizon", maxExemptionDays)
	}
	return ""
}

func set(xs []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// ---- test reference validation (same rules as internal/contracts) ----

type fsFS = fs.FS

func fsStat(t fsFS, name string) (fs.FileInfo, error) { return fs.Stat(t, name) }

var feTests map[string]string

func isTSTest(f string) bool {
	return strings.HasSuffix(f, ".spec.ts") || strings.HasSuffix(f, ".test.ts") || strings.HasSuffix(f, ".test.tsx") || strings.HasSuffix(f, ".spec.tsx")
}

// recheckTSTests validates frontend test references once the extract is loaded.
func recheckTSTests(m *Manifest) []string {
	var p []string
	for _, c := range m.Capabilities {
		for k, t := range c.Tests {
			if !isTSTest(t.File) {
				continue
			}
			switch feTests[t.File+"\x00"+t.Name] {
			case "runs":
			case "skippable":
				p = append(p, fmt.Sprintf("%s: test %s: frontend test %q can skip itself", c.ID, k, t.Name))
			default:
				p = append(p, fmt.Sprintf("%s: test %s: frontend test %q is not declared in %s", c.ID, k, t.Name, t.File))
			}
		}
	}
	return p
}

func checkTest(tree fsFS, t TestRef) string {
	if isTSTest(t.File) {
		return "" // validated against the frontend extract (recheckTSTests)
	}
	if !strings.HasSuffix(t.File, "_test.go") {
		return fmt.Sprintf("%q is not a _test.go file", t.File)
	}
	f, err := tree.Open(path.Clean(t.File))
	if err != nil {
		return fmt.Sprintf("test file %q is missing", t.File)
	}
	src, _ := io.ReadAll(f)
	f.Close()
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled, ctx.BuildTags = "linux", "amd64", true, nil
	ctx.JoinPath = path.Join
	ctx.OpenFile = func(name string) (io.ReadCloser, error) { return tree.Open(name) }
	if ok, err := ctx.MatchFile(path.Dir(t.File), path.Base(t.File)); err != nil || !ok {
		return fmt.Sprintf("test file %q is excluded from the default build", t.File)
	}
	file, err := parser.ParseFile(token.NewFileSet(), t.File, src, parser.SkipObjectResolution)
	if err != nil {
		return "does not parse"
	}
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == t.Name && fd.Body != nil {
			if via := reachableSkip(tree, path.Dir(path.Clean(t.File)), fd); via != "" {
				return fmt.Sprintf("test %s can skip itself (%s)", t.Name, via)
			}
			return ""
		}
	}
	return fmt.Sprintf("test %s is not defined in %s", t.Name, t.File)
}

var exemptingClasses = map[string]bool{"internal_invariant": true, "bootstrap": true, "break_glass": true, "secret": true, "dependency": true}

func capabilityDigest(c *Capability) string {
	cl := append([]string{}, c.Claims...)
	sort.Strings(cl)
	return digestOf(struct {
		Kind                            string
		ID, Class, Owner                string
		Claims                          []string
		Rationale, Doc, ApprovalExpires string
	}{"capability", c.ID, c.Class, c.Owner, cl, c.Rationale, c.Doc, c.ApprovalExpires})
}

// leafKey turns a declaration id into the token an operator would see.
func leafKey(id string) string {
	k := id[strings.LastIndex(id, ":")+1:]
	k = strings.TrimPrefix(k, "-")
	k = strings.TrimSuffix(k, "[]")
	if i := strings.LastIndex(k, "."); i >= 0 {
		k = k[i+1:]
	}
	return k
}

// operatorMentions reports the first shipped operator-facing file that names
// key: example configs and operator docs. Conservative evidence only: a hit
// can only make the check stricter.
func operatorMentions(tree fsFS, key string) string {
	if len(key) < 4 {
		return ""
	}
	found := ""
	for _, root := range []string{"packaging", "docs/operator"} {
		_ = fs.WalkDir(tree, root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || found != "" {
				return nil
			}
			if !(strings.Contains(p, ".example.") || strings.HasSuffix(p, ".md")) {
				return nil
			}
			b, _ := fs.ReadFile(tree, p)
			if strings.Contains(string(b), key) {
				found = p
			}
			return nil
		})
	}
	return found
}

// reachableSkip reports how a registered test can reach a Skip, Skipf or
// SkipNow call: in its own body, or through any function or method of the same
// package directory it calls, transitively (ASTRA round 1: a helper-delegated
// skip passed the body-only scan). Calls are matched by NAME across every
// function and method in the directory, so a method value or an interface call
// is followed conservatively. Calls into other packages are not followed; a
// registered test that skips through another package is the residual (§13).
func reachableSkip(tree fsFS, dir string, root *ast.FuncDecl) string {
	funcs := map[string][]*ast.BlockStmt{}
	entries, _ := fs.ReadDir(tree, dir)
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		src, err := fs.ReadFile(tree, path.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), src, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		for _, d := range f.Decls {
			switch x := d.(type) {
			case *ast.FuncDecl:
				if x.Body != nil {
					funcs[x.Name.Name] = append(funcs[x.Name.Name], x.Body)
				}
			case *ast.GenDecl:
				// `var skipSurface = func(t *testing.T) { t.SkipNow() }`,
				// reached through t.Run(name, skipSurface) (ASTRA round 2).
				for _, sp := range x.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for i, v := range vs.Values {
							if i < len(vs.Names) {
								ast.Inspect(v, func(n ast.Node) bool {
									if fl, ok := n.(*ast.FuncLit); ok {
										funcs[vs.Names[i].Name] = append(funcs[vs.Names[i].Name], fl.Body)
									}
									return true
								})
							}
						}
					}
				}
			}
		}
	}
	seen := map[*ast.BlockStmt]bool{}
	var visit func(body *ast.BlockStmt, trail string) string
	visit = func(body *ast.BlockStmt, trail string) string {
		if seen[body] {
			return ""
		}
		seen[body] = true
		found := ""
		ast.Inspect(body, func(n ast.Node) bool {
			if found != "" {
				return false
			}
			var name string
			switch x := n.(type) {
			case *ast.SelectorExpr:
				name = x.Sel.Name
			case *ast.Ident:
				name = x.Name
			default:
				return true
			}
			switch name {
			case "Skip", "Skipf", "SkipNow":
				found = trail + name
				return false
			}
			for _, callee := range funcs[name] {
				if via := visit(callee, trail+name+" -> "); via != "" {
					found = via
					return false
				}
			}
			return true
		})
		return found
	}
	return visit(root.Body, "")
}

// checkBindings ties the manifest to the behavioural harness's binding table
// (ASTRA round 1: protecting the harness function did not protect its rows).
// Every customer_managed / advanced_admin capability whose "applies" test is
// not recorded debt must have exactly one row with its id, and the row's path
// must be the capability's api_write route; a row may not name an unknown
// capability or one whose class has no write surface. Because the debt list
// can only shrink, deleting a row later fails here without any registry edit.
func checkBindings(head *Manifest, file string) []string {
	src, err := os.ReadFile(file)
	if err != nil {
		return []string{"bindings file unreadable: " + err.Error()}
	}
	f, err := parser.ParseFile(token.NewFileSet(), file, src, 0)
	if err != nil {
		return []string{"bindings file does not parse: " + err.Error()}
	}
	rows := map[string][]string{} // capability → paths
	vec := bindingVectors(src, f)
	var p []string
	var table *ast.CompositeLit
	for _, d := range f.Decls {
		switch x := d.(type) {
		case *ast.GenDecl:
			// A package variable can be reassigned (`func init() { bindings =
			// nil }`) after the gate read its initialiser (ASTRA round 2), so
			// the table must be a function returning a literal.
			for _, sp := range x.Specs {
				if vs, ok := sp.(*ast.ValueSpec); ok {
					for _, n := range vs.Names {
						if n.Name == "mgmtBindings" || n.Name == "bindings" {
							return []string{"binding table is a variable: declare it as func mgmtBindings() []binding { return []binding{...} } so it cannot be reassigned"}
						}
					}
				}
			}
		case *ast.FuncDecl:
			if x.Recv != nil || x.Name.Name != "mgmtBindings" {
				continue
			}
			if x.Body == nil || len(x.Body.List) != 1 {
				return []string{"func mgmtBindings must be a single return of a composite literal"}
			}
			ret, ok := x.Body.List[0].(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				return []string{"func mgmtBindings must be a single return of a composite literal"}
			}
			if table, ok = ret.Results[0].(*ast.CompositeLit); !ok {
				return []string{"func mgmtBindings must return a composite literal"}
			}
		}
	}
	if table == nil {
		return []string{"binding table func mgmtBindings not found in " + filepath.Base(file)}
	}
	// The registered harness tests must actually consume the table.
	for _, name := range []string{"TestManagementSurfaceConformance", "TestSecretNonDisclosureCrawler"} {
		if !funcCalls(f, name, "mgmtBindings") {
			p = append(p, name+" does not range over mgmtBindings(): the table would not be exercised")
		}
	}
	for _, el := range table.Elts {
		row, ok := el.(*ast.CompositeLit)
		if !ok {
			p = append(p, "binding table: non-literal row (rows must be static so the gate can read them)")
			continue
		}
		id, pth := "", ""
		for _, kv := range row.Elts {
			kve, ok := kv.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			lit, ok := kve.Value.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			v, _ := strconv.Unquote(lit.Value)
			switch kve.Key.(*ast.Ident).Name {
			case "Capability":
				id = v
			case "Path":
				pth = v
			}
		}
		if id == "" {
			p = append(p, "binding table: row without a literal Capability id")
			continue
		}
		rows[id] = append(rows[id], pth)
	}
	debt := map[string]map[string]bool{}
	for _, d := range head.Debt {
		debt[d.Capability] = set(d.Missing)
	}
	byID := map[string]*Capability{}
	for i := range head.Capabilities {
		byID[head.Capabilities[i].ID] = &head.Capabilities[i]
	}
	for id := range rows {
		c := byID[id]
		switch {
		case c == nil:
			p = append(p, fmt.Sprintf("binding row names unknown capability %q", id))
		case c.Class != "customer_managed" && c.Class != "advanced_admin" && c.Class != "secret":
			p = append(p, fmt.Sprintf("binding row for %s capability %s: only managed capabilities and secrets are bound", c.Class, id))
		case len(rows[id]) > 1:
			p = append(p, fmt.Sprintf("capability %s has %d binding rows, want 1", id, len(rows[id])))
		}
	}
	for i := range head.Capabilities {
		c := &head.Capabilities[i]
		// A secret must be bound too: the non-disclosure crawler seeds its
		// sentinels from the rows, so an unbound secret is never checked
		// (ASTRA round 2).
		if c.Class == "secret" && !debt[c.ID]["tests.redacted"] {
			if _, ok := rows[c.ID]; !ok {
				p = append(p, c.ID+": secret has no binding row: the non-disclosure crawler would not seed it")
			}
			continue
		}
		if c.Class != "customer_managed" && c.Class != "advanced_admin" {
			continue
		}
		if debt[c.ID]["tests.applies"] {
			continue
		}
		paths, ok := rows[c.ID]
		if !ok {
			p = append(p, c.ID+": no behavioural binding row: the harness would not exercise it")
			continue
		}
		// Probe vectors are part of the contract: an empty Invalid list makes
		// the validation proof vacuous (ASTRA round 3).
		if v := vec[c.ID]; len(v.valid) < 2 || len(v.invalid) < 1 {
			p = append(p, fmt.Sprintf("%s: binding needs >= 2 Valid and >= 1 Invalid literal values (has %d, %d): the validation proof would be vacuous", c.ID, len(v.valid), len(v.invalid)))
		}
		if w := c.Surfaces["api_write"]; w != "" {
			want := w[strings.Index(w, " ")+1:]
			if paths[0] != want {
				p = append(p, fmt.Sprintf("%s: binding path %q is not the api_write route %q", c.ID, paths[0], want))
			}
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

type probeVectors struct {
	valid, invalid []string // source text of each literal element
	direct         bool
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
		id := ""
		var v probeVectors
		for _, kv := range row.Elts {
			kve, ok := kv.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, _ := kve.Key.(*ast.Ident)
			if key == nil {
				continue
			}
			switch key.Name {
			case "Capability":
				if lit, ok := kve.Value.(*ast.BasicLit); ok {
					id, _ = strconv.Unquote(lit.Value)
				}
			case "Valid", "Invalid":
				if cl, ok := kve.Value.(*ast.CompositeLit); ok {
					for _, e := range cl.Elts {
						if key.Name == "Valid" {
							v.valid = append(v.valid, text(e))
						} else {
							v.invalid = append(v.invalid, text(e))
						}
					}
				}
			case "Direct":
				if b, ok := kve.Value.(*ast.Ident); ok && b.Name == "true" {
					v.direct = true
				}
			}
		}
		if id != "" {
			out[id] = v
		}
		return true
	})
	return out
}

// compareBindingVectors: against the base, a capability's probe vectors may
// grow but not lose a value, and Direct may not be switched off, unless the
// capability has a new amended record.
func compareBindingVectors(baseSrc, headSrc []byte, recorded map[string]bool) []string {
	parse := func(src []byte) map[string]probeVectors {
		f, err := parser.ParseFile(token.NewFileSet(), "b.go", src, 0)
		if err != nil {
			return nil
		}
		return bindingVectors(src, f)
	}
	base, head := parse(baseSrc), parse(headSrc)
	var p []string
	for id, b := range base {
		if recorded[id] {
			continue
		}
		h := head[id]
		for _, pair := range []struct {
			name     string
			was, now []string
		}{{"Invalid", b.invalid, h.invalid}, {"Valid", b.valid, h.valid}} {
			if gone := covered(pair.was, pair.now); len(gone) > 0 {
				p = append(p, fmt.Sprintf("%s: %s probe values removed: %s (no new amended record)", id, pair.name, strings.Join(gone, ", ")))
			}
		}
		if b.direct && !h.direct {
			p = append(p, id+": Direct switched off: the host path would no longer be proven (no new amended record)")
		}
	}
	return p
}

// covered returns the entries of base missing from head.
func covered(base, head []string) []string {
	in := set(head)
	var missing []string
	for _, b := range base {
		if !in[b] {
			missing = append(missing, b)
		}
	}
	return missing
}

// newRecordIDs lists capability ids with an amended/retired record that the
// head adds relative to the base.
func newRecordIDs(base, head *Manifest) map[string]bool {
	inBase := map[Record]bool{}
	for _, r := range append(append([]Record{}, base.Amended...), base.Retired...) {
		inBase[r] = true
	}
	out := map[string]bool{}
	for _, r := range append(append([]Record{}, head.Amended...), head.Retired...) {
		if !inBase[r] && strings.TrimSpace(r.Reason) != "" {
			out[r.ID] = true
		}
	}
	return out
}
