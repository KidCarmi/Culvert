package surface

import (
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

// CheckInput is everything Check reads.
type CheckInput struct {
	Head *Manifest
	// Base is the manifest at the base revision, or nil when the base has
	// none. When present it is the reference: owners, tools and products
	// come from it, and every weakening needs a new amended/retired record.
	Base  *Manifest
	Decls []Decl
	// Tree is the head tree (operator docs, test files).
	Tree fs.FS
	// Approved holds the approval digests whose signatures the trusted
	// workflow verified against the BASE allowed-signers list.
	Approved map[string]bool
	// Today is the date expiries are checked against (YYYY-MM-DD).
	Today string
	// Frontend is the frontend extract; nil when not supplied.
	Frontend *Frontend
	// Bindings is the binding table at base and head; records are signed
	// over the capability's binding rows too. Nil when not checked.
	Bindings *BindingsInput
	// Policies are the valid BASE standing policies (LoadPolicies) and
	// BaseGoSum each base product module directory's go.sum (standing.go).
	Policies  []*StandingPolicy
	BaseGoSum map[string][]byte
	// Unusable are the base policies that authorize nothing; a
	// classification one of them would have covered names it.
	Unusable []UnusablePolicy
	// PolicyUses, when set, receives one line per standing-policy use.
	PolicyUses *[]string
	// Expansions is the inventory-expansion file (expansions.go); nil when
	// not read. ExpansionUses, when set, receives one line per valid entry.
	Expansions    *ExpansionsInput
	ExpansionUses *[]string
}

// checker accumulates problems for one Check run.
type checker struct {
	in        CheckInput
	ref       *Manifest // base when present, else head
	problems  []string
	declByID  map[string]Decl
	routes    map[string]bool // "component:METHOD path" and "component:path"
	claimedBy map[string]string
	debt      map[string]map[string]bool
	tests     *testChecker
	expanded  map[string]bool // valid inventory expansions
}

func (c *checker) bad(format string, a ...any) {
	c.problems = append(c.problems, fmt.Sprintf(format, a...))
}

// Check validates the head manifest against the discovered declarations, the
// class rules and, when present, the base manifest. It returns every problem,
// sorted.
func Check(in CheckInput) []string {
	c := &checker{in: in, ref: in.Head, declByID: map[string]Decl{}, routes: map[string]bool{}, claimedBy: map[string]string{},
		debt: in.Head.debtByCapability(), tests: &testChecker{tree: in.Tree, frontend: in.Frontend}}
	if in.Base != nil {
		c.ref = in.Base
	}
	if in.Head.Version != 1 {
		c.bad("manifest version %d is not supported (want 1)", in.Head.Version)
	}
	for i := range in.Decls {
		d := &in.Decls[i]
		c.declByID[d.ID()] = *d
		if d.Kind == KindRoute {
			c.routes[d.Component+":"+d.Key] = true
		}
	}
	seen := map[string]bool{}
	for i := range in.Head.Capabilities {
		cp := &in.Head.Capabilities[i]
		if seen[cp.ID] {
			c.bad("%s: duplicate capability", cp.ID)
		}
		seen[cp.ID] = true
		c.capability(cp)
	}
	for _, d := range in.Head.Debt {
		if !seen[d.Capability] {
			c.bad("debt for unknown capability %s", d.Capability)
		}
	}
	c.lowRequirementApprovals()
	c.internalNotOperatorDocumented()
	c.internalNotReachedByDoors()
	c.exemptions()
	c.expansions()
	c.unclaimed()
	if in.Base != nil {
		c.problems = append(c.problems, compareBase(in.Base, in.Head, c.tests, in.Approved, in.Bindings)...)
	}
	return uniqSorted(c.problems)
}

func (c *checker) claim(owner string, ids []string) {
	for _, id := range ids {
		if kind, _, _ := strings.Cut(id, ":"); kind == KindLegacyGUI {
			c.bad("%s: claims %s, a legacy GUI finding: a finding is fixed or listed as an inventory expansion, never classified", owner, id)
			continue
		}
		if prev, ok := c.claimedBy[id]; ok {
			c.bad("%s: declaration %s already claimed by %s", owner, id, prev)
		}
		c.claimedBy[id] = owner
		if _, ok := c.declByID[id]; !ok {
			c.bad("%s: claims %s, which no longer exists in the product (stale claim)", owner, id)
		}
	}
}

func (c *checker) capability(cp *Capability) {
	rule, ok := classRules[cp.Class]
	if !ok {
		c.bad("%s: class %q is not a known class", cp.ID, cp.Class)
		return
	}
	if !contains(c.ref.Owners, cp.Owner) {
		c.bad("%s: owner %q is not an accountable owner listed in the base manifest", cp.ID, cp.Owner)
	}
	if len(cp.Claims) == 0 && !claimsOptional(cp.Class) {
		c.bad("%s: claims no declaration", cp.ID)
	}
	c.claim(cp.ID, cp.Claims)
	c.secretClaims(cp)
	for _, cl := range cp.Claims {
		kind, _, _ := strings.Cut(cl, ":")
		if len(rule.claimKinds) > 0 && !contains(rule.claimKinds, kind) {
			c.bad("%s: class %s may not be declared through %s", cp.ID, cp.Class, cl)
		}
	}
	c.surfaces(cp, rule)
	c.capabilityTests(cp, rule)
	if rule.needRationale && strings.TrimSpace(cp.Rationale) == "" {
		c.bad("%s: %s capability needs a rationale", cp.ID, cp.Class)
	}
	if rule.needDoc {
		c.doc(cp)
	}
}

func (c *checker) surfaces(cp *Capability, rule classRule) {
	debt := c.debt[cp.ID]
	for _, s := range rule.requiredSurfaces {
		if cp.Surfaces[s] == "" && !debt[s] {
			c.bad("%s: %s capability has no %s surface", cp.ID, cp.Class, s)
		}
	}
	for _, s := range rule.forbiddenSurfaces {
		if cp.Surfaces[s] != "" {
			c.bad("%s: %s capability must not have a %s surface (exposure of an internal or secret control)", cp.ID, cp.Class, s)
		}
	}
	for _, name := range sortedMapKeys(cp.Surfaces) {
		v := cp.Surfaces[name]
		switch name {
		case SurfaceAPIRead, SurfaceAPIWrite, SurfaceEffectiveState:
			if !c.routes[v] {
				c.bad("%s: surface %s names route %q, which is not registered", cp.ID, name, v)
			}
		case SurfaceGUI:
			// Checked against the frontend extract (CheckFrontend).
		default:
			c.bad("%s: unknown surface %q", cp.ID, name)
		}
	}
}

func (c *checker) capabilityTests(cp *Capability, rule classRule) {
	debt := c.debt[cp.ID]
	for _, t := range rule.requiredTests {
		if _, ok := cp.Tests[t]; !ok && !debt["tests."+t] {
			c.bad("%s: %s capability has no %q behavioural test", cp.ID, cp.Class, t)
		}
	}
	for _, kind := range sortedMapKeys(cp.Tests) {
		if msg := c.tests.check(cp.Tests[kind]); msg != "" {
			c.bad("%s: test %s: %s", cp.ID, kind, msg)
		}
	}
}

func (c *checker) doc(cp *Capability) {
	if cp.Doc == "" {
		c.bad("%s: %s capability needs an operator doc reference", cp.ID, cp.Class)
		return
	}
	file, _, _ := strings.Cut(cp.Doc, "#")
	if _, err := fs.Stat(c.in.Tree, file); err != nil {
		c.bad("%s: doc %q does not exist", cp.ID, cp.Doc)
	}
}

// internalNotOperatorDocumented: an internal invariant cannot be a knob that
// operators are told to set (control NC11c).
func (c *checker) internalNotOperatorDocumented() {
	for i := range c.in.Head.Capabilities {
		cp := &c.in.Head.Capabilities[i]
		if cp.Class != ClassInternalInvariant {
			continue
		}
		for _, cl := range cp.Claims {
			if where := operatorMentions(c.in.Tree, leafKey(cl)); where != "" {
				c.bad("%s: %s is documented to operators in %s, so it is not an internal invariant", cp.ID, cl, where)
			}
		}
	}
}

// unclaimed: every discovered declaration must be claimed. uiRoutes rows are
// governed by the existing route-classification gate, and a mux line serving
// a uiRoutes path is claimed by it too.
func (c *checker) unclaimed() {
	exempt := c.implicitlyGoverned()
	for i := range c.in.Decls {
		d := &c.in.Decls[i]
		if _, ok := c.claimedBy[d.ID()]; ok || exempt(*d) || c.expanded[d.ID()] {
			continue
		}
		switch d.Kind {
		case KindMain:
			c.bad("unclassified binary %s (%s): list it as a product or a tool in the base manifest", d.Key, d.Pos)
			continue
		case KindLegacyGUI:
			c.bad("legacy GUI finding %s at %s (%s): fix the legacy page", d.ID(), d.Pos, d.Detail)
			continue
		}
		c.bad("unclassified %s %q at %s: add it to a capability or the debt baseline", d.Kind, d.Component+":"+d.Key, d.Pos)
	}
}

// implicitlyGoverned returns the rule for declarations another registry
// governs: uiRoutes rows and the mux lines serving their paths (the route
// classification gate), and the package mains the reference manifest lists as
// products or tools.
func (c *checker) implicitlyGoverned() func(Decl) bool {
	listed := map[string]bool{}
	for _, p := range c.ref.Products {
		listed[KindMain+":"+p.Component+":"+p.Main] = true
	}
	for i := range c.in.Decls {
		d := &c.in.Decls[i]
		if d.Kind == KindRoute && d.Detail == detailUIRoutes {
			_, path, _ := strings.Cut(d.Key, " ")
			listed[KindRoute+":"+d.Component+":"+path] = true
		}
	}
	tools := map[string]bool{}
	for _, t := range c.ref.Tools {
		tools[t.Path] = true
	}
	return func(d Decl) bool {
		if c.governedByRow(d) {
			return true
		}
		switch d.Kind {
		case KindRoute:
			return d.Detail == detailUIRoutes || listed[d.ID()]
		case KindMain:
			return listed[d.ID()] || tools[d.Key]
		}
		return false
	}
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

// operatorDocRoots are the shipped operator-facing trees: example configs and
// operator docs.
var operatorDocRoots = []string{"packaging", "docs/operator"}

// operatorMentions reports the first operator-facing file that names key.
// Conservative evidence only: a hit can only make the check stricter.
func operatorMentions(tree fs.FS, key string) string {
	if len(key) < 4 {
		return ""
	}
	for _, root := range operatorDocRoots {
		var hits []string
		_ = fs.WalkDir(tree, root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || (!strings.Contains(p, ".example.") && !strings.HasSuffix(p, ".md")) {
				return nil //nolint:nilerr // an unreadable entry is simply not evidence
			}
			if b, err := fs.ReadFile(tree, p); err == nil && strings.Contains(string(b), key) {
				hits = append(hits, p)
			}
			return nil
		})
		if len(hits) > 0 {
			sort.Strings(hits)
			return hits[0]
		}
	}
	return ""
}

func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
