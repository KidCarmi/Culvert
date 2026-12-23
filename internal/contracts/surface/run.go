package surface

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"
)

// DefaultGUIComponent is the product whose uiRoutes the GUI calls.
const DefaultGUIComponent = "proxy"

// BindingsInput is the behavioural binding table's Go source at head and base.
type BindingsInput struct {
	Name string // repository-relative path, for messages
	Head []byte
	Base []byte // nil when the base has no such file
}

// RunInput is one full contract evaluation.
type RunInput struct {
	Repo string // the head tree; read as data, never built or run
	// Head is the head manifest; nil means it is missing (control NC15h).
	Head []byte
	// Base is the base revision's manifest; nil when the base has none.
	Base []byte
	// Frontend is the extractor TSV; nil when not supplied.
	Frontend io.Reader
	// Bindings is the binding table; nil when not checked.
	Bindings *BindingsInput
	// Harness is the behavioural harness's source (design §16.6): its
	// effective-state accessors and assertion fingerprint; nil when not
	// checked.
	Harness *HarnessInput
	// Approved lists approval digests whose signatures the trusted workflow
	// verified against the BASE allowed signers.
	Approved []string
	Today    string
	// Governance carries the changed paths and the base signer list for the
	// governance rule (governance.go); nil skips it. It only applies when the
	// base has a manifest.
	Governance *GovernanceInput
	// OpenAPI is the spec; nil skips the annotation checks.
	OpenAPI []byte
	// RequireInputs is the enforcing gate: an input that is missing (no base
	// manifest, frontend extract, binding table or OpenAPI spec) or a frontend
	// extract with no rows is a problem, not a note, because the trusted
	// workflow always supplies them (ADR-0066 W-PR2: fail closed).
	RequireInputs bool
	// Expansions is the inventory-expansion file at the head and the base
	// (expansions.go); nil when not read.
	Expansions *ExpansionsInput
	// Policies are the BASE revision's standing policies; nil when not
	// supplied (no base). Never read from the head.
	Policies     *PolicyInput
	Options      Options
	GUIComponent string // default DefaultGUIComponent
}

// Report is the deterministic result of Run.
type Report struct {
	Declarations   []Decl
	Capabilities   int
	ByClass        map[string]int
	Debt           int
	BaselineClaims int
	BaseCompared   bool
	// Expansions lists each valid inventory expansion: a declaration the
	// inventory sees that no capability classifies yet, counted apart from
	// the debt and the unclassified baseline (design §16.7).
	Expansions []string
	// PolicyScopes is each valid base policy's exact authorized set and the
	// discovered declarations in it; PolicyUses lists every standing-policy
	// use (design §16.2 rule 3).
	PolicyScopes []string
	PolicyUses   []string
	// Legacy is the legacy GUI channel's counts line ("" when it did not
	// run) and LegacyFindings its findings (legacy.go); an expanded finding
	// is also listed in Expansions.
	Legacy         string
	LegacyFindings []Decl
	// Variants is the build-variant coverage of this run, and OffDefault
	// each declaration the first (default) variant of its product does not
	// declare (variants.go).
	Variants   string
	OffDefault []string
	// Coverage is what the per-run channels read in this run (the installer
	// targets and exclusions); the supported channel list itself is printed
	// on every report (channels.go).
	Coverage []string
	Notes    []string
	Problems []string
}

// Sound reports whether the contract holds.
func (r *Report) Sound() bool { return len(r.Problems) == 0 }

// Run parses the manifests, discovers the head tree and runs every check.
func Run(in RunInput) *Report {
	r := &Report{ByClass: map[string]int{}}
	head, base, ok := r.manifests(in)
	if !ok {
		return r
	}
	inv, err := Discover(in.Repo, Scope(head, base), in.Options)
	if err != nil {
		r.Problems = append(r.Problems, "discovery failed: "+err.Error())
		// The governance rule does not depend on discovery: a change that
		// breaks loading must not also hide a governance change.
		if base != nil && in.Governance != nil {
			r.Problems = append(r.Problems, checkGovernance(in.Repo, in.Governance, base, head, set(in.Approved))...)
		}
		return r
	}
	r.evaluate(in, head, base, inv)
	return r
}

// Scope returns the products discovery covers: the base manifest's when there
// is one, so a pull request cannot shrink the scope it is checked in.
func Scope(head, base *Manifest) []Product {
	if base != nil {
		return base.Products
	}
	return head.Products
}

// Evaluate runs every check of Run against an inventory discovered earlier
// (the regression suite reuses one discovery across many manifest variants).
func Evaluate(in RunInput, inv *Inventory) *Report {
	r := &Report{ByClass: map[string]int{}}
	head, base, ok := r.manifests(in)
	if !ok {
		return r
	}
	r.evaluate(in, head, base, inv)
	return r
}

func (r *Report) evaluate(in RunInput, head, base *Manifest, inv *Inventory) {
	r.Declarations = inv.Decls
	r.variantCoverage(inv)
	r.Coverage = inv.Channels
	for _, i := range inv.Issues {
		r.Problems = append(r.Problems, "discovery incomplete: "+i)
	}
	r.Notes = append(r.Notes, JSONStoreNotes(inv)...)
	r.summarize(head)
	fe, err := r.frontend(in, head)
	if err != nil {
		r.Problems = append(r.Problems, err.Error())
	}
	gui := in.GUIComponent
	if gui == "" {
		gui = DefaultGUIComponent
	}
	decls := r.legacy(in, fe, inv, gui)
	ci := CheckInput{Head: head, Base: base, Decls: decls, Tree: os.DirFS(in.Repo),
		Approved: set(in.Approved), Today: in.Today, Frontend: fe, Bindings: in.Bindings, PolicyUses: &r.PolicyUses,
		Expansions: in.Expansions, ExpansionUses: &r.Expansions}
	if base != nil && in.Policies != nil {
		// An unusable BASE policy is a NOTE, never a PROBLEM: it must not
		// block unrelated pull requests (design §16.2 defaults).
		ci.Policies, ci.Unusable = LoadPolicies(in.Policies, in.Today, components(base))
		ci.BaseGoSum = in.Policies.BaseGoSum
		for _, u := range ci.Unusable {
			r.Notes = append(r.Notes, u.Message)
		}
		for _, p := range ci.Policies {
			r.PolicyScopes = append(r.PolicyScopes, p.Scope(inv.Decls))
		}
	}
	r.Problems = append(r.Problems, Check(ci)...)
	r.PolicyUses = uniqSorted(r.PolicyUses)
	if fe != nil {
		r.Problems = append(r.Problems, CheckFrontend(fe, head, inv.Decls, gui)...)
	}
	r.bindings(in, head, base)
	r.harness(in, head, base)
	r.openAPI(in, head)
	if base != nil && in.Governance != nil {
		r.Problems = append(r.Problems, checkGovernance(in.Repo, in.Governance, base, head, set(in.Approved))...)
	}
	r.Problems = uniqSorted(r.Problems)
	sort.Strings(r.Notes)
}

// legacy runs the legacy GUI channel and returns the declarations Check
// reads: the discovered ones and the channel's findings.
func (r *Report) legacy(in RunInput, fe *Frontend, inv *Inventory, gui string) []Decl {
	lin := LegacyInput{Repo: in.Repo, Component: gui, Decls: inv.Decls, Bodies: inv.RouteBodies}
	if in.Governance != nil && in.Governance.Base != nil {
		_, lin.BaseHasPage = in.Governance.Base.Entry(LegacyGUIPath)
	}
	lr := CheckLegacy(fe, lin)
	r.Problems = append(r.Problems, lr.Problems...)
	r.Notes = append(r.Notes, lr.Notes...)
	r.Legacy, r.LegacyFindings = lr.Summary, lr.Findings
	if len(lr.Findings) == 0 {
		return inv.Decls
	}
	return append(append(make([]Decl, 0, len(inv.Decls)+len(lr.Findings)), inv.Decls...), lr.Findings...)
}

func (r *Report) manifests(in RunInput) (head, base *Manifest, ok bool) {
	if in.Head == nil {
		r.Problems = append(r.Problems, "manifest missing: "+ManifestPath)
		return nil, nil, false
	}
	head, err := ParseManifest(in.Head)
	if err != nil {
		r.Problems = append(r.Problems, "manifest does not parse: "+err.Error())
		return nil, nil, false
	}
	if in.Base == nil {
		r.missing(in, "the base revision has no manifest: this change introduces it, so nothing is compared against a base")
		return head, nil, true
	}
	base, err = ParseManifest(in.Base)
	if err != nil {
		r.Problems = append(r.Problems, "base manifest does not parse: "+err.Error())
		return nil, nil, false
	}
	r.BaseCompared = true
	return head, base, true
}

func (r *Report) summarize(head *Manifest) {
	r.Capabilities = len(head.Capabilities)
	r.Debt = len(head.Debt)
	for i := range head.Capabilities {
		c := &head.Capabilities[i]
		r.ByClass[c.Class]++
		if c.Class == ClassUnclassified {
			r.BaselineClaims += len(c.Claims)
		}
	}
}

func (r *Report) frontend(in RunInput, head *Manifest) (*Frontend, error) {
	if in.Frontend == nil {
		r.missing(in, "no frontend extract supplied: GUI calls, bindings and frontend test references were not checked")
		for i := range head.Capabilities {
			if g := head.Capabilities[i].Surfaces[SurfaceGUI]; g != "" {
				r.Problems = append(r.Problems, head.Capabilities[i].ID+": gui surface cannot be verified without a frontend extract")
			}
		}
		return nil, nil
	}
	fe, err := LoadFrontend(in.Frontend)
	if err == nil && in.RequireInputs && fe.empty() {
		r.Problems = append(r.Problems, "frontend extract is empty: the extractor did not run or found nothing, so GUI calls, bindings and frontend tests were not checked")
	}
	return fe, err
}

// missing records an absent input: a note in report-only mode, a problem
// for the enforcing gate.
func (r *Report) missing(in RunInput, msg string) {
	if in.RequireInputs {
		r.Problems = append(r.Problems, msg+" (the enforcing gate requires it)")
		return
	}
	r.Notes = append(r.Notes, msg)
}

func (r *Report) bindings(in RunInput, head, base *Manifest) {
	if in.Bindings == nil {
		r.missing(in, "no binding table supplied: behavioural binding rows were not checked")
		return
	}
	if in.Bindings.Head == nil {
		r.Problems = append(r.Problems, "bindings file "+in.Bindings.Name+" is missing")
		return
	}
	r.Problems = append(r.Problems, CheckBindings(head, in.Bindings.Name, in.Bindings.Head)...)
	if base != nil && in.Bindings.Base != nil {
		r.Problems = append(r.Problems, CompareBindingVectors(in.Bindings.Base, in.Bindings.Head, newRecords(base, head, set(in.Approved), in.Bindings).excused)...)
	}
}

// harness applies the behavioural evidence protection of design §16.6: the
// owner_accessor rule on every bound engine, the absolute harness rules, and
// the fingerprint comparison with the base.
func (r *Report) harness(in RunInput, head, base *Manifest) {
	h := in.Harness
	if h == nil {
		r.missing(in, "no harness sources supplied: the effective-state accessors (owner_accessor) and the harness assertion fingerprint were not checked")
		return
	}
	r.Problems = append(r.Problems, h.Problems...)
	var bindings []byte
	if in.Bindings != nil {
		bindings = in.Bindings.Head
	}
	r.Problems = append(r.Problems, CheckAccessors(head, bindings, h)...)
	r.Problems = append(r.Problems, CheckHarness(h)...)
	switch {
	case base == nil:
	case len(h.Base) == 0:
		r.Notes = append(r.Notes, "the base revision has no behavioural harness ("+HarnessGlob+"): its assertion fingerprint was not compared")
	default:
		r.Problems = append(r.Problems, CompareHarness(h, set(in.Approved))...)
	}
}

func (r *Report) openAPI(in RunInput, head *Manifest) {
	if in.OpenAPI == nil {
		r.missing(in, "no OpenAPI spec supplied: capability annotations were not checked")
		return
	}
	r.Problems = append(r.Problems, CheckOpenAPI(in.OpenAPI, head)...)
}

// writeLegacy writes the legacy GUI channel's counts line and findings.
func (r *Report) writeLegacy(b *strings.Builder) {
	if r.Legacy != "" {
		fmt.Fprintf(b, "%s\n", EscapeText(r.Legacy))
	}
	for i := range r.LegacyFindings {
		d := &r.LegacyFindings[i]
		fmt.Fprintf(b, "legacy GUI finding: %s at %s: %s\n", EscapeText(d.ID()), EscapeText(d.Pos), EscapeText(d.Detail))
	}
}

// writeChannels writes the supported channel list (design §16.7: on every
// run, so silence cannot be read as coverage) and this run's coverage.
func (r *Report) writeChannels(b *strings.Builder) {
	for _, c := range SupportedChannels() {
		fmt.Fprintf(b, "channel: %s\n", c)
	}
	for _, c := range r.Coverage {
		fmt.Fprintf(b, "channel coverage: %s\n", EscapeText(c))
	}
	fmt.Fprintf(b, "channel: %s\n", unsupportedChannels)
}

// Write renders the report deterministically.
func (r *Report) Write(w io.Writer, enforcing bool) error {
	var b strings.Builder
	mode := "report-only: problems do not fail the gate"
	if enforcing {
		mode = "enforcing"
	}
	fmt.Fprintf(&b, "Management Surface Contract (%s)\n", mode)
	// ADR-0066 requirement 1: static declaration coverage is never a claim of
	// management integrity. Until the behavioural harness proves real-product
	// effects, every report says what "sound" covers.
	b.WriteString("scope: declaration coverage only; this is NOT behavioural proof of management integrity\n")
	// Every interpolated value can carry pull-request text (ids, keys,
	// reasons, paths, class names), so it is escaped onto one line (ASTRA
	// round 5: a newline and a fence forged summary content).
	fmt.Fprintf(&b, "declarations: %d (%s)\n", len(r.Declarations), EscapeText(r.kindCounts()))
	fmt.Fprintf(&b, "capabilities: %d (%s)\n", r.Capabilities, EscapeText(countList(r.ByClass)))
	fmt.Fprintf(&b, "debt entries: %d; unclassified baseline claims: %d\n", r.Debt, r.BaselineClaims)
	r.writeLegacy(&b)
	r.writeVariants(&b)
	r.writeChannels(&b)
	if len(r.Expansions) > 0 {
		fmt.Fprintf(&b, "inventory expansions (not debt): %d\n", len(r.Expansions))
	}
	for _, x := range r.Expansions {
		fmt.Fprintf(&b, "inventory expansion (not debt): %s\n", EscapeText(x))
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "NOTE %s\n", EscapeText(n))
	}
	for _, sc := range r.PolicyScopes {
		fmt.Fprintf(&b, "%s\n", EscapeText(sc))
	}
	for _, u := range r.PolicyUses {
		fmt.Fprintf(&b, "%s\n", EscapeText(u))
	}
	for _, p := range r.Problems {
		fmt.Fprintf(&b, "PROBLEM %s\n", EscapeText(p))
	}
	if r.Sound() {
		b.WriteString("result: sound (declaration coverage)\n")
	} else {
		fmt.Fprintf(&b, "result: %d problem(s)\n", len(r.Problems))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteMarkdown renders the report for a Markdown job summary: a heading and
// the escaped report inside a code fence longer than any backtick run in it,
// so no content can close the fence.
func (r *Report) WriteMarkdown(w io.Writer, enforcing bool, title string) error {
	var body strings.Builder
	if err := r.Write(&body, enforcing); err != nil {
		return err
	}
	fence := strings.Repeat("`", max(3, longestRun(body.String(), '`')+1))
	_, err := io.WriteString(w, "### "+EscapeText(title)+"\n"+fence+"\n"+body.String()+fence+"\n")
	return err
}

func longestRun(s string, c rune) int {
	best, cur := 0, 0
	for _, r := range s {
		if r == c {
			cur++
			best = max(best, cur)
		} else {
			cur = 0
		}
	}
	return best
}

// MaxLineRunes caps each escaped report value.
const MaxLineRunes = 2000

// EscapeText renders untrusted text on one inert line: CR, LF and tab as \r,
// \n and \t; every other control character, U+2028/U+2029, bidirectional
// overrides and isolates, byte-order marks and invalid UTF-8 as \uXXXX; and
// at most MaxLineRunes runes.
func EscapeText(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == MaxLineRunes {
			b.WriteString("…[truncated]")
			break
		}
		n++
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unsafeRune(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0: // C0, DEL, C1
		return true
	case r == 0x2028, r == 0x2029, r == 0xfeff, r == utf8.RuneError:
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f: // bidi marks
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069: // bidi overrides and isolates
		return true
	}
	return false
}

func components(m *Manifest) []string {
	out := make([]string, 0, len(m.Products))
	for _, p := range m.Products {
		out = append(out, p.Component)
	}
	return out
}

func (r *Report) kindCounts() string {
	m := map[string]int{}
	for i := range r.Declarations {
		d := &r.Declarations[i]
		m[d.Kind]++
	}
	return countList(m)
}

func countList(m map[string]int) string {
	parts := make([]string, 0, len(m))
	for _, k := range sortedMapKeys(m) {
		parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

// WriteDeclarations renders the inventory as TSV, sorted by id.
func WriteDeclarations(w io.Writer, decls []Decl) error {
	var b strings.Builder
	b.WriteString("id\tkind\tcomponent\tkey\tdynamic\tpos\tdetail\tvariants\n")
	for i := range decls {
		d := &decls[i]
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%t\t%s\t%s\t%s\n", d.ID(), d.Kind, d.Component, d.Key, d.Dynamic, d.Pos, d.Detail, d.Variants)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
