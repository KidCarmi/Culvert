package surface

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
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
	// Approved lists approval digests whose signatures the trusted workflow
	// verified against the BASE allowed signers.
	Approved []string
	Today    string
	// OpenAPI is the spec; nil skips the annotation checks.
	OpenAPI      []byte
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
	Notes          []string
	Problems       []string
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
	for _, i := range inv.Issues {
		r.Problems = append(r.Problems, "discovery incomplete: "+i)
	}
	r.summarize(head)
	fe, err := r.frontend(in, head)
	if err != nil {
		r.Problems = append(r.Problems, err.Error())
	}
	r.Problems = append(r.Problems, Check(CheckInput{Head: head, Base: base, Decls: inv.Decls, Tree: os.DirFS(in.Repo),
		Approved: set(in.Approved), Today: in.Today, Frontend: fe})...)
	if fe != nil {
		gui := in.GUIComponent
		if gui == "" {
			gui = DefaultGUIComponent
		}
		r.Problems = append(r.Problems, CheckFrontend(fe, head, inv.Decls, gui)...)
	}
	r.bindings(in, head, base)
	r.openAPI(in, head)
	r.Problems = uniqSorted(r.Problems)
	sort.Strings(r.Notes)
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
		r.Notes = append(r.Notes, "the base revision has no manifest: this change introduces it, so nothing is compared against a base")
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
		r.Notes = append(r.Notes, "no frontend extract supplied: GUI calls, bindings and frontend test references were not checked")
		for i := range head.Capabilities {
			if g := head.Capabilities[i].Surfaces[SurfaceGUI]; g != "" {
				r.Problems = append(r.Problems, head.Capabilities[i].ID+": gui surface cannot be verified without a frontend extract")
			}
		}
		return nil, nil
	}
	return LoadFrontend(in.Frontend)
}

func (r *Report) bindings(in RunInput, head, base *Manifest) {
	if in.Bindings == nil {
		r.Notes = append(r.Notes, "no binding table supplied: behavioural binding rows were not checked")
		return
	}
	if in.Bindings.Head == nil {
		r.Problems = append(r.Problems, "bindings file "+in.Bindings.Name+" is missing")
		return
	}
	r.Problems = append(r.Problems, CheckBindings(head, in.Bindings.Name, in.Bindings.Head)...)
	if base != nil && in.Bindings.Base != nil {
		r.Problems = append(r.Problems, CompareBindingVectors(in.Bindings.Base, in.Bindings.Head, newRecordIDs(base, head))...)
	}
}

func (r *Report) openAPI(in RunInput, head *Manifest) {
	if in.OpenAPI == nil {
		r.Notes = append(r.Notes, "no OpenAPI spec supplied: capability annotations were not checked")
		return
	}
	r.Problems = append(r.Problems, CheckOpenAPI(in.OpenAPI, head)...)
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
	fmt.Fprintf(&b, "declarations: %d (%s)\n", len(r.Declarations), r.kindCounts())
	fmt.Fprintf(&b, "capabilities: %d (%s)\n", r.Capabilities, countList(r.ByClass))
	fmt.Fprintf(&b, "debt entries: %d; unclassified baseline claims: %d\n", r.Debt, r.BaselineClaims)
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "NOTE %s\n", n)
	}
	for _, p := range r.Problems {
		fmt.Fprintf(&b, "PROBLEM %s\n", p)
	}
	if r.Sound() {
		b.WriteString("result: sound (declaration coverage)\n")
	} else {
		fmt.Fprintf(&b, "result: %d problem(s)\n", len(r.Problems))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func (r *Report) kindCounts() string {
	m := map[string]int{}
	for _, d := range r.Declarations {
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
	b.WriteString("id\tkind\tcomponent\tkey\tdynamic\tpos\tdetail\n")
	for _, d := range decls {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%t\t%s\t%s\n", d.ID(), d.Kind, d.Component, d.Key, d.Dynamic, d.Pos, d.Detail)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
