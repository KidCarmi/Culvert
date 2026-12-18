package main

import (
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/contracts/surface"
)

// The blocking-activation tests (ADR-0066 W-PR2) run `contractcheck surface`
// exactly as the trusted workflow does, with -enforce and every input the
// workflow supplies, against a miniature product that is SOUND as committed:
// so each test's verdict is caused by its one change, and a positive fixture
// proves that ordinary work passes without a human (requirement 5).

// gateTree is a repository tree: path -> content. The frontend extract the
// workflow would produce for the tree is under gateFrontendKey.
type gateTree map[string]string

const (
	gateFrontendKey = "\x00frontend.tsv"
	gateBindings    = "mgmt_surface_bindings_test.go"
	gateManifest    = "contracts/management-surface.yaml"
	gateToday       = "2026-11-30"
)

// gateCapWidget is the fixture's customer_managed capability, complete.
const gateCapWidget = `  - id: proxy.widget.size` + // #nosec G101 -- a manifest fixture naming test functions, no credential
	`
    class: customer_managed
    owner: platform
    owner_accessor: [widgetOwner]
    claims:
      - "surface:proxy:widget_size"
    surfaces:
      api_read: "proxy:GET /api/widget"
      api_write: "proxy:POST /api/widget"
      effective_state: "proxy:GET /api/widget"
      gui: "proxy.widget.size"
    tests:
      applies: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}
      rbac: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}
      audit: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}
      persists: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}
      invalid: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}
      gui: {file: "frontend/src/widget.test.tsx", name: "widget control posts"}
`

// gateCapInternal is the fixture's internal safety control: never on an API
// or GUI surface.
const gateCapInternal = `  - id: proxy.internal.knob
    class: internal_invariant
    owner: platform
    claims:
      - "env:proxy:GATE_INTERNAL"
    rationale: "An internal safety invariant; never operator-managed."
`

const gateCapBaseline = `  - id: baseline.proxy.env
    class: unclassified
    owner: platform
    claims:
      - "env:proxy:GATE_TUNING"
`

const gateManifestHead = `version: 1
owners: ["platform", "security"]
products:
  - component: proxy
    module_dir: "."
    main: "example.com/gate"
tools: []
capabilities:
`

const gateManifestTail = `debt: []
exemptions: []
amended: []
retired: []
`

const gateMain = `// Command gate is a miniature product for the blocking-gate tests.
package main

import (
	"net/http"
	"os"

	"example.com/gate/internal/widget"
)

// widgetOwner is the data-path owner of proxy.widget.size.
var widgetOwner = widget.New()

type uiRouteMethod struct {
	Method  string
	MinRole string
}

type uiRouteMetadata struct {
	Path    string
	Methods []uiRouteMethod
}

var uiRoutes = []uiRouteMetadata{
	{Path: "/api/widget", Methods: []uiRouteMethod{{Method: "GET"}, {Method: "POST"}}},
	{Path: "/api/internal", Methods: []uiRouteMethod{{Method: "GET"}}},
}

type configSurfaceRow struct {
	ID   string
	Kind int
}

var configSurfaces = []configSurfaceRow{
	{ID: "widget_size"},
}

func main() {
	_ = os.Getenv("GATE_TUNING")
	_ = os.Getenv("GATE_INTERNAL")
	_ = configSurfaces[0].ID
	_ = widgetOwner.Size()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/widget", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/api/internal", func(http.ResponseWriter, *http.Request) {})
	_ = http.ListenAndServe("127.0.0.1:0", mux)
}
`

const gateBindingRowWidget = `		{Capability: "proxy.widget.size", Path: "/api/widget", Valid: []string{"1", "2"}, Invalid: []string{"-1"}, Engine: widgetEngine()},
`

// gateWidget is the data-path owner package of proxy.widget.size: the
// fixture engine's accessors read it through widgetOwner (owner_accessor).
const gateWidget = `// Package widget owns the widget size the data path enforces.
package widget

// Store is the widget owner.
type Store struct{ size int }

// New returns an empty owner.
func New() *Store { return &Store{} }

// Size is the size in force.
func (s *Store) Size() int { return s.size }
`

// gateBindingsHead is the harness: the binding table's types, the bound
// engine (its accessors read the declared owner), and the assertion record
// whose phased checks the harness fingerprint protects.
const gateBindingsHead = `package main

import (
	"strconv"
	"testing"

	"example.com/gate/internal/widget"
)

const mgmtPhaseApplies = "applies"

type mgmtEngine struct {
	Effective   func(v string) string
	State       func() []string
	Fingerprint func() string
	Reload      func(t *testing.T, files []string, v string) string
	ReloadState func(t *testing.T, files []string) []string
	Audited     func(e map[string]string, v string) bool
}

type binding struct {
	Capability string
	Path       string
	Valid      []string
	Invalid    []string
	Engine     mgmtEngine
}

type mgmtRecord struct{ failed []string }

func (r *mgmtRecord) check(phase string, ok bool, format string, args ...any) {
	if !ok {
		r.failed = append(r.failed, phase)
	}
}

func (r *mgmtRecord) requireSound(t *testing.T) {
	if len(r.failed) > 0 {
		t.Fatalf("unsound phases: %v", r.failed)
	}
}

func widgetEngine() mgmtEngine {
	return mgmtEngine{
		Effective:   func(string) string { return strconv.Itoa(widgetOwner.Size()) },
		State:       func() []string { return []string{strconv.Itoa(widgetOwner.Size())} },
		Fingerprint: func() string { return strconv.Itoa(widgetOwner.Size()) },
		Reload:      func(*testing.T, []string, string) string { return strconv.Itoa(widget.New().Size()) },
		ReloadState: func(*testing.T, []string) []string { fresh := widget.New(); return []string{strconv.Itoa(fresh.Size())} },
		Audited:     func(e map[string]string, v string) bool { return e["detail"] == v },
	}
}

func mgmtBindings() []binding {
	return []binding{
`

const gateBindingsTail = `	}
}

func TestManagementSurfaceConformance(t *testing.T) {
	rec := &mgmtRecord{}
	for _, b := range mgmtBindings() {
		for _, v := range b.Valid {
			rec.check(mgmtPhaseApplies, b.Engine.Effective(v) != "", "%s: %s not in force", b.Capability, v)
		}
	}
	rec.requireSound(t)
}

func TestSecretNonDisclosureCrawler(t *testing.T) { _ = mgmtBindings() }
`

const gateOpenAPI = `openapi: 3.1.0
info:
  title: gate fixture
  version: "1"
paths:
  /api/widget:
    post:
      requestBody:
        content:
          application/json:
            schema: {$ref: "#/components/schemas/Widget"}
      responses:
        "200": {description: ok}
components:
  schemas:
    Widget:
      type: object
      properties:
        size: {type: integer, x-culvert-capability: proxy.widget.size}
`

const gateFrontend = "binding\tsrc/Widget.tsx:3\t\tproxy.widget.size\t\n" +
	"api\tsrc/api/widget.ts:4\tPOST\t/api/widget\tapiRequest\n" +
	"test\tsrc/widget.test.tsx\truns\twidget control posts\t\n"

// gateRegistry is the fixture's product-contract registry: MGT-001
// registers the harness tests, the roots the harness fingerprint is reached
// from.
const gateRegistry = `version: 1
protected: []
contracts:
  - id: MGT-001
    area: management-surface
    status: enforced
    owner_approved: false
    invariant: "The gate fixture's management-surface harness proves its bound capability."
    authority: "ADR-0066 gate fixture."
    code:
      - "mgmt_surface_bindings_test.go"
    configs: []
    transitions:
      permitted: []
      forbidden: []
    tests:
      - {file: "mgmt_surface_bindings_test.go", name: TestManagementSurfaceConformance}
      - {file: "mgmt_surface_bindings_test.go", name: TestSecretNonDisclosureCrawler}
    validation: integration
    compatibility: "Fixture only."
amended: []
retired: []
`

// gateBase is the sound miniature product.
func gateBase() gateTree {
	return gateTree{
		"go.mod":                              "module example.com/gate\n\ngo 1.25\n",
		"main.go":                             gateMain,
		"internal/widget/widget.go":           gateWidget,
		gateBindings:                          gateBindingsHead + gateBindingRowWidget + gateBindingsTail,
		"api/openapi/openapi.yaml":            gateOpenAPI,
		"contracts/approvals/allowed_signers": "# signers\n",
		gateManifest:                          gateManifestHead + gateCapWidget + gateCapInternal + gateCapBaseline + gateManifestTail,
		gateFrontendKey:                       gateFrontend,
		"contracts/registry.yaml":             gateRegistry,
		// The release builds the variant registry is checked against
		// (surface/variants_evidence.go): the product ships linux/amd64.
		".github/actions/build-release-binaries/action.yml": gateReleaseAction,
		".github/workflows/release.yml":                     gateReleaseWorkflow,
		"Dockerfile":                                        gateDockerfile,
		"scripts/install.sh":                                "#!/bin/sh\n( cd cmd/agent && go build -o agent . )\n",
	}
}

const gateReleaseAction = `runs:
  using: composite
  steps:
    - shell: bash
      env:
        GOOS: ${{ inputs.goos }}
        GOARCH: ${{ inputs.goarch }}
      run: CGO_ENABLED=0 go build -trimpath -o gate .
`

const gateReleaseWorkflow = `on: push
jobs:
  release:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        include:
          - { goos: linux, goarch: amd64 }
    steps:
      - uses: ./.github/actions/build-release-binaries
        with:
          goos: ${{ matrix.goos }}
          goarch: ${{ matrix.goarch }}
`

const gateDockerfile = "FROM golang:1.27 AS builder\nARG TARGETOS\nARG TARGETARCH\n" +
	"RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -o /gate .\n" +
	"FROM alpine:3\nCOPY --from=builder /gate /gate\nENTRYPOINT [\"/gate\"]\n"

// clone copies a tree for a mutation.
func (g gateTree) clone() gateTree { return maps.Clone(g) }

// edit replaces exactly one occurrence of old in path, failing the test when
// the fixture no longer contains it (a mutation that silently does nothing
// would turn a negative fixture positive).
func (g gateTree) edit(t *testing.T, path, old, repl string) gateTree {
	t.Helper()
	if strings.Count(g[path], old) != 1 {
		t.Fatalf("fixture %s does not contain exactly one %q", path, old)
	}
	g[path] = strings.Replace(g[path], old, repl, 1)
	return g
}

// writeTree makes the working tree exactly t: files not in it are removed.
func writeTree(t *testing.T, g gateTree, prev gateTree) {
	t.Helper()
	for p := range prev {
		if _, ok := g[p]; !ok && p != gateFrontendKey {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}
	}
	for p, body := range g {
		if p == gateFrontendKey {
			continue
		}
		write(t, p, body)
	}
}

// gateCommit makes the current directory a repository whose HEAD is head
// committed on top of base, and returns the frontend extract and the
// verified-approvals files the workflow's earlier steps would have written.
// The verified standing-policy signatures (policySignaturesFile, beside ap)
// are what the workflow's policy-signature step would print for the BASE
// tree: the digest of every base signature file holding the owner stand-in
// (signPolicies). The command-level signature layer itself is exercised with
// real keys by TestPolicySec_ReportOnlyThenEnforcementWithRealSignatures.
func gateCommit(t *testing.T, base, head gateTree, approved ...string) (fe, ap string) {
	t.Helper()
	aux := t.TempDir()
	t.Chdir(t.TempDir())
	git(t, "init", "-q")
	writeTree(t, base, nil)
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "base")
	writeTree(t, head, base)
	git(t, "add", "-A")
	git(t, "commit", "-q", "--allow-empty", "-m", "pull request")
	fe = filepath.Join(aux, "frontend.tsv")
	ap = filepath.Join(aux, "approvals.txt")
	write(t, fe, head[gateFrontendKey])
	write(t, ap, strings.Join(approved, "\n"))
	write(t, policySignaturesFile(ap), strings.Join(standInVerified(base), "\n"))
	return fe, ap
}

// testOwnerPolicySig stands in for an owner signature file the workflow's
// signature step verified (gate tests that are not about the signature
// layer).
const testOwnerPolicySig = "TEST STAND-IN: an owner signature the workflow verified\n"

// signPolicies adds the owner stand-in signature of every policy file in g.
func signPolicies(g gateTree) gateTree {
	for name, body := range g {
		if rest, ok := strings.CutPrefix(name, surface.StandingPoliciesDir+"/"); ok && !strings.Contains(rest, "/") &&
			(strings.HasSuffix(rest, ".yaml") || strings.HasSuffix(rest, ".yml")) {
			g[surface.StandingPoliciesDir+"/"+surface.StandingPolicyDigest([]byte(body))+".sig"] = testOwnerPolicySig
		}
	}
	return g
}

// standInVerified lists the digests of g's stand-in signature files.
func standInVerified(g gateTree) []string {
	var out []string
	for name, body := range g {
		rest, ok := strings.CutPrefix(name, surface.StandingPoliciesDir+"/")
		if d, isSig := strings.CutSuffix(rest, ".sig"); ok && isSig && !strings.Contains(d, "/") && body == testOwnerPolicySig {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

// policySignaturesFile is the verified standing-policy digests file beside
// the verified-approvals file ap.
func policySignaturesFile(ap string) string {
	return filepath.Join(filepath.Dir(ap), "policy-signatures.txt")
}

// gateArgs are the surface arguments the trusted workflow passes. There is
// deliberately no -bindings: the enforcing checker locates the binding table
// itself, so neither the workflow nor a pull request names it.
func gateArgs(fe, ap string) []string {
	return []string{"-summary", "-enforce", "-base", "HEAD^", "-today", gateToday, "-frontend", fe, "-approvals", ap,
		"-policy-signatures", policySignaturesFile(ap)}
}

// gateVerdict commits base, then head on top of it, and runs the surface
// contract exactly as the trusted workflow does. approved lists the digests
// the workflow's signature step would have verified. It returns the report
// and the command's error (nil = the gate passes).
func gateVerdict(t *testing.T, base, head gateTree, approved ...string) (string, error) {
	t.Helper()
	fe, ap := gateCommit(t, base, head, approved...)
	var out strings.Builder
	err := runSurface(gateArgs(fe, ap), &out)
	return out.String(), err
}

// The fixture is sound: committed unchanged as a pull request, the
// enforcing gate passes. Every negative fixture below differs from it by one
// change.
func TestGate_FixtureIsSound(t *testing.T) {
	out, err := gateVerdict(t, gateBase(), gateBase())
	if err != nil || !strings.Contains(out, "result: sound") {
		t.Fatalf("the unchanged fixture does not pass the enforcing gate: %v\n%s", err, out)
	}
}
