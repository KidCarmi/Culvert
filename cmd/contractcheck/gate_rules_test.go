package main

import (
	"regexp"
	"strings"
	"testing"
)

// Blocking rules of the activated gate (ADR-0066 §12 PR-2, §16.9 W-PR2;
// design doc MANAGEMENT-SURFACE-CONTRACT.md §6.2 and §16.2). Each rule has a
// negative fixture that the enforcing gate must fail and a positive fixture
// that it must pass with no human involved, so blocking never costs routine
// work its autonomy (requirement 5).

// gateCapColor is a second customer_managed capability, complete.
const gateCapColor = `  - id: proxy.widget.color
    class: customer_managed
    owner: platform
    owner_accessor: [widgetOwner]
    claims:
      - "surface:proxy:widget_color"
    surfaces:
      api_read: "proxy:GET /api/color"
      api_write: "proxy:POST /api/color"
      effective_state: "proxy:GET /api/color"
      gui: "proxy.widget.color"
    tests:
      applies: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}
      rbac: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}
      audit: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}
      persists: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}
      invalid: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}
      gui: {file: "frontend/src/color.test.tsx", name: "color control posts"}
`

// gateCapColorBare is the same setting declared customer_managed with none
// of its secure surfaces.
const gateCapColorBare = `  - id: proxy.widget.color
    class: customer_managed
    owner: platform
    claims:
      - "surface:proxy:widget_color"
`

const gateBindingRowColor = `		{Capability: "proxy.widget.color", Path: "/api/color", Valid: []string{"1", "2"}, Invalid: []string{"-1"}, Engine: widgetEngine()},
`

// withColorSetting adds the new setting's declaration to the product.
func withColorSetting(t *testing.T, g gateTree) gateTree {
	t.Helper()
	return g.edit(t, "main.go", `	{ID: "widget_size"},
`, `	{ID: "widget_size"},
	{ID: "widget_color"},
`)
}

// withColorSurfaces adds everything a customer_managed setting needs: the
// routes, the binding row, the OpenAPI annotation and the GUI.
func withColorSurfaces(t *testing.T, g gateTree) gateTree {
	t.Helper()
	g.edit(t, "main.go", `	{Path: "/api/internal",`, `	{Path: "/api/color", Methods: []uiRouteMethod{{Method: "GET"}, {Method: "POST"}}},
	{Path: "/api/internal",`)
	g.edit(t, "main.go", `	mux.HandleFunc("/api/internal",`, `	mux.HandleFunc("/api/color", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/api/internal",`)
	g.edit(t, gateBindings, gateBindingRowWidget, gateBindingRowWidget+gateBindingRowColor)
	g.edit(t, "api/openapi/openapi.yaml", "        size: {type: integer, x-culvert-capability: proxy.widget.size}\n",
		"        size: {type: integer, x-culvert-capability: proxy.widget.size}\n        color: {type: integer, x-culvert-capability: proxy.widget.color}\n")
	g[gateFrontendKey] += "binding\tsrc/Color.tsx:3\t\tproxy.widget.color\t\n" +
		"api\tsrc/api/color.ts:4\tPOST\t/api/color\tapiRequest\n" +
		"test\tsrc/color.test.tsx\truns\tcolor control posts\t\n"
	return g
}

func addCapability(t *testing.T, g gateTree, capYAML string) gateTree {
	t.Helper()
	return g.edit(t, gateManifest, gateCapInternal, gateCapInternal+capYAML)
}

// mustFail asserts the enforcing gate fails and names every want.
func mustFail(t *testing.T, out string, err error, want ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("the enforcing gate passed a change it must block:\n%s", out)
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("the report does not say %q:\n%s", w, out)
		}
	}
}

// mustPass asserts the enforcing gate passes.
func mustPass(t *testing.T, out string, err error) {
	t.Helper()
	if err != nil || !strings.Contains(out, "result: sound") {
		t.Fatalf("the enforcing gate blocked a change it must pass: %v\n%s", err, out)
	}
}

// Rule 1: a new customer-managed capability without its secure surfaces is
// blocked; with them it merges without a human.
func TestGateRule_NewCustomerManagedCapabilityNeedsItsSurfaces(t *testing.T) {
	t.Run("negative/missing surfaces", func(t *testing.T) {
		head := addCapability(t, withColorSetting(t, gateBase().clone()), gateCapColorBare)
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "proxy.widget.color: customer_managed capability has no api_write surface", "proxy.widget.color: customer_managed capability has no gui surface")
	})
	t.Run("negative/surfaces declared, no binding row", func(t *testing.T) {
		head := withColorSurfaces(t, addCapability(t, withColorSetting(t, gateBase().clone()), gateCapColor))
		head.edit(t, gateBindings, gateBindingRowColor, "")
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "proxy.widget.color: no behavioural binding row")
	})
	t.Run("positive/complete", func(t *testing.T) {
		head := withColorSurfaces(t, addCapability(t, withColorSetting(t, gateBase().clone()), gateCapColor))
		out, err := gateVerdict(t, gateBase(), head)
		mustPass(t, out, err)
	})
}

// Rule 2: an internal or safety control newly exposed on a management
// surface is blocked; an unrelated change to the product is not.
func TestGateRule_InternalControlNewlyExposed(t *testing.T) {
	t.Run("negative/api surface", func(t *testing.T) {
		head := gateBase().clone().edit(t, gateManifest,
			`    rationale: "An internal safety invariant; never operator-managed."
`, `    rationale: "An internal safety invariant; never operator-managed."
    surfaces:
      api_read: "proxy:GET /api/internal"
`)
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "proxy.internal.knob: internal_invariant capability must not have a api_read surface")
	})
	t.Run("negative/gui binding", func(t *testing.T) {
		head := gateBase().clone()
		head[gateFrontendKey] += "binding\tsrc/Internal.tsx:3\t\tproxy.internal.knob\t\n"
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "exposes internal_invariant capability proxy.internal.knob in the GUI")
	})
	t.Run("positive/unrelated change", func(t *testing.T) {
		head := gateBase().clone().edit(t, "main.go", "// Command gate is", "// Command gate (edited) is")
		out, err := gateVerdict(t, gateBase(), head)
		mustPass(t, out, err)
	})
}

// Rule 3: a binding row removed, or a probe value dropped, is blocked; a
// strengthened row is not.
func TestGateRule_BindingRemoved(t *testing.T) {
	t.Run("negative/row deleted", func(t *testing.T) {
		head := gateBase().clone().edit(t, gateBindings, gateBindingRowWidget, "")
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "proxy.widget.size: no behavioural binding row")
	})
	t.Run("negative/probe value dropped", func(t *testing.T) {
		base := gateBase().edit(t, gateBindings, `Valid: []string{"1", "2"}`, `Valid: []string{"1", "2", "3"}`)
		out, err := gateVerdict(t, base, gateBase())
		mustFail(t, out, err, `proxy.widget.size: Valid probe values removed: "3"`)
	})
	t.Run("positive/probe value added", func(t *testing.T) {
		head := gateBase().clone().edit(t, gateBindings, `Invalid: []string{"-1"}`, `Invalid: []string{"-1", "0"}`)
		out, err := gateVerdict(t, gateBase(), head)
		mustPass(t, out, err)
	})
}

var digestInReport = regexp.MustCompile(`digest ([0-9a-f]{32})`)

// approvalDigest returns the one digest a failing report asks the owner to
// sign.
func approvalDigest(t *testing.T, out string) string {
	t.Helper()
	m := digestInReport.FindAllStringSubmatch(out, -1)
	if len(m) == 0 {
		t.Fatalf("the report names no digest to sign:\n%s", out)
	}
	for _, x := range m[1:] {
		if x[1] != m[0][1] {
			t.Fatalf("the report names more than one digest:\n%s", out)
		}
	}
	return m[0][1]
}

// Rule 4: any other contract weakening is blocked without a valid owner
// authorization: an amended record alone excuses nothing; the record with the
// owner's verified approval of its digest does.
func TestGateRule_WeakeningNeedsOwnerAuthorization(t *testing.T) {
	weaken := func() gateTree {
		return gateBase().clone().edit(t, gateManifest,
			`      rbac: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}`,
			`      rbac: {file: "mgmt_surface_bindings_test.go", name: "TestSecretNonDisclosureCrawler"}`)
	}
	t.Run("negative/no record", func(t *testing.T) {
		out, err := gateVerdict(t, gateBase(), weaken())
		mustFail(t, out, err, "proxy.widget.size: test rbac changed or removed (no new amended/retired record)")
	})
	recorded := func() gateTree {
		return weaken().edit(t, gateManifest, "amended: []\n",
			"amended:\n  - id: proxy.widget.size\n    reason: \"rbac is proven by the crawler\"\n")
	}
	out, err := gateVerdict(t, gateBase(), recorded())
	t.Run("negative/unsigned record", func(t *testing.T) {
		mustFail(t, out, err, "its new amended/retired record is not approved")
	})
	digest := approvalDigest(t, out)
	t.Run("negative/approval of another digest", func(t *testing.T) {
		out, err := gateVerdict(t, gateBase(), recorded(), strings.Repeat("0", 32))
		mustFail(t, out, err, "is not approved")
	})
	t.Run("positive/owner-approved record", func(t *testing.T) {
		out, err := gateVerdict(t, gateBase(), recorded(), digest)
		mustPass(t, out, err)
	})
}

// Rule 5 (ADR-0066 Consequences: a new setting cannot merge unclassified): a
// new declaration with no capability is blocked, and so is hiding it in the
// unclassified baseline; a low-requirement classification needs the owner's
// approval of the capability digest.
func TestGateRule_NewDeclarationMustBeClassified(t *testing.T) {
	newEnv := func() gateTree {
		return gateBase().clone().edit(t, "main.go", `	_ = os.Getenv("GATE_INTERNAL")
`, `	_ = os.Getenv("GATE_INTERNAL")
	_ = os.Getenv("GATE_NEW")
`)
	}
	t.Run("negative/unclaimed", func(t *testing.T) {
		out, err := gateVerdict(t, gateBase(), newEnv())
		mustFail(t, out, err, `unclassified env "proxy:GATE_NEW" at main.go`)
	})
	t.Run("negative/added to the baseline", func(t *testing.T) {
		head := newEnv().edit(t, gateManifest, `      - "env:proxy:GATE_TUNING"
`, `      - "env:proxy:GATE_TUNING"
      - "env:proxy:GATE_NEW"
`)
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "the unclassified baseline may not gain claims")
	})
	classified := func() gateTree {
		return addCapability(t, newEnv(), `  - id: proxy.internal.new
    class: internal_invariant
    owner: platform
    claims:
      - "env:proxy:GATE_NEW"
    rationale: "A second internal invariant."
    approval_expires: "2027-03-01"
`)
	}
	out, err := gateVerdict(t, gateBase(), classified())
	t.Run("negative/low-requirement class unsigned", func(t *testing.T) {
		mustFail(t, out, err, "proxy.internal.new: entering low-requirement class internal_invariant needs an owner approval")
	})
	digest := approvalDigest(t, out)
	t.Run("positive/owner-approved classification", func(t *testing.T) {
		out, err := gateVerdict(t, gateBase(), classified(), digest)
		mustPass(t, out, err)
	})
}
