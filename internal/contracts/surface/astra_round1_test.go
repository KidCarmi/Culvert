package surface

// Permanent regressions for the bypasses found by the ASTRA adversarial review
// of the prototype, round 1 (design §15). Each test reproduces the reported
// shape and asserts the checker rejects it.

import (
	"strings"
	"testing"
	"testing/fstest"
)

// Finding: approval digests joined fields with separators, so one claim
// containing "," collided with two claims.
func TestASTRA1_DigestIsUnambiguous(t *testing.T) {
	one := Exemption{ID: "EX-1", Claims: []string{"env:proxy:A,env:proxy:B"}, Reason: "r", Owner: "o", Expires: "2027-01-01"}
	two := one
	two.Claims = []string{"env:proxy:A", "env:proxy:B"}
	if ExemptionDigest(&one) == ExemptionDigest(&two) {
		t.Fatal("exemption digest collides for one comma-joined claim vs two claims")
	}
	c1 := &Capability{ID: "x", Class: ClassBootstrap, Owner: "o", Claims: one.Claims}
	c2 := &Capability{ID: "x", Class: ClassBootstrap, Owner: "o", Claims: two.Claims}
	if CapabilityDigest(c1) == CapabilityDigest(c2) {
		t.Fatal("capability digest collides")
	}
}

// Finding: a signature for a low-requirement class carried no expiry, so an
// archived signature could be replayed indefinitely after retirement.
func TestASTRA1_LowRequirementApprovalCannotBeReplayed(t *testing.T) {
	base := &Manifest{Version: 1, Owners: []string{"o"}}
	c := Capability{ID: "x.knob", Class: ClassBootstrap, Owner: "o", Claims: []string{"env:proxy:X"},
		Surfaces: map[string]string{SurfaceEffectiveState: "proxy:GET /s"}, Doc: "doc.md", ApprovalExpires: "2026-06-01"}
	head := &Manifest{Version: 1, Owners: []string{"o"}, Capabilities: []Capability{c}}
	decls := []Decl{{Kind: KindEnv, Component: "proxy", Key: "X"}, {Kind: KindRoute, Component: "proxy", Key: "GET /s", Detail: detailUIRoutes}}
	tree := fstest.MapFS{"doc.md": {Data: []byte("x")}}
	in := CheckInput{Head: head, Base: base, Decls: decls, Tree: tree, Today: testToday,
		Approved: map[string]bool{CapabilityDigest(&head.Capabilities[0]): true}} // a genuine, archived signature
	if ps := Check(in); !hasProblem(ps, "approval_expires has passed") {
		t.Fatalf("replayed approval accepted: %v", ps)
	}
	head.Capabilities[0].ApprovalExpires = "2027-01-15"
	in.Approved = map[string]bool{CapabilityDigest(&head.Capabilities[0]): true}
	if ps := Check(in); len(ps) != 0 {
		t.Fatalf("fresh approval rejected: %v", ps)
	}
}

// Finding: readonly_state / operational_action accepted setting declarations,
// an unsigned route around the approval-gated classes.
func TestASTRA1_StatusAndActionClassesAreRouteOnly(t *testing.T) {
	head := &Manifest{Version: 1, Owners: []string{"o"}, Capabilities: []Capability{{
		ID: "x.status", Class: ClassReadonlyState, Owner: "o", Claims: []string{"env:proxy:CULVERT_NEW_SETTING"},
		Surfaces: map[string]string{SurfaceAPIRead: "proxy:GET /s"}}}}
	decls := []Decl{{Kind: KindEnv, Component: "proxy", Key: "CULVERT_NEW_SETTING"}, {Kind: KindRoute, Component: "proxy", Key: "GET /s", Detail: detailUIRoutes}}
	ps := Check(CheckInput{Head: head, Decls: decls, Tree: fstest.MapFS{}, Today: testToday})
	if !hasProblem(ps, "class readonly_state may not be declared through env:proxy:CULVERT_NEW_SETTING") {
		t.Fatalf("env setting accepted as readonly_state: %v", ps)
	}
	head.Capabilities[0].Class = ClassOperationalAction
	head.Capabilities[0].Surfaces = map[string]string{SurfaceAPIWrite: "proxy:GET /s"}
	head.Capabilities[0].Tests = map[string]TestRef{}
	head.Debt = []Debt{{Capability: "x.status", Missing: []string{"tests.rbac", "tests.audit"}}}
	ps = Check(CheckInput{Head: head, Decls: decls, Tree: fstest.MapFS{}, Today: testToday})
	if !hasProblem(ps, "class operational_action may not be declared through env:proxy:CULVERT_NEW_SETTING") {
		t.Fatalf("env setting accepted as operational_action: %v", ps)
	}
}

// Finding: a registered test could skip through a helper.
func TestASTRA1_DelegatedSkipIsFound(t *testing.T) {
	tree := fstest.MapFS{
		"pkg/a_test.go": {Data: []byte("package p\nimport \"testing\"\nfunc TestReg(t *testing.T) { skipSurface(t) }\n")},
		"pkg/h_test.go": {Data: []byte("package p\nimport \"testing\"\nfunc skipSurface(t *testing.T) { t.SkipNow() }\n")},
	}
	tc := &testChecker{tree: tree}
	if msg := tc.check(TestRef{File: "pkg/a_test.go", Name: "TestReg"}); !strings.Contains(msg, "skipSurface -> SkipNow") {
		t.Fatalf("delegated skip not found: %q", msg)
	}
	// Negative control: a helper that does not skip is not a finding.
	tree["pkg/h_test.go"] = &fstest.MapFile{Data: []byte("package p\nimport \"testing\"\nfunc skipSurface(t *testing.T) { t.Helper() }\n")}
	if msg := tc.check(TestRef{File: "pkg/a_test.go", Name: "TestReg"}); msg != "" {
		t.Fatalf("false positive: %q", msg)
	}
}

const harnessTests = "func TestManagementSurfaceConformance(t *testing.T) { _ = mgmtBindings() }\n" +
	"func TestSecretNonDisclosureCrawler(t *testing.T) { _ = mgmtBindings() }\n"

// Finding: deleting a binding row left the harness green and the gate silent.
func TestASTRA1_BindingRowRemovalIsCaught(t *testing.T) {
	head := &Manifest{Capabilities: []Capability{{ID: "maint.recovery.resume_interrupted_gate", Class: ClassCustomerManaged,
		Surfaces: map[string]string{SurfaceAPIWrite: "proxy:PUT /api/maint/policy"}}}}
	with := []byte("package b\nfunc mgmtBindings() []binding {\nreturn []binding{\n" +
		"{Capability: \"maint.recovery.resume_interrupted_gate\", Path: \"/api/maint/policy\", Valid: []any{false, true}, Invalid: []any{\"yes\"}},\n}\n}\n" + harnessTests)
	without := []byte("package b\nfunc mgmtBindings() []binding {\nreturn []binding{\n}\n}\n" + harnessTests)
	if ps := CheckBindings(head, "with.go", with); len(ps) != 0 {
		t.Fatalf("complete table rejected: %v", ps)
	}
	if ps := CheckBindings(head, "without.go", without); !hasProblem(ps, "no behavioural binding row") {
		t.Fatalf("removed row accepted: %v", ps)
	}
	wrongPath := []byte(strings.Replace(string(with), "Path: \"/api/maint/policy\"", "Path: \"/api/other\"", 1))
	if ps := CheckBindings(head, "wrong.go", wrongPath); !hasProblem(ps, "is not the api_write route") {
		t.Fatalf("row bound to another route accepted: %v", ps)
	}
}

// Finding: a secret component reached through $ref from a response passed.
func TestASTRA1_SecretReachedThroughRefIsInResponse(t *testing.T) {
	spec := `
paths:
  /api/x:
    get:
      responses:
        "200":
          content:
            application/json:
              schema: {$ref: "#/components/schemas/Leak"}
components:
  schemas:
    Leak:
      type: object
      properties:
        tok: {type: string, writeOnly: true, x-culvert-capability: s.tok}
`
	head := &Manifest{Capabilities: []Capability{{ID: "s.tok", Class: ClassSecret}}}
	if ps := CheckOpenAPI([]byte(spec), head); !hasProblem(ps, "secret s.tok appears in a response schema") {
		t.Fatalf("$ref-reachable secret accepted: %v", ps)
	}
	// Negative control: the same component used only in a request passes.
	reqOnly := strings.Replace(spec, "responses:\n        \"200\":", "requestBody:\n        \"x\":", 1)
	if ps := CheckOpenAPI([]byte(reqOnly), head); len(ps) != 0 {
		t.Fatalf("request-only writeOnly secret rejected: %v", ps)
	}
}

// Findings: anonymous-struct decode targets and route/flag registrars used as
// function values were invisible to discovery.
func TestASTRA1_DiscoveryFollowsAnonymousTargetsAndRegistrarValues(t *testing.T) {
	ids := discoverFx(t, map[string]string{"main.go": `package main

import (
	"flag"
	"net/http"
	"os"

	"example.com/fx/yamlstub"
)

func main() {
	var cfg struct {
		Enabled bool ` + "`yaml:\"enabled\"`" + `
	}
	b, _ := os.ReadFile("x.yaml")
	_ = yamlstub.Unmarshal(b, &cfg)
	var loose map[string]any
	_ = yamlstub.Unmarshal(b, &loose)
	register := http.HandleFunc
	register("/api/new-control", func(http.ResponseWriter, *http.Request) {})
	define := flag.String
	_ = define("new-control", "", "")
	mux := http.NewServeMux()
	reg2 := mux.HandleFunc
	reg2("/api/other", func(http.ResponseWriter, *http.Request) {})
}
`})
	requireIDs(t, ids,
		"file:fx:yaml:enabled",                // anonymous struct target
		"file:fx:yaml:dynamic@main.main",      // map target: no static schema
		"route:fx:alias@main.main:HandleFunc", // http.HandleFunc as a value (and the method value)
		"flag:fx:alias@main.main:String",      // flag.String as a value
	)
}
