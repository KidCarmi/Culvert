package main

// Regression tests for the bypasses found by the ASTRA (Codex) adversarial
// review of PR #2182, round 1. Each test reproduces the reported PR shape and
// asserts the prototype now rejects it.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

const today = "2026-11-30"

func hasProblem(ps []string, sub string) bool {
	for _, p := range ps {
		if strings.Contains(p, sub) {
			return true
		}
	}
	return false
}

// Finding: approval digests joined fields with separators, so one claim
// containing "," collided with two claims.
func TestASTRA1_DigestIsUnambiguous(t *testing.T) {
	one := Exemption{ID: "EX-1", Claims: []string{"env:proxy:A,env:proxy:B"}, Reason: "r", Owner: "o", Expires: "2027-01-01"}
	two := one
	two.Claims = []string{"env:proxy:A", "env:proxy:B"}
	if exemptionDigest(one) == exemptionDigest(two) {
		t.Fatal("exemption digest collides for one comma-joined claim vs two claims")
	}
	c1 := &Capability{ID: "x", Class: "bootstrap", Owner: "o", Claims: one.Claims}
	c2 := &Capability{ID: "x", Class: "bootstrap", Owner: "o", Claims: two.Claims}
	if capabilityDigest(c1) == capabilityDigest(c2) {
		t.Fatal("capability digest collides")
	}
}

// Finding: a signature for a low-requirement class carried no expiry, so an
// archived signature could be replayed indefinitely after the entry was retired.
func TestASTRA1_LowRequirementApprovalCannotBeReplayed(t *testing.T) {
	base := &Manifest{Version: 1, Owners: []string{"o"}}
	c := Capability{ID: "x.knob", Class: "bootstrap", Owner: "o", Claims: []string{"env:proxy:X"},
		Surfaces: map[string]string{"effective_state": "proxy:GET /s"}, Doc: "doc.md", ApprovalExpires: "2026-06-01"}
	head := &Manifest{Version: 1, Owners: []string{"o"}, Capabilities: []Capability{c}}
	decls := []Decl{{Kind: "env", Component: "proxy", Key: "X"}, {Kind: "route", Component: "proxy", Key: "GET /s", Detail: "uiRoutes"}}
	tree := fstest.MapFS{"doc.md": {Data: []byte("x")}}
	approved := map[string]bool{capabilityDigest(&head.Capabilities[0]): true} // a genuine, archived signature
	ps := check(head, base, decls, tree, approved, today)
	if !hasProblem(ps, "approval_expires has passed") {
		t.Fatalf("replayed approval accepted: %v", ps)
	}
	head.Capabilities[0].ApprovalExpires = "2027-01-15"
	approved = map[string]bool{capabilityDigest(&head.Capabilities[0]): true}
	if ps := check(head, base, decls, tree, approved, today); len(ps) != 0 {
		t.Fatalf("fresh approval rejected: %v", ps)
	}
}

// Finding: readonly_state / operational_action accepted setting declarations,
// an unsigned route around the approval-gated classes.
func TestASTRA1_StatusAndActionClassesAreRouteOnly(t *testing.T) {
	head := &Manifest{Version: 1, Owners: []string{"o"}, Capabilities: []Capability{{
		ID: "x.status", Class: "readonly_state", Owner: "o", Claims: []string{"env:proxy:CULVERT_NEW_SETTING"},
		Surfaces: map[string]string{"api_read": "proxy:GET /s"}}}}
	decls := []Decl{{Kind: "env", Component: "proxy", Key: "CULVERT_NEW_SETTING"}, {Kind: "route", Component: "proxy", Key: "GET /s", Detail: "uiRoutes"}}
	ps := check(head, nil, decls, fstest.MapFS{}, nil, today)
	if !hasProblem(ps, "class readonly_state may not be declared through env:proxy:CULVERT_NEW_SETTING") {
		t.Fatalf("env setting accepted as readonly_state: %v", ps)
	}
}

// Finding: a registered test could skip through a helper.
func TestASTRA1_DelegatedSkipIsFound(t *testing.T) {
	tree := fstest.MapFS{
		"pkg/a_test.go": {Data: []byte("package p\nimport \"testing\"\nfunc TestReg(t *testing.T) { skipSurface(t) }\n")},
		"pkg/h_test.go": {Data: []byte("package p\nimport \"testing\"\nfunc skipSurface(t *testing.T) { t.SkipNow() }\n")},
	}
	if msg := checkTest(tree, TestRef{File: "pkg/a_test.go", Name: "TestReg"}); !strings.Contains(msg, "skipSurface -> SkipNow") {
		t.Fatalf("delegated skip not found: %q", msg)
	}
	tree["pkg/h_test.go"] = &fstest.MapFile{Data: []byte("package p\nimport \"testing\"\nfunc skipSurface(t *testing.T) { t.Helper() }\n")}
	if msg := checkTest(tree, TestRef{File: "pkg/a_test.go", Name: "TestReg"}); msg != "" {
		t.Fatalf("false positive: %q", msg)
	}
}

// Finding: deleting a binding row left the harness green and the gate silent.
func TestASTRA1_BindingRowRemovalIsCaught(t *testing.T) {
	head := &Manifest{Capabilities: []Capability{{ID: "maint.recovery.resume_interrupted_gate", Class: "customer_managed",
		Surfaces: map[string]string{"api_write": "proxy:PUT /api/maint/policy"}}}}
	dir := t.TempDir()
	with := filepath.Join(dir, "with.go")
	without := filepath.Join(dir, "without.go")
	harness := "func TestManagementSurfaceConformance(t *testing.T) { _ = mgmtBindings() }\nfunc TestSecretNonDisclosureCrawler(t *testing.T) { _ = mgmtBindings() }\n"
	os.WriteFile(with, []byte("package b\nfunc mgmtBindings() []binding {\nreturn []binding{\n{Capability: \"maint.recovery.resume_interrupted_gate\", Path: \"/api/maint/policy\", Valid: []any{false, true}, Invalid: []any{\"yes\"}},\n}\n}\n"+harness), 0o600)
	os.WriteFile(without, []byte("package b\nfunc mgmtBindings() []binding {\nreturn []binding{\n}\n}\n"+harness), 0o600)
	if ps := checkBindings(head, with); len(ps) != 0 {
		t.Fatalf("complete table rejected: %v", ps)
	}
	if ps := checkBindings(head, without); !hasProblem(ps, "no behavioural binding row") {
		t.Fatalf("removed row accepted: %v", ps)
	}
	// The real harness table satisfies a manifest naming its capabilities.
	head.Capabilities = append(head.Capabilities,
		Capability{ID: "maint.recovery.runtime_health_interval", Class: "customer_managed",
			Surfaces: map[string]string{"api_write": "proxy:PUT /api/maint/policy"}},
		Capability{ID: "support.upload_token", Class: "secret"})
	if ps := checkBindings(head, "behave/harness_test.go"); len(ps) != 0 {
		t.Fatalf("prototype harness table: %v", ps)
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
	head := &Manifest{Capabilities: []Capability{{ID: "s.tok", Class: "secret"}}}
	ps := checkOpenAPI(fstest.MapFS{"o.yaml": {Data: []byte(spec)}}, "o.yaml", head)
	if !hasProblem(ps, "secret s.tok appears in a response schema") {
		t.Fatalf("$ref-reachable secret accepted: %v", ps)
	}
}

// Findings: anonymous-struct decode targets and route/flag registrars used as
// function values were invisible to discovery.
func TestASTRA1_DiscoveryFollowsAnonymousTargetsAndRegistrarValues(t *testing.T) {
	dir := t.TempDir()
	sum, err := os.ReadFile("go.sum")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"go.mod": "module example.com/fx\n\ngo 1.27.0\n\nrequire github.com/goccy/go-yaml v1.19.2\n",
		"go.sum": string(sum),
		"main.go": `package main

import (
	"flag"
	"net/http"
	"os"

	"github.com/goccy/go-yaml"
)

func main() {
	var cfg struct {
		Enabled bool ` + "`yaml:\"enabled\"`" + `
	}
	b, _ := os.ReadFile("x.yaml")
	_ = yaml.Unmarshal(b, &cfg)
	var loose map[string]any
	_ = yaml.Unmarshal(b, &loose)
	register := http.HandleFunc
	register("/api/new-control", func(http.ResponseWriter, *http.Request) {})
	define := flag.String
	_ = define("new-control", "", "")
	mux := http.NewServeMux()
	reg2 := mux.HandleFunc
	reg2("/api/other", func(http.ResponseWriter, *http.Request) {})
}
`,
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("go", "mod", "download")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	_ = cmd.Run()
	decls, issues, err := discover(dir, []Product{{Component: "fx", ModuleDir: ".", MainPkg: "example.com/fx"}})
	if err != nil || len(issues) > 0 {
		t.Fatalf("discover: %v %v", err, issues)
	}
	ids := map[string]bool{}
	for _, d := range decls {
		ids[d.ID()] = true
	}
	for _, want := range []string{
		"file:fx:yaml:enabled",                // anonymous struct target
		"file:fx:yaml:dynamic@main.main",      // map target: no static schema
		"route:fx:alias@main.main:HandleFunc", // http.HandleFunc as a value (and the method value)
		"flag:fx:alias@main.main:String",      // flag.String as a value
	} {
		if !ids[want] {
			t.Errorf("not discovered: %s (got %v)", want, ids)
		}
	}
}
