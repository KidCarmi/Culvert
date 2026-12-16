package main

// Regression tests for ASTRA round 2 on PR #2182: bypasses of the round-1
// fixes themselves.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

const harnessTests = "func TestManagementSurfaceConformance(t *testing.T) { _ = mgmtBindings() }\n" +
	"func TestSecretNonDisclosureCrawler(t *testing.T) { _ = mgmtBindings() }\n"

// Finding: deleting a secret's binding row left the crawler with no sentinel
// for it, and checkBindings only required rows for managed classes.
func TestASTRA2_EverySecretIsSeeded(t *testing.T) {
	head := &Manifest{Capabilities: []Capability{{ID: "support.upload_token", Class: "secret"}}}
	f := filepath.Join(t.TempDir(), "b.go")
	writeFile(t, f, "package b\nfunc mgmtBindings() []binding {\nreturn []binding{}\n}\n"+harnessTests)
	if ps := checkBindings(head, f); !hasProblem(ps, "secret has no binding row") {
		t.Fatalf("unbound secret accepted: %v", ps)
	}
	head.Debt = []Debt{{Capability: "support.upload_token", Missing: []string{"tests.redacted"}}}
	if ps := checkBindings(head, f); len(ps) != 0 {
		t.Fatalf("recorded debt should excuse it: %v", ps)
	}
}

// Finding: `func init() { bindings = nil }` emptied the table after the gate
// read its initialiser. A variable table is now refused outright, and the
// registered harness tests must consume the function.
func TestASTRA2_BindingTableCannotBeReassigned(t *testing.T) {
	head := &Manifest{}
	dir := t.TempDir()
	v := filepath.Join(dir, "var.go")
	writeFile(t, v, "package b\nvar bindings = []binding{}\nfunc init() { bindings = nil }\n"+harnessTests)
	if ps := checkBindings(head, v); !hasProblem(ps, "binding table is a variable") {
		t.Fatalf("variable table accepted: %v", ps)
	}
	unused := filepath.Join(dir, "unused.go")
	writeFile(t, unused, "package b\nfunc mgmtBindings() []binding {\nreturn []binding{}\n}\n"+
		"func TestManagementSurfaceConformance(t *testing.T) {}\nfunc TestSecretNonDisclosureCrawler(t *testing.T) { _ = mgmtBindings() }\n")
	if ps := checkBindings(head, unused); !hasProblem(ps, "TestManagementSurfaceConformance does not range over mgmtBindings()") {
		t.Fatalf("harness not consuming the table accepted: %v", ps)
	}
	computed := filepath.Join(dir, "computed.go")
	writeFile(t, computed, "package b\nfunc mgmtBindings() []binding {\nif false { return nil }\nreturn []binding{}\n}\n"+harnessTests)
	if ps := checkBindings(head, computed); !hasProblem(ps, "single return of a composite literal") {
		t.Fatalf("computed table accepted: %v", ps)
	}
}

// Finding: a skip in a package-level func literal reached via t.Run.
func TestASTRA2_ClosureSkipIsFound(t *testing.T) {
	tree := fstest.MapFS{
		"pkg/a_test.go": {Data: []byte("package p\nimport \"testing\"\nfunc TestReg(t *testing.T) { t.Run(\"surface\", skipSurface) }\n")},
		"pkg/h_test.go": {Data: []byte("package p\nimport \"testing\"\nvar skipSurface = func(t *testing.T) { t.SkipNow() }\n")},
	}
	if msg := checkTest(tree, TestRef{File: "pkg/a_test.go", Name: "TestReg"}); !strings.Contains(msg, "skipSurface -> SkipNow") {
		t.Fatalf("closure skip not found: %q", msg)
	}
}

// Finding: a response $ref through an array segment (allOf/0) was not
// resolved; unresolvable response references now fail closed.
func TestASTRA2_RefThroughArraysAndUnresolvedRefs(t *testing.T) {
	head := &Manifest{Capabilities: []Capability{{ID: "s.tok", Class: "secret"}}}
	spec := `
paths:
  /api/x:
    get:
      responses:
        "200":
          content:
            application/json:
              schema: {$ref: "#/components/schemas/Wrapper/allOf/0"}
components:
  schemas:
    Wrapper:
      allOf:
        - type: object
          properties:
            tok: {type: string, writeOnly: true, x-culvert-capability: s.tok}
`
	if ps := checkOpenAPI(fstest.MapFS{"o.yaml": {Data: []byte(spec)}}, "o.yaml", head); !hasProblem(ps, "secret s.tok appears in a response schema") {
		t.Fatalf("array-segment ref accepted: %v", ps)
	}
	bad := strings.Replace(spec, "Wrapper/allOf/0", "Missing", 1)
	if ps := checkOpenAPI(fstest.MapFS{"o.yaml": {Data: []byte(bad)}}, "o.yaml", head); !hasProblem(ps, "cannot be resolved") {
		t.Fatalf("unresolvable response ref accepted: %v", ps)
	}
}

// Findings: decoder functions used as values, and decode targets declared
// through a type alias, were invisible.
func TestASTRA2_DecoderAliasesAndTypeAliases(t *testing.T) {
	dir := t.TempDir()
	sum, err := os.ReadFile("go.sum")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/fx\n\ngo 1.27.0\n\nrequire github.com/goccy/go-yaml v1.19.2\n")
	writeFile(t, filepath.Join(dir, "go.sum"), string(sum))
	writeFile(t, filepath.Join(dir, "main.go"), `package main

import (
	"os"

	"github.com/goccy/go-yaml"
)

type Config = struct {
	Aliased bool `+"`yaml:\"aliased\"`"+`
}

func main() {
	b, _ := os.ReadFile("x.yaml")
	var c Config
	_ = yaml.Unmarshal(b, &c)
	var hidden struct {
		Hidden bool `+"`yaml:\"hidden\"`"+`
	}
	decode := yaml.Unmarshal
	_ = decode(b, &hidden)
}
`)
	cmd := exec.Command("go", "mod", "download")
	cmd.Dir = dir
	_ = cmd.Run()
	decls, issues, err := discover(dir, []Product{{Component: "fx", ModuleDir: ".", MainPkg: "example.com/fx"}})
	if err != nil || len(issues) > 0 {
		t.Fatalf("discover: %v %v", err, issues)
	}
	ids := map[string]bool{}
	for _, d := range decls {
		ids[d.ID()] = true
	}
	for _, want := range []string{"file:fx:yaml:aliased", "file:fx:alias@main.main:Unmarshal"} {
		if !ids[want] {
			t.Errorf("not discovered: %s (got %v)", want, ids)
		}
	}
}
