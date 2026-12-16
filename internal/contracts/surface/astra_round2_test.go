package surface

// Permanent regressions for ASTRA round 2: bypasses of the round-1 fixes.

import (
	"strings"
	"testing"
	"testing/fstest"
)

// Finding: deleting a secret's binding row left the crawler with no sentinel
// for it, and the binding check only required rows for managed classes.
func TestASTRA2_EverySecretIsSeeded(t *testing.T) {
	head := &Manifest{Capabilities: []Capability{{ID: "support.upload_token", Class: ClassSecret}}}
	src := []byte("package b\nfunc mgmtBindings() []binding {\nreturn []binding{}\n}\n" + harnessTests)
	if ps := CheckBindings(head, "b.go", src); !hasProblem(ps, "secret has no binding row") {
		t.Fatalf("unbound secret accepted: %v", ps)
	}
	head.Debt = []Debt{{Capability: "support.upload_token", Missing: []string{"tests.redacted"}}}
	if ps := CheckBindings(head, "b.go", src); len(ps) != 0 {
		t.Fatalf("recorded debt should excuse it: %v", ps)
	}
}

// Finding: `func init() { bindings = nil }` emptied the table after the gate
// read its initialiser. A variable table is refused outright, the table must
// be a single literal return, and both registered harness tests must consume
// it.
func TestASTRA2_BindingTableCannotBeReassigned(t *testing.T) {
	head := &Manifest{}
	variable := []byte("package b\nvar bindings = []binding{}\nfunc init() { bindings = nil }\n" + harnessTests)
	if ps := CheckBindings(head, "var.go", variable); !hasProblem(ps, "binding table is a variable") {
		t.Fatalf("variable table accepted: %v", ps)
	}
	unused := []byte("package b\nfunc mgmtBindings() []binding {\nreturn []binding{}\n}\n" +
		"func TestManagementSurfaceConformance(t *testing.T) {}\nfunc TestSecretNonDisclosureCrawler(t *testing.T) { _ = mgmtBindings() }\n")
	if ps := CheckBindings(head, "unused.go", unused); !hasProblem(ps, "TestManagementSurfaceConformance does not range over mgmtBindings()") {
		t.Fatalf("harness not consuming the table accepted: %v", ps)
	}
	computed := []byte("package b\nfunc mgmtBindings() []binding {\nif false { return nil }\nreturn []binding{}\n}\n" + harnessTests)
	if ps := CheckBindings(head, "computed.go", computed); !hasProblem(ps, "single return of a composite literal") {
		t.Fatalf("computed table accepted: %v", ps)
	}
	// Positive control: the required shape passes.
	ok := []byte("package b\nfunc mgmtBindings() []binding {\nreturn []binding{}\n}\n" + harnessTests)
	if ps := CheckBindings(head, "ok.go", ok); len(ps) != 0 {
		t.Fatalf("required shape rejected: %v", ps)
	}
}

// Finding: a skip in a package-level func literal reached via t.Run.
func TestASTRA2_ClosureSkipIsFound(t *testing.T) {
	tree := fstest.MapFS{
		"pkg/a_test.go": {Data: []byte("package p\nimport \"testing\"\nfunc TestReg(t *testing.T) { t.Run(\"surface\", skipSurface) }\n")},
		"pkg/h_test.go": {Data: []byte("package p\nimport \"testing\"\nvar skipSurface = func(t *testing.T) { t.SkipNow() }\n")},
	}
	tc := &testChecker{tree: tree}
	if msg := tc.check(TestRef{File: "pkg/a_test.go", Name: "TestReg"}); !strings.Contains(msg, "skipSurface -> SkipNow") {
		t.Fatalf("closure skip not found: %q", msg)
	}
}

// Finding: a response $ref through an array segment (allOf/0) was not
// resolved; unresolvable response references now fail closed.
func TestASTRA2_RefThroughArraysAndUnresolvedRefs(t *testing.T) {
	head := &Manifest{Capabilities: []Capability{{ID: "s.tok", Class: ClassSecret}}}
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
	if ps := CheckOpenAPI([]byte(spec), head); !hasProblem(ps, "secret s.tok appears in a response schema") {
		t.Fatalf("array-segment ref accepted: %v", ps)
	}
	bad := strings.Replace(spec, "Wrapper/allOf/0", "Missing", 1)
	if ps := CheckOpenAPI([]byte(bad), head); !hasProblem(ps, "cannot be resolved") {
		t.Fatalf("unresolvable response ref accepted: %v", ps)
	}
}

// Findings: decoder functions used as values, and decode targets declared
// through a type alias, were invisible.
func TestASTRA2_DecoderAliasesAndTypeAliases(t *testing.T) {
	ids := discoverFx(t, map[string]string{"main.go": `package main

import (
	"os"

	"example.com/fx/yamlstub"
)

type Config = struct {
	Aliased bool ` + "`yaml:\"aliased\"`" + `
}

func main() {
	b, _ := os.ReadFile("x.yaml")
	var c Config
	_ = yamlstub.Unmarshal(b, &c)
	var hidden struct {
		Hidden bool ` + "`yaml:\"hidden\"`" + `
	}
	decode := yamlstub.Unmarshal
	_ = decode(b, &hidden)
}
`})
	requireIDs(t, ids, "file:fx:yaml:aliased", "file:fx:alias@main.main:Unmarshal")
}
