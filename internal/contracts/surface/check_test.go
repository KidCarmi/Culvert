package surface

import (
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

// The committed manifest must parse and name the product scope. Soundness
// against the tree is deliberately NOT asserted here: that would make the
// report-only contract blocking through the race lane before the owner
// activates it (design §12, PR-2).
func TestCommittedManifestParses(t *testing.T) {
	b, err := os.ReadFile("../../../" + ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseManifest(b)
	if err != nil {
		t.Fatal(err)
	}
	mains := map[string]bool{}
	for _, p := range m.Products {
		mains[p.Main] = true
	}
	if !mains["github.com/KidCarmi/Culvert"] || !mains["culvert-maint"] {
		t.Fatalf("committed manifest products %v do not cover the proxy and the maintenance agent", m.Products)
	}
}

func TestParseManifest_RejectsMissingScope(t *testing.T) {
	if _, err := ParseManifest([]byte("version: 1\nowners: [o]\n")); err == nil || !strings.Contains(err.Error(), "no products") {
		t.Fatalf("manifest without products accepted: %v", err)
	}
	if _, err := ParseManifest([]byte("version: 1\nproducts: [{component: p, main: m}]\n")); err == nil {
		t.Fatal("product without module_dir accepted")
	}
}

func TestCheck_ClaimsAreExactlyOnceAndCurrent(t *testing.T) {
	head := &Manifest{Version: 1, Owners: []string{"o"}, Capabilities: []Capability{
		{ID: "a", Class: ClassUnclassified, Owner: "o", Claims: []string{"env:p:X", "env:p:GONE"}},
		{ID: "b", Class: ClassUnclassified, Owner: "o", Claims: []string{"env:p:X"}},
		{ID: "c", Class: ClassUnclassified, Owner: "o", Claims: []string{"env:p:Y"}, Surfaces: map[string]string{"api_raed": "p:GET /x"}},
	}}
	decls := []Decl{{Kind: KindEnv, Component: "p", Key: "X"}, {Kind: KindEnv, Component: "p", Key: "Y"}, {Kind: KindEnv, Component: "p", Key: "Z"}}
	ps := Check(CheckInput{Head: head, Decls: decls, Tree: fstest.MapFS{}, Today: testToday})
	for _, want := range []string{
		"b: declaration env:p:X already claimed by a",
		"a: claims env:p:GONE, which no longer exists in the product (stale claim)",
		`unclassified env "p:Z"`,
		`c: unknown surface "api_raed"`,
	} {
		if !hasProblem(ps, want) {
			t.Errorf("missing %q in %v", want, ps)
		}
	}
}

func TestCheck_MuxRouteServingAUIRoutesPathIsGoverned(t *testing.T) {
	head := &Manifest{Version: 1, Products: []Product{{Component: "p", ModuleDir: ".", Main: "m"}}}
	decls := []Decl{
		{Kind: KindRoute, Component: "p", Key: "GET /api/x", Detail: detailUIRoutes},
		{Kind: KindRoute, Component: "p", Key: "/api/x"},
		{Kind: KindMain, Component: "p", Key: "m"},
	}
	if ps := Check(CheckInput{Head: head, Decls: decls, Tree: fstest.MapFS{}, Today: testToday}); len(ps) != 0 {
		t.Fatalf("governed routes reported: %v", ps)
	}
}

func TestFrontend_RouteMatching(t *testing.T) {
	decls := []Decl{
		{Kind: KindRoute, Component: "proxy", Key: "* /", Detail: detailUIRoutes},
		{Kind: KindRoute, Component: "proxy", Key: "GET /api/items/", Detail: detailUIRoutes},
		{Kind: KindRoute, Component: "proxy", Key: "POST /api/save", Detail: detailUIRoutes},
	}
	m := newRouteMatcher(decls, "proxy")
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{"POST", "/api/save", true},
		{"PUT", "/api/save", false},
		{"DYNAMIC", "/api/save", true},
		{"GET", "/api/items/42", true},
		{"POST", "/api/items/42", false},
		{"GET", "/api/items/{…}", true},
		{"GET", "/api/nothing/{…}", false},
		{"GET", "/api/unregistered", false}, // the SPA shell "/" must not match it (NC05a)
		{"GET", "/api/save?x={…}", false},
	} {
		if got := m.match(tc.method, tc.path); got != tc.want {
			t.Errorf("match(%s %s) = %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestLoadFrontend_UnknownRowKindFails(t *testing.T) {
	if _, err := LoadFrontend(strings.NewReader("weird\tx\n")); err == nil {
		t.Fatal("unknown row kind accepted")
	}
	fe, err := LoadFrontend(strings.NewReader("test\te2e/a.spec.ts\tskippable\tdoes a thing\t\nbinding\tsrc/x.tsx:1\t\tDYNAMIC\tnon-literal\n"))
	if err != nil {
		t.Fatal(err)
	}
	tc := &testChecker{frontend: fe}
	if msg := tc.check(TestRef{File: "frontend/e2e/a.spec.ts", Name: "does a thing"}); !strings.Contains(msg, "can skip itself") {
		t.Fatalf("skippable frontend test accepted: %q", msg)
	}
	ps := CheckFrontend(fe, &Manifest{}, nil, "proxy")
	if !hasProblem(ps, "data-capability is not a string literal") {
		t.Fatalf("non-literal binding accepted: %v", ps)
	}
	if msg := (&testChecker{}).check(TestRef{File: "frontend/e2e/a.spec.ts", Name: "x"}); !strings.Contains(msg, "no frontend extract") {
		t.Fatalf("frontend test validated without an extract: %q", msg)
	}
}

func TestCheckOpenAPI_ManagedWriteMustBeAnnotated(t *testing.T) {
	head := &Manifest{Capabilities: []Capability{{ID: "m.level", Class: ClassCustomerManaged, Surfaces: map[string]string{SurfaceAPIWrite: "proxy:PUT /api/l"}}}}
	if ps := CheckOpenAPI([]byte("paths: {}\n"), head); !hasProblem(ps, "no OpenAPI property carries x-culvert-capability: m.level") {
		t.Fatalf("unannotated managed write accepted: %v", ps)
	}
	spec := "components:\n  schemas:\n    L:\n      properties:\n        level: {type: string, x-culvert-capability: m.level}\n"
	if ps := CheckOpenAPI([]byte(spec), head); len(ps) != 0 {
		t.Fatalf("annotated managed write rejected: %v", ps)
	}
}

func TestReport_IsDeterministic(t *testing.T) {
	r := &Report{Declarations: []Decl{{Kind: KindEnv}, {Kind: KindFile}}, Capabilities: 1, ByClass: map[string]int{ClassSecret: 1},
		Problems: []string{"b", "a"}, Notes: []string{"n"}}
	var a, b strings.Builder
	if err := r.Write(&a, false); err != nil {
		t.Fatal(err)
	}
	if err := r.Write(&b, false); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() || !strings.Contains(a.String(), "report-only") || !strings.Contains(a.String(), "result: 2 problem(s)") ||
		!strings.Contains(a.String(), "NOT behavioural proof") {
		t.Fatalf("report:\n%s", a.String())
	}
}
