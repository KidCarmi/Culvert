package surface

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The legacy GUI channel's checker side (legacy.go), driven by hand-written
// extract rows against a manual inventory, so it needs neither node nor a
// module load. The extractor itself is exercised in legacy_extract_test.go.

const legacyManifest = `version: 1
owners: ["platform"]
products:
  - component: fx
    module_dir: "."
    main: "example.com/fx"
capabilities:
  - id: fx.managed
    class: customer_managed
    owner: platform
    claims: ["env:fx:FX_MANAGED"]
`

const legacyPage = "<!doctype html><script>async function api(p,o){return fetch(p,o)}</script>\n"

// legacyFixture writes the page and returns the repo, its SHA-256 and an
// inventory: two uiRoutes rows, a declaration the capability claims, and
// what /api/security's handler decodes.
func legacyFixture(t *testing.T) (dir, sum string, inv *Inventory) {
	t.Helper()
	dir = t.TempDir()
	writeFile(t, filepath.Join(dir, LegacyGUIPath), legacyPage)
	h := sha256.Sum256([]byte(legacyPage))
	inv = &Inventory{
		Decls: []Decl{
			{Kind: KindEnv, Component: "fx", Key: "FX_MANAGED", Pos: "main.go:1"},
			{Kind: KindRoute, Component: "fx", Key: "GET /api/security", Pos: "main.go:2", Detail: detailUIRoutes},
			{Kind: KindRoute, Component: "fx", Key: "POST /api/security", Pos: "main.go:2", Detail: detailUIRoutes},
			{Kind: KindRoute, Component: "fx", Key: "* /api/items/", Pos: "main.go:3", Detail: detailUIRoutes},
			{Kind: KindRoute, Component: "fx", Key: "GET /api/bundles/{id}/report", Pos: "main.go:4", Detail: detailUIRoutes},
		},
		RouteBodies: map[string]*RouteBody{
			"fx:/api/security": {Handler: "apiSecurity", Decodes: 1, Fields: map[string]bool{"ipfiltermode": true, "ipadd": true}},
			"fx:/api/items/":   {Handler: "apiItems", Opaque: "decodes into map[string]any, not a struct"},
		},
	}
	return dir, hex.EncodeToString(h[:]), inv
}

// legacyTSV is an extract with a source row for sum plus rows.
func legacyTSV(sum string, rows ...string) string {
	return strings.Join(append([]string{"legacy-source\t" + LegacyGUIPath + "\t\t" + sum + "\t1"}, rows...), "\n") + "\n"
}

// The manifest's capability must have a gui binding; give it one from the
// legacy page in every extract, so only the legacy findings vary.
const legacyBinding = "legacy-binding\tstatic/index.html:9\t\tfx.managed\tsetAttribute"

func evalLegacy(t *testing.T, dir, tsv string, x *ExpansionsInput) *Report {
	t.Helper()
	_, _, inv := legacyFixture(t)
	fe := strings.NewReader(tsv)
	return Evaluate(RunInput{Repo: dir, Head: []byte(legacyManifest), Today: testToday, Frontend: fe, Expansions: x, GUIComponent: "fx"}, inv)
}

// customer_managed requirements other than the gui binding are not the
// subject here; drop them from the problem list.
func legacyProblems(r *Report) []string {
	var out []string
	for _, p := range r.Problems {
		if strings.HasPrefix(p, "fx.managed: customer_managed capability has no") {
			continue
		}
		out = append(out, p)
	}
	return out
}

// Positive control: a call to a registered route, with keys the handler
// decodes (case-insensitively, as encoding/json), a DYNAMIC call (a note), a
// subtree call to an opaque handler (not compared), and a legacy binding that
// satisfies the gui surface. No legacy problem; the counts line says so.
func TestLegacy_ResolvedCallsAndBindingAreSound(t *testing.T) {
	dir, sum, _ := legacyFixture(t)
	head := strings.Replace(legacyManifest, "    claims: [\"env:fx:FX_MANAGED\"]\n", "    claims: [\"env:fx:FX_MANAGED\"]\n    surfaces: {gui: \"fx.managed\"}\n", 1)
	_, _, inv := legacyFixture(t)
	tsv := legacyTSV(sum,
		"legacy-api\tstatic/index.html:5\tPOST\t/api/security\tapi\tIPFilterMode,ipAdd",
		"legacy-api\tstatic/index.html:6\tGET\tDYNAMIC\tapi\t",
		"legacy-api\tstatic/index.html:7\tPUT\t/api/items/{…}\tapi\tanything",
		"legacy-api\tstatic/index.html:8\tGET\t/api/bundles/{…}/report\tapi\t",
		"legacy-api\tstatic/index.html:10\tGET\t/api/security{…}\tapi\t",
		// A head that is only a prefix of route paths names no route: it is
		// reported like a DYNAMIC path, never counted as resolved (mutation:
		// counting it resolved made this "5 resolved (4 by a template head)").
		"legacy-api\tstatic/index.html:11\tGET\t/api/{…}\tapi\t",
		legacyBinding)
	r := Evaluate(RunInput{Repo: dir, Head: []byte(head), Today: testToday, Frontend: strings.NewReader(tsv), GUIComponent: "fx"}, inv)
	if ps := legacyProblems(r); len(ps) != 0 {
		t.Fatalf("want no legacy problem, got %v", ps)
	}
	if !hasProblem(r.Notes, "legacy GUI static/index.html:11: GET /api/{…} via api: the template's literal head names no route (matched by site, not by route)") {
		t.Fatalf("a template naming no route is not reported: %v", r.Notes)
	}
	if !strings.Contains(r.Legacy, "6 calls: 4 resolved to a registered route (3 by a template head), 2 DYNAMIC") ||
		!strings.Contains(r.Legacy, "body keys: 2 compared, 0 not decoded by the handler, 1 calls with a body not compared") {
		t.Fatalf("counts line: %q", r.Legacy)
	}
	if !hasProblem(r.Notes, "legacy GUI static/index.html:6: GET DYNAMIC path via api (matched by site, not by route)") {
		t.Fatalf("a DYNAMIC call is not reported: %v", r.Notes)
	}
}

// Negative controls: an unregistered route, a key the handler does not
// decode and a raw transport are findings, each failing the gate as
// "legacy GUI finding … fix the legacy page" until fixed or expanded.
func TestLegacy_FindingsFailUntilFixedOrExpanded(t *testing.T) {
	dir, sum, _ := legacyFixture(t)
	tsv := legacyTSV(sum,
		"legacy-api\tstatic/index.html:5\tGET\t/api/requests?limit=200\tapi\t",
		"legacy-api\tstatic/index.html:6\tPOST\t/api/security\tapi\tipList",
		"legacy-api\tstatic/index.html:7\tPOST\t/api/security\tfetch\t",
		"legacy-bypass\tstatic/index.html:7\tfetch\t\tsaveIt",
		legacyBinding)
	r := evalLegacy(t, dir, tsv, nil)
	for _, want := range []string{
		"legacy GUI finding legacy-gui:fx:route:GET /api/requests at static/index.html:5",
		"legacy GUI finding legacy-gui:fx:field:POST /api/security:ipList at static/index.html:6 (handler apiSecurity does not decode it (it decodes ipadd,ipfiltermode))",
		"legacy GUI finding legacy-gui:fx:bypass:saveIt at static/index.html:7",
	} {
		if !hasProblem(r.Problems, want) {
			t.Errorf("missing %q in %v", want, r.Problems)
		}
	}
	if len(r.LegacyFindings) != 3 {
		t.Fatalf("findings: %v", r.LegacyFindings)
	}
	// Listed as inventory expansions by the channel's own pull request (the
	// base lacks the channel), the same findings are reported as expansions
	// and no longer fail.
	x := &ExpansionsInput{Head: expansionsDoc(
		expansionEntry("legacy-gui:fx:route:GET /api/requests", "platform", "r", liveExpiry),
		expansionEntry("legacy-gui:fx:field:POST /api/security:ipList", "platform", "r", liveExpiry),
		expansionEntry("legacy-gui:fx:bypass:saveIt", "platform", "r", liveExpiry)),
		BaseChannels: map[string]bool{KindLegacyGUI: false}}
	r = evalLegacy(t, dir, tsv, x)
	if ps := legacyProblems(r); len(ps) != 0 || len(r.Expansions) != 3 {
		t.Fatalf("expanded findings: problems %v expansions %v", ps, r.Expansions)
	}
	// Once the base has the channel, a finding cannot be added to the file.
	x.BaseChannels = map[string]bool{KindLegacyGUI: true}
	r = evalLegacy(t, dir, tsv, x)
	if !hasProblem(r.Problems, ExpansionsPath+": legacy-gui:fx:bypass:saveIt: the base already discovers legacy-gui declarations") ||
		!hasProblem(r.Problems, "legacy GUI finding legacy-gui:fx:bypass:saveIt") {
		t.Fatalf("a finding added after the channel merged was accepted: %v", r.Problems)
	}
}

// A finding is never classified: a capability or an exemption claiming one
// is refused, and the finding still fails.
func TestLegacy_FindingCannotBeClaimed(t *testing.T) {
	dir, sum, _ := legacyFixture(t)
	head := strings.Replace(legacyManifest, "claims: [\"env:fx:FX_MANAGED\"]", "claims: [\"env:fx:FX_MANAGED\", \"legacy-gui:fx:route:GET /api/requests\"]", 1)
	_, _, inv := legacyFixture(t)
	tsv := legacyTSV(sum, "legacy-api\tstatic/index.html:5\tGET\t/api/requests\tapi\t", legacyBinding)
	r := Evaluate(RunInput{Repo: dir, Head: []byte(head), Today: testToday, Frontend: strings.NewReader(tsv), GUIComponent: "fx"}, inv)
	if !hasProblem(r.Problems, "fx.managed: claims legacy-gui:fx:route:GET /api/requests, a legacy GUI finding") ||
		!hasProblem(r.Problems, "legacy GUI finding legacy-gui:fx:route:GET /api/requests") {
		t.Fatalf("a claimed finding was accepted: %v", r.Problems)
	}
}

// Fail closed: a hidden call and an unreadable page are problems an
// expansion cannot cover; an extract from another page, an extract without
// legacy rows or without a single call, and the page missing while the base
// has it all fail.
func TestLegacy_FailsClosed(t *testing.T) {
	dir, sum, _ := legacyFixture(t)
	call := "legacy-api\tstatic/index.html:5\tGET\t/api/security\tapi\t"
	cases := map[string]struct {
		tsv, want string
	}{
		"hidden call":        {legacyTSV(sum, call, "legacy-hidden\tstatic/index.html:8\t\t\tapi used as a value: calls through it cannot be resolved"), "legacy GUI static/index.html:8: api used as a value"},
		"unparsed script":    {legacyTSV(sum, "legacy-issue\tstatic/index.html:3\t\t\tscript does not parse: ')' expected."), "legacy GUI static/index.html:3: script does not parse"},
		"another page":       {legacyTSV(strings.Repeat("0", 64), call), "the extract was read from a different static/index.html"},
		"no legacy rows":     {"api\tsrc/a.tsx:1\tGET\t/api/security\tapiRequest\n", "the frontend extract has no legacy-source row"},
		"no call":            {legacyTSV(sum), "the extract has no API call: an empty channel is not coverage"},
		"two source rows":    {legacyTSV(sum, "legacy-source\tstatic/index.html\t\t"+sum+"\t1", call), "more than one legacy-source row"},
		"unknown legacy row": {legacyTSV(sum, call, "legacy-future\tx\t\t\t"), "unknown row kind \"legacy-future\""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := evalLegacy(t, dir, tc.tsv+legacyBinding+"\n", nil)
			if !hasProblem(r.Problems, tc.want) {
				t.Fatalf("want %q, got %v", tc.want, r.Problems)
			}
		})
	}
	// The page removed or renamed while the base has it, with or without an
	// extract (the extract then carries the extractor's own issue row).
	if err := os.Remove(filepath.Join(dir, LegacyGUIPath)); err != nil {
		t.Fatal(err)
	}
	for _, fe := range []string{"", "legacy-issue\tstatic/index.html\t\t\tstatic/index.html is missing\n"} {
		_, _, inv := legacyFixture(t)
		in := LegacyInput{Repo: dir, BaseHasPage: true, Component: "fx", Decls: inv.Decls}
		var f *Frontend
		if fe != "" {
			var err error
			if f, err = LoadFrontend(strings.NewReader(fe)); err != nil {
				t.Fatal(err)
			}
		}
		lr := CheckLegacy(f, in)
		if f != nil && !hasProblem(lr.Problems, "legacy GUI static/index.html: static/index.html is missing") {
			t.Errorf("the extractor's missing-page issue is dropped: %v", lr.Problems)
		}
		if !hasProblem(lr.Problems, LegacyGUIPath+" is missing but the base has it") {
			t.Errorf("a removed page passes (extract %q): %v", fe, lr.Problems)
		}
	}
	// Through Run's wiring: the base view says whether the base has the page.
	_, _, inv := legacyFixture(t)
	gov := &GovernanceInput{Base: &mapBase{commit: "base", files: map[string]string{LegacyGUIPath: legacyPage}}}
	r := Evaluate(RunInput{Repo: dir, Head: []byte(legacyManifest), Today: testToday, GUIComponent: "fx", Governance: gov}, inv)
	if !hasProblem(r.Problems, LegacyGUIPath+" is missing but the base has it") {
		t.Errorf("Evaluate does not report the removed page: %v", r.Problems)
	}
	// Control: a tree that never had the page (no base copy, no extract
	// rows) has no legacy GUI to check.
	if lr := CheckLegacy(&Frontend{Bindings: map[string][]string{}}, LegacyInput{Repo: dir, Component: "fx"}); len(lr.Problems) != 0 {
		t.Fatalf("a tree without a legacy GUI is reported: %v", lr.Problems)
	}
}
