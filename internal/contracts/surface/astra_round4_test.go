package surface

// Permanent regressions for ASTRA round 4 (the convergence round).

import (
	"path/filepath"
	"strings"
	"testing"
)

// Finding (new class: inspection-scope laundering): a reader moved into a
// checkout-local module behind a `replace` directive left the inspection
// boundary. Every reachable package inside the checkout is analysed, whatever
// its module; every module from outside it is a declaration. The external
// module here is a sibling directory OUTSIDE the checkout, so the test needs
// no module download.
func TestASTRA4_LocalModulesAreAnalysedAndExternalModulesDeclared(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	writeFiles(t, repo, map[string]string{
		"go.mod": "module example.com/fx\n\ngo 1.25\n\nrequire (\n\texample.com/knobs v0.0.0\n\texample.com/ext v0.0.0\n)\n\n" +
			"replace example.com/knobs => ./knobs\n\nreplace example.com/ext => ../ext\n",
		"main.go": `package main

import (
	"example.com/ext"
	"example.com/knobs"
)

func main() {
	_ = knobs.Enabled()
	_ = ext.Version()
}
`,
		"knobs/go.mod":   "module example.com/knobs\n\ngo 1.25\n",
		"knobs/knobs.go": "package knobs\n\nimport \"os\"\n\n// Enabled reads a knob.\nfunc Enabled() bool { return os.Getenv(\"CULVERT_NEW_SETTING\") == \"1\" }\n",
	})
	writeFiles(t, filepath.Join(root, "ext"), map[string]string{
		"go.mod": "module example.com/ext\n\ngo 1.25\n",
		"ext.go": "package ext\n\nimport \"os\"\n\n// Version reads an env var discovery cannot see: the module is outside the checkout.\nfunc Version() string { return os.Getenv(\"EXT_HIDDEN\") }\n",
	})
	ids := discoverDir(t, repo, fxProduct)
	requireIDs(t, ids, "env:fx:CULVERT_NEW_SETTING", "module:fx:example.com/ext")
	if _, ok := ids["module:fx:example.com/knobs"]; ok {
		t.Errorf("a checkout-local module must be analysed, not declared as external")
	}
	if _, ok := ids["env:fx:EXT_HIDDEN"]; ok {
		t.Errorf("an external module was analysed: its declarations must come from the dependency claim")
	}
}

// Finding: `for _, r := range reg { r.Methods[0].Method = "PUT" }` writes
// through the iteration copy's shared slice storage.
func TestASTRA4_RangeValueAliasIsTracked(t *testing.T) {
	const decl = `package main

type method struct{ Method string }
type route struct {
	Path    string
	Methods []method
}

var uiRoutes = []route{{Path: "/api/p", Methods: []method{{Method: "GET"}}}}
`
	ids := discoverFx(t, map[string]string{"main.go": decl + "func init() { for _, r := range uiRoutes { r.Methods[0].Method = \"PUT\" } }\nfunc main() {}\n"})
	requireIDs(t, ids, "proof:fx:uiRoutes@main.init")
	// Reading a range copy's fields stays a read.
	ids = discoverFx(t, map[string]string{"main.go": decl + "func main() { for _, r := range uiRoutes { _ = r.Path; _ = len(r.Methods) } }\n"})
	for id := range ids {
		if strings.HasPrefix(id, "proof:") {
			t.Errorf("read-only range flagged: %s", id)
		}
	}
	requireIDs(t, ids, "route:fx:GET /api/p") // non-vacuity: the table was read
}
