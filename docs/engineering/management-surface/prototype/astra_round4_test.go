package main

// Regression tests for ASTRA round 4 on PR #2182.

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func discoverFiles(t *testing.T, files map[string]string) map[string]Decl {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, p, body)
	}
	cmd := exec.Command("go", "mod", "download")
	cmd.Dir = dir
	_ = cmd.Run()
	decls, issues, err := discover(dir, []Product{{Component: "fx", ModuleDir: ".", MainPkg: "example.com/fx"}})
	if err != nil || len(issues) > 0 {
		t.Fatalf("discover: %v %v", err, issues)
	}
	ids := map[string]Decl{}
	for _, d := range decls {
		ids[d.ID()] = d
	}
	return ids
}

// Finding (new class): a reader moved into a checkout-local module behind a
// `replace` directive left the inspection boundary. Every reachable package
// inside the checkout is analysed, whatever its module; every module from
// outside the checkout is a declaration.
func TestASTRA4_LocalModulesAreAnalysedAndExternalModulesDeclared(t *testing.T) {
	sum, err := os.ReadFile("go.sum")
	if err != nil {
		t.Fatal(err)
	}
	ids := discoverFiles(t, map[string]string{
		"go.mod": "module example.com/fx\n\ngo 1.27.0\n\nrequire (\n\texample.com/knobs v0.0.0\n\tgithub.com/goccy/go-yaml v1.19.2\n)\n\nreplace example.com/knobs => ./knobs\n",
		"go.sum": string(sum),
		"main.go": `package main

import (
	"example.com/knobs"

	"github.com/goccy/go-yaml"
)

func main() {
	_ = knobs.Enabled()
	_, _ = yaml.Marshal(1)
}
`,
		"knobs/go.mod":   "module example.com/knobs\n\ngo 1.27.0\n",
		"knobs/knobs.go": "package knobs\n\nimport \"os\"\n\nfunc Enabled() bool { return os.Getenv(\"CULVERT_NEW_SETTING\") == \"1\" }\n",
	})
	if _, ok := ids["env:fx:CULVERT_NEW_SETTING"]; !ok {
		t.Errorf("reader in a replaced local module not discovered: %v", ids)
	}
	if _, ok := ids["module:fx:github.com/goccy/go-yaml"]; !ok {
		t.Errorf("external module not declared: %v", ids)
	}
	if _, ok := ids["module:fx:example.com/knobs"]; ok {
		t.Errorf("a checkout-local module must be analysed, not declared as external")
	}
}

// Finding: `for _, r := range reg { r.Methods[0].Method = "PUT" }` writes
// through the iteration copy's shared slice.
func TestASTRA4_RangeValueAliasIsTracked(t *testing.T) {
	sum, err := os.ReadFile("go.sum")
	if err != nil {
		t.Fatal(err)
	}
	base := map[string]string{
		"go.mod": "module example.com/fx\n\ngo 1.27.0\n\nrequire github.com/goccy/go-yaml v1.19.2\n",
		"go.sum": string(sum),
	}
	const decl = `package main

type method struct{ Method string }
type route struct {
	Path    string
	Methods []method
}

var uiRoutes = []route{{Path: "/api/p", Methods: []method{{Method: "GET"}}}}
`
	files := func(body string) map[string]string {
		m := map[string]string{"main.go": decl + body}
		for k, v := range base {
			m[k] = v
		}
		return m
	}
	ids := discoverFiles(t, files("func init() { for _, r := range uiRoutes { r.Methods[0].Method = \"PUT\" } }\nfunc main() {}\n"))
	if _, ok := ids["proof:fx:uiRoutes@main.init"]; !ok {
		t.Errorf("write through a range copy not detected: %v", ids)
	}
	// Reading a range copy's fields stays a read.
	ids = discoverFiles(t, files("func main() { for _, r := range uiRoutes { _ = r.Path; _ = len(r.Methods) } }\n"))
	for id := range ids {
		if len(id) > 6 && id[:6] == "proof:" {
			t.Errorf("read-only range flagged: %s", id)
		}
	}
}
