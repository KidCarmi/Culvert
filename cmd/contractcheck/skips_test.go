package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

// `contractcheck skips` (design §13.8): the registered tests come from the
// manifest (and, with -registry, the product contracts registry); the
// evidence is `go test -json` output from the race lane.

const skipsManifest = `version: 1
owners: ["security"]
products:
  - {component: proxy, module_dir: ".", main: "example.com/m"}
capabilities:
  - id: proxy.secret.k
    class: secret
    owner: security
    claims: ["env:proxy:K"]
    doc: "docs/x.md"
    tests:
      redacted: {file: "crawl_test.go", name: "TestCrawler"}
  - id: proxy.x.gui
    class: customer_managed
    owner: security
    claims: ["surface:proxy:x"]
    tests:
      gui: {file: "frontend/src/x.spec.ts", name: "a frontend test is not Go evidence"}
      rbac: {file: "internal/x/x_test.go", name: "TestRBAC"}
`

const skipsRegistry = `version: 1
contracts:
  - id: ABC-001
    tests:
      - {file: "reg_test.go", name: TestRegistered}
`

func skipsTree() fstest.MapFS {
	return fstest.MapFS{
		"go.mod":                              {Data: []byte("module example.com/m\n\ngo 1.27\n")},
		"contracts/management-surface.yaml":   {Data: []byte(skipsManifest)},
		"contracts/registry.yaml":             {Data: []byte(skipsRegistry)},
		"crawl_test.go":                       {Data: []byte("package main\n")},
		"internal/x/x_test.go":                {Data: []byte("package x\n")},
		"reg_test.go":                         {Data: []byte("package main\n")},
		"frontend/src/x.spec.ts":              {Data: []byte("")},
		"contracts/approvals/allowed_signers": {Data: []byte("")},
	}
}

func evLine(action, pkg, test string) string {
	s := `{"Action":"` + action + `","Package":"` + pkg + `"`
	if test != "" {
		s += `,"Test":"` + test + `"`
	}
	return s + "}\n"
}

func writeEvents(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runSkipsFor(t *testing.T, registry string, bodies ...string) (string, error) {
	t.Helper()
	var files []string
	for i, b := range bodies {
		files = append(files, writeEvents(t, "chunk-"+string(rune('0'+i))+".json", b))
	}
	var out bytes.Buffer
	err := checkSkips(skipsTree(), "contracts/management-surface.yaml", registry, files, &out)
	return out.String(), err
}

func TestSkipsCmd_RegisteredChildSkipFails(t *testing.T) {
	out, err := runSkipsFor(t, "",
		evLine("run", "example.com/m", "TestCrawler")+
			evLine("skip", "example.com/m", "TestCrawler/proxy.secret.k")+
			evLine("pass", "example.com/m", "TestCrawler"))
	if err == nil || !strings.Contains(out, "TestCrawler/proxy.secret.k") || !strings.Contains(out, "proxy.secret.k tests.redacted") {
		t.Fatalf("a registered parent that passed with a skipped child must fail, naming both; err=%v out=%s", err, out)
	}
}

func TestSkipsCmd_SubpackageTestMatchesItsOwnPackage(t *testing.T) {
	if out, err := runSkipsFor(t, "", evLine("skip", "example.com/m/internal/x", "TestRBAC/viewer")); err == nil {
		t.Fatalf("a registered subpackage test's skip must fail; out=%s", out)
	}
	if out, err := runSkipsFor(t, "", evLine("skip", "example.com/m", "TestRBAC")); err != nil {
		t.Fatalf("the same name in another package is another test; err=%v out=%s", err, out)
	}
}

func TestSkipsCmd_UnregisteredSkipPasses(t *testing.T) {
	out, err := runSkipsFor(t, "",
		evLine("skip", "example.com/m", "TestUnregistered")+evLine("pass", "example.com/m", "TestCrawler"),
		evLine("skip", "example.com/m/other", "TestCrawler"))
	if err != nil {
		t.Fatalf("unregistered skips must pass; err=%v out=%s", err, out)
	}
}

func TestSkipsCmd_RegisteredPassPasses(t *testing.T) {
	out, err := runSkipsFor(t, "", evLine("run", "example.com/m", "TestCrawler")+evLine("pass", "example.com/m", "TestCrawler"))
	if err != nil {
		t.Fatalf("a passing registered test must pass; err=%v out=%s", err, out)
	}
}

func TestSkipsCmd_RegistryTestsOnlyWithTheFlag(t *testing.T) {
	skip := evLine("skip", "example.com/m", "TestRegistered/sub")
	if out, err := runSkipsFor(t, "", skip); err != nil {
		t.Fatalf("without -registry only the manifest registers tests; err=%v out=%s", err, out)
	}
	if out, err := runSkipsFor(t, "contracts/registry.yaml", skip); err == nil || !strings.Contains(out, "ABC-001") {
		t.Fatalf("with -registry a registry test's skip must fail, naming the contract; err=%v out=%s", err, out)
	}
}

func TestSkipsCmd_FailsClosed(t *testing.T) {
	good := evLine("pass", "example.com/m", "TestCrawler")
	cases := map[string]func() error{
		"malformed json": func() error {
			_, err := runSkipsFor(t, "", good+`{"Action":"skip","Test":"TestCrawler/x"`+"\n")
			return err
		},
		"plain -v output": func() error {
			_, err := runSkipsFor(t, "", "--- SKIP: TestCrawler/x (0.00s)\n")
			return err
		},
		"empty evidence file": func() error {
			_, err := runSkipsFor(t, "", good, "")
			return err
		},
		"no evidence file": func() error {
			return checkSkips(skipsTree(), "contracts/management-surface.yaml", "", nil, &bytes.Buffer{})
		},
		"missing evidence file": func() error {
			return checkSkips(skipsTree(), "contracts/management-surface.yaml", "", []string{filepath.Join(t.TempDir(), "absent.json")}, &bytes.Buffer{})
		},
		"missing manifest": func() error {
			return checkSkips(skipsTree(), "contracts/absent.yaml", "", []string{writeEvents(t, "e.json", good)}, &bytes.Buffer{})
		},
		"registered test in no module": func() error {
			tree := skipsTree()
			delete(tree, "go.mod")
			return checkSkips(tree, "contracts/management-surface.yaml", "", []string{writeEvents(t, "e.json", good)}, &bytes.Buffer{})
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			if err := run(); err == nil {
				t.Fatal("must fail closed")
			}
		})
	}
}
