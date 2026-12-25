package surface

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testToday is the fixed date every expiry check in the suite uses.
const testToday = "2026-11-30"

// stubDecoders maps the fixtures' local decoder stubs as decoder packages, so
// no fixture imports a module that would have to be downloaded: every test
// runs offline (GOPROXY=off) against the standard library only.
var stubDecoders = map[string]string{
	"example.com/fx/yamlstub":      "yaml",
	"example.com/culvert/yamlstub": "yaml",
	"culvert-maint/tomlstub":       "toml",
}

// testOptions runs `go list` hermetically: no workspace, no module proxy.
// Every fixture component is loaded as linux/amd64 only (the build-variant
// tests in variants_test.go pass their own variants), and the release-build
// evidence check, which fixtures have no files for, is off. Dependencies
// outside the fixture load from export data (ADR-0067); the differential test
// in discover_exportdeps_test.go holds the default loader to the same result.
func testOptions() Options {
	return Options{Decoders: stubDecoders, Env: append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOFLAGS=-mod=mod", "GOSUMDB=off"),
		Variants: testVariants, skipEvidence: true, DepsFromExport: true}
}

var linuxAMD64 = Variant{GOOS: "linux", GOARCH: "amd64"}

var testVariants = map[string][]Variant{"fx": {linuxAMD64}, "p": {linuxAMD64}, "proxy": {linuxAMD64}, "maint": {linuxAMD64}}

const yamlStub = "package yamlstub\n\n// Unmarshal is a decoder entry point.\nfunc Unmarshal(b []byte, v any) error { return nil }\n"

func hasProblem(ps []string, sub string) bool {
	for _, p := range ps {
		if strings.Contains(p, sub) {
			return true
		}
	}
	return false
}

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil { // #nosec G703 -- test-written path under t.TempDir
		t.Fatal(err)
	}
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(name)), body)
	}
}

// fxModule writes a module example.com/fx (with the yamlstub decoder) plus
// files into a fresh directory, which is the checkout.
func fxModule(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	all := map[string]string{"go.mod": "module example.com/fx\n\ngo 1.25\n", "yamlstub/yamlstub.go": yamlStub}
	for k, v := range files {
		all[k] = v
	}
	writeFiles(t, dir, all)
	return dir
}

var fxProduct = []Product{{Component: "fx", ModuleDir: ".", Main: "example.com/fx"}}

// discoverDir runs discovery and fails the test on an error or an issue.
func discoverDir(t *testing.T, dir string, products []Product) map[string]Decl {
	t.Helper()
	inv, err := Discover(dir, products, testOptions())
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(inv.Issues) > 0 {
		t.Fatalf("discovery issues: %v", inv.Issues)
	}
	ids := map[string]Decl{}
	for i := range inv.Decls {
		d := &inv.Decls[i]
		ids[d.ID()] = *d
	}
	return ids
}

func discoverFx(t *testing.T, files map[string]string) map[string]Decl {
	t.Helper()
	return discoverDir(t, fxModule(t, files), fxProduct)
}

func requireIDs(t *testing.T, ids map[string]Decl, want ...string) {
	t.Helper()
	for _, w := range want {
		if _, ok := ids[w]; !ok {
			t.Errorf("not discovered: %s (got %v)", w, sortedMapKeys(ids))
		}
	}
}

// copyTree copies a fixture tree into a fresh directory.
func copyTree(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	return dst
}

// mapBase is a BaseView over in-memory files (all regular, mode 100644).
type mapBase struct {
	commit string
	files  map[string]string
}

func (m *mapBase) Commit() string { return m.commit }

func (m *mapBase) Entry(p string) (GitEntry, bool) {
	s, ok := m.files[p]
	if !ok {
		return GitEntry{}, false
	}
	return GitEntry{Mode: "100644", Blob: "blob-" + sha256Hex([]byte(s))[:12]}, true
}

func (m *mapBase) ReadFile(p string) ([]byte, error) {
	s, ok := m.files[p]
	if !ok {
		return nil, os.ErrNotExist
	}
	return []byte(s), nil
}

func (m *mapBase) IsDir(p string) bool {
	for f := range m.files {
		if strings.HasPrefix(f, p+"/") {
			return true
		}
	}
	return false
}

// recordApproval returns what the owner signs to approve the head's first
// amended record in this exact input.
func recordApproval(t *testing.T, in RunInput) []string {
	t.Helper()
	hm, err := ParseManifest(in.Head)
	if err != nil {
		t.Fatal(err)
	}
	bm, err := ParseManifest(in.Base)
	if err != nil {
		t.Fatal(err)
	}
	r := hm.Amended[0]
	tr := RecordTransition{BaseCapability: bm.capabilityByID()[r.ID], HeadCapability: hm.capabilityByID()[r.ID]}
	if in.Bindings != nil {
		tr.BaseBinding, tr.HeadBinding = rowPtr(parseRows(in.Bindings.Base), r.ID), rowPtr(parseRows(in.Bindings.Head), r.ID)
	}
	return []string{RecordDigest(r, tr)}
}
