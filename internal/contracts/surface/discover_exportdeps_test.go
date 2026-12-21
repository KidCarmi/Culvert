package surface

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The export-data load mode (ADR-0067) is what this package's tests run;
// the default loader is what the trusted workflow runs. These tests hold the
// two to the same result and prove the mode's fail-closed rule is load-bearing.

// discoverBoth discovers dir with the test mode and with the default loader.
func discoverBoth(t *testing.T, dir string, products []Product) (export, source *Inventory) {
	t.Helper()
	return discoverBothWith(t, dir, products, testOptions())
}

func discoverBothWith(t *testing.T, dir string, products []Product, opts Options) (export, source *Inventory) {
	t.Helper()
	if !opts.DepsFromExport {
		t.Fatal("the options do not select the export-data mode; this test would compare the default loader with itself")
	}
	export, err := Discover(dir, products, opts)
	if err != nil {
		t.Fatalf("export-data mode: %v", err)
	}
	opts.DepsFromExport = false
	source, err = Discover(dir, products, opts)
	if err != nil {
		t.Fatalf("default loader: %v", err)
	}
	return export, source
}

func requireSameInventory(t *testing.T, export, source *Inventory) {
	t.Helper()
	if len(source.Decls) == 0 {
		t.Fatal("the default loader discovered nothing: the comparison would be vacuous")
	}
	ev, sv := reflect.ValueOf(*export), reflect.ValueOf(*source)
	for i := range ev.NumField() {
		name := ev.Type().Field(i).Name
		if !reflect.DeepEqual(ev.Field(i).Interface(), sv.Field(i).Interface()) {
			t.Errorf("Inventory.%s differs between the export-data mode and the default loader:\nexport: %+v\nsource: %+v",
				name, ev.Field(i).Interface(), sv.Field(i).Interface())
		}
	}
}

// The negative-control fixture: every declaration point kind the gate checks.
func TestDepsFromExport_MatchesDefaultLoaderOnNCRepo(t *testing.T) {
	export, source := discoverBoth(t, fixtureDir, fixtureProducts(t))
	requireSameInventory(t, export, source)
}

// replacedModule is a module whose go.mod replaces a dependency with a
// directory inside the checkout. The only setting it reads is read inside the
// replaced module, and the replaced module carries a package main of its own.
var replacedModule = map[string]string{
	"go.mod":                           "module example.com/fx\n\ngo 1.25\n\nrequire example.com/lib v0.0.0\n\nreplace example.com/lib => ./third_party/lib\n",
	"main.go":                          "package main\n\nimport \"example.com/lib\"\n\nfunc main() { lib.Run() }\n",
	"third_party/lib/go.mod":           "module example.com/lib\n\ngo 1.25\n",
	"third_party/lib/lib.go":           "package lib\n\nimport \"os\"\n\n// Run reads the setting.\nfunc Run() { _ = os.Getenv(\"FX_REPLACED_KNOB\") }\n",
	"third_party/lib/cmd/tool/main.go": "package main\n\nfunc main() {}\n",
}

func hasDecl(inv *Inventory, kind, key string) bool {
	for i := range inv.Decls {
		if inv.Decls[i].Kind == kind && inv.Decls[i].Key == key {
			return true
		}
	}
	return false
}

// An in-checkout replace is analysed from source in both modes: the setting
// read inside it is discovered, and the replaced module's own package main is
// not counted as one of the product module's mains.
func TestDepsFromExport_InCheckoutReplaceIsAnalysed(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, replacedModule)
	export, source := discoverBoth(t, dir, fxProduct)
	for name, inv := range map[string]*Inventory{"export-data mode": export, "default loader": source} {
		if !hasDecl(inv, KindEnv, "FX_REPLACED_KNOB") {
			t.Errorf("%s missed the setting read inside the in-checkout replace: %+v", name, inv.Decls)
		}
		if hasDecl(inv, KindMain, "example.com/lib/cmd/tool") {
			t.Errorf("%s counted the replaced module's package main as the product module's", name)
		}
	}
	requireSameInventory(t, export, source)
}

// Negative control: without the replace roots, the replaced module arrives
// from export data. The mode must refuse the load, not return an inventory
// that silently lacks the setting.
func TestDepsFromExport_FailsClosedWithoutReplaceRoots(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, replacedModule)
	opts := testOptions()
	opts.noReplaceRoots = true
	inv, err := Discover(dir, fxProduct, opts)
	if err == nil {
		t.Fatalf("a replaced in-checkout module loaded from export data passed (setting found: %v)", hasDecl(inv, KindEnv, "FX_REPLACED_KNOB"))
	}
	if !strings.Contains(err.Error(), "in-checkout package example.com/lib loaded without syntax") {
		t.Fatalf("wrong refusal: %v", err)
	}
}

// A replace that points outside the checkout is an external module in both
// modes, never an extra root.
func TestDepsFromExport_ReplaceOutsideCheckoutIsNotARoot(t *testing.T) {
	outside := t.TempDir()
	writeFiles(t, outside, map[string]string{
		"go.mod": "module example.com/lib\n\ngo 1.25\n",
		"lib.go": "package lib\n\n// Run does nothing.\nfunc Run() {}\n",
	})
	dir := t.TempDir()
	files := map[string]string{}
	for k, v := range replacedModule {
		if !strings.HasPrefix(k, "third_party/") {
			files[k] = v
		}
	}
	files["go.mod"] = "module example.com/fx\n\ngo 1.25\n\nrequire example.com/lib v0.0.0\n\nreplace example.com/lib => " + filepath.ToSlash(outside) + "\n"
	writeFiles(t, dir, files)
	d := &discoverer{repo: dir, export: true}
	got, err := d.loadPatterns(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"./..."}) {
		t.Fatalf("an out-of-checkout replace became a root: %v", got)
	}
	export, source := discoverBoth(t, dir, fxProduct)
	if !hasDecl(export, KindModule, "example.com/lib") {
		t.Errorf("the out-of-checkout replace is not declared as an external module: %+v", export.Decls)
	}
	requireSameInventory(t, export, source)
}

// A package that cannot be loaded is reported on its importer, as a load
// error issue that fails the contract, identically in both modes.
func TestDepsFromExport_BrokenImportIsAnIssueInBothModes(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"go.mod":           "module example.com/fx\n\ngo 1.25\n",
		"main.go":          "package main\n\nimport _ \"example.com/fx/broken\"\n\nfunc main() {}\n",
		"broken/broken.go": "//go:build never\n\npackage broken\n",
	})
	export, source := discoverBoth(t, dir, fxProduct)
	if !hasProblem(source.Issues, "could not import example.com/fx/broken") {
		t.Fatalf("the default loader did not report the broken import: %v", source.Issues)
	}
	requireSameInventory(t, export, source)
}

// loadPatterns adds only directory replaces that resolve inside the checkout,
// and reports an unreadable or invalid go.mod instead of loading less.
func TestDepsFromExport_LoadPatterns(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"go.mod": "module example.com/fx\n\ngo 1.25\n\n" +
			"replace example.com/pinned v1.0.0 => example.com/fork v1.0.1\n" +
			"replace example.com/b => ./third_party/b\n" +
			"replace example.com/a => ./third_party/a\n",
	})
	d := &discoverer{repo: dir, export: true}
	got, err := d.loadPatterns(dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"./...", "example.com/a/...", "example.com/b/..."}; !reflect.DeepEqual(got, want) {
		t.Fatalf("patterns %v, want %v", got, want)
	}
	if got, _ := (&discoverer{repo: dir}).loadPatterns(dir); !reflect.DeepEqual(got, []string{"./..."}) {
		t.Fatalf("the default loader added roots: %v", got)
	}
	if _, err := d.loadPatterns(t.TempDir()); err == nil {
		t.Error("a missing go.mod was not reported")
	}
	bad := t.TempDir()
	writeFile(t, filepath.Join(bad, "go.mod"), "module example.com/fx\n\nreplace (\n")
	if _, err := d.loadPatterns(bad); err == nil {
		t.Error("an invalid go.mod was not reported")
	}
}

// Build constraints select the same files in both modes, per variant: a
// setting read only in a windows file, one behind a !linux constraint and one
// in an arm64 file inside an in-checkout replace are each discovered, with the
// same variants recorded.
func TestDepsFromExport_BuildConstraintsMatchAcrossVariants(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, replacedModule)
	writeFiles(t, dir, map[string]string{
		"knob_windows.go":              "package main\n\nimport \"os\"\n\nvar _ = os.Getenv(\"FX_WINDOWS_KNOB\")\n",
		"notlinux.go":                  "//go:build !linux\n\npackage main\n\nimport \"os\"\n\nvar _ = os.Getenv(\"FX_NOT_LINUX_KNOB\")\n",
		"tagged.go":                    "//go:build fxtag\n\npackage main\n\nimport \"os\"\n\nvar _ = os.Getenv(\"FX_TAGGED_KNOB\")\n",
		"never.go":                     "//go:build never\n\npackage main\n\nimport \"os\"\n\nvar _ = os.Getenv(\"FX_NEVER_KNOB\")\n",
		"third_party/lib/lib_arm64.go": "package lib\n\nimport \"os\"\n\nvar _ = os.Getenv(\"FX_ARM64_KNOB\")\n",
	})
	variants := map[string][]Variant{"fx": {linuxAMD64, {GOOS: "linux", GOARCH: "arm64"},
		{GOOS: "darwin", GOARCH: "arm64"}, {GOOS: "windows", GOARCH: "amd64", Tags: []string{"fxtag"}}}}
	opts := testOptions()
	opts.Variants = variants
	export, source := discoverBothWith(t, dir, fxProduct, opts)
	for _, key := range []string{"FX_REPLACED_KNOB", "FX_WINDOWS_KNOB", "FX_NOT_LINUX_KNOB", "FX_TAGGED_KNOB", "FX_ARM64_KNOB"} {
		if !hasDecl(source, KindEnv, key) {
			t.Errorf("the default loader missed %s, so the comparison does not cover its constraint", key)
		}
	}
	if hasDecl(source, KindEnv, "FX_NEVER_KNOB") {
		t.Error("a file no variant builds was analysed")
	}
	requireSameInventory(t, export, source)
}

// vendoredModule keeps its dependency in a vendor directory, which is inside
// the checkout, and reads its only setting there.
var vendoredModule = map[string]string{
	"go.mod":                        "module example.com/fx\n\ngo 1.25\n\nrequire example.com/dep v1.0.0\n",
	"main.go":                       "package main\n\nimport \"example.com/dep\"\n\nfunc main() { dep.Run() }\n",
	"vendor/modules.txt":            "# example.com/dep v1.0.0\n## explicit; go 1.25\nexample.com/dep\n",
	"vendor/example.com/dep/dep.go": "package dep\n\nimport \"os\"\n\n// Run reads the setting.\nfunc Run() { _ = os.Getenv(\"FX_VENDORED_KNOB\") }\n",
}

// A vendored package is in-checkout source. The default loader analyses it;
// the export-data mode, which has no root for it, must refuse the load rather
// than return an inventory without its settings. Neither this repository nor
// its fixtures vendor (the trusted job resolves with an explicit -mod).
func TestDepsFromExport_VendorDirectoryFailsClosed(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, vendoredModule)
	opts := testOptions()
	opts.Env = append(opts.Env, "GOFLAGS=-mod=vendor")
	opts.DepsFromExport = false
	source, err := Discover(dir, fxProduct, opts)
	if err != nil {
		t.Fatalf("default loader: %v", err)
	}
	if !hasDecl(source, KindEnv, "FX_VENDORED_KNOB") {
		t.Fatalf("the default loader missed the vendored setting: %+v issues %v", source.Decls, source.Issues)
	}
	opts.DepsFromExport = true
	if _, err := Discover(dir, fxProduct, opts); err == nil || !strings.Contains(err.Error(), "in-checkout package example.com/dep loaded without syntax") {
		t.Fatalf("the export-data mode did not refuse a vendored package: %v", err)
	}
}

// go/packages drops a go list failure in the export mode. The refusal must
// still be the default loader's own, not a later symptom of an empty load.
func TestDepsFromExport_GoListFailureIsTheDefaultRefusal(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, replacedModule)
	opts := testOptions()
	opts.Variants = map[string][]Variant{"fx": {{GOOS: "nosuchos", GOARCH: "amd64"}}}
	_, exportErr := Discover(dir, fxProduct, opts)
	opts.DepsFromExport = false
	_, sourceErr := Discover(dir, fxProduct, opts)
	if exportErr == nil || sourceErr == nil || exportErr.Error() != sourceErr.Error() {
		t.Fatalf("refusals differ:\nexport: %v\nsource: %v", exportErr, sourceErr)
	}
	if !strings.Contains(exportErr.Error(), "unsupported GOOS/GOARCH pair") {
		t.Fatalf("the go list failure is not reported: %v", exportErr)
	}
}

// requireNotQuieter requires the same declarations and at least the default
// loader's issues. The export mode may add one: the compiler's own report of
// an error the type checker also found.
func requireNotQuieter(t *testing.T, name string, export, source *Inventory) {
	t.Helper()
	for _, is := range source.Issues {
		if !hasProblem(export.Issues, is) {
			t.Errorf("%s: the export-data mode lost the issue %q; it has %v", name, is, export.Issues)
		}
	}
	if !reflect.DeepEqual(export.Decls, source.Decls) {
		t.Errorf("%s: declarations differ:\nexport: %+v\nsource: %+v", name, export.Decls, source.Decls)
	}
}

// Code that does not compile never makes the export mode quieter than the
// default: whatever the default loader reports as an issue, it reports too.
func TestDepsFromExport_UncompilableCodeIsReported(t *testing.T) {
	for _, c := range []struct{ name, file, src, want string }{
		{"type error in the product", "main.go",
			"package main\n\nimport \"example.com/lib\"\n\nfunc main() { lib.Run(); var _ int = \"x\" }\n", "load error in example.com/fx"},
		{"syntax error in the product", "main.go",
			"package main\n\nimport \"example.com/lib\"\n\nfunc main() { lib.Run( }\n", "load error in example.com/fx"},
		// Under a product's first variant the default loader reports load
		// errors of "./..." only, so here the export mode is the stricter one.
		{"type error in the replace", "third_party/lib/lib.go",
			"package lib\n\n// Run is broken.\nfunc Run() { undefined() }\n", "load error in example.com/lib"},
	} {
		dir := t.TempDir()
		writeFiles(t, dir, replacedModule)
		writeFile(t, filepath.Join(dir, filepath.FromSlash(c.file)), c.src)
		export, source := discoverBoth(t, dir, fxProduct)
		if !hasProblem(export.Issues, c.want) {
			t.Errorf("%s: the export-data mode did not report it: %v", c.name, export.Issues)
		}
		requireNotQuieter(t, c.name, export, source)
	}
}

// A dependency outside the checkout that does not compile has no export data.
// go/packages then type-checks it from source, as the default loader does,
// so the result is the same.
func TestDepsFromExport_UncompilableDependencyMatchesDefault(t *testing.T) {
	for name, src := range map[string]string{
		"broken body":        "package lib\n\n// Run is broken.\nfunc Run() { undefined() }\n",
		"broken declaration": "package lib\n\n// Run is broken.\nfunc Run() undefined { return nil }\n",
		"missing function":   "package lib\n",
	} {
		outside, dir := t.TempDir(), t.TempDir()
		writeFiles(t, outside, map[string]string{"go.mod": "module example.com/lib\n\ngo 1.25\n", "lib.go": src})
		writeFiles(t, dir, map[string]string{
			"go.mod":  "module example.com/fx\n\ngo 1.25\n\nrequire example.com/lib v0.0.0\n\nreplace example.com/lib => " + filepath.ToSlash(outside) + "\n",
			"main.go": replacedModule["main.go"],
		})
		export, source := discoverBoth(t, dir, fxProduct)
		if name != "missing function" { // the product itself compiles
			requireSameInventory(t, export, source)
			continue
		}
		if !hasProblem(source.Issues, "lib.Run") {
			t.Errorf("%s: control: the default loader reported nothing: %v", name, source.Issues)
		}
		requireNotQuieter(t, name, export, source)
	}
}
