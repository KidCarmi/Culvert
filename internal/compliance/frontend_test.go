package compliance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

// The fixtures below are one small product that embeds a built bundle, a
// vendored script, a page with an icon and a data file. Every test changes
// exactly one thing and requires the gate to name it; the baseline tests
// require the unchanged fixture to pass.

const (
	textMIT    = "Copyright Somebody\nPermission is hereby granted, free of charge, to any person obtaining a copy"
	textApache = "Apache License\nVersion 2.0"
	textGPL    = "GNU GENERAL PUBLIC LICENSE\nVersion 3"

	fixtureChunk  = "console.log('ui')"
	fixtureVendor = "/*! vendored v1 MIT */ var v=1"
	fixturePage   = "<html><symbol id=\"a\"/><symbol id=\"b\"/></html>"
)

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func fixtureInventory() *BundleInventory {
	return &BundleInventory{
		Schema: BundleInventorySchema,
		Files: []BundleFile{
			{Path: "assets/app-AAAAAAAA.js", SHA256: sum(fixtureChunk), Bytes: len(fixtureChunk)},
			{Path: "index.html", SHA256: sum("<html></html>"), Bytes: 13},
		},
		AppModules: 3,
		Packages: []BundlePackage{
			{Name: "@scope/ui", Version: "2.0.0", License: "Apache-2.0", Modules: 4, Bytes: 100, Files: []string{"assets/app-AAAAAAAA.js"},
				LicenseFiles: []LicenseText{{Name: "LICENSE", Text: textApache}}},
			{Name: "bundler", Version: "8.0.0", License: "MIT", Modules: 1, Bytes: 10, Files: []string{"assets/app-AAAAAAAA.js"},
				Virtual: []string{"bundler/helper.js"}, LicenseFiles: []LicenseText{{Name: "LICENSE.md", Text: textMIT}}},
			{Name: "lib", Version: "1.2.3", License: "MIT", Modules: 2, Bytes: 50, Files: []string{"assets/app-AAAAAAAA.js"},
				LicenseFiles: []LicenseText{{Name: "LICENSE", Text: textMIT}}},
		},
		Unattributed: []string{},
	}
}

const fixtureLock = `{"packages": {
  "": {"name": "ui"},
  "node_modules/@scope/ui": {"version": "2.0.0"},
  "node_modules/bundler": {"version": "8.0.0", "dev": true},
  "node_modules/lib": {"version": "1.2.3"},
  "node_modules/installed-but-not-bundled": {"version": "9.9.9"},
  "node_modules/bundler/node_modules/lib": {"version": "0.0.1", "dev": true}
}}`

// frontendFixture returns a registry and a tree that agree with each other.
func frontendFixture(t *testing.T) (*Registry, fstest.MapFS, *BundleInventory) {
	t.Helper()
	r := fixtureRegistry()
	r.Frontend = FrontendPackages{Version: 1, Packages: []FrontendPackage{
		{Name: "@scope/ui", License: "Apache-2.0"},
		{Name: "bundler", License: "MIT", Note: "only its runtime helper ships"},
		{Name: "lib", License: "MIT"},
	}}
	r.Assets = Assets{Version: 1, Assets: []Asset{
		{Path: "cmd/culvert-maint/model.json", Kind: "data", Origin: "project", Source: "the maintenance tool"},
		{Path: "static/index.html", Kind: "page", Origin: "project", Source: "the admin page",
			Markers: []AssetMarker{{Text: "<symbol id=", Count: 2, Why: "reviewed icons"}},
			Components: []AssetComponent{{Name: "icons", Version: "1.0.0", License: "MIT", Source: "https://icons.test/icons-1.0.0.tgz",
				Notice: "compliance/notices/third-party/icons.txt", Evidence: "shapes compared"}},
			Open: []string{"two symbols have no established origin"}},
		{Path: "static/vendor.js", Kind: "script", Origin: "third-party", Source: "npm vendor@1.0.0", SHA256: sum(fixtureVendor),
			Components: []AssetComponent{{Name: "vendor", Version: "1.0.0", License: "MIT", Source: "https://vendor.test/vendor-1.0.0.tgz",
				Notice: "compliance/notices/third-party/vendor.txt", Evidence: "digest equals the registry tarball's file"}}},
	}}
	inv := fixtureInventory()
	tree := fixtureTree()
	tree["ui.go"] = &fstest.MapFile{Data: []byte("package p\n\nimport \"embed\"\n\n//go:embed static\nvar staticFiles embed.FS\n\n//go:embed all:frontend/dist\nvar dist embed.FS\n")}
	tree["cmd/culvert-maint/model.go"] = &fstest.MapFile{Data: []byte("package m\n\n//go:embed model.json\nvar model []byte\n")}
	tree["cmd/culvert-maint/model.json"] = &fstest.MapFile{Data: []byte("{}")}
	tree["static/index.html"] = &fstest.MapFile{Data: []byte(fixturePage)}
	tree["static/vendor.js"] = &fstest.MapFile{Data: []byte(fixtureVendor)}
	tree["frontend/dist/assets/app-AAAAAAAA.js"] = &fstest.MapFile{Data: []byte(fixtureChunk)}
	tree["frontend/dist/index.html"] = &fstest.MapFile{Data: []byte("<html></html>")}
	tree["frontend/package-lock.json"] = &fstest.MapFile{Data: []byte(fixtureLock)}
	tree["compliance/notices/third-party/icons.txt"] = &fstest.MapFile{Data: []byte(textMIT)}
	tree["compliance/notices/third-party/vendor.txt"] = &fstest.MapFile{Data: []byte(textMIT)}
	putInventory(t, tree, inv)
	return r, tree, inv
}

func putInventory(t *testing.T, tree fstest.MapFS, inv *BundleInventory) {
	t.Helper()
	data, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	tree[BundleInventoryPath] = &fstest.MapFile{Data: data}
}

func bundleProblems(t *testing.T, r *Registry, inv *BundleInventory, tree fstest.MapFS) []string {
	t.Helper()
	p, err := CheckBundle(r, inv, tree)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func assetProblems(t *testing.T, r *Registry, tree fstest.MapFS) []string {
	t.Helper()
	p, err := CheckAssets(r, tree)
	if err != nil {
		t.Fatal(err)
	}
	return append(Validate(r, fixtureDay), p...)
}

func wantClean(t *testing.T, what string, problems []string) {
	t.Helper()
	if len(problems) != 0 {
		t.Fatalf("%s must pass, got:\n  %s", what, strings.Join(problems, "\n  "))
	}
}

func TestBundle_SoundFixturePasses(t *testing.T) {
	r, tree, inv := frontendFixture(t)
	wantClean(t, "the sound bundle", bundleProblems(t, r, inv, tree))
	wantClean(t, "the sound assets", assetProblems(t, r, tree))
}

func TestBundle_UnlistedPackageInTheBuiltBundle(t *testing.T) {
	r, tree, inv := frontendFixture(t)
	// The lockfile already installs it; only the build put it in a chunk.
	inv.Packages = append(inv.Packages, BundlePackage{Name: "installed-but-not-bundled", Version: "9.9.9", License: "MIT",
		LicenseFiles: []LicenseText{{Name: "LICENSE", Text: textMIT}}})
	wantProblem(t, bundleProblems(t, r, inv, tree), "contains npm package installed-but-not-bundled 9.9.9, which frontend-packages.yaml does not declare")
}

func TestBundle_StaleListedPackage(t *testing.T) {
	r, tree, inv := frontendFixture(t)
	inv.Packages = inv.Packages[:2] // the build no longer includes lib
	wantProblem(t, bundleProblems(t, r, inv, tree), "frontend-packages.yaml declares lib, which the built bundle does not contain")
}

func TestBundle_ForbiddenAndUnclassifiedLicenses(t *testing.T) {
	r, tree, inv := frontendFixture(t)
	r.Frontend.Packages[2].License = "GPL-3.0-only"
	inv.Packages[2].License = "GPL-3.0-only"
	inv.Packages[2].LicenseFiles = []LicenseText{{Name: "COPYING", Text: textGPL}}
	wantProblem(t, bundleProblems(t, r, inv, tree), "npm package lib 1.2.3: license GPL-3.0-only is denied by policy")

	r, tree, inv = frontendFixture(t)
	r.Frontend.Packages[2].License = "WTFPL"
	wantProblem(t, bundleProblems(t, r, inv, tree), `npm package lib 1.2.3: license "WTFPL" is not in the policy's allowed, conditional or denied sets`)

	// `propose` output is not a pass: UNKNOWN is denied.
	r, tree, inv = frontendFixture(t)
	r.Frontend.Packages[2].License = "UNKNOWN"
	wantProblem(t, bundleProblems(t, r, inv, tree), "npm package lib 1.2.3: license UNKNOWN is denied by policy")
}

// A declaration is not accepted on the package's word. The text the build
// copied out of the package must read as the declared license.
func TestBundle_LicenseThatWasNotRead(t *testing.T) {
	r, tree, inv := frontendFixture(t)
	inv.Packages[2].LicenseFiles = nil
	wantProblem(t, bundleProblems(t, r, inv, tree), "npm package lib 1.2.3 ships no license file: its declared license MIT is unverified")

	r, tree, inv = frontendFixture(t)
	inv.Packages[2].LicenseFiles = []LicenseText{{Name: "LICENSE", Text: textApache}}
	wantProblem(t, bundleProblems(t, r, inv, tree), "npm package lib 1.2.3: its license text reads as Apache-2.0, the declaration says MIT")

	r, tree, inv = frontendFixture(t)
	inv.Packages[2].LicenseFiles = []LicenseText{{Name: "LICENSE", Text: "All rights reserved."}}
	wantProblem(t, bundleProblems(t, r, inv, tree), "its license text reads as UNKNOWN, the declaration says MIT")

	r, tree, inv = frontendFixture(t)
	inv.Packages[2].License = "ISC"
	wantProblem(t, bundleProblems(t, r, inv, tree), "npm package lib 1.2.3: its package.json states ISC, the declaration says MIT")
}

func TestBundle_UnattributedModule(t *testing.T) {
	r, tree, inv := frontendFixture(t)
	inv.Unattributed = []string{"mystery/runtime.js"}
	wantProblem(t, bundleProblems(t, r, inv, tree), `contains module "mystery/runtime.js", which is neither first-party nor traceable to an npm package`)
}

// The inventory must be the inventory of the bundle that is embedded.
func TestBundle_InventoryIsBoundToTheBuiltFiles(t *testing.T) {
	r, tree, inv := frontendFixture(t)
	tree["frontend/dist/assets/app-AAAAAAAA.js"] = &fstest.MapFile{Data: []byte(fixtureChunk + ";import('evil')")}
	wantProblem(t, bundleProblems(t, r, inv, tree), "frontend/dist/assets/app-AAAAAAAA.js has digest")

	r, tree, inv = frontendFixture(t)
	tree["frontend/dist/assets/extra-BBBBBBBB.js"] = &fstest.MapFile{Data: []byte("x")}
	wantProblem(t, bundleProblems(t, r, inv, tree), "frontend/dist/assets/extra-BBBBBBBB.js is in the bundle but not in frontend/bundle-inventory.json")

	r, tree, inv = frontendFixture(t)
	delete(tree, "frontend/dist/index.html")
	wantProblem(t, bundleProblems(t, r, inv, tree), "lists frontend/dist/index.html, which the bundle does not contain")
}

func TestBundle_VersionTheLockfileDoesNotPin(t *testing.T) {
	r, tree, inv := frontendFixture(t)
	inv.Packages[2].Version = "1.2.4"
	wantProblem(t, bundleProblems(t, r, inv, tree), "npm package lib 1.2.4, a version frontend/package-lock.json does not pin")
	// A nested copy the lockfile pins is a pinned version too.
	inv.Packages[2].Version = "0.0.1"
	wantClean(t, "a nested pinned version", bundleProblems(t, r, inv, tree))
}

func TestBundle_InventoryParsesStrictly(t *testing.T) {
	if _, err := ParseBundleInventory([]byte(`{"schema":1,"files":[],"app_modules":0,"packages":[],"unattributed":[]}`)); err != nil {
		t.Fatalf("a minimal inventory must parse: %v", err)
	}
	if _, err := ParseBundleInventory([]byte(`{"schema":1,"pakages":[]}`)); err == nil {
		t.Fatal("a misspelled key must be an error, not an empty package list")
	}
	if _, err := ParseBundleInventory([]byte(`{"schema":2}`)); err == nil {
		t.Fatal("an unknown schema must be refused")
	}
	if _, err := ReadBundleInventory(fstest.MapFS{}); err == nil {
		t.Fatal("a missing inventory must be an error, never an empty bundle")
	}
}

func TestBundle_ProposeAndReport(t *testing.T) {
	r, tree, inv := frontendFixture(t)
	r.Frontend.Packages = r.Frontend.Packages[:1]
	inv.Packages[2].LicenseFiles = nil
	got := ProposeFrontend(r, inv)
	if len(got) != 2 || got[0] != (FrontendPackage{Name: "bundler", License: "MIT"}) || got[1] != (FrontendPackage{Name: "lib", License: "UNKNOWN"}) {
		t.Fatalf("propose must read the text and leave an unread license UNKNOWN, got %+v", got)
	}
	lines, locked, err := BundleReport(r, inv, tree)
	if err != nil {
		t.Fatal(err)
	}
	if locked != 4 || len(lines) != 3 {
		t.Fatalf("report: %d locked names, %d lines", locked, len(lines))
	}
	if l := lines[1]; l.Name != "bundler" || !l.DevOnly || l.Standing != "undeclared" || l.Read != "MIT" {
		t.Fatalf("a bundler helper is development-only in the lockfile and still in the bundle: %+v", l)
	}
	if l := lines[0]; l.DevOnly || l.Standing != "allowed" {
		t.Fatalf("report line: %+v", l)
	}
}

func TestAssets_NewUnrecordedFontOrImage(t *testing.T) {
	r, tree, _ := frontendFixture(t)
	tree["static/fonts/brand.woff2"] = &fstest.MapFile{Data: []byte("wOF2")}
	wantProblem(t, assetProblems(t, r, tree), "ui.go embeds static/fonts/brand.woff2, which shipped-assets.yaml does not record")

	r, tree, _ = frontendFixture(t)
	tree["static/hero.png"] = &fstest.MapFile{Data: []byte("PNG")}
	wantProblem(t, assetProblems(t, r, tree), "ui.go embeds static/hero.png, which shipped-assets.yaml does not record")

	// The bundle inventory accounts for the bundle's code, not for a font or
	// an image the build emits beside it.
	r, tree, _ = frontendFixture(t)
	tree["frontend/dist/assets/inter-CCCCCCCC.woff2"] = &fstest.MapFile{Data: []byte("wOF2")}
	wantProblem(t, assetProblems(t, r, tree), "ui.go embeds frontend/dist/assets/inter-CCCCCCCC.woff2, which shipped-assets.yaml does not record")

	// Recording it as something that needs no license is refused too.
	r, tree, _ = frontendFixture(t)
	tree["static/fonts/brand.woff2"] = &fstest.MapFile{Data: []byte("wOF2")}
	r.Assets.Assets = append(r.Assets.Assets[:1:1], append([]Asset{{Path: "static/fonts/brand.woff2", Kind: "data", Origin: "project", Source: "drawn here"}}, r.Assets.Assets[1:]...)...)
	wantProblem(t, assetProblems(t, r, tree), `a .woff2 file is recorded as kind "data", not "font"`)
}

func TestAssets_NewEmbedDirective(t *testing.T) {
	r, tree, _ := frontendFixture(t)
	tree["internal/geo/geo.go"] = &fstest.MapFile{Data: []byte("package geo\n\n//go:embed cities.json\nvar cities []byte\n")}
	tree["internal/geo/cities.json"] = &fstest.MapFile{Data: []byte("[]")}
	wantProblem(t, assetProblems(t, r, tree), "internal/geo/geo.go embeds internal/geo/cities.json, which shipped-assets.yaml does not record")

	// A test's fixture and a module customers do not receive are not shipped.
	r, tree, _ = frontendFixture(t)
	tree["fixture_test.go"] = &fstest.MapFile{Data: []byte("package p\n\n//go:embed fixture.json\nvar f []byte\n")}
	tree["fixture.json"] = &fstest.MapFile{Data: []byte("{}")}
	r.Policy.ModuleRoots = append(r.Policy.ModuleRoots, ModuleRoot{ID: "tool", Path: "tools/x/go.mod", Note: "not shipped"})
	tree["tools/x/go.mod"] = &fstest.MapFile{Data: []byte("module tool\n")}
	tree["tools/x/main.go"] = &fstest.MapFile{Data: []byte("package main\n\n//go:embed help.txt\nvar help string\n")}
	tree["tools/x/help.txt"] = &fstest.MapFile{Data: []byte("help")}
	wantClean(t, "embeds customers do not receive", assetProblems(t, r, tree))
}

func TestAssets_StaleAndChangedRecords(t *testing.T) {
	r, tree, _ := frontendFixture(t)
	delete(tree, "static/vendor.js")
	wantProblem(t, assetProblems(t, r, tree), "shipped-assets.yaml records static/vendor.js, which no product binary embeds")

	r, tree, _ = frontendFixture(t)
	tree["static/vendor.js"] = &fstest.MapFile{Data: []byte("/*! vendored v2 */ var v=2")}
	wantProblem(t, assetProblems(t, r, tree), "static/vendor.js has digest")

	r, tree, _ = frontendFixture(t)
	tree["static/index.html"] = &fstest.MapFile{Data: []byte(fixturePage + "<symbol id=\"c\"/>")}
	wantProblem(t, assetProblems(t, r, tree), `static/index.html contains "<symbol id=" 3 time(s), the record was reviewed with 2`)

	r, tree, _ = frontendFixture(t)
	tree["static/index.html"] = &fstest.MapFile{Data: []byte(fixturePage + "<script>/*! pasted-lib v3 | (c) Someone */</script>")}
	wantProblem(t, assetProblems(t, r, tree), `static/index.html contains 1 license banner(s) ("/*!") its record does not account for`)
}

func TestAssets_ComponentLicenseMustBeRead(t *testing.T) {
	r, tree, _ := frontendFixture(t)
	delete(tree, "compliance/notices/third-party/vendor.txt")
	wantProblem(t, assetProblems(t, r, tree), "component vendor: notice compliance/notices/third-party/vendor.txt cannot be read")

	r, tree, _ = frontendFixture(t)
	tree["compliance/notices/third-party/vendor.txt"] = &fstest.MapFile{Data: []byte(textApache)}
	wantProblem(t, assetProblems(t, r, tree), "component vendor: compliance/notices/third-party/vendor.txt reads as Apache-2.0, the record says MIT")

	r, tree, _ = frontendFixture(t)
	r.Assets.Assets[2].Components[0].Notice = ""
	wantProblem(t, assetProblems(t, r, tree), "component vendor: a component with a license needs `notice`")

	r, tree, _ = frontendFixture(t)
	r.Assets.Assets[2].Components[0].License = "GPL-3.0-only"
	wantProblem(t, assetProblems(t, r, tree), "component vendor: license GPL-3.0-only is denied under the policy")

	r, tree, _ = frontendFixture(t)
	r.Assets.Assets[2].SHA256 = ""
	wantProblem(t, assetProblems(t, r, tree), "static/vendor.js: a third-party file needs sha256")

	r, tree, _ = frontendFixture(t)
	r.Assets.Assets[2].Components = nil
	wantProblem(t, assetProblems(t, r, tree), "static/vendor.js: a third-party file needs at least one component")
}

// An unverified license is a tracked unknown: it passes the tree check, it is
// listed as open, and it never reaches the notices as if it had been read.
func TestAssets_UnverifiedIsOpenNotAccepted(t *testing.T) {
	r, tree, _ := frontendFixture(t)
	r.Assets.Assets[2].Components[0].License = LicenseUnverified
	r.Assets.Assets[2].Components[0].Notice = ""
	wantClean(t, "an unverified component", assetProblems(t, r, tree))
	open := strings.Join(OpenItems(r), "\n")
	for _, want := range []string{"static/vendor.js: the license of vendor (https://vendor.test/vendor-1.0.0.tgz) is unverified", "static/index.html: two symbols have no established origin"} {
		if !strings.Contains(open, want) {
			t.Errorf("open items lack %q:\n%s", want, open)
		}
	}
	items, problems, err := ResolveEmbedded(r, tree, "example.test/product")
	if err != nil || len(problems) != 0 {
		t.Fatalf("resolve: %v %v", err, problems)
	}
	for _, it := range items {
		if it.Title == "vendor" {
			t.Fatal("an unverified component must not appear in the notices as if its license had been read")
		}
	}
	if !strings.Contains(DashboardCounts(r), "| Embedded-file open items | 2 |") {
		t.Errorf("the dashboard must count the open items:\n%s", DashboardCounts(r))
	}
}

func embeddedBinary(t *testing.T, r *Registry, tree fstest.MapFS) *BinaryInfo {
	t.Helper()
	bi := fixtureBinary()
	bi.Main = "example.test/product"
	items, problems, err := ResolveEmbedded(r, tree, bi.Main)
	if err != nil || len(problems) != 0 {
		t.Fatalf("resolve: %v %v", err, problems)
	}
	bi.Embedded = items
	return bi
}

func TestEmbedded_ResolvedPerBinary(t *testing.T) {
	r, tree, _ := frontendFixture(t)
	bi := embeddedBinary(t, r, tree)
	var titles []string
	for _, e := range bi.Embedded {
		titles = append(titles, e.Title+" "+e.Version+" "+e.License)
	}
	want := "npm:@scope/ui 2.0.0 Apache-2.0, npm:bundler 8.0.0 MIT, npm:lib 1.2.3 MIT, icons 1.0.0 MIT, vendor 1.0.0 MIT"
	if got := strings.Join(titles, ", "); got != want {
		t.Fatalf("embedded components:\n got %s\nwant %s", got, want)
	}
	// The maintenance tool embeds one first-party file and no bundle.
	items, problems, err := ResolveEmbedded(r, tree, "example.test/product/maint")
	if err != nil || len(problems) != 0 || len(items) != 0 {
		t.Fatalf("the maintenance tool embeds no third-party material: %v %v %v", items, problems, err)
	}
	// A binary whose module embeds nothing is not charged with the tree's.
	items, problems, err = ResolveEmbedded(r, tree, "example.test/other")
	if err != nil || len(problems) != 0 || len(items) != 0 {
		t.Fatalf("an unrelated binary: %v %v %v", items, problems, err)
	}
}

// What cannot be established about the embedded files stops the artifact
// commands: a stale inventory or an unrecorded file is a problem, not a
// shorter notices file.
func TestEmbedded_UnreliableTreeIsReported(t *testing.T) {
	r, tree, _ := frontendFixture(t)
	tree["frontend/dist/assets/app-AAAAAAAA.js"] = &fstest.MapFile{Data: []byte("rebuilt without its inventory")}
	_, problems, err := ResolveEmbedded(r, tree, "example.test/product")
	if err != nil {
		t.Fatal(err)
	}
	wantProblem(t, problems, "frontend/dist/assets/app-AAAAAAAA.js has digest")

	r, tree, _ = frontendFixture(t)
	tree["static/new.svg"] = &fstest.MapFile{Data: []byte("<svg/>")}
	_, problems, err = ResolveEmbedded(r, tree, "example.test/product")
	if err != nil {
		t.Fatal(err)
	}
	wantProblem(t, problems, "ui.go embeds static/new.svg, which shipped-assets.yaml does not record")

	r, tree, _ = frontendFixture(t)
	delete(tree, BundleInventoryPath)
	if _, _, err := ResolveEmbedded(r, tree, "example.test/product"); err == nil {
		t.Fatal("a bundle with no inventory must be an error")
	}
}

func TestEmbedded_NoticesAndBinaryCheck(t *testing.T) {
	cache, goRoot := t.TempDir(), t.TempDir()
	put := func(dir, name, text string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(goRoot, "LICENSE", "Redistribution and use in source and binary forms ... Neither the name of Google")
	put(filepath.Join(cache, "example.test", "alpha@v1.0.0"), "LICENSE", textMIT)
	put(filepath.Join(cache, "example.test", "beta@v1.2.0"), "LICENSE", textApache)

	r, tree, _ := frontendFixture(t)
	bi := embeddedBinary(t, r, tree)
	wantClean(t, "a binary with declared embedded components", CheckBinary(r, bi))
	text, err := GenerateNotices(r, bi, "product", cache, goRoot, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"==== npm:lib 1.2.3\nLicense: MIT\nNote: npm package bundled into the admin UI (assets/app-AAAAAAAA.js)\n\n---- LICENSE\n\nCopyright Somebody",
		"==== npm:bundler 8.0.0\nLicense: MIT\nNote: npm package bundled into the admin UI (assets/app-AAAAAAAA.js); only the build tool's runtime helpers: bundler/helper.js",
		"==== vendor 1.0.0\nLicense: MIT\nNote: contained in static/vendor.js (https://vendor.test/vendor-1.0.0.tgz)",
		"==== icons 1.0.0\nLicense: MIT\nNote: contained in static/index.html",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the notices lack %q", want)
		}
	}
	wantClean(t, "the notices of the binary", VerifyNotices(r, text, bi))

	// Notices written before the bundle was inventoried do not cover it.
	plain := fixtureBinary()
	old, err := GenerateNotices(r, plain, "product", cache, goRoot, ".")
	if err != nil {
		t.Fatal(err)
	}
	wantProblem(t, VerifyNotices(r, old, bi), "do not cover npm:lib 1.2.3, which the binary embeds")
	// A rebuilt bundle at another version is not covered by the old notices.
	bumped := *bi
	bumped.Embedded = append([]EmbeddedComponent{}, bi.Embedded...)
	bumped.Embedded[2].Version = "1.2.4"
	wantProblem(t, VerifyNotices(r, text, &bumped), "do not cover npm:lib 1.2.4, which the binary embeds")
	// A header with the text cut out is not a notice.
	cut := strings.Replace(text, "---- LICENSE.md\n\n"+textMIT, "---- LICENSE.md\n\n(omitted)", 1)
	wantProblem(t, VerifyNotices(r, cut, bi), "npm:bundler 8.0.0, which the binary embeds reproduces no text that reads as MIT")

	// The artifact check refuses an embedded component the policy denies or
	// the registry does not declare, and the notices cannot be written for a
	// license nobody read.
	denied := *bi
	denied.Embedded = append([]EmbeddedComponent{}, bi.Embedded...)
	denied.Embedded[2].License = "GPL-3.0-only"
	wantProblem(t, CheckBinary(r, &denied), "the binary embeds npm:lib 1.2.3 under GPL-3.0-only, which the policy classes as denied")
	denied.Embedded[2].License = ""
	wantProblem(t, CheckBinary(r, &denied), "the binary embeds npm:lib 1.2.3, which the registry does not declare")
	denied.Embedded[2].License, denied.Embedded[2].Texts = "MIT", nil
	if _, err := GenerateNotices(r, &denied, "product", cache, goRoot, "."); err == nil || !strings.Contains(err.Error(), "==== npm:lib 1.2.3: no license text was recorded for it") {
		t.Fatalf("a component with no license text must stop the notices: %v", err)
	}
}

func TestRegistry_FrontendAndAssetRecordsAreValidated(t *testing.T) {
	r, _, _ := frontendFixture(t)
	r.Frontend.Packages[0], r.Frontend.Packages[1] = r.Frontend.Packages[1], r.Frontend.Packages[0]
	wantProblem(t, Validate(r, fixtureDay), "frontend-packages: @scope/ui: entries must be sorted by name")

	r, _, _ = frontendFixture(t)
	r.Frontend.Packages = append(r.Frontend.Packages, FrontendPackage{Name: "lib", License: "MIT"})
	wantProblem(t, Validate(r, fixtureDay), "frontend-packages: lib: declared twice")

	r, _, _ = frontendFixture(t)
	r.Assets.Assets[1].Origin = "found-on-the-internet"
	wantProblem(t, Validate(r, fixtureDay), `shipped-assets: static/index.html: origin "found-on-the-internet" is not one of`)

	r, _, _ = frontendFixture(t)
	r.Assets.Assets[1].Components[0].Evidence = ""
	wantProblem(t, Validate(r, fixtureDay), "shipped-assets: static/index.html: component icons: evidence is required")
}
