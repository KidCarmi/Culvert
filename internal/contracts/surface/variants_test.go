package surface

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Build-variant controls (design §16.7, "Build variants"). Each fixture is a
// miniature module; the variant set is passed explicitly, except where the
// shipped registry itself is under test.

var windowsAMD64 = Variant{GOOS: "windows", GOARCH: "amd64"}

// variantFx writes the fixture: a setting read in common code, and a knob
// that only the Windows build reads (a flag and an env var).
func variantFx(t *testing.T, extra map[string]string) string {
	t.Helper()
	files := map[string]string{
		"main.go": "package main\n\nimport \"os\"\n\nfunc main() { _ = os.Getenv(\"FX_COMMON\"); knob() }\n",
		"knob_windows.go": "package main\n\nimport (\n\t\"flag\"\n\t\"os\"\n)\n\n" +
			"func knob() { _ = os.Getenv(\"FX_WINDOWS_ONLY\"); _ = flag.String(\"win-only\", \"\", \"\") }\n",
		"knob_other.go": "//go:build !windows\n\npackage main\n\nfunc knob() {}\n",
	}
	for k, v := range extra {
		files[k] = v
	}
	return fxModule(t, files)
}

func variantOptions(vs ...Variant) Options {
	o := testOptions()
	o.Variants = map[string][]Variant{"fx": vs}
	return o
}

func discoverVariants(t *testing.T, dir string, products []Product, opts Options) map[string]Decl {
	t.Helper()
	inv, err := Discover(dir, products, opts)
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

// A declaration only a non-default shipped variant compiles is discovered,
// carries that variant, and is claimed like any other; one every variant
// compiles carries them all. Loading linux/amd64 alone (the former scope)
// misses it: that is the negative control.
func TestVariants_NonDefaultVariantDeclarationIsDiscovered(t *testing.T) {
	dir := variantFx(t, nil)
	ids := discoverVariants(t, dir, fxProduct, variantOptions(linuxAMD64, windowsAMD64))
	requireIDs(t, ids, "env:fx:FX_WINDOWS_ONLY", "flag:fx:default:-win-only", "env:fx:FX_COMMON")
	if got := ids["env:fx:FX_WINDOWS_ONLY"].Variants; got != "windows/amd64" {
		t.Errorf("windows-only env read: variants %q, want windows/amd64", got)
	}
	if got := ids["env:fx:FX_COMMON"].Variants; got != "linux/amd64; windows/amd64" {
		t.Errorf("common env read: variants %q, want both", got)
	}
	only := discoverVariants(t, dir, fxProduct, variantOptions(linuxAMD64))
	if _, ok := only["env:fx:FX_WINDOWS_ONLY"]; ok {
		t.Fatal("negative control: linux/amd64 alone found the windows-only read")
	}
	// A manifest that does not claim it fails like any unclaimed declaration.
	in := RunInput{Repo: dir, Head: []byte(variantManifest), Today: testToday, Options: variantOptions(linuxAMD64, windowsAMD64)}
	rep := Run(in)
	if !hasProblem(rep.Problems, `unclassified env "fx:FX_WINDOWS_ONLY"`) {
		t.Fatalf("unclaimed windows-only declaration not reported: %v", rep.Problems)
	}
	if !strings.Contains(reportText(t, rep), "off the first variant only") {
		t.Errorf("report does not list the off-default declaration:\n%s", reportText(t, rep))
	}
}

const variantManifest = `version: 1
owners: [platform]
products:
  - component: fx
    module_dir: "."
    main: "example.com/fx"
capabilities: []
`

func reportText(t *testing.T, r *Report) string {
	t.Helper()
	var b strings.Builder
	if err := r.Write(&b, false); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The shipped registry loads the proxy's Windows build: reverting it to
// linux/amd64 only fails here (and in the evidence test below).
func TestVariants_RegistryLoadsEveryShippedPlatform(t *testing.T) {
	dir := variantFx(t, nil)
	opts := testOptions()
	opts.Variants = ReleaseVariants()
	ids := discoverVariants(t, dir, []Product{{Component: "proxy", ModuleDir: ".", Main: "example.com/fx"}}, opts)
	d, ok := ids["env:proxy:FX_WINDOWS_ONLY"]
	if !ok || d.Variants != "windows/amd64" {
		t.Fatalf("registry did not load windows/amd64 for proxy: %+v", d)
	}
}

// A file behind a test-only tag is in no product: no shipped variant passes
// the tag, and the caller's GOFLAGS cannot add it. A variant that does ship
// the tag would load it (positive control).
func TestVariants_TestOnlyTagIsNotShipped(t *testing.T) {
	dir := variantFx(t, map[string]string{
		"bench_gate.go": "//go:build benchgate\n\npackage main\n\nimport \"os\"\n\nvar _ = os.Getenv(\"FX_BENCH_ONLY\")\n",
	})
	opts := variantOptions(linuxAMD64, windowsAMD64)
	opts.Env = append(opts.Env, "GOFLAGS=-mod=mod -tags=benchgate")
	if _, ok := discoverVariants(t, dir, fxProduct, opts)["env:fx:FX_BENCH_ONLY"]; ok {
		t.Fatal("a test-only tag's file was counted (or GOFLAGS added the tag)")
	}
	tagged := Variant{GOOS: "linux", GOARCH: "amd64", Tags: []string{"benchgate"}}
	d, ok := discoverVariants(t, dir, fxProduct, variantOptions(tagged))["env:fx:FX_BENCH_ONLY"]
	if !ok || d.Variants != "linux/amd64 -tags=benchgate" {
		t.Fatalf("positive control: a variant shipping the tag did not load its file: %+v", d)
	}
}

// A variant the checker cannot load fails discovery: it never falls back to
// linux/amd64.
func TestVariants_UnloadableVariantFailsClosed(t *testing.T) {
	dir := variantFx(t, nil)
	bad := Variant{GOOS: "nosuchos", GOARCH: "amd64"}
	if _, err := Discover(dir, fxProduct, variantOptions(linuxAMD64, bad)); err == nil || !strings.Contains(err.Error(), "nosuchos/amd64") {
		t.Fatalf("unloadable variant: err %v", err)
	}
	rep := Run(RunInput{Repo: dir, Head: []byte(variantManifest), Today: testToday, Options: variantOptions(linuxAMD64, bad)})
	if !hasProblem(rep.Problems, "discovery failed") {
		t.Fatalf("unloadable variant did not fail the contract: %v", rep.Problems)
	}
	// A product with no registry entry is an issue, not a default load.
	inv, err := Discover(dir, fxProduct, Options{Decoders: stubDecoders, Env: testOptions().Env, Variants: map[string][]Variant{"other": {linuxAMD64}}, skipEvidence: true})
	if err != nil || !hasProblem(inv.Issues, "product fx has no entry") {
		t.Fatalf("missing registry entry: err %v issues %v", err, inv)
	}
	// A load error only one variant has names it.
	dir = variantFx(t, map[string]string{"broken_windows.go": "package main\n\nvar _ int = \"x\"\n"})
	inv, err = Discover(dir, fxProduct, variantOptions(linuxAMD64, windowsAMD64))
	if err != nil || !hasProblem(inv.Issues, "(build variant(s): windows/amd64)") {
		t.Fatalf("variant-only load error not attributed: err %v issues %v", err, inv.Issues)
	}
	// A package outside the product that does not build for a non-default
	// variant (a Linux-only tool) is not that binary's problem; under the
	// first variant every package's errors still count.
	tool := map[string]string{"linuxtool/tool.go": "package linuxtool\n\nimport \"syscall\"\n\nvar _ = syscall.Kill\n"}
	discoverVariants(t, variantFx(t, tool), fxProduct, variantOptions(linuxAMD64, windowsAMD64))
	inv, err = Discover(variantFx(t, tool), fxProduct, variantOptions(windowsAMD64, linuxAMD64))
	if err != nil || !hasProblem(inv.Issues, "load error in example.com/fx/linuxtool") {
		t.Fatalf("first-variant load error outside the product not reported: err %v issues %v", err, inv.Issues)
	}
}

// A host build (any Linux architecture, cgo on or off) that would compile a
// file no loaded variant compiles is an issue, and so is a cgo file.
func TestVariants_HostBuildsMustSelectLoadedFiles(t *testing.T) {
	for name, tc := range map[string]struct{ files map[string]string }{
		"arch-specific file": {map[string]string{
			"knob_riscv64.go": "package main\n\nimport \"os\"\n\nvar _ = os.Getenv(\"FX_RISCV\")\n",
		}},
		"cgo-tagged file": {map[string]string{
			"knob_cgo.go": "//go:build cgo\n\npackage main\n\nimport \"os\"\n\nvar _ = os.Getenv(\"FX_CGO\")\n",
		}},
		"cgo import": {map[string]string{
			"knob_c.go": "package main\n\nimport \"C\"\n",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			inv, err := Discover(variantFx(t, tc.files), fxProduct, variantOptions(linuxAMD64, windowsAMD64))
			if err != nil {
				t.Fatal(err)
			}
			if !hasProblem(inv.Issues, "build variants: fx:") {
				t.Fatalf("not reported: %v", inv.Issues)
			}
		})
	}
	// Negative control: the plain fixture has no host-build issue.
	discoverVariants(t, variantFx(t, nil), fxProduct, variantOptions(linuxAMD64, windowsAMD64))
}

// releaseTree writes the release builds the evidence reader knows, shaped
// like the real ones, with optional replacements.
func releaseTree(t *testing.T, over map[string]string) string {
	t.Helper()
	files := map[string]string{
		".github/actions/build-release-binaries/action.yml": `runs:
  using: composite
  steps:
    - name: Build proxy ${{ inputs.goos }}/${{ inputs.goarch }}
      shell: bash
      env:
        GOOS: ${{ inputs.goos }}
        GOARCH: ${{ inputs.goarch }}
        CGO_ENABLED: "0"
      run: |
        go build -trimpath -buildvcs=false \
          -o culvert-${{ inputs.goos }}-${{ inputs.goarch }} .
`,
		"Dockerfile":         "FROM golang AS builder\nARG TARGETOS\nARG TARGETARCH\nRUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -o culvert .\n",
		"scripts/install.sh": "#!/bin/sh\n# go build -tags commented-out is not a build\n( cd cmd/culvert-maint && go build -o \"$maint_bin\" . )\n",
		".github/workflows/ci.yml": `jobs:
  release:
    strategy:
      matrix:
        include:
          - { goos: linux,   goarch: amd64 }
          - { goos: linux,   goarch: arm64 }
          - { goos: darwin,  goarch: amd64 }
          - { goos: darwin,  goarch: arm64 }
          - { goos: windows, goarch: amd64, ext: .exe }
    steps:
      - uses: ./.github/actions/build-release-binaries
        with:
          goos: ${{ matrix.goos }}
          goarch: ${{ matrix.goarch }}
          include-maint: ${{ matrix.goos == 'linux' }}
  image:
    steps:
      - uses: docker/build-push-action@0000000000000000000000000000000000000000 # v7
        with:
          platforms: linux/amd64,linux/arm64
`,
	}
	for k, v := range over {
		if v == "" {
			delete(files, k)
			continue
		}
		files[k] = v
	}
	dir := t.TempDir()
	writeFiles(t, dir, files)
	return dir
}

var releaseProducts = []Product{{Component: "proxy"}, {Component: "maint"}}

// The release-build evidence must match the registry: a new shipped build
// tag, a new platform, or anything the reader cannot read is an issue.
func TestVariants_ReleaseEvidenceFailsClosed(t *testing.T) {
	if issues := releaseEvidence(releaseTree(t, nil), releaseProducts, releaseVariants); len(issues) > 0 {
		t.Fatalf("control tree: %v", issues)
	}
	ci := releaseTree(t, nil)
	b, err := os.ReadFile(filepath.Join(ci, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	ciYAML := string(b)
	action := "runs:\n  steps:\n    - run: go build -tags %s -o x .\n"
	for name, tc := range map[string]struct {
		over map[string]string
		want string
	}{
		"new tag on the release action": {map[string]string{".github/actions/build-release-binaries/action.yml": strings.Replace(action, "%s", "newtag", 1)},
			"passes -tags=newtag to a release build of proxy"},
		"new tag in the Dockerfile": {map[string]string{"Dockerfile": "FROM golang\nRUN CGO_ENABLED=0 go build -tags=a,b -o c .\n"},
			"passes -tags=a,b to a release build of maint"},
		"new tag on the installer build": {map[string]string{"scripts/install.sh": "go build -tags \"x\" -o m .\n"}, "passes -tags=x"},
		"GOFLAGS":                        {map[string]string{"Dockerfile": "FROM golang\nENV GOFLAGS=-tags=x\nRUN go build .\n"}, "sets GOFLAGS"},
		"new matrix leg": {map[string]string{".github/workflows/ci.yml": strings.Replace(ciYAML, "- { goos: linux,   goarch: amd64 }",
			"- { goos: linux,   goarch: amd64 }\n          - { goos: linux, goarch: riscv64 }", 1)}, "ships maint for linux/riscv64"},
		"maint on a windows leg": {map[string]string{".github/workflows/ci.yml": strings.Replace(ciYAML, "${{ matrix.goos == 'linux' }}", "true", 1)},
			"ships maint for windows/amd64"},
		"new image platform": {map[string]string{".github/workflows/ci.yml": strings.Replace(ciYAML, "linux/amd64,linux/arm64", "linux/amd64,linux/s390x", 1)},
			"ships proxy for linux/s390x"},
		"expression platforms": {map[string]string{".github/workflows/ci.yml": strings.Replace(ciYAML, "linux/amd64,linux/arm64", "${{ inputs.p }}", 1)},
			"are not a literal list"},
		"matrix axes": {map[string]string{".github/workflows/ci.yml": strings.Replace(ciYAML, "include:", "goos: [linux]\n        include:", 1)},
			"not a plain include list"},
		"literal target":            {map[string]string{"scripts/install.sh": "GOOS=freebsd GOARCH=amd64 go build -o m .\n"}, "ships maint for freebsd/amd64"},
		"unreadable target":         {map[string]string{"scripts/install.sh": "GOARCH=$(uname -m) go build -o m .\n"}, "a target the checker cannot read"},
		"missing release build":     {map[string]string{"Dockerfile": ""}, "release build Dockerfile is missing"},
		"release build moved away":  {map[string]string{"scripts/install.sh": "#!/bin/sh\necho no build here\n"}, "no longer holds a go build command"},
		"unparseable workflow":      {map[string]string{".github/workflows/bad.yml": "jobs: [\n"}, "bad.yml does not parse"},
		"yaml target not an input":  {map[string]string{".github/actions/build-release-binaries/action.yml": "runs:\n  steps:\n    - env:\n        GOOS: plan9\n      run: go build .\n"}, "GOOS: plan9"},
		"comment is not a build":    {map[string]string{"scripts/install.sh": "# go build -o m .\n"}, "no longer holds a go build command"},
		"symlinked release build":   {nil, "not a regular file"},
		"workflow directory absent": {map[string]string{".github/workflows/ci.yml": ""}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := releaseTree(t, tc.over)
			switch name {
			case "symlinked release build":
				p := filepath.Join(dir, "Dockerfile")
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("scripts/install.sh", p); err != nil {
					t.Fatal(err)
				}
			case "workflow directory absent":
				if err := os.RemoveAll(filepath.Join(dir, ".github", "workflows")); err != nil {
					t.Fatal(err)
				}
				tc.want = ".github/workflows is unreadable"
			}
			issues := releaseEvidence(dir, releaseProducts, releaseVariants)
			if !hasProblem(issues, tc.want) {
				t.Fatalf("want an issue containing %q, got %v", tc.want, issues)
			}
		})
	}
}

// Discovery with the shipped registry runs the evidence check: a fixture
// tree without release builds is an issue, never a silent pass.
func TestVariants_ShippedRegistryChecksEvidence(t *testing.T) {
	opts := testOptions()
	opts.Variants, opts.skipEvidence = nil, false
	inv, err := Discover(variantFx(t, nil), []Product{{Component: "proxy", ModuleDir: ".", Main: "example.com/fx"}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !hasProblem(inv.Issues, "release build Dockerfile is missing") {
		t.Fatalf("shipped registry ran without the evidence check: %v", inv.Issues)
	}
}

// The real repository: the release builds evidence exactly the registry's
// platforms (no stale entry, no missing one), with no issue.
func TestVariants_RealRepoEvidenceMatchesRegistry(t *testing.T) {
	s := scanReleases("../../..", releaseProducts)
	s.check(releaseVariants)
	if len(s.issues) > 0 {
		t.Fatalf("real repository: %v", s.issues)
	}
	for _, comp := range []string{"proxy", "maint"} {
		var reg []string
		for _, v := range releaseVariants[comp] {
			reg = append(reg, v.GOOS+"/"+v.GOARCH)
		}
		sort.Strings(reg)
		if got := sortedMapKeys(s.shipped[comp]); strings.Join(got, " ") != strings.Join(reg, " ") {
			t.Errorf("%s: release builds ship %v, the registry loads %v", comp, got, reg)
		}
	}
	for _, tags := range s.tagSets {
		for _, tg := range tags {
			if tg != "" {
				t.Errorf("a release build passes -tags=%s; the registry has only the default tag set", tg)
			}
		}
	}
}

// A deployment artifact runs the Linux binary, so its flags and env are
// resolved against the Linux variants only: a flag only the Windows build
// defines is an undefined flag in an Alpine image (Go refuses it at
// start-up), and a flag defined on one Linux variant but not another fails
// on the other. The union still drives classification.
func TestVariants_DeploymentResolvesAgainstLinuxVariantsOnly(t *testing.T) {
	df := "FROM alpine:3\nENTRYPOINT [\"./fx\"]\nCMD [\"-win-only\", \"x\"]\n"
	linuxOnly, err := Discover(variantFx(t, map[string]string{"Dockerfile": df}), fxProduct, variantOptions(linuxAMD64))
	if err != nil {
		t.Fatal(err)
	}
	requireIssue(t, linuxOnly, "-win-only")
	both, err := Discover(variantFx(t, map[string]string{"Dockerfile": df}), fxProduct, variantOptions(linuxAMD64, windowsAMD64))
	if err != nil {
		t.Fatal(err)
	}
	requireIssue(t, both, "-win-only")
	if _, ok := declByID(both, "flag:fx:default:-win-only"); !ok {
		t.Error("the windows-only flag left the union")
	}
	// A flag only linux/arm64 defines is refused for an image that also
	// runs on linux/amd64.
	arm := map[string]string{
		"Dockerfile":       "FROM alpine:3\nENTRYPOINT [\"./fx\"]\nCMD [\"-arm-only\", \"x\"]\n",
		"knobarm_arm64.go": "package main\n\nimport \"flag\"\n\nvar _ = flag.String(\"arm-only\", \"\", \"\")\n",
	}
	inv, err := Discover(variantFx(t, arm), fxProduct, variantOptions(linuxAMD64, Variant{GOOS: "linux", GOARCH: "arm64"}))
	if err != nil {
		t.Fatal(err)
	}
	requireIssue(t, inv, "-arm-only")
	// An env var only the Windows build reads is not covered for a Linux
	// image: it is a deploy declaration.
	env := map[string]string{"Dockerfile": "FROM alpine:3\nENV FX_WINDOWS_ONLY=1\nENTRYPOINT [\"./fx\"]\n"}
	inv, err = Discover(variantFx(t, env), fxProduct, variantOptions(linuxAMD64, windowsAMD64))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := declByID(inv, "deploy:fx:env:FX_WINDOWS_ONLY"); !ok {
		t.Errorf("a windows-only env var set by a Linux image counted as read: %v", inv.Decls)
	}
	// Control: a flag every variant defines resolves.
	ctl := map[string]string{"Dockerfile": "FROM alpine:3\nENV FX_COMMON=1\nENTRYPOINT [\"./fx\"]\n"}
	requireNoIssues(t, deployDiscoverWith(t, variantFx(t, ctl), variantOptions(linuxAMD64, windowsAMD64)))
}

func deployDiscoverWith(t *testing.T, dir string, opts Options) *Inventory {
	t.Helper()
	inv, err := Discover(dir, fxProduct, opts)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// The release action inherits the environment of the workflow, the job and
// the step that call it, and a step can export more through $GITHUB_ENV:
// GOFLAGS there (-tags=…) or a GOOS, GOARCH, CGO_ENABLED or GOEXPERIMENT
// override changes what ships, so each is an issue, and so is an env block
// the reader cannot read.
func TestVariants_ReleaseEvidenceInheritedEnv(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(releaseTree(t, nil), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	ci := string(b)
	job := "  release:\n    strategy:"
	step := "      - uses: ./.github/actions/build-release-binaries\n        with:"
	jobEnv := func(e string) string { return strings.Replace(ci, job, "  release:\n    env:\n"+e+"    strategy:", 1) }
	for name, tc := range map[string]struct{ yaml, want string }{
		"workflow GOFLAGS":      {"env:\n  GOFLAGS: -tags=newtag\n" + ci, "GOFLAGS"},
		"job GOFLAGS":           {jobEnv("      GOFLAGS: -tags=newtag\n"), "GOFLAGS"},
		"step GOFLAGS":          {strings.Replace(ci, step, "      - uses: ./.github/actions/build-release-binaries\n        env:\n          GOFLAGS: -tags=newtag\n        with:", 1), "GOFLAGS"},
		"job CGO_ENABLED":       {jobEnv("      CGO_ENABLED: \"1\"\n"), "CGO_ENABLED"},
		"job GOOS":              {jobEnv("      GOOS: plan9\n"), "GOOS"},
		"workflow GOEXPERIMENT": {"env:\n  GOEXPERIMENT: boringcrypto\n" + ci, "GOEXPERIMENT"},
		"expression env":        {jobEnv("      ${{ fromJSON(vars.E) }}: x\n"), "cannot read"},
		"expression env block":  {strings.Replace(ci, job, "  release:\n    env: ${{ fromJSON(vars.E) }}\n    strategy:", 1), "cannot read"},
		"GITHUB_ENV export":     {strings.Replace(ci, step, "      - run: echo \"GOFLAGS=-tags=x\" >> \"$GITHUB_ENV\"\n"+step, 1), "GITHUB_ENV"},
	} {
		t.Run(name, func(t *testing.T) {
			issues := releaseEvidence(releaseTree(t, map[string]string{".github/workflows/ci.yml": tc.yaml}), releaseProducts, releaseVariants)
			if !hasProblem(issues, tc.want) {
				t.Fatalf("want an issue containing %q, got %v", tc.want, issues)
			}
		})
	}
	// Controls: an unrelated variable, and GOFLAGS in a job that does not
	// build a release, are not issues.
	ctl := "env:\n  FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: true\n" + ci + "  lint:\n    env:\n      GOFLAGS: -mod=readonly\n    steps:\n      - run: go vet ./...\n"
	if issues := releaseEvidence(releaseTree(t, map[string]string{".github/workflows/ci.yml": ctl}), releaseProducts, releaseVariants); len(issues) > 0 {
		t.Fatalf("control: %v", issues)
	}
}
