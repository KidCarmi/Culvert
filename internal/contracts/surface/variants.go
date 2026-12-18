package surface

// Build variants (ADR-0066 §16.7, "Build variants").
//
// A product ships in more than one build configuration, and a file with a
// build constraint (*_windows.go, *_darwin.go, //go:build !linux) is part of
// some shipped binaries and not others. Discovery therefore loads every
// product once per variant it ships in and reports the UNION: each
// declaration carries the variants that declare it (Decl.Variants), and one
// that only a non-default variant declares is claimed like any other.
//
// What ships is a constant of the checker (releaseVariants), never read from
// the pull request, and every run checks it against the release builds in
// the tree (variants_evidence.go): a release build for a platform or a build
// tag the registry does not load is a discovery issue, so the registry cannot
// silently fall behind a new release leg or a new shipped tag.
//
// Build tags: a tag counts as shipped only if a release build passes it.
// Test-only tags (benchgate, uie2e, lifecycle_conformance, socks5_e2e,
// policy_*, agt900_e2e, proxybinload, mcpacceptance_live, race, tools, ...)
// appear only in `go test` and test-tool builds, never in a release build,
// so a file behind one is not part of any product and is not discovered.
// Every load passes an explicit -tags, so no tag reaches it from the
// caller's GOFLAGS either.
//
// Host builds: a Compose `build:` of the root Dockerfile and the installer's
// culvert-maint fallback build on the operator's Linux host, for whatever
// architecture it has, the installer with cgo at the toolchain default.
// Those architectures are not enumerable, so they are not loaded; instead
// every Linux GOARCH the toolchain supports, with cgo on and off, must select
// exactly the in-checkout files a loaded Linux variant selects (hostCoverage),
// and no analysed file may use cgo. Either failing is a discovery issue.

import (
	"bytes"
	"fmt"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// Variant is one build configuration a product ships in: its target
// platform and the build tags its release build passes.
type Variant struct {
	GOOS   string
	GOARCH string
	Tags   []string // nil: the default tag set
}

// String renders the variant as it appears in declarations and reports:
// "linux/amd64", or "linux/amd64 -tags=a,b".
func (v Variant) String() string {
	s := v.GOOS + "/" + v.GOARCH
	if len(v.Tags) > 0 {
		s += " -tags=" + strings.Join(v.Tags, ",")
	}
	return s
}

// loadEnv is the environment and build flags of this variant's `go list`.
// CGO_ENABLED=0, GOWORK=off and GOENV=off are the trust model's (no C
// toolchain on the analysed sources; a go.work or go env file in the tree
// cannot redirect module resolution, ASTRA round 7); -tags is always explicit so the caller's GOFLAGS cannot add a
// tag the variant does not ship.
func (v Variant) loadEnv(base []string) (env, buildFlags []string) {
	env = append(append([]string{}, base...), "GOOS="+v.GOOS, "GOARCH="+v.GOARCH, "CGO_ENABLED=0", "GOWORK=off", "GOENV=off")
	return env, []string{"-tags=" + strings.Join(v.Tags, ",")}
}

// releaseVariants is the registry of shipped variants, per product component.
// Evidence, checked on every run by releaseEvidence:
//
//   - proxy: the release matrix in .github/workflows/ci.yml (the release and
//     verify-reproducible jobs, through .github/actions/build-release-binaries)
//     builds linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and
//     windows/amd64; the image (root Dockerfile, builder stage) is built for
//     linux/amd64 and linux/arm64 (ci.yml, _build-image.yml), and on the
//     operator's host by a Compose `build: .` (docker-compose.ha.yml).
//   - maint: the same matrix's Linux legs (include-maint is
//     matrix.goos == 'linux'): linux/amd64 and linux/arm64; the image's
//     maintbuilder stage (same platforms and host build); and the host
//     fallback build in scripts/install.sh.
//
// Every release build sets CGO_ENABLED=0 except the installer's host
// fallback (covered by hostCoverage), and none passes -tags, so every
// variant has the default tag set.
var releaseVariants = map[string][]Variant{
	"proxy": {
		{GOOS: "linux", GOARCH: "amd64"}, {GOOS: "linux", GOARCH: "arm64"},
		{GOOS: "darwin", GOARCH: "amd64"}, {GOOS: "darwin", GOARCH: "arm64"},
		{GOOS: "windows", GOARCH: "amd64"},
	},
	"maint": {{GOOS: "linux", GOARCH: "amd64"}, {GOOS: "linux", GOARCH: "arm64"}},
}

// hostGOOS is the operating system of the host builds (Compose and the
// installer are Linux-only).
const hostGOOS = "linux"

// hostArches is every GOARCH `go tool dist list` supports for hostGOOS: the
// architectures a host build may target.
var hostArches = []string{"386", "amd64", "arm", "arm64", "loong64", "mips", "mips64", "mips64le", "mipsle", "ppc64", "ppc64le", "riscv64", "s390x"}

// ReleaseVariants returns a copy of the shipped-variant registry, for the
// report's supported-channel list.
func ReleaseVariants() map[string][]Variant {
	out := make(map[string][]Variant, len(releaseVariants))
	for k, v := range releaseVariants {
		out[k] = slices.Clone(v)
	}
	return out
}

// VariantSummary states the build-variant coverage on one line, for the
// supported-channel list: "maint linux/amd64, linux/arm64; proxy ...".
func VariantSummary(reg map[string][]Variant) string {
	if reg == nil {
		reg = releaseVariants
	}
	parts := make([]string, 0, len(reg))
	for _, comp := range sortedMapKeys(reg) {
		parts = append(parts, comp+" "+joinVariants(reg[comp]))
	}
	return strings.Join(parts, "; ") + " (release tag sets; any other " + hostGOOS + " GOARCH of a host build must select the same files)"
}

func joinVariants(vs []Variant) string {
	s := make([]string, len(vs))
	for i, v := range vs {
		s[i] = v.String()
	}
	return strings.Join(s, ", ")
}

// productVariants discovers one product in every variant it ships in. A load
// issue that only some variants have names them; a product the registry has
// no variant for is an issue, never a silent linux/amd64 load.
func (d *discoverer) productVariants(p Product, vs []Variant, env []string) error {
	if len(vs) == 0 {
		d.issue("build variants: product %s has no entry in the checker's build-variant registry, so discovery does not know which builds ship it", p.Component)
		return nil
	}
	start := len(d.issues)
	seen := map[string][]string{}
	var order []string
	var loaded []variantSel
	for i, v := range vs {
		n := len(d.issues)
		dirs, err := d.product(p, v, i == 0, env)
		if err != nil {
			return err
		}
		loaded = append(loaded, variantSel{v: v, dirs: dirs})
		for _, i := range d.issues[n:] {
			if seen[i] == nil {
				order = append(order, i)
			}
			seen[i] = append(seen[i], v.String())
		}
	}
	d.issues = d.issues[:start]
	for _, i := range order {
		if len(seen[i]) < len(vs) {
			i += " (build variant(s): " + strings.Join(uniqSorted(seen[i]), ", ") + ")"
		}
		d.issues = append(d.issues, i)
	}
	d.hostCoverage(p.Component, loaded)
	return nil
}

// variantSel is the in-checkout file selection of one loaded variant: for
// each directory discovery analysed, the Go files that build under it.
type variantSel struct {
	v    Variant
	dirs map[string]bool
}

// hostCoverage checks that a host build cannot compile a file no loaded
// variant compiled: for every hostGOOS architecture, cgo on and off, the
// files selected in every analysed directory must equal those some loaded
// hostGOOS variant with the same tags selects. It also refuses any analysed
// file that imports "C": discovery never enables cgo (trust model), so such a
// file is invisible to it whatever the variant.
func (d *discoverer) hostCoverage(comp string, loaded []variantSel) {
	dirs := map[string]bool{}
	var hosts []Variant
	for _, l := range loaded {
		for dir := range l.dirs {
			dirs[dir] = true
		}
		if l.v.GOOS == hostGOOS {
			hosts = append(hosts, l.v)
		}
	}
	for _, dir := range sortedMapKeys(dirs) {
		d.cgoFiles(comp, dir)
		if len(hosts) > 0 {
			d.hostDir(comp, dir, hosts)
		}
	}
}

// hostDir checks one directory against every host architecture, once per
// distinct tag set of the loaded host variants.
func (d *discoverer) hostDir(comp, dir string, hosts []Variant) {
	fc := fileCache{}
	want := map[string]map[string]bool{} // tag set -> file selections of the loaded variants
	for _, l := range hosts {
		tags := strings.Join(l.Tags, ",")
		if want[tags] == nil {
			want[tags] = map[string]bool{}
		}
		want[tags][fileList(fc.selectFiles(dir, l, false))] = true
	}
	done := map[string]bool{}
	for _, l := range hosts {
		tags := strings.Join(l.Tags, ",")
		if done[tags] {
			continue
		}
		done[tags] = true
		sel := want[tags]
		for _, arch := range hostArches {
			for _, cgo := range []bool{false, true} {
				hv := Variant{GOOS: hostGOOS, GOARCH: arch, Tags: l.Tags}
				if got := fileList(fc.selectFiles(dir, hv, cgo)); !sel[got] {
					d.issue("build variants: %s: a host build for %s (cgo %t) compiles %s in %s, which no loaded variant compiles there (%s): "+
						"discovery cannot see that build; add the variant to the registry or keep the file set architecture-independent",
						comp, hv, cgo, got, d.rel(dir), strings.Join(sortedMapKeys(sel), " | "))
				}
			}
		}
	}
}

// cgoFiles refuses every non-test Go file in dir that imports "C".
func (d *discoverer) cgoFiles(comp, dir string) {
	for _, name := range goFiles(dir) {
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, parser.ImportsOnly)
		if err != nil {
			continue // a parse error is already a load issue of the variant that compiles it
		}
		for _, imp := range f.Imports {
			if imp.Path.Value == `"C"` {
				d.issue("build variants: %s: %s uses cgo (import \"C\"): discovery never enables cgo, so it cannot see this file", comp, d.rel(filepath.Join(dir, name)))
			}
		}
	}
}

// fileCache holds the files of one directory while hostDir evaluates it
// under many variants.
type fileCache map[string][]byte

// selectFiles returns the non-test Go files of dir that build under v with
// cgo on or off, by the go command's own rules (file name suffixes and
// //go:build lines).
func (fc fileCache) selectFiles(dir string, v Variant, cgo bool) []string {
	ctx := build.Context{GOOS: v.GOOS, GOARCH: v.GOARCH, CgoEnabled: cgo, Compiler: "gc", BuildTags: v.Tags,
		ReleaseTags: build.Default.ReleaseTags, GOROOT: build.Default.GOROOT,
		OpenFile: func(p string) (io.ReadCloser, error) {
			b, ok := fc[p]
			if !ok {
				var err error
				if b, err = os.ReadFile(p); err != nil { // #nosec G304 -- a file of a directory discovery analysed
					return nil, err
				}
				fc[p] = b
			}
			return io.NopCloser(bytes.NewReader(b)), nil
		}}
	var out []string
	for _, name := range goFiles(dir) {
		switch ok, err := ctx.MatchFile(dir, name); {
		case err != nil:
			out = append(out, name+"(unreadable)") // never equal to a clean selection: fails toward an issue
		case ok:
			out = append(out, name)
		}
	}
	return out
}

func goFiles(dir string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return []string{"(unreadable directory)"}
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		if e.Type().IsRegular() && strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func fileList(fs []string) string {
	if len(fs) == 0 {
		return "no files"
	}
	return strings.Join(fs, " ")
}

func (d *discoverer) rel(p string) string {
	r, err := filepath.Rel(d.repo, p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(r)
}

// variantCoverage records the run's variant coverage and every declaration
// the first variant of its product does not declare: what loading only that
// variant (the former scope) would have missed.
func (r *Report) variantCoverage(inv *Inventory) {
	if len(inv.Variants) == 0 {
		return
	}
	r.Variants = VariantSummary(inv.Variants)
	for i := range inv.Decls {
		d := &inv.Decls[i]
		vs := inv.Variants[d.Component]
		if d.Variants == "" || len(vs) == 0 || slices.Contains(strings.Split(d.Variants, "; "), vs[0].String()) {
			continue
		}
		r.OffDefault = append(r.OffDefault, d.ID()+" ("+d.Variants+")")
	}
}

func (r *Report) writeVariants(b *strings.Builder) {
	if r.Variants == "" {
		return
	}
	fmt.Fprintf(b, "build variants: %s\n", EscapeText(r.Variants))
	fmt.Fprintf(b, "declarations off the first variant only: %d\n", len(r.OffDefault))
	for _, x := range r.OffDefault {
		fmt.Fprintf(b, "declaration off the first variant only (claimed like any other): %s\n", EscapeText(x))
	}
}

// deployView is what a deployment artifact's binary declares. Every artifact
// the deployment channel reads (Compose files, Dockerfiles, systemd units)
// runs the hostGOOS build, on whichever of its architectures the host has:
// a flag resolves only if every loaded hostGOOS variant of its component
// defines it (a variant without it refuses the flag at start-up), and an env
// read or a dynamic site counts if any of them has it. A flag is boolean if
// any hostGOOS variant defines it so, which makes the analyser refuse
// "-name value" rather than guess. The union still drives classification.
func (d *discoverer) deployView() (decls []Decl, bools map[string]bool) {
	hosts := d.hostVariants()
	merged := dedupe(slices.Clone(d.decls))
	for i := range merged {
		x := &merged[i]
		have := strings.Split(x.Variants, "; ")
		hv := hosts[x.Component]
		all := len(hv) > 0
		anyHost := false
		for _, h := range hv {
			if slices.Contains(have, h) {
				anyHost = true
			} else {
				all = false
			}
		}
		switch {
		case x.Variants == "": // not from a variant load
		case x.Kind == KindFlag && !x.Dynamic && !all:
			continue
		case !anyHost:
			continue
		}
		decls = append(decls, *x)
	}
	return decls, hostKeys(d.bools, hosts)
}

// hostVariants maps each component to its loaded hostGOOS variants.
func (d *discoverer) hostVariants() map[string][]string {
	hosts := map[string][]string{}
	for comp, vs := range d.used {
		for _, v := range vs {
			if v.GOOS == hostGOOS {
				hosts[comp] = append(hosts[comp], v.String())
			}
		}
	}
	return hosts
}

// hostKeys keeps the "variant|component:..." keys of a hostGOOS variant of
// their component, without the variant.
func hostKeys(m map[string]bool, hosts map[string][]string) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		v, key, _ := strings.Cut(k, "|")
		comp, _, _ := strings.Cut(key, ":")
		if slices.Contains(hosts[comp], v) {
			out[key] = true
		}
	}
	return out
}

// installerView is what an installer's binary declares. Both installers
// refuse any OS but hostGOOS (scripts/install.sh, packaging/culvert-maint/
// install.sh), so they start the binaries a deployment artifact starts: the
// deployment view, plus the subcommand flag sets and the boolean flags of
// any set that a hostGOOS variant defines (a subcommand flag still resolves
// only if every hostGOOS variant defines it).
func (d *discoverer) installerView() (decls []Decl, bools, setBools map[string]bool, sets map[string][]string) {
	decls, bools = d.deployView()
	hosts := d.hostVariants()
	sets = map[string][]string{}
	for k, fs := range d.flagSets {
		v, key, _ := strings.Cut(k, "|")
		comp, _, _ := strings.Cut(key, ":")
		if slices.Contains(hosts[comp], v) {
			sets[key] = uniqSorted(append(sets[key], fs...))
		}
	}
	return decls, bools, hostKeys(d.setBools, hosts), sets
}
