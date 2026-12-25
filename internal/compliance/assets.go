package compliance

import (
	"bytes"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
)

// A Go binary carries more than its modules: every //go:embed directive puts
// files into it that the build record does not list. This file finds those
// files from the directives themselves and holds each one to a declared
// record (compliance/shipped-assets.yaml): what it is, where it came from,
// and what third-party material is inside it.

// AssetsFile is the shipped-asset register, relative to the registry.
const AssetsFile = "shipped-assets.yaml"

// NoticesDir holds the verbatim license texts asset components point at.
// The names end in .txt because the image build context excludes *.md.
const NoticesDir = "compliance/notices"

// LicenseUnverified is the declared license of a component nobody has
// established a license for. It is a tracked unknown, reported as an open
// item; it is never treated as an allowed license.
const LicenseUnverified = "unverified"

// Assets is compliance/shipped-assets.yaml.
type Assets struct {
	Version int     `yaml:"version"`
	Assets  []Asset `yaml:"assets"`
}

// Asset records one file a product binary embeds.
type Asset struct {
	// Path is the file, relative to the repository root.
	Path string `yaml:"path"`
	// Kind: page, script, style, image, font, data.
	Kind string `yaml:"kind"`
	// Origin: project (written for Culvert), generated (written by a build
	// step of this repository from its own inputs), third-party (an upstream
	// file carried unchanged).
	Origin string `yaml:"origin"`
	// Source says where the file comes from: the upstream artifact, the
	// generator, or the part of the project that authors it.
	Source string `yaml:"source"`
	// SHA256 pins the reviewed bytes. Required for a third-party file: a
	// different file is a different review.
	SHA256 string `yaml:"sha256"`
	// Markers pin how often a literal text occurs in the file, so that
	// material added to a file that otherwise changes freely (a pasted
	// library, another icon) reopens the record.
	Markers []AssetMarker `yaml:"markers"`
	// Components is the third-party material the file contains.
	Components []AssetComponent `yaml:"components"`
	// Open lists what could not be established about the file. An open item
	// is reported, never resolved by assumption.
	Open []string `yaml:"open"`
	Note string   `yaml:"note"`
}

// AssetMarker pins the number of occurrences of a literal text.
type AssetMarker struct {
	Text  string `yaml:"text"`
	Count int    `yaml:"count"`
	Why   string `yaml:"why"`
}

// AssetComponent is third-party material inside a shipped file.
type AssetComponent struct {
	Name    string `yaml:"name"`
	Version string `yaml:"version"`
	// License is an SPDX expression, or LicenseUnverified.
	License string `yaml:"license"`
	Source  string `yaml:"source"`
	// Notice is the committed verbatim license text under NoticesDir. A
	// component with a license must have one that reads as that license.
	Notice string `yaml:"notice"`
	// Evidence says how the origin was established.
	Evidence string `yaml:"evidence"`
}

var (
	assetKinds   = set("page", "script", "style", "image", "font", "data")
	assetOrigins = set("project", "generated", "third-party")
	// kindOfExt is the kind a file extension must be recorded as, so a font
	// or an image cannot be recorded as something that needs no license.
	kindOfExt = map[string]string{
		".html": "page", ".js": "script", ".mjs": "script", ".css": "style",
		".png": "image", ".jpg": "image", ".jpeg": "image", ".gif": "image", ".svg": "image",
		".ico": "image", ".webp": "image", ".avif": "image",
		".woff": "font", ".woff2": "font", ".ttf": "font", ".otf": "font", ".eot": "font",
		".json": "data", ".txt": "data",
	}
	// bundleCodeExts are the bundle's own output types, described file by
	// file in the bundle inventory. Any other type under the bundle (a font,
	// an image) needs an asset record like any other embedded file.
	bundleCodeExts = set(".js", ".css", ".html", ".json")
	// bannerMarkers are the texts minified third-party code keeps to carry
	// its license. In a file that is not pinned by digest, every occurrence
	// must be accounted for by a marker.
	bannerMarkers = []string{"/*!", "@license"}
	textKinds     = set("page", "script", "style")
)

func validateAssets(p *problems, r *Registry) {
	if r.Assets.Version != 1 {
		p.addf("shipped-assets: version %d is not supported", r.Assets.Version)
	}
	seen := map[string]bool{}
	prev := ""
	for i := range r.Assets.Assets {
		a := &r.Assets.Assets[i]
		where := "shipped-assets: " + a.Path
		p.require(where, map[string]string{"path": a.Path, "source": a.Source})
		p.oneOf(where, "kind", a.Kind, assetKinds)
		p.oneOf(where, "origin", a.Origin, assetOrigins)
		if seen[a.Path] {
			p.addf("%s: recorded twice", where)
		}
		seen[a.Path] = true
		if a.Path < prev {
			p.addf("%s: entries must be sorted by path (it follows %s)", where, prev)
		}
		prev = a.Path
		if want, ok := kindOfExt[strings.ToLower(path.Ext(a.Path))]; ok && want != a.Kind {
			p.addf("%s: a %s file is recorded as kind %q, not %q", where, path.Ext(a.Path), a.Kind, want)
		}
		if a.SHA256 != "" && !reSHA256.MatchString(a.SHA256) {
			p.addf("%s: sha256 must be 64 lower-case hex digits", where)
		}
		validateAssetContent(p, r, where, a)
	}
}

// validateAssetContent checks what a record says is inside the file.
func validateAssetContent(p *problems, r *Registry, where string, a *Asset) {
	if a.Origin == "third-party" {
		if a.SHA256 == "" {
			p.addf("%s: a third-party file needs sha256, so the reviewed bytes are the shipped bytes", where)
		}
		if len(a.Components) == 0 {
			p.addf("%s: a third-party file needs at least one component saying whose it is and under which license", where)
		}
	}
	for _, m := range a.Markers {
		p.require(where+": marker", map[string]string{"text": m.Text, "why": m.Why})
	}
	for j := range a.Components {
		validateComponent(p, r, where, &a.Components[j])
	}
}

func validateComponent(p *problems, r *Registry, where string, c *AssetComponent) {
	where += ": component " + c.Name
	p.require(where, map[string]string{"name": c.Name, "license": c.License, "source": c.Source, "evidence": c.Evidence})
	if c.License == LicenseUnverified || c.License == "" {
		return
	}
	if s := r.Policy.licenseStanding(c.License); s != "allowed" && s != "conditional" {
		p.addf("%s: license %s is %s under the policy", where, c.License, s)
	}
	if !strings.HasPrefix(c.Notice, NoticesDir+"/") {
		p.addf("%s: a component with a license needs `notice`, the verbatim text under %s; a license nobody read is recorded as %q", where, NoticesDir, LicenseUnverified)
	}
}

// Embed is one //go:embed directive and the files it puts into a binary.
type Embed struct {
	// Source is the Go file carrying the directive.
	Source string
	// ModuleRoot is the go.mod of the module that file belongs to.
	ModuleRoot string
	Files      []string
}

var reEmbed = regexp.MustCompile(`(?m)^//go:embed[ \t]+(.+)$`)

// ScanEmbeds finds every //go:embed directive in the non-test Go files of
// the tree and expands it to the files it embeds. A directive embeds a
// directory whole; the scan does not apply the rule that drops dot and
// underscore files without `all:`, so it can only see more than the linker.
func ScanEmbeds(pol *Policy, root fs.FS) ([]Embed, error) {
	var out []Embed
	err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDir(root, p, d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		data, err := fs.ReadFile(root, p)
		if err != nil {
			return err
		}
		if !bytes.Contains(data, []byte("//go:embed")) {
			return nil
		}
		for _, m := range reEmbed.FindAllStringSubmatch(string(data), -1) {
			files, err := expandEmbed(root, path.Dir(p), m[1])
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			out = append(out, Embed{Source: p, ModuleRoot: moduleRootOf(pol, p), Files: files})
		}
		return nil
	})
	return out, err
}

// expandEmbed resolves the patterns of one directive, relative to dir.
func expandEmbed(root fs.FS, dir, patterns string) ([]string, error) {
	var out []string
	for _, pat := range strings.Fields(patterns) {
		pat = strings.TrimPrefix(strings.Trim(pat, "\"`"), "all:")
		matches, err := fs.Glob(root, path.Join(dir, pat))
		if err != nil {
			return nil, fmt.Errorf("embed pattern %q: %w", pat, err)
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("embed pattern %q matches no file", pat)
		}
		for _, m := range matches {
			files, err := filesUnder(root, m)
			if err != nil {
				return nil, err
			}
			out = append(out, files...)
		}
	}
	sort.Strings(out)
	return out, nil
}

// moduleRootOf returns the go.mod of the deepest listed module that contains
// the file, or "" when none does.
func moduleRootOf(pol *Policy, file string) string {
	best, bestDir := "", ""
	for _, m := range pol.ModuleRoots {
		dir := path.Dir(m.Path)
		if dir != "." && !strings.HasPrefix(file, dir+"/") {
			continue
		}
		if best == "" || len(dir) > len(bestDir) {
			best, bestDir = m.Path, dir
		}
	}
	return best
}

// shippedFiles returns every file a product module embeds, mapped to the Go
// file whose directive embeds it.
func shippedFiles(r *Registry, embeds []Embed) map[string]string {
	product := map[string]bool{}
	for _, m := range r.Policy.ModuleRoots {
		product[m.Path] = m.Product
	}
	out := map[string]string{}
	for _, e := range embeds {
		if !product[e.ModuleRoot] {
			continue
		}
		for _, f := range e.Files {
			out[f] = e.Source
		}
	}
	return out
}

// inBundle reports whether the bundle inventory accounts for the file.
func inBundle(file string) bool {
	return strings.HasPrefix(file, BundleDistDir+"/") && bundleCodeExts[strings.ToLower(path.Ext(file))]
}

// CheckAssets compares the asset records with what the product modules
// embed. It reports an embedded file with no record, a record for a file
// nothing embeds, a file whose bytes or pinned markers changed since the
// record was reviewed, an unrecorded license banner, and a component whose
// notice text is missing or does not read as its declared license.
func CheckAssets(r *Registry, root fs.FS) ([]string, error) {
	embeds, err := ScanEmbeds(&r.Policy, root)
	if err != nil {
		return nil, fmt.Errorf("scan embed directives: %w", err)
	}
	shipped := shippedFiles(r, embeds)
	var p problems
	recorded := map[string]bool{}
	for i := range r.Assets.Assets {
		a := &r.Assets.Assets[i]
		recorded[a.Path] = true
		if _, ok := shipped[a.Path]; !ok {
			p.addf("%s records %s, which no product binary embeds: remove the stale entry", AssetsFile, a.Path)
			continue
		}
		if err := checkAsset(&p, a, root); err != nil {
			return nil, err
		}
	}
	for _, f := range sortedStringKeys(shipped) {
		if !recorded[f] && !inBundle(f) {
			p.addf("%s embeds %s, which %s does not record: say what it is, where it came from and under which license before it can ship",
				shipped[f], f, AssetsFile)
		}
	}
	return p, nil
}

// checkAsset holds one record to the file it describes.
func checkAsset(p *problems, a *Asset, root fs.FS) error {
	data, err := fs.ReadFile(root, a.Path)
	if err != nil {
		return err
	}
	if a.SHA256 != "" {
		if got, err := fileDigest(root, a.Path); err != nil {
			return err
		} else if got != a.SHA256 {
			p.addf("%s has digest %s, not the reviewed %s: review the new file and update its record", a.Path, got, a.SHA256)
		}
	}
	checkAssetMarkers(p, a, string(data))
	for i := range a.Components {
		c := &a.Components[i]
		if c.License == LicenseUnverified || c.Notice == "" {
			continue
		}
		text, err := fs.ReadFile(root, c.Notice)
		if err != nil {
			p.addf("%s: component %s: notice %s cannot be read: %v", a.Path, c.Name, c.Notice, err)
			continue
		}
		if got := ClassifyLicense(string(text)); got == "UNKNOWN" || !strings.Contains(c.License, got) {
			p.addf("%s: component %s: %s reads as %s, the record says %s", a.Path, c.Name, c.Notice, got, c.License)
		}
	}
	return nil
}

// checkAssetMarkers holds the pinned occurrence counts to the file, and
// refuses a license banner in an unpinned text file that no marker accounts
// for.
func checkAssetMarkers(p *problems, a *Asset, content string) {
	pinned := map[string]bool{}
	for _, m := range a.Markers {
		pinned[m.Text] = true
		if got := strings.Count(content, m.Text); got != m.Count {
			p.addf("%s contains %q %d time(s), the record was reviewed with %d (%s): review what changed and update the record", a.Path, m.Text, got, m.Count, m.Why)
		}
	}
	if a.SHA256 != "" || !textKinds[a.Kind] {
		return
	}
	for _, b := range bannerMarkers {
		if got := strings.Count(content, b); got > 0 && !pinned[b] {
			p.addf("%s contains %d license banner(s) (%q) its record does not account for: vendored code needs a component record", a.Path, got, b)
		}
	}
}

// OpenItems lists what the asset register records as not established: an
// explicit open item, or a component whose license is unverified. They do
// not fail the tree check (a tracked unknown is the honest record), and they
// are never silent: the dashboard counts them and `compliancecheck verify`
// prints them.
func OpenItems(r *Registry) []string {
	var out []string
	for i := range r.Assets.Assets {
		a := &r.Assets.Assets[i]
		for _, o := range a.Open {
			out = append(out, a.Path+": "+o)
		}
		for _, c := range a.Components {
			if c.License == LicenseUnverified {
				out = append(out, fmt.Sprintf("%s: the license of %s (%s) is unverified", a.Path, c.Name, c.Source))
			}
		}
	}
	return out
}

// EmbeddedComponent is third-party material a binary carries outside its Go
// modules: an npm package in the embedded bundle, or a component of an
// embedded file.
type EmbeddedComponent struct {
	// Title and Version form the notices header.
	Title, Version string
	License        string
	// Note says which embedded file carries it.
	Note  string
	Texts []LicenseText
}

// modulePath reads the module path a go.mod declares.
func modulePath(root fs.FS, gomod string) string {
	data, err := fs.ReadFile(root, gomod)
	if err != nil {
		return ""
	}
	return modfile.ModulePath(data)
}

// ResolveEmbedded returns the third-party material embedded in the binary
// whose main module is mainModule, read from the tree it was built from: the
// packages of the admin UI bundle when the module embeds it, and the
// components of every embedded file. The linker records none of this, so the
// answer is bound to the artifact through the tree: the bundle inventory must
// match the embedded bundle byte for byte, and the verdict separately
// requires the binary to be built from the commit being judged.
//
// The problems are everything that makes the answer unreliable (CheckBundle,
// CheckAssets); a caller describing an artifact must refuse on any of them.
func ResolveEmbedded(r *Registry, root fs.FS, mainModule string) ([]EmbeddedComponent, []string, error) {
	embedded, bundle, err := embeddedBy(r, root, mainModule)
	if err != nil {
		return nil, nil, err
	}
	if len(embedded) == 0 {
		return nil, nil, nil
	}
	problems, err := CheckAssets(r, root)
	if err != nil {
		return nil, nil, err
	}
	var out []EmbeddedComponent
	if bundle {
		items, found, err := bundleComponents(r, root)
		if err != nil {
			return nil, nil, err
		}
		out, problems = append(out, items...), append(problems, found...)
	}
	return append(out, assetComponents(r, root, embedded)...), problems, nil
}

// embeddedBy returns the files the module named mainModule embeds, and
// whether the admin UI bundle is among them.
func embeddedBy(r *Registry, root fs.FS, mainModule string) (files map[string]bool, bundle bool, err error) {
	embeds, err := ScanEmbeds(&r.Policy, root)
	if err != nil {
		return nil, false, fmt.Errorf("scan embed directives: %w", err)
	}
	files = map[string]bool{}
	for _, e := range embeds {
		if mainModule == "" || modulePath(root, e.ModuleRoot) != mainModule {
			continue
		}
		for _, f := range e.Files {
			files[f] = true
			bundle = bundle || strings.HasPrefix(f, BundleDistDir+"/")
		}
	}
	return files, bundle, nil
}

// assetComponents returns the components of the embedded files whose license
// text was read. An unverified component is not among them: it is an open
// item, and the notices do not present it as settled.
func assetComponents(r *Registry, root fs.FS, embedded map[string]bool) []EmbeddedComponent {
	var out []EmbeddedComponent
	for i := range r.Assets.Assets {
		a := &r.Assets.Assets[i]
		if !embedded[a.Path] {
			continue
		}
		for _, c := range a.Components {
			if c.License == LicenseUnverified || c.Notice == "" {
				continue
			}
			text, err := fs.ReadFile(root, c.Notice)
			if err != nil {
				continue // CheckAssets reported it
			}
			out = append(out, EmbeddedComponent{Title: c.Name, Version: c.Version, License: c.License,
				Note:  "contained in " + a.Path + " (" + c.Source + ")",
				Texts: []LicenseText{{Name: path.Base(c.Notice), Text: string(text)}}})
		}
	}
	return out
}

// bundleComponents returns the bundle's packages as embedded components,
// under their declared licenses, and the bundle's problems.
func bundleComponents(r *Registry, root fs.FS) ([]EmbeddedComponent, []string, error) {
	inv, err := ReadBundleInventory(root)
	if err != nil {
		return nil, nil, err
	}
	problems, err := CheckBundle(r, inv, root)
	if err != nil {
		return nil, nil, err
	}
	declared := map[string]string{}
	for _, d := range r.Frontend.Packages {
		declared[d.Name] = d.License
	}
	var out []EmbeddedComponent
	for i := range inv.Packages {
		b := &inv.Packages[i]
		note := "npm package bundled into the admin UI (" + strings.Join(b.Files, ", ") + ")"
		if len(b.Virtual) > 0 {
			note += "; only the build tool's runtime helpers: " + strings.Join(b.Virtual, ", ")
		}
		out = append(out, EmbeddedComponent{Title: "npm:" + b.Name, Version: b.Version, License: declared[b.Name], Note: note, Texts: b.LicenseFiles})
	}
	return out, problems, nil
}
