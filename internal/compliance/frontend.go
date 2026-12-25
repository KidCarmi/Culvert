package compliance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// What the admin UI ships to the browser is not in the Go build record: the
// linker embeds frontend/dist as opaque bytes. The frontend build therefore
// writes its own record, the bundle inventory, from the bundler's module
// graph (frontend/vite-bundle-inventory.ts): which npm packages contributed
// modules to the emitted chunks, with their license texts, and the digest of
// every emitted file. This file holds that record to the tree and to the
// reviewed declarations, the way modules.go holds go.mod.

// Registry file and tree paths of the frontend inventory.
const (
	FrontendPackagesFile = "frontend-packages.yaml"
	// BundleDistDir is the built admin UI the proxy embeds (ui_frontend_v2.go).
	BundleDistDir = "frontend/dist"
	// BundleInventoryPath is the build's own record of what BundleDistDir
	// contains. It is committed generated output, like the bundle itself.
	BundleInventoryPath = "frontend/bundle-inventory.json"
	// FrontendLockfile pins every installed npm package version.
	FrontendLockfile = "frontend/package-lock.json"
)

// BundleInventorySchema is the inventory document version this package reads.
const BundleInventorySchema = 1

// FrontendPackages is compliance/frontend-packages.yaml.
type FrontendPackages struct {
	Version  int               `yaml:"version"`
	Packages []FrontendPackage `yaml:"packages"`
}

// FrontendPackage declares the license of one npm package the built bundle
// contains. Versions are absent for the same reason as in go-modules.yaml:
// the lockfile pins them, and the check re-reads the license text of the
// exact version the build used.
type FrontendPackage struct {
	Name    string `yaml:"name"`
	License string `yaml:"license"`
	Note    string `yaml:"note"`
}

// BundleInventory is frontend/bundle-inventory.json.
type BundleInventory struct {
	Schema int `json:"schema"`
	// Files lists every file of the built bundle with its digest: the
	// inventory describes exactly these bytes and no others.
	Files []BundleFile `json:"files"`
	// AppModules counts the first-party modules in the chunks.
	AppModules int             `json:"app_modules"`
	Packages   []BundlePackage `json:"packages"`
	// Unattributed are modules in the chunks that are neither first-party
	// nor traceable to a package. Any entry fails the gate.
	Unattributed []string `json:"unattributed"`
}

// BundleFile is one emitted file.
type BundleFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

// BundlePackage is one npm package with modules in the emitted chunks.
type BundlePackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// License is the `license` field of the package's own package.json. It
	// is the upstream's claim; the texts below are what was actually read.
	License string `json:"license"`
	Modules int    `json:"modules"`
	Bytes   int    `json:"bytes"`
	// Files are the emitted files that contain the package's code.
	Files []string `json:"files"`
	// Virtual names bundler-injected helper modules attributed to the
	// package: code no import statement and no production dependency names.
	Virtual      []string      `json:"virtual"`
	LicenseFiles []LicenseText `json:"license_files"`
}

// LicenseText is one license or notice file, verbatim.
type LicenseText struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// ParseBundleInventory strictly decodes an inventory document.
func ParseBundleInventory(data []byte) (*BundleInventory, error) {
	var inv BundleInventory
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&inv); err != nil {
		return nil, fmt.Errorf("parse %s: %w", BundleInventoryPath, err)
	}
	if inv.Schema != BundleInventorySchema {
		return nil, fmt.Errorf("%s: schema %d is not supported", BundleInventoryPath, inv.Schema)
	}
	return &inv, nil
}

// ReadBundleInventory reads the inventory from a repository tree.
func ReadBundleInventory(root fs.FS) (*BundleInventory, error) {
	data, err := fs.ReadFile(root, BundleInventoryPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w (the frontend build writes it: npm run build)", BundleInventoryPath, err)
	}
	return ParseBundleInventory(data)
}

// ReadLicense names the license a package's own files state: the first
// recognized text among them, or "UNKNOWN" when it ships none or none that
// ClassifyLicense recognizes. The package.json field is never consulted here:
// a license nobody could read is not a license anybody verified.
func (p *BundlePackage) ReadLicense() string {
	for _, f := range p.LicenseFiles {
		if got := ClassifyLicense(f.Text); got != "UNKNOWN" {
			return got
		}
	}
	return "UNKNOWN"
}

// textsReadAs reports whether one of the texts reads as (part of) license.
func textsReadAs(texts []LicenseText, license string) bool {
	for _, f := range texts {
		if got := ClassifyLicense(f.Text); got != "UNKNOWN" && strings.Contains(license, got) {
			return true
		}
	}
	return false
}

func validateFrontendPackages(p *problems, r *Registry) {
	if r.Frontend.Version != 1 {
		p.addf("frontend-packages: version %d is not supported", r.Frontend.Version)
	}
	seen := map[string]bool{}
	prev := ""
	for _, m := range r.Frontend.Packages {
		where := "frontend-packages: " + m.Name
		p.require(where, map[string]string{"name": m.Name, "license": m.License})
		if seen[m.Name] {
			p.addf("%s: declared twice", where)
		}
		seen[m.Name] = true
		if m.Name < prev {
			p.addf("%s: entries must be sorted by name (it follows %s)", where, prev)
		}
		prev = m.Name
	}
}

func fileDigest(root fs.FS, name string) (string, error) {
	data, err := fs.ReadFile(root, name)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// filesUnder lists every file under dir, slash-separated and sorted.
func filesUnder(root fs.FS, dir string) ([]string, error) {
	var out []string
	err := fs.WalkDir(root, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// checkBundleFiles binds the inventory to the bundle in the tree: the same
// files, byte for byte. An inventory of some other build proves nothing about
// the one that is embedded.
func checkBundleFiles(p *problems, inv *BundleInventory, root fs.FS) error {
	const fix = "rebuild the frontend (npm run build in frontend/) and commit the bundle and its inventory together"
	actual, err := filesUnder(root, BundleDistDir)
	if err != nil {
		return fmt.Errorf("read %s: %w", BundleDistDir, err)
	}
	recorded := map[string]string{}
	for _, f := range inv.Files {
		recorded[path.Join(BundleDistDir, f.Path)] = f.SHA256
	}
	for _, name := range actual {
		want, ok := recorded[name]
		if !ok {
			p.addf("%s is in the bundle but not in %s: %s", name, BundleInventoryPath, fix)
			continue
		}
		delete(recorded, name)
		got, err := fileDigest(root, name)
		if err != nil {
			return err
		}
		if got != want {
			p.addf("%s has digest %s, but %s describes %s: %s", name, got, BundleInventoryPath, want, fix)
		}
	}
	for _, name := range sortedStringKeys(recorded) {
		p.addf("%s lists %s, which the bundle does not contain: %s", BundleInventoryPath, name, fix)
	}
	return nil
}

func sortedStringKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// lockedVersions reads package-lock.json and returns, per package name, the
// versions it pins and whether every pin of that name is development-only.
func lockedVersions(root fs.FS) (versions map[string]map[string]bool, devOnly map[string]bool, err error) {
	data, err := fs.ReadFile(root, FrontendLockfile)
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", FrontendLockfile, err)
	}
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", FrontendLockfile, err)
	}
	versions, devOnly = map[string]map[string]bool{}, map[string]bool{}
	const marker = "node_modules/"
	for key, entry := range lock.Packages {
		at := strings.LastIndex(key, marker)
		if at < 0 {
			continue
		}
		name := key[at+len(marker):]
		if versions[name] == nil {
			versions[name] = map[string]bool{}
			devOnly[name] = true
		}
		versions[name][entry.Version] = true
		devOnly[name] = devOnly[name] && entry.Dev
	}
	return versions, devOnly, nil
}

// checkBundlePackage reports what is wrong with one package of the bundle
// against its declaration.
func (r *Registry) checkBundlePackage(p *problems, b *BundlePackage, declared *FrontendPackage) {
	where := "npm package " + b.Name + " " + b.Version
	if declared == nil {
		p.addf("the built bundle contains %s, which %s does not declare: run `compliancecheck frontend -propose`, read its license, and record it before it can ship",
			where, FrontendPackagesFile)
		return
	}
	switch standing := r.Policy.licenseStanding(declared.License); standing {
	case "allowed", "conditional":
	case "denied":
		p.addf("%s: license %s is denied by policy", where, declared.License)
	default:
		p.addf("%s: license %q is not in the policy's allowed, conditional or denied sets: classify it in %s", where, declared.License, PolicyFile)
	}
	if len(b.LicenseFiles) == 0 {
		p.addf("%s ships no license file: its declared license %s is unverified", where, declared.License)
		return
	}
	if !textsReadAs(b.LicenseFiles, declared.License) {
		p.addf("%s: its license text reads as %s, the declaration says %s", where, b.ReadLicense(), declared.License)
	}
	if b.License != "" && !strings.Contains(declared.License, b.License) {
		p.addf("%s: its package.json states %s, the declaration says %s", where, b.License, declared.License)
	}
}

// CheckBundle holds the built admin UI to the registry. It reports a bundle
// file the inventory does not describe (or describes with other bytes), a
// module nobody could attribute, a bundled package with no declaration, a
// declaration whose license the policy does not allow or whose text the
// package does not carry, a bundled version the lockfile does not pin, and a
// declaration for a package the bundle no longer contains. Exceptions are not
// consulted: this describes an artifact.
func CheckBundle(r *Registry, inv *BundleInventory, root fs.FS) ([]string, error) {
	var p problems
	if err := checkBundleFiles(&p, inv, root); err != nil {
		return nil, err
	}
	for _, id := range inv.Unattributed {
		p.addf("the built bundle contains module %q, which is neither first-party nor traceable to an npm package: its origin and license are unknown", id)
	}
	locked, _, err := lockedVersions(root)
	if err != nil {
		return nil, err
	}
	declared := map[string]*FrontendPackage{}
	for i := range r.Frontend.Packages {
		declared[r.Frontend.Packages[i].Name] = &r.Frontend.Packages[i]
	}
	bundled := map[string]bool{}
	for i := range inv.Packages {
		b := &inv.Packages[i]
		bundled[b.Name] = true
		r.checkBundlePackage(&p, b, declared[b.Name])
		if !locked[b.Name][b.Version] {
			p.addf("the built bundle contains npm package %s %s, a version %s does not pin: the inventory is not of this lockfile's build", b.Name, b.Version, FrontendLockfile)
		}
	}
	for _, d := range r.Frontend.Packages {
		if !bundled[d.Name] {
			p.addf("%s declares %s, which the built bundle does not contain: remove the stale entry", FrontendPackagesFile, d.Name)
		}
	}
	return p, nil
}

// ProposeFrontend returns a declaration for every bundled package that has
// none, with the license its own text reads as. A proposal is a starting
// point for review: UNKNOWN stays UNKNOWN, which the policy denies.
func ProposeFrontend(r *Registry, inv *BundleInventory) []FrontendPackage {
	declared := map[string]bool{}
	for _, d := range r.Frontend.Packages {
		declared[d.Name] = true
	}
	var out []FrontendPackage
	for i := range inv.Packages {
		b := &inv.Packages[i]
		if declared[b.Name] {
			continue
		}
		declared[b.Name] = true
		out = append(out, FrontendPackage{Name: b.Name, License: b.ReadLicense()})
	}
	return out
}

// BundleReportLine describes one bundled package for the CLI report.
type BundleReportLine struct {
	Name, Version string
	// Declared is the reviewed license, Read what the package's text reads
	// as, Standing the policy's classification of the declaration.
	Declared, Read, Standing string
	Modules, Bytes           int
	// DevOnly: the lockfile marks every pin of the package development-only,
	// so an inventory taken from production dependencies would not list it.
	DevOnly bool
}

// BundleReport summarizes the bundle: one line per package, and the number of
// packages the lockfile pins in total.
func BundleReport(r *Registry, inv *BundleInventory, root fs.FS) (lines []BundleReportLine, lockedTotal int, err error) {
	locked, devOnly, err := lockedVersions(root)
	if err != nil {
		return nil, 0, err
	}
	declared := map[string]string{}
	for _, d := range r.Frontend.Packages {
		declared[d.Name] = d.License
	}
	for i := range inv.Packages {
		b := &inv.Packages[i]
		line := BundleReportLine{Name: b.Name, Version: b.Version, Declared: declared[b.Name], Read: b.ReadLicense(),
			Standing: "undeclared", Modules: b.Modules, Bytes: b.Bytes, DevOnly: devOnly[b.Name]}
		if line.Declared != "" {
			line.Standing = r.Policy.licenseStanding(line.Declared)
		}
		lines = append(lines, line)
	}
	return lines, len(locked), nil
}
