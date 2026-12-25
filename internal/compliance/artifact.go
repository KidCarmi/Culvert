package compliance

import (
	"bufio"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/mod/module"
)

// ClassifyLicense names the license a license file's text states, as an SPDX
// identifier, or "UNKNOWN". It recognizes the texts this project's dependency
// graph actually contains by their operative sentences; it is a consistency
// check on the declarations, not a general classifier, and anything it does
// not recognize is UNKNOWN on purpose.
func ClassifyLicense(text string) string {
	t := strings.ToLower(strings.Join(strings.Fields(text), " "))
	for _, m := range licenseMarkers {
		if matchesAll(t, m.all) && (len(m.any) == 0 || matchesAny(t, m.any)) {
			return m.spdx
		}
	}
	return "UNKNOWN"
}

// licenseMarkers are tried in order, so the more specific text comes first:
// the copyleft families before anything they quote, and each versioned
// license before its unversioned fallback.
var licenseMarkers = []struct {
	spdx string
	all  []string // every one must appear
	any  []string // and, when set, at least one of these
}{
	{spdx: "AGPL-3.0-only", all: []string{"gnu affero general public license"}},
	{spdx: "LGPL-3.0-only", all: []string{"version 3"}, any: []string{"gnu lesser general public license", "gnu library general public license"}},
	{spdx: "LGPL-2.1-only", any: []string{"gnu lesser general public license", "gnu library general public license"}},
	{spdx: "GPL-3.0-only", all: []string{"gnu general public license", "version 3"}},
	{spdx: "GPL-2.0-only", all: []string{"gnu general public license"}},
	{spdx: "SSPL-1.0", all: []string{"server side public license"}},
	{spdx: "BUSL-1.1", all: []string{"business source license"}},
	{spdx: "MPL-2.0", all: []string{"mozilla public license", "2.0"}},
	{spdx: "Apache-2.0", all: []string{"apache license", "version 2.0"}},
	{spdx: "MIT", all: []string{"permission is hereby granted, free of charge, to any person obtaining a copy"}},
	{spdx: "ISC", any: []string{
		"permission to use, copy, modify, and/or distribute this software for any purpose with or without fee",
		"permission to use, copy, modify, and distribute this software for any purpose with or without fee",
	}},
	{spdx: "BSD-3-Clause", all: []string{"redistribution and use in source and binary forms"},
		any: []string{"neither the name", "names of its contributors", "may not be used to endorse"}},
	{spdx: "BSD-2-Clause", all: []string{"redistribution and use in source and binary forms"}},
	{spdx: "Unlicense", all: []string{"this is free and unencumbered software released into the public domain"}},
	{spdx: "CC0-1.0", all: []string{"creative commons", "cc0"}},
}

func matchesAll(t string, parts []string) bool {
	for _, p := range parts {
		if !strings.Contains(t, p) {
			return false
		}
	}
	return true
}

func matchesAny(t string, parts []string) bool {
	for _, p := range parts {
		if strings.Contains(t, p) {
			return true
		}
	}
	return false
}

// licenseFileRE matches the file names upstreams use for license and notice
// texts.
var licenseFileRE = regexp.MustCompile(`(?i)^(licen[sc]e|copying|notice|unlicense|patents)([.-].*)?$`)

// LicenseFiles returns the license and notice files at the top of dir, sorted.
func LicenseFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && licenseFileRE.MatchString(e.Name()) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// BinaryModule is one module a built binary links.
type BinaryModule struct {
	Path    string
	Version string
	// Dir is the replacement directory for a module built from a local copy.
	Dir string
}

// BinaryInfo is what a Go binary records about its own build.
type BinaryInfo struct {
	GoVersion string
	Main      string
	Deps      []BinaryModule
	// Revision is the commit the Go toolchain stamped into the binary
	// (vcs.revision), empty when it was built without VCS stamping. Dirty
	// reports vcs.modified: the build tree had uncommitted changes.
	Revision string
	Dirty    bool
	// Embedded is the third-party material the binary carries outside its
	// Go modules (the admin UI bundle's npm packages, components of embedded
	// files). The linker does not record it, so ReadBinary leaves it empty;
	// ResolveEmbedded fills it from the tree the binary was built from.
	Embedded []EmbeddedComponent
}

// ReadBinary reads the module list the Go linker embedded in the binary at
// path. This is the artifact itself speaking: it lists what was linked, not
// what a manifest says should have been.
func ReadBinary(path string) (*BinaryInfo, error) {
	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read build info of %s: %w", path, err)
	}
	out := &BinaryInfo{GoVersion: bi.GoVersion, Main: bi.Main.Path}
	for _, st := range bi.Settings {
		switch st.Key {
		case "vcs.revision":
			out.Revision = st.Value
		case "vcs.modified":
			out.Dirty = st.Value == "true"
		}
	}
	for _, d := range bi.Deps {
		m := BinaryModule{Path: d.Path, Version: d.Version}
		if d.Replace != nil {
			// A filesystem replacement keeps the module's own path; the
			// linker records the directory and no real version.
			if local := d.Replace.Path; strings.HasPrefix(local, ".") || filepath.IsAbs(local) {
				m.Dir = local
			} else {
				m.Path, m.Version = d.Replace.Path, d.Replace.Version
			}
		}
		out.Deps = append(out.Deps, m)
	}
	sort.Slice(out.Deps, func(i, j int) bool { return out.Deps[i].Path < out.Deps[j].Path })
	return out, nil
}

// CheckBinary refuses a binary that links a module the registry does not
// declare, or one whose declared license the policy does not allow.
// Exceptions are not consulted: this is the artifact-level check.
func CheckBinary(r *Registry, bi *BinaryInfo) []string {
	var p problems
	declared := map[string]*Module{}
	for i := range r.Modules.Modules {
		declared[r.Modules.Modules[i].Path] = &r.Modules.Modules[i]
	}
	for _, d := range bi.Deps {
		m := declared[d.Path]
		if m == nil {
			p.addf("the binary links %s %s, which %s does not declare", d.Path, d.Version, ModulesFile)
			continue
		}
		if s := r.Policy.licenseStanding(m.License); s != "allowed" && s != "conditional" {
			p.addf("the binary links %s %s under %s, which the policy classes as %s", d.Path, d.Version, m.License, s)
		}
	}
	for i := range bi.Embedded {
		e := &bi.Embedded[i]
		if e.License == "" {
			p.addf("the binary embeds %s %s, which the registry does not declare", e.Title, e.Version)
			continue
		}
		if s := r.Policy.licenseStanding(e.License); s != "allowed" && s != "conditional" {
			p.addf("the binary embeds %s %s under %s, which the policy classes as %s", e.Title, e.Version, e.License, s)
		}
	}
	return p
}

// moduleDir locates a linked module's source: its replacement directory
// (relative ones resolve against repoRoot) or its place in the module cache.
func moduleDir(d BinaryModule, modCache, repoRoot string) (string, error) {
	if d.Dir != "" {
		if filepath.IsAbs(d.Dir) {
			return d.Dir, nil
		}
		return filepath.Join(repoRoot, d.Dir), nil
	}
	esc, err := module.EscapePath(d.Path)
	if err != nil {
		return "", err
	}
	ver, err := module.EscapeVersion(d.Version)
	if err != nil {
		return "", err
	}
	return filepath.Join(modCache, esc+"@"+ver), nil
}

// noticeHeader is the line that introduces one component in a notices file.
// VerifyNotices looks for exactly this line.
func noticeHeader(path, version string) string {
	return fmt.Sprintf("==== %s %s", path, version)
}

const noticesPreamble = `THIRD-PARTY SOFTWARE NOTICES

This file lists the third-party software linked into the %s binary and
reproduces the license and notice texts their licenses require to accompany
it. It is generated from the binary's own build record by
"compliancecheck notices"; do not edit it. Software the binary embeds rather
than links (the admin UI's JavaScript packages and vendored files) is listed
after the Go modules, from the build's own record of what the embedded files
contain.

`

// noticeWriter accumulates a notices text.
type noticeWriter struct{ b strings.Builder }

// emit appends one component: its header, declared license, and the verbatim
// text of every license and notice file in dir. It fails when dir ships no
// license file or none that reads as the declared license.
func (w *noticeWriter) emit(header, license, note, dir string) error {
	files, err := LicenseFiles(dir)
	if err != nil {
		return fmt.Errorf("%s: %w", header, err)
	}
	if len(files) == 0 {
		return fmt.Errorf("%s: no license file in %s", header, dir)
	}
	texts := make([]LicenseText, 0, len(files))
	for _, f := range files {
		text, err := os.ReadFile(f) // #nosec G304 -- a license file inside a module directory the build already read
		if err != nil {
			return fmt.Errorf("%s: %w", header, err)
		}
		texts = append(texts, LicenseText{Name: filepath.Base(f), Text: string(text)})
	}
	return w.emitTexts(header, license, note, "in "+dir, texts)
}

// emitTexts appends one component from license texts already read. It fails
// when there is none, or none that reads as the declared license.
func (w *noticeWriter) emitTexts(header, license, note, where string, texts []LicenseText) error {
	if len(texts) == 0 {
		return fmt.Errorf("%s: no license text %s", header, where)
	}
	if !textsReadAs(texts, license) {
		return fmt.Errorf("%s: no license file %s reads as the declared license %s", header, where, license)
	}
	fmt.Fprintf(&w.b, "%s\nLicense: %s\n", header, license)
	if note != "" {
		fmt.Fprintf(&w.b, "Note: %s\n", note)
	}
	for _, f := range texts {
		fmt.Fprintf(&w.b, "\n---- %s\n\n%s\n", f.Name, strings.TrimRight(f.Text, "\n"))
	}
	w.b.WriteString("\n")
	return nil
}

// GenerateNotices writes the notices text for a binary: for the Go
// distribution and for every linked module, its declared license and the
// verbatim text of every license and notice file it ships. A linked module
// with no declaration, no license file, or a license text that contradicts
// its declaration is an error: the notices would be wrong.
func GenerateNotices(r *Registry, bi *BinaryInfo, name, modCache, goRoot, repoRoot string) (string, error) {
	declared := map[string]*Module{}
	for i := range r.Modules.Modules {
		declared[r.Modules.Modules[i].Path] = &r.Modules.Modules[i]
	}
	var w noticeWriter
	fmt.Fprintf(&w.b, noticesPreamble, name)
	if err := w.emit(noticeHeader(goNoticeTitle, bi.GoVersion), "BSD-3-Clause", "", goRoot); err != nil {
		return "", err
	}
	for _, d := range bi.Deps {
		m := declared[d.Path]
		if m == nil {
			return "", fmt.Errorf("the binary links %s, which %s does not declare", d.Path, ModulesFile)
		}
		dir, err := moduleDir(d, modCache, repoRoot)
		if err != nil {
			return "", fmt.Errorf("%s: %w", d.Path, err)
		}
		note := ""
		if m.Modified {
			note = "modified by the Culvert project; " + m.Note
		}
		if err := w.emit(noticeHeader(d.Path, d.Version), m.License, note, dir); err != nil {
			return "", err
		}
	}
	for i := range bi.Embedded {
		e := &bi.Embedded[i]
		if err := w.emitTexts(noticeHeader(e.Title, e.Version), e.License, e.Note, "was recorded for it", e.Texts); err != nil {
			return "", err
		}
	}
	return w.b.String(), nil
}

// goNoticeTitle introduces the Go distribution in a notices file.
const goNoticeTitle = "Go standard library and runtime"

// noticeSections splits a notices text into its components, keyed by header
// line. Each value is the component's body: everything up to the next header.
func noticeSections(notices string) map[string][]string {
	sections := map[string][]string{}
	cur := ""
	for _, l := range strings.Split(notices, "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.HasPrefix(l, "==== ") {
			cur = l
			sections[cur] = []string{}
			continue
		}
		if cur != "" {
			sections[cur] = append(sections[cur], l)
		}
	}
	return sections
}

// sectionProblem says what is wrong with one component's body, or "". The
// body must state the declared license and reproduce at least one text that
// reads as that license: a header alone is not a notice.
func sectionProblem(body []string, license string) string {
	if len(body) == 0 || body[0] != "License: "+license {
		return "does not state the declared license " + license
	}
	var texts []string
	for _, l := range body[1:] {
		if strings.HasPrefix(l, "---- ") {
			texts = append(texts, "")
			continue
		}
		if len(texts) > 0 {
			texts[len(texts)-1] += l + "\n"
		}
	}
	for _, t := range texts {
		if got := ClassifyLicense(t); got != "UNKNOWN" && strings.Contains(license, got) {
			return ""
		}
	}
	return "reproduces no text that reads as " + license
}

// VerifyNotices reports every module the binary links that the notices text
// does not cover at exactly the linked version, and a missing Go distribution
// notice. A component is covered when its section states the license the
// registry declares and reproduces a text that reads as that license. It
// proves the notices shipped with an artifact are the notices OF that
// artifact, with their content, not merely their table of contents.
func VerifyNotices(r *Registry, notices string, bi *BinaryInfo) []string {
	var p problems
	sections := noticeSections(notices)
	check := func(what, header, license string) {
		body, ok := sections[header]
		if !ok {
			p.addf("the notices do not cover %s", what)
			return
		}
		if why := sectionProblem(body, license); why != "" {
			p.addf("the notices for %s %s", what, why)
		}
	}
	check("the Go distribution "+bi.GoVersion+" the binary was built with",
		noticeHeader(goNoticeTitle, bi.GoVersion), "BSD-3-Clause")
	declared := map[string]string{}
	for i := range r.Modules.Modules {
		declared[r.Modules.Modules[i].Path] = r.Modules.Modules[i].License
	}
	for _, d := range bi.Deps {
		what := d.Path + " " + d.Version + ", which the binary links"
		license, ok := declared[d.Path]
		if !ok {
			p.addf("the binary links %s %s, which %s does not declare", d.Path, d.Version, ModulesFile)
			continue
		}
		check(what, noticeHeader(d.Path, d.Version), license)
	}
	for i := range bi.Embedded {
		e := &bi.Embedded[i]
		check(e.Title+" "+e.Version+", which the binary embeds", noticeHeader(e.Title, e.Version), e.License)
	}
	return p
}

// ModuleLicense classifies the license text a module ships at the given
// version. It returns the first recognized license among the module's
// license files, or an error when the module is not present or ships none.
func ModuleLicense(d BinaryModule, modCache, repoRoot string) (string, error) {
	dir, err := moduleDir(d, modCache, repoRoot)
	if err != nil {
		return "", err
	}
	files, err := LicenseFiles(dir)
	if err != nil {
		return "", fmt.Errorf("module source is not available: %w", err)
	}
	if len(files) == 0 {
		return "", fmt.Errorf("no license file in %s", dir)
	}
	for _, f := range files {
		text, err := os.ReadFile(f) // #nosec G304 -- a license file inside a module directory
		if err != nil {
			return "", err
		}
		if got := ClassifyLicense(string(text)); got != "UNKNOWN" {
			return got, nil
		}
	}
	return "UNKNOWN", nil
}

// FileDigest returns the SHA-256 of the file at path, in hex.
func FileDigest(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- an artifact path the operator names on the command line
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck // read-only
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// CheckDigest refuses an artifact whose SHA-256 is not want: the checks ran on
// some file, and this proves it is the file being released.
func CheckDigest(path, want string) error {
	got, err := FileDigest(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(got, strings.TrimPrefix(want, "sha256:")) {
		return fmt.Errorf("%s has digest sha256:%s, not the expected %s: this is not the artifact being released", path, got, want)
	}
	return nil
}

// ReadPackageList reads a package inventory: one package per line, the name
// first, anything after whitespace ignored (so `dpkg-query -W` and
// `apk info -v` output can be normalised with one cut). Blank lines and lines
// starting with # are skipped.
func ReadPackageList(r io.Reader) (map[string]bool, error) {
	out := map[string]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		out[fields[0]] = true
	}
	return out, sc.Err()
}

// CheckPackages compares the operating-system packages found in an artifact
// (a container image, an appliance guest) with the declared inventory. A
// package in the artifact that the inventory does not list is undeclared
// distribution; a listed package the artifact lacks is a stale declaration.
func CheckPackages(declared, actual map[string]bool) []string {
	var p problems
	for _, name := range sortedKeys(actual) {
		if !declared[name] {
			p.addf("the artifact contains package %s, which the declared inventory does not list", name)
		}
	}
	for _, name := range sortedKeys(declared) {
		if !actual[name] {
			p.addf("the declared inventory lists package %s, which the artifact does not contain", name)
		}
	}
	return p
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
