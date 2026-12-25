package compliance

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Sighting is one place a shipped file names a network host.
type Sighting struct {
	Host string
	File string
	Line int
}

// hostRE finds the host of an absolute URL. Only URLs are read: a bare domain
// in a string is far more often data (a category seed, a suffix rule) than an
// endpoint, and the product reaches a fixed third party through a URL. The host must contain a dot and
// end in a letter-only label: that excludes bare service names, IPv4 literals
// and format verbs, none of which name a third party.
var hostRE = regexp.MustCompile(`(?i)\b(?:https?|wss?|ldaps?|grpcs?|tcp|tls)://(?:[^/\s"'@]*@)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,})`)

// hostsIn returns the hosts of the URLs in s.
func hostsIn(s string) []string {
	var out []string
	for _, m := range hostRE.FindAllStringSubmatch(s, -1) {
		out = append(out, strings.ToLower(m[1]))
	}
	return out
}

func (e *EgressPolicy) ignored(host string) bool {
	for _, suf := range e.IgnoredHostSuffixes {
		if host == suf || strings.HasSuffix(host, "."+suf) {
			return true
		}
	}
	return false
}

func (e *EgressPolicy) excluded(p string) bool {
	for _, d := range e.ExcludeDirs {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

func (e *EgressPolicy) extraFile(p string) bool {
	for _, g := range e.Files {
		if ok, _ := path.Match(g, p); ok {
			return true
		}
	}
	return false
}

// ScanEgress walks root and returns every host named by a string literal of a
// non-test Go file outside the policy's excluded directories, or by a
// non-comment line of one of the policy's extra files. Go comments are not
// scanned: a link in a comment reaches no customer and dials nothing.
func ScanEgress(pol *EgressPolicy, root fs.FS) ([]Sighting, error) {
	var out []Sighting
	err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDir(root, p, d.Name()) || pol.excluded(p) {
				return fs.SkipDir
			}
			return nil
		}
		found, err := scanFile(pol, root, p)
		if err != nil {
			return err
		}
		out = append(out, found...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return out, nil
}

// scanFile returns the non-ignored hosts one file names, or nothing when the
// file is neither shipped Go source nor one of the policy's extra files.
func scanFile(pol *EgressPolicy, root fs.FS, p string) ([]Sighting, error) {
	isGo := strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go")
	if !isGo && !pol.extraFile(p) {
		return nil, nil
	}
	data, err := fs.ReadFile(root, p)
	if err != nil {
		return nil, err
	}
	found := scanLines(p, data)
	if isGo {
		if found, err = scanGo(p, data); err != nil {
			return nil, err
		}
	}
	out := found[:0]
	for _, s := range found {
		if !pol.ignored(s.Host) {
			out = append(out, s)
		}
	}
	return out, nil
}

func scanGo(name string, data []byte) ([]Sighting, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, data, parser.SkipObjectResolution)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", name, err)
	}
	var out []Sighting
	ast.Inspect(f, func(n ast.Node) bool {
		if imp, ok := n.(*ast.ImportSpec); ok && imp != nil {
			return false // an import path is not an endpoint
		}
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			s = lit.Value
		}
		for _, h := range hostsIn(s) {
			out = append(out, Sighting{Host: h, File: name, Line: fset.Position(lit.Pos()).Line})
		}
		return true
	})
	return out, nil
}

func scanLines(name string, data []byte) []Sighting {
	var out []Sighting
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(text, "#") || strings.HasPrefix(text, "//") {
			continue
		}
		for _, m := range hostRE.FindAllStringSubmatch(text, -1) {
			out = append(out, Sighting{Host: strings.ToLower(m[1]), File: name, Line: line})
		}
	}
	return out
}

// CheckEgress compares the sightings with the declarations: a host a shipped
// file names in a URL and egress.yaml does not declare is a new undeclared
// endpoint; a declared host no shipped file names is a stale declaration. A
// host the code writes without a scheme (a pinned server name the URL is
// assembled around) is invisible to the URL scan, so its declaration carries
// `seen_in`, the file that must still contain it. An egress-host exception
// suppresses the undeclared-endpoint finding for its exact host.
func CheckEgress(r *Registry, sightings []Sighting, root fs.FS) []string {
	var p problems
	declared := map[string]bool{}
	for _, h := range r.Egress.Hosts {
		declared[h.Host] = true
	}
	seen := map[string]bool{}
	for _, s := range sightings {
		if seen[s.Host] {
			continue
		}
		seen[s.Host] = true
		if !declared[s.Host] && !r.exception("egress-host", s.Host) {
			p.addf("%s:%d names host %s, which %s does not declare: say what contacts it, when, and how the operator turns it off (or class it `reference` if nothing dials it)", s.File, s.Line, s.Host, EgressFile)
		}
	}
	for _, h := range r.Egress.Hosts {
		if h.SeenIn != "" {
			data, err := fs.ReadFile(root, h.SeenIn)
			if err != nil || !bytes.Contains(data, []byte(h.Host)) {
				p.addf("%s declares host %s as seen in %s, which does not contain it: update or remove the entry", EgressFile, h.Host, h.SeenIn)
			}
			continue
		}
		if !seen[h.Host] {
			p.addf("%s declares host %s, which no scanned file names any more: remove the stale entry", EgressFile, h.Host)
		}
	}
	return p
}

// imageRE matches a compose service's image reference.
var imageRE = regexp.MustCompile(`^\s*image:\s*["']?([^"'\s#]+)`)

// ImageRepo strips the tag and digest from an image reference.
func ImageRepo(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return ref
}

// CheckImages reports every container image a shipped compose file references
// whose repository no supplier declares: a new third-party image a customer
// would be told to run.
func CheckImages(r *Registry, root fs.FS) ([]string, error) {
	declared := map[string]bool{}
	for i := range r.Suppliers.Suppliers {
		for _, img := range r.Suppliers.Suppliers[i].Images {
			declared[img] = true
		}
	}
	var p problems
	err := fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDir(root, name, d.Name()) || r.Policy.Egress.excluded(name) {
				return fs.SkipDir
			}
			return nil
		}
		if !r.Policy.Egress.extraFile(name) {
			return nil
		}
		data, err := fs.ReadFile(root, name)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(data), "\n") {
			m := imageRE.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if repo := ImageRepo(m[1]); !declared[repo] {
				p.addf("%s:%d references image %s, which no supplier in %s declares under `images`", name, i+1, repo, SuppliersFile)
			}
		}
		return nil
	})
	return p, err
}
