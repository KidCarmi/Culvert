package compliance

import (
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
)

// Requirement is one module a go.mod requires.
type Requirement struct {
	Path    string
	Version string
	// Replace is the local directory a replace directive points at, relative
	// to the go.mod's directory, or empty.
	Replace string
}

// Requirements parses a go.mod and returns every module it requires, direct
// and indirect. Since Go 1.17 a tidy go.mod lists every module that provides a
// package to the main module's builds and tests, so this is a superset of
// what a binary links and needs neither the go tool nor the network.
func Requirements(name string, data []byte) ([]Requirement, error) {
	f, err := modfile.Parse(name, data, nil)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", name, err)
	}
	replaced := map[string]string{}
	for _, r := range f.Replace {
		if r.New.Version == "" { // a filesystem replacement
			replaced[r.Old.Path] = r.New.Path
		}
	}
	out := make([]Requirement, 0, len(f.Require))
	for _, r := range f.Require {
		out = append(out, Requirement{Path: r.Mod.Path, Version: r.Mod.Version, Replace: replaced[r.Mod.Path]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// skipDir reports directories no tree walk enters: VCS metadata, vendored
// JavaScript, test data, and a linked git worktree. A linked worktree is a
// second checkout of this same repository that happens to sit inside the
// directory (tooling creates them under .claude/worktrees); it is not part of
// the tree being checked. Only a worktree is skipped: a submodule, whose .git
// file points into .git/modules, is product source and stays in scope.
func skipDir(root fs.FS, p string, name string) bool {
	if name == ".git" || name == "node_modules" || name == "testdata" {
		return true
	}
	if p == "." {
		return false
	}
	data, err := fs.ReadFile(root, p+"/.git")
	return err == nil && isLinkedWorktreeGitfile(string(data))
}

// isLinkedWorktreeGitfile reports whether a .git file's content points at a
// linked worktree's own metadata directory, <git dir>/worktrees/<name>. The
// git directory is usually <repo>/.git but need not be (git init
// --separate-git-dir), so its name is not part of the test.
//
// A submodule's pointer always runs through a modules directory
// (<git dir>/modules/<path>), including one checked out inside a linked
// worktree and one whose own path ends in worktrees/<name>. Any pointer with
// a modules element is therefore treated as a submodule and stays in scope:
// when the two readings are both possible, scanning too much fails loudly
// and skipping product source fails silently.
func isLinkedWorktreeGitfile(content string) bool {
	rest, ok := strings.CutPrefix(strings.TrimSpace(content), "gitdir:")
	if !ok {
		return false
	}
	dir := path.Clean(strings.ReplaceAll(strings.TrimSpace(rest), `\`, "/"))
	if path.Base(path.Dir(dir)) != "worktrees" {
		return false
	}
	for _, el := range strings.Split(dir, "/") {
		if el == "modules" {
			return false
		}
	}
	return true
}

// FindModuleRoots returns every go.mod under root, slash-separated and sorted.
func FindModuleRoots(root fs.FS) ([]string, error) {
	var out []string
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
		if d.Name() == "go.mod" {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

func (r *Registry) exception(kind, target string) bool {
	for i := range r.Exceptions.Exceptions {
		if e := &r.Exceptions.Exceptions[i]; e.Kind == kind && e.Target == target {
			return true
		}
	}
	return false
}

// standingRank orders the standings from worst to best.
var standingRank = map[string]int{"allowed": 3, "conditional": 2, "unlisted": 1, "denied": 0}

// licenseStanding classifies an SPDX expression under the policy: "allowed",
// "conditional", "denied" or "unlisted". An `A OR B` expression takes the
// best standing of its alternatives (the licensee chooses); `A AND B` takes
// the worst (both bind). AND binds tighter than OR and parentheses group, as
// in SPDX. An expression that does not parse is "unlisted": the gate never
// guesses in the permissive direction.
func (pol *Policy) licenseStanding(expr string) string {
	e := exprParser{pol: pol, toks: strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(expr))}
	s := e.or()
	if e.bad || e.pos != len(e.toks) {
		return "unlisted"
	}
	return s
}

// single classifies one license identifier.
func (pol *Policy) single(id string) string {
	for _, a := range pol.Licenses.Allowed {
		if a == id {
			return "allowed"
		}
	}
	for _, c := range pol.Licenses.Conditional {
		if c.SPDX == id {
			return "conditional"
		}
	}
	for _, d := range pol.Licenses.Denied {
		if d == id {
			return "denied"
		}
	}
	return "unlisted"
}

// exprParser is a recursive-descent parser over a tokenized SPDX expression.
type exprParser struct {
	pol  *Policy
	toks []string
	pos  int
	bad  bool
}

func (e *exprParser) peek() string {
	if e.pos < len(e.toks) {
		return e.toks[e.pos]
	}
	return ""
}

// or parses `and (OR and)*` and returns the best alternative.
func (e *exprParser) or() string {
	best := e.and()
	for e.peek() == "OR" {
		e.pos++
		if s := e.and(); standingRank[s] > standingRank[best] {
			best = s
		}
	}
	return best
}

// and parses `atom (AND atom)*` and returns the worst conjunct.
func (e *exprParser) and() string {
	worst := e.atom()
	for e.peek() == "AND" {
		e.pos++
		if s := e.atom(); standingRank[s] < standingRank[worst] {
			worst = s
		}
	}
	return worst
}

// atom parses a parenthesized expression or one identifier. `X WITH
// exception` is one identifier the policy must list verbatim.
func (e *exprParser) atom() string {
	switch t := e.peek(); t {
	case "", ")", "AND", "OR", "WITH":
		e.bad = true
		return "unlisted"
	case "(":
		e.pos++
		s := e.or()
		if e.peek() != ")" {
			e.bad = true
			return "unlisted"
		}
		e.pos++
		return s
	default:
		e.pos++
		if e.peek() == "WITH" && e.pos+1 < len(e.toks) {
			t += " WITH " + e.toks[e.pos+1]
			e.pos += 2
		}
		return e.pol.single(t)
	}
}

// CheckModules compares the declarations with what the product go.mod files
// in root require. It reports a go.mod the policy does not list, a required
// module with no declaration, a declaration whose license the policy does not
// allow (unless an exception names that module), and a declaration no product
// go.mod requires any more.
func CheckModules(r *Registry, root fs.FS) ([]string, error) {
	var p problems
	found, err := FindModuleRoots(root)
	if err != nil {
		return nil, fmt.Errorf("find go.mod files: %w", err)
	}
	listed := map[string]bool{}
	for _, m := range r.Policy.ModuleRoots {
		listed[m.Path] = true
	}
	for _, f := range found {
		if !listed[f] {
			p.addf("%s is a Go module the policy does not list: add it to module_roots in %s and say whether customers receive what it builds", f, PolicyFile)
		}
	}
	required, err := r.checkRequirements(&p, root)
	if err != nil {
		return nil, err
	}
	r.checkDeclarations(&p, required)
	return p, nil
}

// checkRequirements reports every module a product go.mod requires that has
// no declaration, and returns the set of required module paths.
func (r *Registry) checkRequirements(p *problems, root fs.FS) (map[string]bool, error) {
	declared := map[string]*Module{}
	for i := range r.Modules.Modules {
		declared[r.Modules.Modules[i].Path] = &r.Modules.Modules[i]
	}
	required := map[string]bool{}
	for _, m := range r.Policy.ModuleRoots {
		if !m.Product {
			continue
		}
		data, err := fs.ReadFile(root, m.Path)
		if err != nil {
			p.addf("policy: module root %s: %v", m.Path, err)
			continue
		}
		reqs, err := Requirements(m.Path, data)
		if err != nil {
			return nil, err
		}
		for _, q := range reqs {
			required[q.Path] = true
			d := declared[q.Path]
			if d == nil {
				p.addf("%s requires %s, which has no entry in %s: record its license before it can ship", m.Path, q.Path, ModulesFile)
				continue
			}
			if q.Replace != "" && !d.Modified {
				p.addf("%s replaces %s with the local copy %s, but %s does not mark it modified", m.Path, q.Path, path.Clean(q.Replace), ModulesFile)
			}
		}
	}
	return required, nil
}

// checkDeclarations reports stale declarations and declared licenses the
// policy does not allow.
func (r *Registry) checkDeclarations(p *problems, required map[string]bool) {
	for _, m := range r.Modules.Modules {
		if !required[m.Path] {
			p.addf("%s declares %s, which no product go.mod requires: remove the stale entry", ModulesFile, m.Path)
			continue
		}
		standing := r.Policy.licenseStanding(m.License)
		if standing == "allowed" || standing == "conditional" || r.exception("module-license", m.Path) {
			continue
		}
		if standing == "denied" {
			p.addf("%s: license %s is denied by policy", m.Path, m.License)
			continue
		}
		p.addf("%s: license %q is not in the policy's allowed, conditional or denied sets: classify it in %s", m.Path, m.License, PolicyFile)
	}
}
