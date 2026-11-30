package surface

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// The governance rule (ASTRA rounds 5 and 6, design §16.2 and §16.4).
//
// Principle: the governance boundary is the trusted job's executable closure,
// derived mechanically (governance_surface.go), and an approval authorizes
// exactly one transition from one base.
//
// Any change to the governance surface needs an approval signed by a key in
// the BASE signer list over a digest that binds the base commit, every changed
// governed path's base entry (git mode and blob id, or absent) and head entry
// (git mode and SHA-256 of its content, or deleted), the base and head
// projections of the partially governed files, and the base and head
// owners/tools/products. A governed path must be a regular file: a symlink or
// any other file type is refused outright, signed or not.
//
// Bootstrap: while the BASE signer list is empty nobody can sign, so the
// change that installs the first key(s) is reported as a trust-on-first-use
// bootstrap. The owner installs their key in a pull request they author and
// merge themselves; every later signer change (key rotation included: the new
// key is added in a change signed by an old key) needs a base-key signature.

// SignersPath is the allowed-signers file, read from the BASE revision.
const SignersPath = "contracts/approvals/allowed_signers"

// GitEntry is a tree entry at the base revision.
type GitEntry struct {
	Mode string // git file mode: 100644, 100755, 120000, ...
	Blob string // git object id
}

// BaseView reads the base revision without a checkout (git objects in the
// command, a map in tests).
type BaseView interface {
	Commit() string
	Entry(path string) (GitEntry, bool)
	ReadFile(path string) ([]byte, error)
	// IsDir reports whether path is a directory at the base.
	IsDir(path string) bool
}

// GovernanceInput is what the governance rule needs beyond the manifests.
type GovernanceInput struct {
	// Changed lists every path that differs between the base and the working
	// tree (`git diff --name-only --no-renames -z <base>`).
	Changed []string
	Base    BaseView
	// BaseTree is a materialized copy of the base revision, used only to load
	// the checker's effective build there ("" when unavailable).
	BaseTree string
	// Workflow is the trusted workflow (default DefaultWorkflow) and Checker
	// the checker's main package (default DefaultCheckerPackage).
	Workflow string
	Checker  string
	// Options carries the environment for computing the checker's closure.
	Options Options
}

// GovernanceEntry is one changed governed path (or projection) and its state
// before and after the change.
type GovernanceEntry struct {
	Path   string `json:"path"`
	Before string `json:"before"`
	After  string `json:"after"`
}

type governedFields struct {
	Owners   []string  `json:"owners"`
	Tools    []Tool    `json:"tools"`
	Products []Product `json:"products"`
}

func fieldsOf(m *Manifest) governedFields {
	return governedFields{Owners: m.Owners, Tools: m.Tools, Products: m.Products}
}

func sameJSON(a, b any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ja, jb)
}

// GovernanceDigest is the content digest a governance approval signs. It binds
// one transition (entries, manifest fields before and after) from one base.
func GovernanceDigest(baseCommit string, entries []GovernanceEntry, base, head *Manifest) string {
	return digestOf(struct {
		Kind          string
		BaseCommit    string
		Entries       []GovernanceEntry
		Before, After governedFields
	}{"governance", baseCommit, entries, fieldsOf(base), fieldsOf(head)})
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// signerKeys counts key lines (not blank, not a # comment) in an
// allowed-signers file.
func signerKeys(b []byte) int {
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			n++
		}
	}
	return n
}

// headEntry describes a path in the working tree as git would: its mode and
// the SHA-256 of its content. A symlink anywhere on the path, or any file type
// other than a regular file, is refused (ASTRA round 6).
func headEntry(repo, p string) (state, refused string) {
	parts := strings.Split(p, "/")
	for i := range parts {
		sub := strings.Join(parts[:i+1], "/")
		fi, err := os.Lstat(filepath.Join(repo, filepath.FromSlash(sub)))
		if err != nil {
			return "deleted", ""
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			return "symlink", sub + " is a symlink"
		case i < len(parts)-1 && !fi.IsDir():
			return "deleted", ""
		case i == len(parts)-1 && !fi.Mode().IsRegular():
			return "irregular", sub + " is not a regular file"
		}
	}
	b, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(p))) // #nosec G304 -- a repository-relative path from git diff
	if err != nil {
		return "unreadable", p + " cannot be read"
	}
	mode := "100644"
	if fi, err := os.Lstat(filepath.Join(repo, filepath.FromSlash(p))); err == nil && fi.Mode().Perm()&0o111 != 0 {
		mode = "100755"
	}
	return mode + " sha256:" + sha256Hex(b), ""
}

func baseEntry(v BaseView, p string) (state, refused string) {
	e, ok := v.Entry(p)
	if !ok {
		return "absent", ""
	}
	if e.Mode != "100644" && e.Mode != "100755" {
		return e.Mode + " git:" + e.Blob, p + " is not a regular file at the base (mode " + e.Mode + ")"
	}
	return e.Mode + " git:" + e.Blob, ""
}

// governanceEntries returns the changed governed paths with their before and
// after states, sorted, and the reasons any of them is refused.
func governanceEntries(repo string, g *GovernanceInput, gs *govSurface) (entries []GovernanceEntry, refused []string) {
	seen := map[string]bool{}
	for _, p := range g.Changed {
		p = path.Clean(filepath.ToSlash(p))
		if seen[p] {
			continue
		}
		seen[p] = true
		sel, projected := gs.selector(p)
		if !projected && !projectedByBuild[p] && !gs.covers(p) {
			continue
		}
		// Every governed path, full or projected, is checked before it is
		// read (ASTRA round 7): regular file, no symlink in its ancestry.
		before, whyB := baseEntry(g.Base, p)
		after, whyH := headEntry(repo, p)
		for _, why := range []string{whyB, whyH} {
			if why != "" {
				refused = append(refused, why)
			}
		}
		switch {
		case projectedByBuild[p]:
			// Bound through the effective-build entry.
		case projected:
			if e, changed := selectorEntry(repo, g.Base, p, sel, before, after); changed {
				entries = append(entries, e)
			}
		default:
			entries = append(entries, GovernanceEntry{Path: p, Before: before, After: after})
		}
	}
	if !bytes.Equal(gs.buildBefore, gs.buildAfter) {
		entries = append(entries, GovernanceEntry{Path: "effective build of " + checkerLabel(g),
			Before: "sha256:" + sha256Hex(gs.buildBefore), After: "sha256:" + sha256Hex(gs.buildAfter)})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, uniqSorted(refused)
}

// selectorEntry binds a projected path: the projection of each side and its
// mode (the first field of the entry state).
func selectorEntry(repo string, base BaseView, p string, sel projection, beforeState, afterState string) (GovernanceEntry, bool) {
	baseBytes, _ := base.ReadFile(p)
	headBytes, _ := os.ReadFile(filepath.Join(repo, filepath.FromSlash(p))) // #nosec G304 -- a fixed governed path, checked regular above
	before := modeOf(beforeState) + " sha256:" + sha256Hex(sel.project(baseBytes))
	after := modeOf(afterState) + " sha256:" + sha256Hex(sel.project(headBytes))
	return GovernanceEntry{Path: p + "#" + sel.name, Before: before, After: after}, before != after
}

func modeOf(state string) string {
	mode, _, _ := strings.Cut(state, " ")
	return mode
}

func checkerLabel(g *GovernanceInput) string {
	if g.Checker != "" {
		return g.Checker
	}
	return DefaultCheckerPackage
}

// checkGovernance applies the governance rule. It is only called with a base
// manifest: the change that introduces the manifest has nothing to compare.
func checkGovernance(repo string, g *GovernanceInput, base, head *Manifest, approved map[string]bool) []string {
	gs, problems := deriveSurface(repo, g)
	entries, refused := governanceEntries(repo, g, gs)
	for _, why := range refused {
		problems = append(problems, "governance path refused: "+why+": governed paths must be regular files, signed or not")
	}
	fieldsChanged := !sameJSON(fieldsOf(base), fieldsOf(head))
	if len(entries) == 0 && !fieldsChanged {
		return problems
	}
	digest := GovernanceDigest(g.Base.Commit(), entries, base, head)
	what := describeGovernance(entries, fieldsChanged)
	baseSigners, _ := g.Base.ReadFile(SignersPath)
	if signerKeys(baseSigners) == 0 {
		headSigners, err := os.ReadFile(filepath.Join(repo, SignersPath)) // #nosec G304 -- a fixed path
		if err == nil && signerKeys(headSigners) > 0 {
			return append(problems, fmt.Sprintf("SIGNER BOOTSTRAP (trust on first use): this change installs the first approval signer(s) in %s "+
				"and changes %s; the base has no signer, so nobody can approve it. Only the owner may author and merge it; "+
				"every later governance change needs a signature by a base key (digest %s)", SignersPath, what, digest))
		}
		return append(problems, fmt.Sprintf("governance change to %s needs an owner approval bound to digest %s, "+
			"but the base has no approval signer yet: the owner must install their key first", what, digest))
	}
	if approved[digest] {
		return problems
	}
	return append(problems, fmt.Sprintf("governance change to %s needs an owner approval bound to digest %s (this transition from base %s), signed by a key in the BASE %s",
		what, digest, g.Base.Commit(), SignersPath))
}

func describeGovernance(entries []GovernanceEntry, fieldsChanged bool) string {
	var parts []string
	for i, e := range entries {
		if i == 10 {
			parts = append(parts, fmt.Sprintf("and %d more path(s)", len(entries)-10))
			break
		}
		parts = append(parts, e.Path)
	}
	if fieldsChanged {
		parts = append(parts, "the manifest's owners/tools/products")
	}
	return strings.Join(parts, ", ")
}
