package surface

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

// The governance surface (ASTRA round 5, design §16.2): the files and manifest
// fields that decide who may approve what and what the gate checks. Any
// change to it needs an approval signed by a key in the BASE signer list,
// over a digest of exactly what changed. Without this a pull request could add
// its own key to the signer list unsigned, and every later approval it signed
// would verify once merged.
//
// Bootstrap: while the BASE signer list is empty nobody can sign, so the
// change that installs the first key(s) is reported as a trust-on-first-use
// bootstrap. The owner installs their key in a pull request they author and
// merge themselves; every later signer change (key rotation included: the new
// key is added in a change signed by an old key) needs a base-key signature.

// SignersPath is the allowed-signers file, read from the BASE revision.
const SignersPath = "contracts/approvals/allowed_signers"

// governanceGlobs are the governance paths; "dir/**" is everything under dir.
// The verify-approvals script lives under internal/contracts.
var governanceGlobs = []string{
	SignersPath,
	"contracts/standing-policies/**",
	"internal/contracts/**",
	"cmd/contractcheck/**",
	".github/workflows/product-contracts.yml",
}

// GovernanceInput is what the governance rule needs beyond the manifests.
type GovernanceInput struct {
	// Changed lists every path that differs between the base and the working
	// tree (`git diff --name-only --no-renames -z <base>`).
	Changed []string
	// BaseSigners is the base revision's allowed-signers file; nil when the
	// base has none.
	BaseSigners []byte
}

// GovernancePath is one changed governance path and the SHA-256 of its head
// content, or "deleted".
type GovernancePath struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

func isGovernancePath(p string) bool {
	for _, g := range governanceGlobs {
		if dir, ok := strings.CutSuffix(g, "/**"); ok {
			if strings.HasPrefix(p, dir+"/") {
				return true
			}
		} else if p == g {
			return true
		}
	}
	return false
}

// governancePaths returns the changed governance paths with their head
// content hashes, sorted by path.
func governancePaths(tree fs.FS, changed []string) []GovernancePath {
	var out []GovernancePath
	seen := map[string]bool{}
	for _, p := range changed {
		p = path.Clean(p)
		if seen[p] || !isGovernancePath(p) {
			continue
		}
		seen[p] = true
		content := "deleted"
		if b, err := fs.ReadFile(tree, p); err == nil {
			h := sha256.Sum256(b)
			content = "sha256:" + hex.EncodeToString(h[:])
		}
		out = append(out, GovernancePath{Path: p, Content: content})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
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

// GovernanceDigest is the content digest a governance approval signs: every
// changed governance path with its head content (or "deleted"), and the base
// and head values of the manifest's owners, tools and products.
func GovernanceDigest(paths []GovernancePath, base, head *Manifest) string {
	return digestOf(struct {
		Kind          string
		Paths         []GovernancePath
		Before, After governedFields
	}{"governance", paths, fieldsOf(base), fieldsOf(head)})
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

// checkGovernance applies the governance rule. It is only called with a base
// manifest: the change that introduces the manifest has nothing to compare.
func checkGovernance(tree fs.FS, g *GovernanceInput, base, head *Manifest, approved map[string]bool) []string {
	paths := governancePaths(tree, g.Changed)
	fieldsChanged := !sameJSON(fieldsOf(base), fieldsOf(head))
	if len(paths) == 0 && !fieldsChanged {
		return nil
	}
	digest := GovernanceDigest(paths, base, head)
	what := describeGovernance(paths, fieldsChanged)
	if signerKeys(g.BaseSigners) == 0 {
		headSigners, err := fs.ReadFile(tree, SignersPath)
		if err == nil && signerKeys(headSigners) > 0 {
			return []string{fmt.Sprintf("SIGNER BOOTSTRAP (trust on first use): this change installs the first approval signer(s) in %s "+
				"and changes %s; the base has no signer, so nobody can approve it. Only the owner may author and merge it; "+
				"every later governance change needs a signature by a base key (digest %s)", SignersPath, what, digest)}
		}
		return []string{fmt.Sprintf("governance change to %s needs an owner approval bound to digest %s, "+
			"but the base has no approval signer yet: the owner must install their key first", what, digest)}
	}
	if approved[digest] {
		return nil
	}
	return []string{fmt.Sprintf("governance change to %s needs an owner approval bound to digest %s, signed by a key in the BASE %s",
		what, digest, SignersPath)}
}

func describeGovernance(paths []GovernancePath, fieldsChanged bool) string {
	var parts []string
	for i, p := range paths {
		if i == 10 {
			parts = append(parts, fmt.Sprintf("and %d more path(s)", len(paths)-10))
			break
		}
		parts = append(parts, p.Path)
	}
	if fieldsChanged {
		parts = append(parts, "the manifest's owners/tools/products")
	}
	return strings.Join(parts, ", ")
}
