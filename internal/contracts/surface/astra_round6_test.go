package surface

// Permanent regressions for ASTRA round 6 (the governance layer). Findings 1,
// 3 and 4 at the command level are TestASTRA6_* in cmd/contractcheck.

import (
	"context"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

const vectorsBase = "package b\nfunc mgmtBindings() []binding { return []binding{{Capability: \"maint.recovery.runtime_recovery\", Path: \"/p\", Valid: []any{60, 5}, Invalid: []any{0, 4, 3601}, Direct: true}} }\n"

// Finding 2: a record's signature did not bind the binding row, so the
// approval of one probe-vector removal also excused any further removal.
func TestASTRA6_RecordApprovalBindsTheBindingRow(t *testing.T) {
	baseM := fixtureManifest(t)
	head := edit(t, string(baseM), "amended: []\n", "amended:\n  - id: maint.recovery.runtime_recovery\n    reason: \"drop 3601\"\n")
	one := strings.Replace(vectorsBase, "Invalid: []any{0, 4, 3601}", "Invalid: []any{0, 4}", 1)
	more := strings.Replace(vectorsBase, "Invalid: []any{0, 4, 3601}, Direct: true", "Invalid: []any{0}", 1)
	in := func(src string) RunInput {
		return RunInput{Repo: fixtureDir, Head: []byte(head), Base: baseM, Today: testToday,
			Bindings: &BindingsInput{Name: "b.go", Head: []byte(src + harnessTests), Base: []byte(vectorsBase + harnessTests)}}
	}
	inv := fixtureInventory(t, fixtureDir, []byte(head), "")
	signed := recordApproval(t, in(one))
	approvedOne := in(one)
	approvedOne.Approved = signed
	if r := Evaluate(approvedOne, inv); !r.Sound() {
		t.Fatalf("the signed removal is not excused: %v", r.Problems)
	}
	further := in(more)
	further.Approved = signed
	r := Evaluate(further, inv)
	if !hasProblem(r.Problems, "Invalid probe values removed: 4, 3601") || !hasProblem(r.Problems, "Direct switched off") {
		t.Fatalf("one signed removal excused a further removal: %v", r.Problems)
	}
}

// Finding 4, signature layer: verify-approvals.sh must not read a symlinked
// signer list (the base checkout is what it reads).
func TestASTRA6_VerifyApprovalsRefusesASymlinkedSignerList(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed: the signature layer cannot be exercised here")
	}
	keys := t.TempDir()
	sshKeygen(t, "", "-q", "-t", "ed25519", "-N", "", "-C", "owner", "-f", filepath.Join(keys, "owner"))
	pub, err := os.ReadFile(filepath.Join(keys, "owner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(pub))
	regular := filepath.Join(keys, "real_signers")
	writeFile(t, regular, "owner@culvert namespaces=\""+ApprovalNamespace+"\" "+f[0]+" "+f[1]+"\n")
	link := filepath.Join(keys, "allowed_signers")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	digest := ExemptionDigest(&Exemption{ID: "EX-1"})
	approvals := t.TempDir()
	msg := filepath.Join(approvals, digest)
	writeFile(t, msg, digest)
	sshKeygen(t, "", "-q", "-Y", "sign", "-f", filepath.Join(keys, "owner"), "-n", ApprovalNamespace, msg)
	if err := os.Remove(msg); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(msg+".sig", filepath.Join(approvals, digest+".sig")); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.CommandContext(context.Background(), "sh", "verify-approvals.sh", regular, approvals).Output() // #nosec G204 -- fixed script, test-written arguments
	if strings.TrimSpace(string(out)) != digest {
		t.Fatalf("control: the regular signer file must verify, got %q", out)
	}
	out, _ = exec.CommandContext(context.Background(), "sh", "verify-approvals.sh", link, approvals).Output() // #nosec G204 -- as above
	if strings.TrimSpace(string(out)) != "" {
		t.Fatalf("a symlinked signer list approved %q", out)
	}
}

// Finding 3, the boundary self-test: every repository path the real trusted
// workflow (or a local action it uses) names must be inside the derived
// governance surface. It tokenizes every string value of those files with a
// rule independent of the derivation's, so editing the workflow to execute or
// read a new local file cannot leave that file ungoverned unnoticed.
func TestASTRA6_GovernanceSurfaceCoversEveryWorkflowReference(t *testing.T) {
	const repo = "../../.."
	opts := Options{Env: append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=readonly")}
	gs, problems := deriveSurface(repo, &GovernanceInput{Base: &mapBase{commit: "none"}, BaseTree: repo, Options: opts})
	if len(problems) > 0 {
		t.Fatalf("deriving the real surface: %v", problems)
	}
	files := []string{DefaultWorkflow}
	for d := range gs.dirs {
		for _, n := range []string{"action.yml", "action.yaml"} {
			if _, err := os.Stat(filepath.Join(repo, d, n)); err == nil {
				files = append(files, d+"/"+n)
			}
		}
	}
	found := map[string]bool{}
	for _, f := range files {
		for _, tok := range referencedPaths(t, repo, f) {
			found[tok] = true
			if _, partial := gs.selector(tok); !gs.covers(tok) && !partial {
				t.Errorf("%s references %s, which the governance surface does not cover", f, tok)
			}
		}
	}
	// Non-vacuity: the references the job is known to make are found.
	for _, must := range []string{".github/actions/setup-go-cache", SignersPath, "internal/contracts/surface/verify-approvals.sh",
		"internal/contracts/surface/frontend/extract.js", "internal/contracts/surface/frontend/legacy.js", "frontend/package-lock.json", "go.mod"} {
		if !found[must] {
			t.Errorf("self-test did not find the reference %s (found %v)", must, sortedMapKeys(found))
		}
	}
	// Round 7: the boundary also requires every trusted go invocation to run
	// under the hardened environment the effective-build projection assumes.
	for _, st := range trustedGoSteps(t, repo) {
		for _, why := range hardeningGaps(st.Env, st.WD, st.Run) {
			t.Errorf("trusted step %q runs go without %s", st.Name, why)
		}
	}
	for _, pkg := range []string{"cmd/contractcheck", "internal/contracts", "internal/contracts/surface"} {
		if !gs.covers(pkg + "/x.go") {
			t.Errorf("checker package %s is not in the derived build closure", pkg)
		}
	}
}

// referencedPaths tokenizes every string value of a workflow or action file
// with a rule independent of the derivation's and returns the tokens that
// name an existing repository path (outside the ./pr data checkout).
func referencedPaths(t *testing.T, repo, f string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repo, f))
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	tokenRe := regexp.MustCompile(`[A-Za-z0-9_./-]+`)
	var out []string
	for _, s := range yamlStrings(doc) {
		s = strings.NewReplacer("$GITHUB_WORKSPACE/", " ", "${GITHUB_WORKSPACE}/", " ").Replace(s)
		for _, tok := range tokenRe.FindAllString(s, -1) {
			tok = strings.TrimPrefix(path.Clean(strings.TrimPrefix(tok, "./")), "/")
			if tok == "" || tok == "." || strings.HasPrefix(tok, "pr/") || strings.HasPrefix(tok, "..") {
				continue
			}
			if _, err := os.Lstat(filepath.Join(repo, tok)); err == nil {
				out = append(out, tok)
			}
		}
	}
	return out
}

// yamlStrings returns every string value of a YAML document except names,
// descriptions and step ids (prose and identifiers, not paths).
func yamlStrings(v any) []string {
	var out []string
	switch x := v.(type) {
	case map[string]any:
		for k, vv := range x {
			if k != "name" && k != "description" && k != "id" {
				out = append(out, yamlStrings(vv)...)
			}
		}
	case []any:
		for _, vv := range x {
			out = append(out, yamlStrings(vv)...)
		}
	case string:
		out = append(out, x)
	}
	return out
}

// Finding 3, the checker's build inputs (reworked in round 7 to bind the
// effective build): a change to a module in the checker's closure is
// governed; an ordinary bump of a module only the product uses is not.
func TestASTRA6_CheckerBuildClosureGovernsOnlyItsModules(t *testing.T) {
	root := t.TempDir()
	gomod := func(ckdep, other string) string {
		return "module example.com/fx\n\ngo 1.25\n\nrequire (\n\texample.com/ckdep v0.0.0\n\texample.com/other v0.0.0\n)\n\n" +
			"replace example.com/ckdep => ../" + ckdep + "\n\nreplace example.com/other => ../" + other + "\n"
	}
	tree := func(name, ckdep, other string) string {
		dir := filepath.Join(root, name, "repo")
		writeFiles(t, dir, map[string]string{
			"go.mod":                    gomod(ckdep, other),
			"cmd/contractcheck/main.go": "package main\n\nimport _ \"example.com/ckdep\"\n\nfunc main() {}\n",
			"main.go":                   "package main\n\nimport _ \"example.com/other\"\n\nfunc main() {}\n",
		})
		for _, m := range []string{"ckdep", "ckdep2", "other", "other2"} {
			mod := strings.TrimSuffix(m, "2")
			writeFiles(t, filepath.Join(root, name, m), map[string]string{"go.mod": "module example.com/" + mod + "\n\ngo 1.25\n", "x.go": "package " + mod + "\n"})
		}
		return dir
	}
	base := tree("base", "ckdep", "other")
	view := &mapBase{commit: "c0ffee", files: map[string]string{"go.mod": gomod("ckdep", "other"), SignersPath: "k ssh-ed25519 AAAA\n"}}
	entriesFor := func(head string) []GovernanceEntry {
		g := &GovernanceInput{Base: view, BaseTree: base, Changed: []string{"go.mod"}, Options: testOptions()}
		gs, problems := deriveSurface(head, g)
		if len(problems) > 0 {
			t.Fatal(problems)
		}
		if !gs.covers("cmd/contractcheck/new.go") || gs.covers("cmd/contractcheck/main_test.go") {
			t.Fatal("the checker package directory is not governed as a build input")
		}
		entries, refused := governanceEntries(head, g, gs)
		if len(refused) > 0 {
			t.Fatal(refused)
		}
		return entries
	}
	if entries := entriesFor(tree("bump", "ckdep", "other2")); len(entries) != 0 {
		t.Fatalf("a bump of a module the checker does not import is governed: %v", entries)
	}
	if entries := entriesFor(tree("swap", "ckdep2", "other")); len(entries) != 1 || entries[0].Path != "effective build of ./cmd/contractcheck" {
		t.Fatalf("a change to the checker's own dependency is not governed: %v", entries)
	}
}
