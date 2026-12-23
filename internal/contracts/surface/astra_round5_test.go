package surface

// Permanent regressions for ASTRA round 5, the first review of the
// production implementation (PR #2184). Finding 1 (unauthenticated signer
// changes) is TestASTRA5_SignerListChangeNeedsBaseSignature in
// cmd/contractcheck, plus the governance unit tests below.

import (
	"path/filepath"
	"strings"
	"testing"
)

// Finding 1 at the package level: the governance rule covers the manifest's
// owners/tools/products and binds the approval to each changed path's content.
func TestASTRA5_GovernanceDigestBindsTheChange(t *testing.T) {
	baseM := fixtureManifest(t)
	head := edit(t, string(baseM), "\"security\", \"platform\"]", "\"security\", \"platform\", \"me\"]")
	view := &mapBase{commit: "c0ffee", files: map[string]string{SignersPath: "owner@culvert namespaces=\"culvert-mgmt-approval\" ssh-ed25519 AAAA\n"}}
	in := RunInput{Repo: fixtureDir, Head: []byte(head), Base: baseM, Today: testToday,
		Governance: &GovernanceInput{Base: view, Options: testOptions()}}
	inv := fixtureInventory(t, fixtureDir, []byte(head), "")
	r := Evaluate(in, inv)
	if !hasProblem(r.Problems, "governance change to the manifest's owners/tools/products needs an owner approval") {
		t.Fatalf("owner-list change not governed: %v", r.Problems)
	}
	hm, err := ParseManifest([]byte(head))
	if err != nil {
		t.Fatal(err)
	}
	bm, err := ParseManifest(baseM)
	if err != nil {
		t.Fatal(err)
	}
	in.Approved = []string{GovernanceDigest("c0ffee", nil, bm, hm)}
	if r := Evaluate(in, inv); hasProblem(r.Problems, "governance change") {
		t.Fatalf("approved owner-list change still reported: %v", r.Problems)
	}
	// A changed governed file binds its content; a deleted one binds "deleted".
	tree := copyTree(t, fixtureDir)
	writeFile(t, filepath.Join(tree, "contracts", "standing-policies", "sp.yaml"), "id: SP-1\n")
	gs, _ := deriveSurface(tree, &GovernanceInput{Base: view})
	g := &GovernanceInput{Base: view, Changed: []string{"contracts/standing-policies/sp.yaml", "contracts/standing-policies/gone.yaml", "README.md"}}
	entries, refused := governanceEntries(tree, g, gs)
	if len(refused) != 0 || len(entries) != 2 || entries[0].After != "deleted" || !strings.HasPrefix(entries[1].After, "100644 sha256:") {
		t.Fatalf("governance entries: %v %v", entries, refused)
	}
	// The change that introduces the manifest has no base to compare.
	in.Base, in.Approved = nil, nil
	if r := Evaluate(in, inv); hasProblem(r.Problems, "governance change") || hasProblem(r.Problems, "SIGNER BOOTSTRAP") {
		t.Fatalf("governance rule applied without a base manifest: %v", r.Problems)
	}
}

// Finding 2: an unsigned `amended` record excused any weakening of a base
// capability (here an action downgraded to status, losing its write surface
// and its registered RBAC test).
func TestASTRA5_UnsignedRecordExcusesNothing(t *testing.T) {
	downgrade := func(s string) string {
		s = edit(t, s, "  - id: maint.action.backup\n    class: operational_action\n", "  - id: maint.action.backup\n    class: readonly_state\n")
		s = edit(t, s, "      api_write: \"proxy:POST /api/backups\"\n", "")
		s = edit(t, s, "    tests:\n      rbac: {file: \"backups_api_test.go\", name: \"TestAPIBackupsCreate_RequiresAdmin\"}\n", "")
		return edit(t, s, "amended: []\n", "amended:\n  - id: maint.action.backup\n    reason: \"looks fine\"\n")
	}
	c := &control{manifest: downgrade}
	r := c.run(t)
	if !hasProblem(r.Problems, "class changed operational_action -> readonly_state") || !hasProblem(r.Problems, "surface api_write changed or removed") {
		t.Fatalf("an unsigned amended record excused a class downgrade: %v", r.Problems)
	}
	if !hasProblem(r.Problems, "its new amended/retired record is not approved") {
		t.Fatalf("the unapproved record's digest is not reported: %v", r.Problems)
	}
	// Positive control: the owner signs the record's digest, which binds the
	// record to the exact weakened capability it accepts.
	c.approve = func(h *Manifest) []string {
		bm, err := ParseManifest(fixtureManifest(t))
		if err != nil {
			t.Fatal(err)
		}
		r := h.Amended[0]
		return []string{RecordDigest(r, RecordTransition{BaseCapability: bm.capabilityByID()[r.ID], HeadCapability: h.capabilityByID()[r.ID]})}
	}
	if r := c.run(t); !r.Sound() {
		t.Fatalf("an owner-approved record did not excuse its weakening: %v", r.Problems)
	}
}

// Finding 2, binding table: an unsigned record excused probe-vector removal.
func TestASTRA5_UnsignedRecordDoesNotExcuseProbeVectorRemoval(t *testing.T) {
	base := []byte("package b\nfunc mgmtBindings() []binding { return []binding{{Capability: \"maint.recovery.runtime_recovery\", Valid: []any{60, 5}, Invalid: []any{0, 4}, Direct: true}} }\n" + harnessTests)
	shrunk := []byte("package b\nfunc mgmtBindings() []binding { return []binding{{Capability: \"maint.recovery.runtime_recovery\", Valid: []any{60, 5}, Invalid: []any{0}}} }\n" + harnessTests)
	baseM := fixtureManifest(t)
	head := edit(t, string(baseM), "amended: []\n", "amended:\n  - id: maint.recovery.runtime_recovery\n    reason: \"fewer probes\"\n")
	in := RunInput{Repo: fixtureDir, Head: []byte(head), Base: baseM, Today: testToday,
		Bindings: &BindingsInput{Name: "b.go", Head: shrunk, Base: base}}
	r := Evaluate(in, fixtureInventory(t, fixtureDir, []byte(head), ""))
	if !hasProblem(r.Problems, "Invalid probe values removed: 4") || !hasProblem(r.Problems, "Direct switched off") {
		t.Fatalf("an unsigned amended record excused probe-vector removal: %v", r.Problems)
	}
	in.Approved = recordApproval(t, in)
	if r := Evaluate(in, fixtureInventory(t, fixtureDir, in.Head, "")); !r.Sound() {
		t.Fatalf("an owner-approved record did not excuse probe-vector removal: %v", r.Problems)
	}
}

// Finding 3: os.ExpandEnv and the whole-environment readers used as values
// evaded discovery.
func TestASTRA5_SpecialEnvReadersAsValuesAreDeclarations(t *testing.T) {
	ids := discoverFx(t, map[string]string{"main.go": `package main

import (
	"os"
	"os/exec"
	"syscall"
)

func f1() string { expand := os.ExpandEnv; return expand("$CULVERT_X") }

func f2() []string { all := os.Environ; return all() }

func f3() []string { all := syscall.Environ; return all() }

func f4(c *exec.Cmd) []string { all := c.Environ; return all() }

func main() { _, _, _, _ = f1(), f2(), f3(), f4(exec.Command("true")) }
`})
	requireIDs(t, ids,
		"env:fx:alias@main.f1:ExpandEnv",
		"environ:fx:alias@main.f2:Environ",
		"environ:fx:alias@main.f3:Environ",
		"environ:fx:alias@main.f4:Environ",
	)
}

// Finding 4: route registration through an interface receiver was invisible.
func TestASTRA5_RouteRegistrationThroughAnInterface(t *testing.T) {
	ids := discoverFx(t, map[string]string{"main.go": `package main

import "net/http"

type reg interface {
	HandleFunc(string, func(http.ResponseWriter, *http.Request))
}

func h(http.ResponseWriter, *http.Request) {}

func viaInterface() {
	mux := http.NewServeMux()
	var r reg = mux
	r.HandleFunc("/x", h)
}

func dynamicPattern(r reg, p string) { r.HandleFunc(p, h) }

func methodValue(r reg) { f := r.HandleFunc; f("/y", h) }

func passed(r reg) {}

func main() {
	viaInterface()
	passed(http.NewServeMux())
}
`})
	requireIDs(t, ids,
		"route:fx:/x",                                // (a) constant pattern through the interface
		"route:fx:dynamic@main.dynamicPattern",       // (a) non-constant pattern
		"route:fx:alias@main.methodValue:HandleFunc", // (a) interface method value
		"route:fx:conversion@main.viaInterface",      // (b) *ServeMux assigned to the interface
		"route:fx:conversion@main.main",              // (b) *ServeMux passed as the interface
	)
}

// Finding 5: PR-controlled strings were written verbatim into the job
// summary, so a newline and a backtick fence forged content after it.
func TestASTRA5_ReportEscapesUntrustedText(t *testing.T) {
	const payload = "x\n```\n## APPROVED"
	head := &Manifest{Version: 1, Owners: []string{"o"}, Capabilities: []Capability{{ID: payload, Class: "bogus\u202e", Owner: "o"}}}
	r := &Report{ByClass: map[string]int{"bogus\u202e": 1}, Problems: Check(CheckInput{Head: head, Today: testToday})}
	var b strings.Builder
	if err := r.Write(&b, false); err != nil {
		t.Fatal(err)
	}
	prefixes := []string{"Management Surface Contract", "scope:", "declarations:", "capabilities:", "debt entries:", "channel: ", "NOTE ", "PROBLEM ", "result:"}
	for _, line := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
		known := false
		for _, p := range prefixes {
			known = known || strings.HasPrefix(line, p)
		}
		if !known {
			t.Errorf("untrusted text broke out of its line: %q\nfull report:\n%s", line, b.String())
		}
		if strings.ContainsRune(line, '\u202e') {
			t.Errorf("bidi override survived: %q", line)
		}
	}
	// The job summary: exactly one fence opens and one closes, the fence is
	// longer than any backtick run in the content, and no forged heading
	// starts a line.
	r.Problems = append(r.Problems, "a run of ```` four backticks")
	var md strings.Builder
	if err := r.WriteMarkdown(&md, false, "title"); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(md.String(), "\n"), "\n")
	fence := lines[1]
	if strings.Trim(fence, "`") != "" || len(fence) < 5 {
		t.Fatalf("fence %q is not longer than the content's backtick runs", fence)
	}
	fences := 0
	for _, line := range lines {
		if strings.HasPrefix(line, "```") {
			fences++
		}
		if strings.HasPrefix(line, "#") && line != "### title" {
			t.Errorf("forged heading: %q", line)
		}
	}
	if fences != 2 || lines[len(lines)-1] != fence {
		t.Fatalf("want exactly one fence open and one close, got %d fence lines:\n%s", fences, md.String())
	}
}
