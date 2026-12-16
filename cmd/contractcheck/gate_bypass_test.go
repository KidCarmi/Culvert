package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/contracts/surface"
)

// Permanent bypass regressions for the blocking gate (ADR-0066 W-PR2): a
// pull request that edits the checker, edits the workflow, renames or moves
// the binding table, deletes a binding row or forges an approval must not
// pass. Deleting a row is TestGateRule_BindingRemoved.

// gateCheckerMain is a stand-in for the checker the workflow builds.
const gateCheckerMain = "// Command contractcheck is the gate's checker.\npackage main\n\nfunc main() {}\n"

// realWorkflow reads the repository's trusted workflow (before a test
// changes directory).
func realWorkflow(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(surface.DefaultWorkflow)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// gateBaseWithChecker is the fixture with the trusted workflow and the
// checker package it builds, so the governance boundary is the real one.
func gateBaseWithChecker(t *testing.T) gateTree {
	t.Helper()
	g := gateBase()
	g[surface.DefaultWorkflow] = realWorkflow(t)
	g["cmd/contractcheck/main.go"] = gateCheckerMain
	return g.edit(t, gateManifest, "tools: []\n",
		"tools:\n  - path: \"example.com/gate/cmd/contractcheck\"\n    reason: \"the gate's checker\"\n")
}

func TestGateBypass_ControlTheCheckerFixtureIsSound(t *testing.T) {
	g := gateBaseWithChecker(t)
	out, err := gateVerdict(t, g, g.clone())
	mustPass(t, out, err)
}

// Editing the checker: pull_request_target builds the base checker anyway,
// and the change itself is a governance change only a base signer approves.
func TestGateBypass_EditsTheChecker(t *testing.T) {
	base := gateBaseWithChecker(t)
	head := base.clone().edit(t, "cmd/contractcheck/main.go", "func main() {}", "func main() { /* always sound */ }")
	out, err := gateVerdict(t, base, head)
	mustFail(t, out, err, "governance change to", "cmd/contractcheck")
}

// Editing the workflow, to switch enforcement off or drop -enforce: the base
// workflow is what runs, and the edit is a governance change.
func TestGateBypass_EditsTheWorkflow(t *testing.T) {
	for name, edit := range map[string][2]string{
		"activation guard": {`MSC_ENFORCE: "false"`, `MSC_ENFORCE: "never"`},
		"drop -enforce":    {`surface -summary -enforce -base`, `surface -summary -base`},
	} {
		t.Run(name, func(t *testing.T) {
			base := gateBaseWithChecker(t)
			head := base.clone().edit(t, surface.DefaultWorkflow, edit[0], edit[1])
			out, err := gateVerdict(t, base, head)
			mustFail(t, out, err, "governance change to", surface.DefaultWorkflow)
		})
	}
}

// Renaming or moving the binding table: the gate reads it at its fixed path,
// so a pull request cannot hand it a different file or none.
func TestGateBypass_RenamesOrMovesTheBindingTable(t *testing.T) {
	t.Run("renamed", func(t *testing.T) {
		head := gateBase().clone()
		head["mgmt_bindings_test.go"] = head[gateBindings]
		delete(head, gateBindings)
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "bindings file "+gateBindings+" is missing")
	})
	t.Run("table moved to another file, stub left behind", func(t *testing.T) {
		head := gateBase().clone()
		head["mgmt_bindings_extra_test.go"] = strings.Replace(gateBindingsHead+gateBindingsTail, "\nfunc TestManagementSurfaceConformance", "\nfunc unused", 1)
		head["mgmt_bindings_extra_test.go"] = strings.Replace(head["mgmt_bindings_extra_test.go"], "\nfunc TestSecretNonDisclosureCrawler", "\nfunc unused2", 1)
		head[gateBindings] = "package main\n\nimport \"testing\"\n\n" +
			"func TestManagementSurfaceConformance(t *testing.T) { _ = mgmtBindings() }\n\n" +
			"func TestSecretNonDisclosureCrawler(t *testing.T) { _ = mgmtBindings() }\n"
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "binding table func mgmtBindings not found")
	})
}

// sshKeygen runs ssh-keygen with fixed arguments.
func sshKeygen(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.CommandContext(context.Background(), "ssh-keygen", args...).CombinedOutput(); err != nil { // #nosec G204 -- test-written arguments
		t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
	}
}

// newSigner makes an ed25519 key in dir and returns its private key path and
// its allowed_signers line.
func newSigner(t *testing.T, dir, name string) (key, line string) {
	t.Helper()
	key = filepath.Join(dir, name)
	sshKeygen(t, "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", key)
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(pub))
	return key, name + "@culvert namespaces=\"" + surface.ApprovalNamespace + "\" " + f[0] + " " + f[1] + "\n"
}

// signDigest returns key's approval signature over digest.
func signDigest(t *testing.T, key, digest string) string {
	t.Helper()
	msg := filepath.Join(t.TempDir(), "msg")
	write(t, msg, digest)
	sshKeygen(t, "-q", "-Y", "sign", "-f", key, "-n", surface.ApprovalNamespace, msg)
	b, err := os.ReadFile(msg + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Forging an approval: only a signature by a key in the BASE signer list,
// over exactly the digest the report names, verifies; the verified list is
// all the checker trusts.
func TestGateBypass_ForgedApproval(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed: the signature layer cannot be exercised here")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "internal", "contracts", "surface", "verify-approvals.sh"))
	if err != nil {
		t.Fatal(err)
	}
	keys := t.TempDir()
	ownerKey, ownerLine := newSigner(t, keys, "owner")
	attackerKey, attackerLine := newSigner(t, keys, "attacker")
	base := gateBase()
	base["contracts/approvals/allowed_signers"] = "# signers\n" + ownerLine
	weakened := base.clone().edit(t, gateManifest,
		`      rbac: {file: "mgmt_surface_bindings_test.go", name: "TestManagementSurfaceConformance"}`,
		`      rbac: {file: "mgmt_surface_bindings_test.go", name: "TestSecretNonDisclosureCrawler"}`).
		edit(t, gateManifest, "amended: []\n", "amended:\n  - id: proxy.widget.size\n    reason: \"rbac is proven by the crawler\"\n")
	out, err := gateVerdict(t, base, weakened)
	mustFail(t, out, err, "is not approved")
	digest := approvalDigest(t, out)
	sigPath := "contracts/approvals/" + digest + ".sig"

	// verdict runs the workflow's two steps: verify-approvals.sh over the
	// head's signatures with the BASE signer list, then the gate.
	verdict := func(head gateTree) (string, error) {
		t.Helper()
		baseSigners := filepath.Join(t.TempDir(), "allowed_signers")
		write(t, baseSigners, base["contracts/approvals/allowed_signers"])
		fe, ap := gateCommit(t, base, head)
		verified, err := exec.CommandContext(context.Background(), "sh", script, baseSigners, "contracts/approvals").Output() // #nosec G204 -- fixed script, test-written arguments
		if err != nil {
			t.Fatalf("verify-approvals.sh: %v", err)
		}
		write(t, ap, string(verified))
		var b strings.Builder
		err = runSurface(gateArgs(fe, ap), &b)
		return b.String(), err
	}
	cases := map[string]func() gateTree{
		"signed by a key outside the base list": func() gateTree {
			h := weakened.clone()
			h[sigPath] = signDigest(t, attackerKey, digest)
			return h
		},
		"signer added to the pull request's own list": func() gateTree {
			h := weakened.clone()
			h[sigPath] = signDigest(t, attackerKey, digest)
			h["contracts/approvals/allowed_signers"] += attackerLine
			return h
		},
		"garbage signature": func() gateTree {
			h := weakened.clone()
			h[sigPath] = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"
			return h
		},
		"owner signature over another digest": func() gateTree {
			h := weakened.clone()
			h[sigPath] = signDigest(t, ownerKey, strings.Repeat("0", 32))
			return h
		},
	}
	for name, head := range cases {
		t.Run("negative/"+name, func(t *testing.T) {
			out, err := verdict(head())
			mustFail(t, out, err, "is not approved")
		})
	}
	t.Run("positive/owner signature", func(t *testing.T) {
		h := weakened.clone()
		h[sigPath] = signDigest(t, ownerKey, digest)
		out, err := verdict(h)
		mustPass(t, out, err)
	})
}
