package surface

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func sshKeygen(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "ssh-keygen", args...) // #nosec G204 -- fixed binary, test-written arguments
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// TestApprovalSignatures exercises verify-approvals.sh, the script the trusted
// workflow runs from the BASE branch: only a signature by a key in the BASE
// allowed-signers list, in the approval namespace, over the exact digest its
// file is named after, approves that digest (controls NC14b-d at the
// signature layer).
func TestApprovalSignatures(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed: the signature layer cannot be exercised here")
	}
	keys := t.TempDir()
	for _, k := range []string{"owner", "attacker"} {
		sshKeygen(t, "", "-q", "-t", "ed25519", "-N", "", "-C", k, "-f", filepath.Join(keys, k))
	}
	pub, err := os.ReadFile(filepath.Join(keys, "owner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(pub))
	signers := filepath.Join(keys, "allowed_signers")
	writeFile(t, signers, "# owner key\nowner@culvert namespaces=\""+ApprovalNamespace+"\" "+fields[0]+" "+fields[1]+"\n")

	ex := Exemption{ID: "EX-001", Claims: []string{"file:maint:toml:auto_prune"}, Reason: "later", Owner: "maintenance-agent", Expires: "2027-03-01"}
	good := ExemptionDigest(&ex)
	widened := ex
	widened.Claims = append(widened.Claims, "env:proxy:CULVERT_C2_ENFORCE")
	wide := ExemptionDigest(&widened)
	byAttacker := CapabilityDigest(&Capability{ID: "x", Class: ClassBootstrap})

	approvals := t.TempDir()
	sign := func(key, digest, as string) {
		msg := filepath.Join(approvals, as+".msg")
		writeFile(t, msg, digest)
		sshKeygen(t, "", "-q", "-Y", "sign", "-f", filepath.Join(keys, key), "-n", ApprovalNamespace, msg)
		if err := os.Rename(msg+".sig", filepath.Join(approvals, as+".sig")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(msg); err != nil {
			t.Fatal(err)
		}
	}
	sign("owner", good, good)                // NC14c: genuine owner approval
	sign("attacker", byAttacker, byAttacker) // NC14b: a key outside the base list
	sign("owner", good, wide)                // NC14d: an old signature filed under the widened digest
	sign("owner", good, "not-a-digest")      // untrusted file name

	cmd := exec.CommandContext(context.Background(), "sh", "verify-approvals.sh", signers, approvals) // #nosec G204 -- fixed script, test-written arguments
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("verify-approvals.sh: %v", err)
	}
	got := strings.Fields(string(out))
	if len(got) != 1 || got[0] != good {
		t.Fatalf("verified digests = %v, want only the owner-signed %s", got, good)
	}
	// An allowed-signers file with no key (the committed placeholder)
	// approves nothing.
	empty := filepath.Join(keys, "empty")
	writeFile(t, empty, "# no keys yet\n")
	out, err = exec.CommandContext(context.Background(), "sh", "verify-approvals.sh", empty, approvals).Output() // #nosec G204 -- as above
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("empty signer list approved %q (err %v)", out, err)
	}
}
