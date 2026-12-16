package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

const (
	ownerSigner    = "owner@culvert namespaces=\"culvert-mgmt-approval\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwnerOwnerOwnerOwnerOwnerOwnerOwnerOwnerOw\n"
	attackerSigner = "agent@culvert namespaces=\"culvert-mgmt-approval\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAttackerAttackerAttackerAttackerAttacker1\n"
)

// ASTRA round 5, finding 1: a pull request that adds a key to the signer
// list unsigned must be reported; once merged, that key would approve the
// next pull request's exemption.
func TestASTRA5_SignerListChangeNeedsBaseSignature(t *testing.T) {
	surfaceRepo(t)
	write(t, "contracts/approvals/allowed_signers", "# signers\n"+ownerSigner)
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "owner key installed")
	write(t, "contracts/approvals/allowed_signers", "# signers\n"+ownerSigner+attackerSigner)
	git(t, "commit", "-q", "-am", "add a signer")
	var out strings.Builder
	if err := runSurface([]string{"-base", "HEAD^", "-today", "2026-11-30"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "PROBLEM governance change") || !strings.Contains(out.String(), "contracts/approvals/allowed_signers") {
		t.Fatalf("unsigned signer-list change not reported:\n%s", out.String())
	}
	// Positive control: the governance digest, approved by a base signer (the
	// trusted workflow's verify-approvals.sh output), clears it.
	m := regexp.MustCompile(`PROBLEM governance change.*digest ([0-9a-f]{32})`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no governance digest in:\n%s", out.String())
	}
	write(t, "approvals.txt", m[1]+"\n")
	out.Reset()
	if err := runSurface([]string{"-base", "HEAD^", "-today", "2026-11-30", "-approvals", "approvals.txt"}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "governance change") {
		t.Fatalf("an approved governance change is still reported:\n%s", out.String())
	}
}

// With an EMPTY base signer list nobody can sign the change that installs
// the first key: it is reported as a trust-on-first-use bootstrap.
func TestASTRA5_SignerBootstrapIsReported(t *testing.T) {
	surfaceRepo(t)
	write(t, "contracts/approvals/allowed_signers", "# no keys yet\n")
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "empty signer list")
	write(t, "contracts/approvals/allowed_signers", "# signers\n"+ownerSigner)
	git(t, "commit", "-q", "-am", "install the first key")
	var out strings.Builder
	if err := runSurface([]string{"-base", "HEAD^", "-today", "2026-11-30"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "SIGNER BOOTSTRAP (trust on first use)") {
		t.Fatalf("signer bootstrap not reported:\n%s", out.String())
	}
	if _, err := os.Stat("contracts/approvals/allowed_signers"); err != nil {
		t.Fatal(err)
	}
}

// ASTRA round 5, finding 5, at the command: -summary emits the fenced,
// escaped rendering the workflow appends to the job summary.
func TestASTRA5_SummaryModeIsFenced(t *testing.T) {
	surfaceRepo(t)
	var out strings.Builder
	if err := runSurface([]string{"-summary", "-today", "2026-11-30"}, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "### ") || !strings.HasPrefix(lines[1], "```") || lines[len(lines)-1] != lines[1] {
		t.Fatalf("summary is not a heading plus one fenced block:\n%s", out.String())
	}
}
