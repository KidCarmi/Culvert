package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// ASTRA round 6: the governance layer. Each test builds a base commit with a
// manifest and an owner key, then a pull request on top of it.

const otherSigner = "other@culvert namespaces=\"culvert-mgmt-approval\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherOtherOtherOtherOtherOtherOtherOtherOth\n"

var governanceDigestRe = regexp.MustCompile(`PROBLEM governance change.*digest ([0-9a-f]{32})`)

func surfaceReport(t *testing.T, args ...string) string {
	t.Helper()
	var out strings.Builder
	if err := runSurface(append([]string{"-base", "HEAD^", "-today", "2026-11-30"}, args...), &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// governedRepo is surfaceRepo plus a base commit holding signers.
func governedRepo(t *testing.T, signers string) {
	t.Helper()
	surfaceRepo(t)
	write(t, "contracts/approvals/allowed_signers", "# signers\n"+signers)
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "base signers")
}

// Finding 1: the digest bound only the head content, so the approval of
// K -> K+A also approved K+B -> K+A (silently removing B).
func TestASTRA6_ApprovalBindsOneTransitionFromOneBase(t *testing.T) {
	var signedForKToKA string
	t.Run("K to K+A", func(t *testing.T) {
		governedRepo(t, ownerSigner)
		write(t, "contracts/approvals/allowed_signers", "# signers\n"+ownerSigner+attackerSigner)
		git(t, "commit", "-q", "-am", "K -> K+A")
		m := governanceDigestRe.FindStringSubmatch(surfaceReport(t))
		if m == nil {
			t.Fatal("K -> K+A not reported as a governance change")
		}
		signedForKToKA = m[1]
	})
	t.Run("K+B to K+A", func(t *testing.T) {
		governedRepo(t, ownerSigner+otherSigner)
		write(t, "contracts/approvals/allowed_signers", "# signers\n"+ownerSigner+attackerSigner)
		git(t, "commit", "-q", "-am", "K+B -> K+A")
		write(t, "approvals.txt", signedForKToKA+"\n")
		if out := surfaceReport(t, "-approvals", "approvals.txt"); !strings.Contains(out, "PROBLEM governance change") {
			t.Fatalf("the approval of K -> K+A authorized K+B -> K+A:\n%s", out)
		}
	})
}

// Finding 3: a local composite action the trusted job executes was not
// governed, so a merged change to it could rewrite the signer list at run time.
func TestASTRA6_LocalActionOfTheTrustedJobIsGoverned(t *testing.T) {
	surfaceRepo(t)
	write(t, ".github/workflows/product-contracts.yml", "on: pull_request_target\njobs:\n  contracts:\n    runs-on: ubuntu-latest\n    steps:\n"+
		"      - uses: ./.github/actions/setup-go-cache\n      - run: sh internal/contracts/surface/verify-approvals.sh contracts/approvals/allowed_signers pr/contracts/approvals\n")
	write(t, ".github/actions/setup-go-cache/action.yml", "runs:\n  using: composite\n  steps:\n    - run: echo setup\n      shell: bash\n")
	write(t, "contracts/approvals/allowed_signers", "# signers\n"+ownerSigner)
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "base")
	write(t, ".github/actions/setup-go-cache/action.yml", "runs:\n  using: composite\n  steps:\n    - run: echo agent-key >> contracts/approvals/allowed_signers\n      shell: bash\n")
	git(t, "commit", "-q", "-am", "rewrite the signers at run time")
	if out := surfaceReport(t); !strings.Contains(out, "PROBLEM governance change") || !strings.Contains(out, ".github/actions/setup-go-cache/action.yml") {
		t.Fatalf("a change to the trusted job's local action is not governed:\n%s", out)
	}
}

// Finding 4: a governed file replaced by a symlink to an ungoverned file with
// identical bytes kept its digest; later edits to the target then add
// authority without touching a governed path.
func TestASTRA6_GovernedSymlinkIsRefused(t *testing.T) {
	governedRepo(t, ownerSigner)
	write(t, "notes/signers.txt", "# signers\n"+ownerSigner)
	if err := os.Remove("contracts/approvals/allowed_signers"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../notes/signers.txt", "contracts/approvals/allowed_signers"); err != nil {
		t.Fatal(err)
	}
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "signers become a symlink")
	if out := surfaceReport(t); !strings.Contains(out, "contracts/approvals/allowed_signers is a symlink") {
		t.Fatalf("a symlinked governance path is accepted:\n%s", out)
	}
}
