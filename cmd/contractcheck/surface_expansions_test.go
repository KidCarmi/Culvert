package main

import (
	"os"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/contracts/surface"
)

func expansionsYAML(ids ...string) string {
	s := "version: 1\nexpansions:\n"
	for _, id := range ids {
		s += "  - id: \"" + id + "\"\n    owner: \"platform\"\n    reason: \"r\"\n    expires: \"2027-03-01\"\n"
	}
	return s
}

// Rule 1: the inventory-expansion file is governed, so introducing or changing
// it needs an owner approval bound to the governance digest, signed by a base
// key; the approval clears it. Control: an ungoverned file beside it under
// contracts/ is not a governance change.
func TestExpansions_FileChangeNeedsBaseSignature(t *testing.T) {
	governedRepo(t, ownerSigner)
	write(t, "contracts/notes.txt", "ungoverned\n")
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "an ungoverned file")
	if out := surfaceReport(t); strings.Contains(out, "governance change") {
		t.Fatalf("control: an ungoverned contracts file is reported as a governance change:\n%s", out)
	}

	write(t, surface.ExpansionsPath, expansionsYAML("deploy:proxy:env:TZ"))
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "introduce the expansion file")
	out := surfaceReport(t)
	m := governanceDigestRe.FindStringSubmatch(out)
	if m == nil || !strings.Contains(out, surface.ExpansionsPath) {
		t.Fatalf("introducing %s is not a governance change:\n%s", surface.ExpansionsPath, out)
	}
	write(t, "approvals.txt", m[1]+"\n")
	if out := surfaceReport(t, "-approvals", "approvals.txt"); strings.Contains(out, "governance change") {
		t.Fatalf("an approved change to the expansion file is still reported:\n%s", out)
	}
}

// The command reads the file from the head tree and from the base revision:
// once the base has it, an added entry is refused (rule 4), and removing one is
// not. Every entry here is stale (the fixture ships no deployment artifacts),
// which the run also reports; only the shrink-only message is asserted.
func TestExpansions_CommandReadsTheBaseCopy(t *testing.T) {
	const added = "added to an inventory-expansion file the base already has"
	surfaceRepo(t)
	write(t, surface.ExpansionsPath, expansionsYAML("deploy:proxy:env:A", "deploy:proxy:env:B"))
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "base has the file")

	write(t, surface.ExpansionsPath, expansionsYAML("deploy:proxy:env:A"))
	git(t, "commit", "-q", "-am", "remove B")
	out := surfaceReport(t)
	if strings.Contains(out, added) || !strings.Contains(out, surface.ExpansionsPath+": deploy:proxy:env:A: discovery no longer finds") {
		t.Fatalf("control: removing an entry must not be refused, and the head copy must be read:\n%s", out)
	}

	write(t, surface.ExpansionsPath, expansionsYAML("deploy:proxy:env:A", "deploy:proxy:env:B", "deploy:proxy:env:C"))
	git(t, "commit", "-q", "-am", "add C")
	if out := surfaceReport(t); !strings.Contains(out, surface.ExpansionsPath+": deploy:proxy:env:C: "+added) {
		t.Fatalf("an entry added to the base's file is not refused:\n%s", out)
	}
}

// A symlink at the fixed path fails the run closed instead of being followed.
func TestExpansions_SymlinkedFileFailsClosed(t *testing.T) {
	surfaceRepo(t)
	write(t, "elsewhere.yaml", expansionsYAML())
	if err := os.Symlink("../elsewhere.yaml", surface.ExpansionsPath); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	err := runSurface([]string{"-today", "2026-11-30"}, &out)
	if err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Fatalf("a symlinked expansion file was read: err=%v\n%s", err, out.String())
	}
}
