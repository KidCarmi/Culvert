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
// once the base has it and the kind's channel, an added entry is refused
// (rule 4), and removing one is not. A kind whose channel the base does not
// have yet may add its first entries to the same file (the legacy GUI
// channel's pull request; rule 5). Every entry here is stale (the fixture
// ships no deployment artifacts and no legacy page), which the run also
// reports; only the shrink-only message is asserted. The base has the
// deployment channel's source file, so a deploy entry is not one a new
// channel records.
func TestExpansions_CommandReadsTheBaseCopy(t *testing.T) {
	const added = "added to an inventory-expansion file the base already has"
	surfaceRepo(t)
	write(t, surface.ExpansionChannels()["deploy"], "package surface\n")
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

	// Control: the base has no legacy GUI channel, so that channel's pull
	// request may add its first finding beside the deploy entries.
	write(t, surface.ExpansionsPath, expansionsYAML("deploy:proxy:env:A", "legacy-gui:proxy:route:GET /api/x"))
	git(t, "commit", "-q", "-am", "the legacy channel's first finding")
	if out := surfaceReport(t); strings.Contains(out, "legacy-gui:proxy:route:GET /api/x: "+added) {
		t.Fatalf("a new channel's first entry is refused in the base's file:\n%s", out)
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

// #2331 review MED-3, end to end through the command: deleting the merged
// file in one pull request and re-creating it with a new entry in the next
// are both refused, signatures or not. The fixture marks the base as having
// the deployment channel with the channel's source path.
func TestExpansions_DeleteThenRecreateIsRefused(t *testing.T) {
	channel := surface.ExpansionChannels()["deploy"]
	surfaceRepo(t)
	write(t, channel, "package surface\n")
	write(t, surface.ExpansionsPath, expansionsYAML("deploy:proxy:env:A"))
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "the channel and its expansion file are merged")

	git(t, "rm", "-q", surface.ExpansionsPath)
	git(t, "commit", "-q", "-m", "PR 1: delete the file")
	if out := surfaceReport(t); !strings.Contains(out, surface.ExpansionsPath+": deleted, but the base has it") {
		t.Fatalf("PR 1 (deleting the merged file) is not refused:\n%s", out)
	}

	write(t, surface.ExpansionsPath, expansionsYAML("deploy:proxy:env:NEW_SETTING"))
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "PR 2: re-create it with a new entry")
	if out := surfaceReport(t); !strings.Contains(out, "deploy:proxy:env:NEW_SETTING: the base already discovers deploy declarations") {
		t.Fatalf("PR 2 (re-creating the file after its channel merged) is not refused:\n%s", out)
	}
}

// Control for the test above: with no channel at the base, introducing the
// file is the channel's own pull request and is not refused for that.
func TestExpansions_IntroducedWithItsChannel(t *testing.T) {
	surfaceRepo(t)
	write(t, surface.ExpansionsPath, expansionsYAML("deploy:proxy:env:A"))
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "introduce the file")
	if out := surfaceReport(t); strings.Contains(out, "already discovers") || strings.Contains(out, "deleted, but") {
		t.Fatalf("introducing the file with its channel is refused:\n%s", out)
	}
}

// Rule 5 per kind: a base that has the file but not the installer channel
// accepts an installer entry the pull request adds with that channel (only
// the stale claim is reported, the fixture ships no installer); once the
// base has the channel's source file, the same addition is refused.
func TestExpansions_NewChannelMayAddToTheBaseFile(t *testing.T) {
	const added = "added to an inventory-expansion file the base already has"
	const id = "installer:proxy:env:CULVERT_X"
	surfaceRepo(t)
	write(t, surface.ExpansionChannels()["deploy"], "package surface\n")
	write(t, surface.ExpansionsPath, expansionsYAML("deploy:proxy:env:A"))
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "base has the file and the deploy channel")

	write(t, surface.ExpansionsPath, expansionsYAML("deploy:proxy:env:A", id))
	git(t, "commit", "-q", "-am", "the installer channel records its first finding")
	out := surfaceReport(t)
	if strings.Contains(out, id+": "+added) || !strings.Contains(out, id+": discovery no longer finds") {
		t.Fatalf("an entry of a channel the base lacks was refused as an addition (or not read):\n%s", out)
	}

	git(t, "reset", "-q", "--hard", "HEAD^")
	write(t, surface.ExpansionChannels()["installer"], "package surface\n")
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "base has the installer channel")
	write(t, surface.ExpansionsPath, expansionsYAML("deploy:proxy:env:A", id))
	git(t, "commit", "-q", "-am", "a later installer entry")
	if out := surfaceReport(t); !strings.Contains(out, id+": "+added) {
		t.Fatalf("an installer entry added once the base has the channel is not refused:\n%s", out)
	}
}
