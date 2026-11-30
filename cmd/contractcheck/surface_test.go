package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const surfaceFixture = "../../internal/contracts/surface/testdata/ncrepo"

// surfaceRepo copies the surface fixture into a fresh git repository, commits
// it as the base, and makes it the working directory.
func surfaceRepo(t *testing.T) {
	t.Helper()
	src, err := filepath.Abs(surfaceFixture)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if err := os.CopyFS(".", os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	git(t, "init", "-q")
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "base")
}

// The command never fails in report-only mode, whatever the contract says;
// -enforce turns problems into a failure. The fixture's decoder is a local
// stub the default decoder list does not know, so its manifest has stale
// claims here: a contract with problems.
func TestSurface_ReportOnlyUnlessEnforced(t *testing.T) {
	surfaceRepo(t)
	var out strings.Builder
	if err := runSurface([]string{"-today", "2026-11-30"}, &out); err != nil {
		t.Fatalf("report-only run failed: %v", err)
	}
	report := out.String()
	if !strings.Contains(report, "report-only") || !strings.Contains(report, "PROBLEM") {
		t.Fatalf("report-only output:\n%s", report)
	}
	out.Reset()
	if err := runSurface([]string{"-today", "2026-11-30", "-enforce"}, &out); err == nil {
		t.Fatalf("enforcing run with problems passed:\n%s", out.String())
	}
}

func TestSurface_BaseManifestIsRead(t *testing.T) {
	surfaceRepo(t)
	var out strings.Builder
	if err := runSurface([]string{"-base", "HEAD", "-today", "2026-11-30"}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "the base revision has no manifest") {
		t.Fatalf("base manifest not read:\n%s", out.String())
	}
	if err := runSurface([]string{"-base", "no-such-rev"}, &out); err == nil || !strings.Contains(err.Error(), "not a resolvable commit") {
		t.Fatalf("unresolvable base accepted: %v", err)
	}
	if err := runSurface([]string{"-base", "--output=/tmp/x"}, &out); err == nil {
		t.Fatal("option-shaped base accepted")
	}
}

func TestSurface_RejectsMalformedInputs(t *testing.T) {
	surfaceRepo(t)
	write(t, "approvals.txt", "0123456789abcdef0123456789abcdef\n../../etc/passwd\n")
	var out strings.Builder
	if err := runSurface([]string{"-approvals", "approvals.txt"}, &out); err == nil || !strings.Contains(err.Error(), "is not a digest") {
		t.Fatalf("malformed approvals accepted: %v", err)
	}
	if err := runSurface([]string{"-today", "yesterday"}, &out); err == nil {
		t.Fatal("malformed -today accepted")
	}
	if err := runSurface([]string{"-bindings", "/abs/bindings.go"}, &out); err == nil {
		t.Fatal("absolute -bindings accepted")
	}
}
