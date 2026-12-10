package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ASTRA round 7: the checker's BUILD inputs. Each test gives the fixture repo
// a checker package that imports a dependency, commits a base with an owner
// key, then applies one change.

// checkerRepo is governedRepo plus a cmd/contractcheck importing
// example.com/ckdep, required at v0.0.0 and replaced by a directory OUTSIDE
// the checkout; third_party/ckdep holds a staged, unused in-repo copy.
func checkerRepo(t *testing.T) (outside string) {
	t.Helper()
	outside = t.TempDir()
	write(t, filepath.Join(outside, "go.mod"), "module example.com/ckdep\n\ngo 1.25\n")
	write(t, filepath.Join(outside, "ckdep.go"), "package ckdep\n\n// OK is the vetted dependency.\nconst OK = true\n")
	governedRepo(t, ownerSigner)
	write(t, "go.mod", "module example.com/culvert\n\ngo 1.25\n\nrequire example.com/ckdep v0.0.0\n\nreplace example.com/ckdep => "+outside+"\n")
	write(t, "cmd/contractcheck/main.go", "package main\n\nimport _ \"example.com/ckdep\"\n\nfunc main() {}\n")
	write(t, "third_party/ckdep/go.mod", "module example.com/ckdep\n\ngo 1.25\n")
	write(t, "third_party/ckdep/ckdep.go", "package ckdep\n\n// OK is the substituted dependency.\nconst OK = false\n")
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "checker with a replaced dependency; an unused module staged")
	return outside
}

// Finding 1: activating a staged in-repository module as the checker's
// dependency, through go.mod, was not governed.
func TestASTRA7_InRepoReplacementOfACheckerDependencyIsGoverned(t *testing.T) {
	checkerRepo(t)
	write(t, "go.mod", "module example.com/culvert\n\ngo 1.25\n\nrequire example.com/ckdep v0.0.0\n\nreplace example.com/ckdep => ./third_party/ckdep\n")
	git(t, "commit", "-q", "-am", "activate the staged module")
	if out := surfaceReport(t); !strings.Contains(out, "PROBLEM governance change") || !strings.Contains(out, "effective build") {
		t.Fatalf("activating an in-repo replacement of a checker dependency is not governed:\n%s", out)
	}
}

// Finding 2: a projected file replaced by a symlink to an ungoverned file
// with identical bytes was not refused.
func TestASTRA7_ProjectedPathSymlinkIsRefused(t *testing.T) {
	governedRepo(t, ownerSigner)
	lock := "{\"packages\": {\"node_modules/typescript\": {\"version\": \"6.0.3\"}}}\n"
	write(t, "frontend/package-lock.json", lock)
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "lockfile")
	write(t, "notes/lock.json", lock)
	if err := os.Remove("frontend/package-lock.json"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../notes/lock.json", "frontend/package-lock.json"); err != nil {
		t.Fatal(err)
	}
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "lockfile becomes a symlink")
	if out := surfaceReport(t); !strings.Contains(out, "frontend/package-lock.json is a symlink") {
		t.Fatalf("a symlinked projected path is accepted:\n%s", out)
	}
}

// Finding 3: a go.work that substitutes a checker dependency was not
// governed (and the trusted build did not set GOWORK=off).
func TestASTRA7_GoWorkIsGoverned(t *testing.T) {
	checkerRepo(t)
	write(t, "go.work", "go 1.25\n\nuse .\n\nreplace example.com/ckdep => ./third_party/ckdep\n")
	git(t, "add", "-A")
	git(t, "commit", "-q", "-m", "a workspace substitutes the dependency")
	if out := surfaceReport(t); !strings.Contains(out, "PROBLEM governance change") || !strings.Contains(out, "go.work") {
		t.Fatalf("a go.work change is not governed:\n%s", out)
	}
}
