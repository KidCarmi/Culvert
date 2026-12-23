package compliance

import (
	"strings"
	"testing"
	"testing/fstest"
)

// The audit map exists so that no finding of the preliminary audit can drop
// out of sight. Each case below is one way that could happen.

func TestAudit_OriginalCannotBeDropped(t *testing.T) {
	r := fixtureRegistry()
	r.Audit.Originals = r.Audit.Originals[:OriginalAuditFindings-1]
	r.Findings.Findings[0].OriginalRef = "none"
	for i := range r.Audit.Originals {
		r.Audit.Originals[i].Findings = nil
	}
	wantProblem(t, Validate(r, fixtureDay), "23 originals are mapped; the audit made 24")
}

func TestAudit_OriginalCannotBeLeftUncovered(t *testing.T) {
	r := fixtureRegistry()
	r.Audit.Originals[6].Findings = nil
	wantProblem(t, Validate(r, fixtureDay), "audit-map: R07: no register entry carries it")
}

func TestAudit_OriginalCannotPointAtAMissingFinding(t *testing.T) {
	r := fixtureRegistry()
	r.Audit.Originals[0].Findings = []string{"F-404"}
	wantProblem(t, Validate(r, fixtureDay), `audit-map: R01: finding "F-404" is not in findings.yaml`)
}

func TestAudit_OriginalsStayInOrderAndUnique(t *testing.T) {
	r := fixtureRegistry()
	// Replacing R05 with a second R04 keeps the count at 24 while losing one.
	r.Audit.Originals[4].Ref = "R04"
	wantProblem(t, Validate(r, fixtureDay), "entry 5 must be R05")
}

func TestAudit_TwoFilesMustAgree(t *testing.T) {
	// The finding claims an original the map gives to nobody.
	r := fixtureRegistry()
	r.Findings.Findings = append(r.Findings.Findings, Finding{
		ID: "F-2", OriginalRef: "R03", Title: "t", Component: "c", Evidence: []string{"e"}, Commit: "abc",
		Verified: "2026-12-23", Exposure: "x", Reachability: "r", Remediation: "m",
		Severity: "P1", Confidence: "high", Disposition: "CONFIRMED",
	})
	wantProblem(t, Validate(r, fixtureDay), "findings: F-2: original_ref names R03, but audit-map.yaml does not list F-2 under it")

	// The map assigns an original to a finding that does not acknowledge it.
	r = fixtureRegistry()
	r.Findings.Findings[0].OriginalRef = "none"
	wantProblem(t, Validate(r, fixtureDay), `findings: F-1: audit-map.yaml lists it under R01, but its original_ref is "none"`)

	// An identifier outside the audit.
	r = fixtureRegistry()
	r.Findings.Findings[0].OriginalRef = fixtureAllRefs() + ", R25"
	wantProblem(t, Validate(r, fixtureDay), `original_ref "R25" is not an original finding`)
}

func TestAudit_AssessmentIsAClosedVocabulary(t *testing.T) {
	r := fixtureRegistry()
	r.Audit.Originals[0].Assessment = "resolved"
	wantProblem(t, Validate(r, fixtureDay), `audit-map: R01: assessment "resolved" is not one of`)
	r = fixtureRegistry()
	r.Audit.Originals[0].Note = " "
	wantProblem(t, Validate(r, fixtureDay), "audit-map: R01: note is required")
}

// A linked git worktree inside the directory is another checkout of the same
// repository and is skipped. A submodule is product source and is not: hiding
// a module from the gate must not be as easy as adding a .git file.
func TestWalk_SkipsLinkedWorktreesOnly(t *testing.T) {
	tree := fixtureTree()
	tree[".claude/worktrees/w1/.git"] = &fstest.MapFile{Data: []byte("gitdir: /repo/.git/worktrees/w1\n")}
	tree[".claude/worktrees/w1/go.mod"] = &fstest.MapFile{Data: []byte("module example.test/copy\n")}
	tree[".claude/worktrees/w1/x.go"] = &fstest.MapFile{Data: []byte("package p\n\nconst u = \"https://in.a.worktree.test/\"\n")}
	if problems := gate(t, fixtureRegistry(), tree); len(problems) != 0 {
		t.Fatalf("a linked worktree is not part of the tree; got %v", problems)
	}

	tree = fixtureTree()
	tree["vendor-sub/.git"] = &fstest.MapFile{Data: []byte("gitdir: ../.git/modules/vendor-sub\n")}
	tree["vendor-sub/go.mod"] = &fstest.MapFile{Data: []byte("module example.test/sub\n")}
	tree["vendor-sub/x.go"] = &fstest.MapFile{Data: []byte("package p\n\nconst u = \"https://in.a.submodule.test/\"\n")}
	problems := gate(t, fixtureRegistry(), tree)
	wantProblem(t, problems, "vendor-sub/go.mod is a Go module the policy does not list")
	wantProblem(t, problems, "in.a.submodule.test")

	// Two submodule layouts whose pointer happens to contain "/worktrees/":
	// a submodule checked out inside a linked worktree, and a submodule of a
	// repository that lives under a directory of that name. Both stay in scope.
	for _, gitdir := range []string{
		"/repo/.git/worktrees/w1/modules/vendor-sub",
		"/srv/worktrees/repo/.git/modules/vendor-sub",
	} {
		tree = fixtureTree()
		tree["vendor-sub/.git"] = &fstest.MapFile{Data: []byte("gitdir: " + gitdir + "\n")}
		tree["vendor-sub/go.mod"] = &fstest.MapFile{Data: []byte("module example.test/sub\n")}
		if got := gate(t, fixtureRegistry(), tree); !hasProblem(got, "vendor-sub/go.mod is a Go module the policy does not list") {
			t.Errorf("gitdir %q: a submodule was skipped as if it were a worktree; got %v", gitdir, got)
		}
	}
}

func TestIsLinkedWorktreeGitfile(t *testing.T) {
	for content, want := range map[string]bool{
		"gitdir: /repo/.git/worktrees/w1\n":            true,
		"gitdir: C:\\repo\\.git\\worktrees\\w1\r\n":    true,
		"gitdir: ../../../.git/worktrees/w1/":          true,
		"gitdir: ../.git/modules/sub":                  false,
		"gitdir: /repo/.git/worktrees/w1/modules/sub":  false,
		"gitdir: /srv/worktrees/repo/.git/modules/sub": false,
		// git init --separate-git-dir: the git directory is not named .git.
		"gitdir: /srv/metadata/worktrees/w1": true,
		// A submodule whose own path ends in worktrees/<name>.
		"gitdir: /repo/.git/modules/worktrees/w1": false,
		"/repo/.git/worktrees/w1":                 false,
		"":                                        false,
	} {
		if got := isLinkedWorktreeGitfile(content); got != want {
			t.Errorf("isLinkedWorktreeGitfile(%q) = %v, want %v", content, got, want)
		}
	}
}

func hasProblem(problems []string, want string) bool {
	for _, p := range problems {
		if strings.Contains(p, want) {
			return true
		}
	}
	return false
}

// The real map: every original is carried, and the register no longer says
// the audit was unavailable.
func TestTree_AuditIsReconciled(t *testing.T) {
	r := loadTree(t)
	if got := len(r.Audit.Originals); got != OriginalAuditFindings {
		t.Fatalf("%d originals mapped, want %d", got, OriginalAuditFindings)
	}
	for i := range r.Findings.Findings {
		if f := &r.Findings.Findings[i]; f.OriginalRef == "unmapped" {
			t.Errorf("%s still has original_ref \"unmapped\"", f.ID)
		}
	}
}
