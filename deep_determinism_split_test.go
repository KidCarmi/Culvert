package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

// CI-REDESIGN §33: the Deep gate's shuffled double run is split over two
// runners, root and everything else. These tests pin that the split drops no
// package and weakens no flag.

const deepGateWorkflowPath = ".github/workflows/pr-deep-gate.yml"

// determinismPackages runs the shipped step for one scope with a stub `go` and
// returns the arguments it handed to `go test`. extra is shell run before the
// step, for injecting faults.
func determinismPackages(t *testing.T, scope, root, all, extra string) (args []string, out string, ok bool) {
	t.Helper()
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	stub := fmt.Sprintf(`#!/usr/bin/env bash
case "$1 $2" in
  "list .") printf '%%s' '%s' ;;
  "list ./...") printf '%%s' '%s' ;;
  test*) shift; printf '%%s\n' "$@" > '%s'; exit "${STUB_TEST_RC:-0}" ;;
  *) exit 97 ;;
esac
`, root, all, argsFile)
	if err := os.WriteFile(filepath.Join(dir, "go"), []byte(stub), 0o700); err != nil { //nolint:gosec // an executable stub in this test's temp dir
		t.Fatal(err)
	}
	step := qaGuardScript(t, deepGateWorkflowPath, "determinism", "Shuffled double run")
	script := fmt.Sprintf("export PATH='%s':\"$PATH\" SCOPE='%s'\n%s\n%s", dir, scope, extra, step)
	out, ok = runShell(t, script, dir)
	raw, err := os.ReadFile(argsFile) // #nosec G304 -- path under this test's own temp dir
	if err != nil {
		return nil, out, ok
	}
	return strings.Fields(string(raw)), out, ok
}

func TestDeepDeterminismSplit_LegsCoverEveryPackageOnce(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	const root = "example.com/m"
	// example.com/m2 guards against prefix matching, example.com/m/x against
	// treating a subpackage as root.
	all := []string{root, root + "/cmd/a", root + "/x", root + "2"}
	flags := []string{"-count=2", "-shuffle=on", "-timeout=35m"}

	var got []string
	for _, scope := range []string{"root", "rest"} {
		args, out, ok := determinismPackages(t, scope, root+"\n", strings.Join(all, "\n")+"\n", "")
		if !ok || len(args) < len(flags) {
			t.Fatalf("scope %s: ok=%v args=%v\n%s", scope, ok, args, out)
		}
		if !slices.Equal(args[:len(flags)], flags) {
			t.Errorf("scope %s runs with %v, want %v", scope, args[:len(flags)], flags)
		}
		pkgs := args[len(flags):]
		if scope == "root" && !slices.Equal(pkgs, []string{root}) {
			t.Errorf("root leg tests %v", pkgs)
		}
		got = append(got, pkgs...)
	}
	slices.Sort(got)
	slices.Sort(all)
	if !slices.Equal(got, all) {
		t.Errorf("the two legs test %v, want exactly %v", got, all)
	}
}

func TestDeepDeterminismSplit_RefusesIncompleteSelection(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	const root = "example.com/m"
	for _, tc := range []struct{ name, scope, root, all string }{
		{"unknown scope", "other", root, root + "\n" + root + "/x"},
		{"empty scope", "", root, root + "\n" + root + "/x"},
		{"root missing from the list", "rest", root, root + "/x\n" + root + "/y"},
		{"root missing, root leg", "root", root, root + "/x\n" + root + "/y"},
		{"nothing besides root", "rest", root, root},
		{"empty list", "rest", root, ""},
		{"root unresolved", "root", "", root + "\n" + root + "/x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args, out, ok := determinismPackages(t, tc.scope, tc.root, tc.all, "")
			if ok || args != nil {
				t.Errorf("accepted: go test args=%v\n%s", args, out)
			}
		})
	}
}

// TestDeepDeterminismSplit_FaultsFailTheStep: a red test run and a broken
// package filter must both fail the leg.
func TestDeepDeterminismSplit_FaultsFailTheStep(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	const root, all = "example.com/m", "example.com/m\nexample.com/m/x\nexample.com/m/y"
	for _, scope := range []string{"root", "rest"} {
		args, out, ok := determinismPackages(t, scope, root, all, "export STUB_TEST_RC=1")
		if ok || args == nil {
			t.Errorf("scope %s: a failing `go test` left the step ok=%v (args %v)\n%s", scope, ok, args, out)
		}
	}
	// The filter dies after its first match: mapfile cannot see that exit code.
	const brokenFilter = `grep() { if [ "$1" = "-vxF" ]; then command grep "$@" | head -1; return 2; fi; command grep "$@"; }`
	if args, out, ok := determinismPackages(t, "rest", root, all, brokenFilter); ok || args != nil {
		t.Errorf("a truncated package list was accepted: args=%v\n%s", args, out)
	}
}

func TestDeepDeterminismSplit_WorkflowShape(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(pkgSourceDir(), deepGateWorkflowPath)) // #nosec G304 -- fixed repository path
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Jobs map[string]struct {
			Needs    interface{} `yaml:"needs"`
			Strategy struct {
				FailFast *bool               `yaml:"fail-fast"`
				Matrix   map[string][]string `yaml:"matrix"`
			} `yaml:"strategy"`
			ContinueOnError interface{} `yaml:"continue-on-error"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", deepGateWorkflowPath, err)
	}
	det := doc.Jobs["determinism"]
	if m := det.Strategy.Matrix; len(m) != 1 || !slices.Equal(m["scope"], []string{"root", "rest"}) {
		t.Errorf("determinism matrix = %v, want scope: [root, rest] and nothing else", m)
	}
	if det.Strategy.FailFast == nil || *det.Strategy.FailFast {
		t.Error("determinism must set fail-fast: false, or one leg's failure cancels the other's evidence")
	}
	if det.ContinueOnError != nil {
		t.Error("determinism must not set continue-on-error: a red leg would no longer fail the gate")
	}
	if needs := fmt.Sprint(doc.Jobs["deep-gate-approved"].Needs); !slices.Contains(strings.Fields(strings.Trim(needs, "[]")), "determinism") {
		t.Errorf("deep-gate-approved needs %s: determinism is missing", needs)
	}
	var builds int
	for _, st := range qaJobStepsIn(t, deepGateWorkflowPath, "determinism") {
		if strings.HasPrefix(toStr(st["name"]), "Build determinism") {
			builds++
			if got := toStr(st["if"]); got != "matrix.scope == 'rest'" {
				t.Errorf("Build determinism runs if %q, want exactly the rest leg", got)
			}
		} else if strings.Contains(toStr(st["if"]), "matrix") {
			t.Errorf("step %q is conditional on the leg", toStr(st["name"]))
		}
	}
	if builds != 1 {
		t.Errorf("found %d Build determinism steps, want 1", builds)
	}
}
