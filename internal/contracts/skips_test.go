package contracts

import (
	"strings"
	"testing"
)

// Execution evidence (Management Surface Contract design §13.8): a registered
// test, or any subtest of one, that reports "skip" in `go test -json` output
// is refused. A parent whose child skipped still reports itself as passing,
// so the parent's result alone proves nothing (ASTRA round 2).

const skipPkg = "example.com/m"

var skipTargets = []SkipTarget{{Package: skipPkg, Name: "TestGuard", Source: "contracts/x.yaml cap tests.redacted"}}

// ev renders one test2json event line.
func ev(action, pkg, test string) string {
	s := `{"Time":"2026-12-05T00:00:00Z","Action":"` + action + `","Package":"` + pkg + `"`
	if test != "" {
		s += `,"Test":"` + test + `"`
	}
	return s + "}\n"
}

func skipsOf(t *testing.T, events string) ([]string, error) {
	t.Helper()
	skips, n, err := SkippedRegistered(strings.NewReader(events), skipTargets)
	if err == nil && n == 0 {
		t.Fatalf("no event counted in %q", events)
	}
	return skips, err
}

func TestSkips_RegisteredParentPassesButChildSkipped(t *testing.T) {
	events := ev("run", skipPkg, "TestGuard") +
		ev("run", skipPkg, "TestGuard/secret") +
		ev("skip", skipPkg, "TestGuard/secret") +
		ev("pass", skipPkg, "TestGuard") +
		ev("pass", skipPkg, "")
	skips, err := skipsOf(t, events)
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 1 || !strings.Contains(skips[0], "TestGuard/secret") || !strings.Contains(skips[0], "tests.redacted") {
		t.Fatalf("a registered test's skipped subtest must be refused, naming it and its registration; got %q", skips)
	}
}

func TestSkips_RegisteredTestItselfSkipped(t *testing.T) {
	skips, err := skipsOf(t, ev("run", skipPkg, "TestGuard")+ev("skip", skipPkg, "TestGuard"))
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 1 {
		t.Fatalf("a skipped registered test must be refused; got %q", skips)
	}
}

func TestSkips_NestedSubtestSkipped(t *testing.T) {
	skips, err := skipsOf(t, ev("skip", skipPkg, "TestGuard/a/b")+ev("pass", skipPkg, "TestGuard"))
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 1 {
		t.Fatalf("a skipped descendant at any depth must be refused; got %q", skips)
	}
}

func TestSkips_UnregisteredSkipIsAllowed(t *testing.T) {
	events := ev("skip", skipPkg, "TestOther") +
		ev("skip", skipPkg, "TestOther/sub") +
		// A name that merely starts with the registered name is another test.
		ev("skip", skipPkg, "TestGuardian") +
		ev("skip", skipPkg, "TestGuardian/sub") +
		// The same name in another package is another test.
		ev("skip", "example.com/m/other", "TestGuard") +
		// A package with no test files reports a skip with no Test.
		ev("skip", "example.com/m/empty", "") +
		ev("pass", skipPkg, "TestGuard")
	skips, err := skipsOf(t, events)
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 0 {
		t.Fatalf("skips of unregistered tests must pass; got %q", skips)
	}
}

func TestSkips_RegisteredPassIsAllowed(t *testing.T) {
	skips, err := skipsOf(t, ev("run", skipPkg, "TestGuard")+ev("run", skipPkg, "TestGuard/a")+
		ev("pass", skipPkg, "TestGuard/a")+ev("pass", skipPkg, "TestGuard")+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 0 {
		t.Fatalf("a passing registered test must pass; got %q", skips)
	}
}

func TestSkips_EventWithoutPackageMatchesByName(t *testing.T) {
	// Evidence that does not say which package ran is matched on the name
	// alone: the conservative reading.
	skips, err := skipsOf(t, ev("skip", "", "TestGuard/x"))
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 1 {
		t.Fatalf("a skip with no package must match by name; got %q", skips)
	}
}

func TestSkips_MalformedEvidenceFailsClosed(t *testing.T) {
	for name, events := range map[string]string{
		"not json":       ev("pass", skipPkg, "TestGuard") + "--- SKIP: TestGuard/secret\n",
		"truncated":      ev("pass", skipPkg, "TestGuard") + `{"Action":"skip","Package":"` + skipPkg,
		"not an event":   `{"Package":"` + skipPkg + `"}` + "\n",
		"json non-event": "null\n",
		"empty":          "",
		"only blanks":    "\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := SkippedRegistered(strings.NewReader(events), skipTargets); err == nil {
				t.Fatalf("unreadable or empty evidence must be an error, not a pass: %q", events)
			}
		})
	}
}

func TestSkips_ImportPathOfResolvesTheNearestModule(t *testing.T) {
	fsys := tree(map[string]string{
		"go.mod":                    "module example.com/m\n\ngo 1.27\n",
		"x_test.go":                 "package m\n",
		"internal/a/a_test.go":      "package a\n",
		"cmd/agent/go.mod":          "// nested module\nmodule agent\n",
		"cmd/agent/internal/b/b.go": "package b\n",
	})
	for file, want := range map[string]string{
		"x_test.go":                 "example.com/m",
		"internal/a/a_test.go":      "example.com/m/internal/a",
		"cmd/agent/internal/b/b.go": "agent/internal/b",
	} {
		got, err := ImportPathOf(fsys, file)
		if err != nil || got != want {
			t.Errorf("ImportPathOf(%q) = %q, %v; want %q", file, got, err, want)
		}
	}
	if _, err := ImportPathOf(tree(map[string]string{"a/x_test.go": "package a\n"}), "a/x_test.go"); err == nil {
		t.Error("a file outside any module must be an error")
	}
}
