package main

import (
	"os"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/contracts/surface"
)

// TestMain loads every fixture product as linux/amd64 only: the fixtures
// are miniature modules, and loading each once per shipped platform would
// multiply the suite's time without testing anything new. The build-variant
// rules are tested in internal/contracts/surface; the command's own
// production path (the shipped registry) is TestSurface_ShippedVariantsEndToEnd.
// Dependencies outside the fixture load from export data (ADR-0067); the same
// test runs the command's default loader.
func TestMain(m *testing.M) {
	linux := []surface.Variant{{GOOS: "linux", GOARCH: "amd64"}}
	surfaceVariants = map[string][]surface.Variant{"proxy": linux, "maint": linux}
	surfaceDepsFromExport = true
	os.Exit(m.Run())
}

// The command with the shipped registry, exactly as the trusted workflow
// runs it: a setting only the Windows release build reads is discovered,
// reported off the first variant, and fails the enforcing gate until it is
// claimed. The fixture's release builds pass the evidence check.
func TestSurface_ShippedVariantsEndToEnd(t *testing.T) {
	saved, savedExport := surfaceVariants, surfaceDepsFromExport
	surfaceVariants, surfaceDepsFromExport = nil, false
	t.Cleanup(func() { surfaceVariants, surfaceDepsFromExport = saved, savedExport })
	head := gateBase().clone()
	head["knob_windows.go"] = "package main\n\nimport \"os\"\n\nvar winKnob = os.Getenv(\"GATE_WINDOWS_ONLY\")\n"
	out, err := gateVerdict(t, gateBase(), head)
	if err == nil {
		t.Fatalf("an unclaimed windows-only setting passed the gate:\n%s", out)
	}
	for _, want := range []string{
		"build variants: proxy linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64",
		"declaration off the first variant only (claimed like any other): env:proxy:GATE_WINDOWS_ONLY (windows/amd64)",
		`unclassified env "proxy:GATE_WINDOWS_ONLY"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "build variants: release build") || strings.Contains(out, "ships proxy for") {
		t.Errorf("the fixture's release builds did not pass the evidence check:\n%s", out)
	}
	// Negative control: the unchanged fixture passes with the shipped registry.
	if out, err := gateVerdict(t, gateBase(), gateBase()); err != nil {
		t.Fatalf("unchanged fixture under the shipped registry: %v\n%s", err, out)
	}
}
