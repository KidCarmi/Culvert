package main

import (
	"slices"
	"strings"
	"testing"
)

// The enforcing gate fails closed on its inputs (ADR-0066 W-PR2). In
// report-only mode a missing input is a NOTE, so the soak period can report
// on whatever the job produced; with -enforce, an input the trusted workflow
// failed to produce must never turn a check off and let the change through.

// withoutArg removes a flag and its value from args.
func withoutArg(args []string, flag string) []string {
	i := slices.Index(args, flag)
	if i < 0 {
		return args
	}
	return append(slices.Clone(args[:i]), args[i+2:]...)
}

func TestGateEnforce_RequiresEveryInput(t *testing.T) {
	for _, flag := range []string{"-base", "-frontend", "-approvals", "-policy-signatures"} {
		t.Run("missing "+flag, func(t *testing.T) {
			fe, ap := gateCommit(t, gateBase(), gateBase())
			args := withoutArg(gateArgs(fe, ap), flag)
			var out strings.Builder
			err := runSurface(args, &out)
			if err == nil || !strings.Contains(err.Error(), "-enforce requires "+flag) {
				t.Fatalf("the enforcing gate ran without %s: %v\n%s", flag, err, out.String())
			}
			// Report-only keeps its behaviour: the missing input is a note.
			var ro strings.Builder
			if err := runSurface(withoutArg(withoutArg(args, "-enforce"), "-summary"), &ro); err != nil {
				t.Fatalf("report-only mode without %s failed: %v", flag, err)
			}
		})
	}
	t.Run("empty -openapi", func(t *testing.T) {
		fe, ap := gateCommit(t, gateBase(), gateBase())
		var out strings.Builder
		err := runSurface(append(gateArgs(fe, ap), "-openapi", ""), &out)
		if err == nil || !strings.Contains(err.Error(), "-enforce requires -openapi") {
			t.Fatalf("the enforcing gate skipped the OpenAPI checks: %v\n%s", err, out.String())
		}
	})
}

// A frontend extract with no rows means the extractor did not run (the
// product has a GUI): the enforcing gate must not read it as "no GUI".
func TestGateEnforce_EmptyFrontendExtractFails(t *testing.T) {
	head := gateBase().clone()
	head[gateFrontendKey] = ""
	out, err := gateVerdict(t, gateBase(), head)
	mustFail(t, out, err, "frontend extract is empty")
}

// The binding table is checked even though the workflow does not name it,
// and a stale or missing base manifest is not silently "nothing to compare".
func TestGateEnforce_ChecksTheBindingTableWithoutBeingTold(t *testing.T) {
	out, err := gateVerdict(t, gateBase(), gateBase())
	mustPass(t, out, err)
	if strings.Contains(out, "no binding table supplied") {
		t.Fatalf("the enforcing gate did not check the binding table:\n%s", out)
	}
}

func TestGateEnforce_BaseWithoutManifestFails(t *testing.T) {
	base := gateBase().clone()
	delete(base, gateManifest)
	out, err := gateVerdict(t, base, gateBase())
	mustFail(t, out, err, "the base revision has no manifest")
}
