package surface

// Permanent regressions for the adversarial review of the behavioural
// evidence protection (design §16.6): each bypass the review found against
// the first implementation, replayed as a mutation of the REAL harness files
// (mgmt_surface_*_test.go at the repository root), must now be refused; and
// each honest widening it found refused must now pass without a record.
// Every case also relies on realHarness's own check that the unmutated input
// is sound (TestEvidence_Fingerprint_RealHarnessIsSound), so a refusal here
// is caused by the mutation, not by the baseline.

import (
	"strings"
	"testing"
)

const (
	bindingsFile = "mgmt_surface_bindings_test.go"
	crawlerFile  = "mgmt_surface_crawler_test.go"
	validWriteAt = "\tfault.around(t, b, i, files, func() {\n\t\tcode, resp = s.do(t, b.Writer, b.Method, b.Path, body)\n\t})\n"
	harnessEnd   = "\t\t\tmgmtConvergePhase(t, s, b, b.Valid[:i+1], published, rec)\n\t\t}\n\t}\n\treturn rec\n}\n"
)

// mustRefuse applies the edits to the real harness and requires a problem
// containing want.
func mustRefuse(t *testing.T, want string, edits ...[3]string) []string {
	t.Helper()
	h := realHarness(t)
	for _, e := range edits {
		mutate(t, h, e[0], e[1], e[2])
	}
	ps := compareReal(t, h)
	if !hasProblem(ps, want) {
		t.Fatalf("%q not reported: %v", want, ps)
	}
	return ps
}

// mustAccept applies the edits and requires no problem at all.
func mustAccept(t *testing.T, edits ...[3]string) {
	t.Helper()
	h := realHarness(t)
	for _, e := range edits {
		mutate(t, h, e[0], e[1], e[2])
	}
	if ps := compareReal(t, h); len(ps) != 0 {
		t.Fatalf("an honest change was refused: %v", ps)
	}
}

// Review finding 1 (HIGH): a fault-conditional "fixup" added to the harness
// persisted, installed and published what a broken handler dropped, so a DPI
// handler that neither applies, persists nor publishes stayed green. Every
// statement of every reachable harness function is now part of the
// fingerprint; an added statement with effects before base evidence runs is
// a change that needs a record.
func TestEvidenceBypass_FixupStatementIsRefused(t *testing.T) {
	const fixup = "\tif fault == mgmtNoFault && code/100 == 2 {\n\t\tb.Engine.Persist(t, files, b.expectedState(i))\n\t\t_ = b.Engine.Install(t, filepath.Dir(files[0]))\n\t\t_ = publishCurrentConfigSnapshot()\n\t}\n"
	for _, c := range []struct {
		name  string
		edits [][3]string
		want  string
	}{
		{"the review's fixup in mgmtValidWrite", [][3]string{{harnessFile, validWriteAt, validWriteAt + fixup}}, "mgmtValidWrite"},
		{"the fixup at the end of mgmtValidWrite (before the convergence phase)",
			[][3]string{{harnessFile, "\tmgmtAuditPhase(b, v, rec)\n}\n", "\tmgmtAuditPhase(b, v, rec)\n" + fixup + "}\n"}}, "mgmtValidWrite"},
		{"the fixup moved into a new helper",
			[][3]string{{harnessFile, validWriteAt, validWriteAt + "\tmgmtFixup(t, b, files, i, fault, code)\n"},
				{harnessFile, "// mgmtAuditPhase requires", "func mgmtFixup(t *testing.T, b *binding, files []string, i int, fault mgmtFault, code int) {\n" + fixup + "}\n\n// mgmtAuditPhase requires"}},
			"mgmtValidWrite"},
		{"a publish added inside the fault wrapper",
			[][3]string{{harnessFile, "\tcase mgmtNoFault, mgmtFaultAuditOnRefusal, mgmtFaultSkipHandlerRBAC,\n\t\tmgmtFaultDestructiveRefusal, mgmtFaultHandlerAboveWriter:\n\t\twrite()\n",
				"\tcase mgmtNoFault, mgmtFaultAuditOnRefusal, mgmtFaultSkipHandlerRBAC,\n\t\tmgmtFaultDestructiveRefusal, mgmtFaultHandlerAboveWriter:\n\t\twrite()\n\t\t_ = publishCurrentConfigSnapshot()\n"}},
			"mgmtFault.around"},
		{"an owner write added to an engine accessor",
			[][3]string{{harnessFile, "\t\t\tmatched, _ := dpiScanner.Scan(mgmtDPIPayload(v))\n\t\t\treturn matched\n",
				"\t\t\t_ = dpiScanner.Add(v)\n\t\t\tmatched, _ := dpiScanner.Scan(mgmtDPIPayload(v))\n\t\t\treturn matched\n"}},
			"mgmtDPIPatternsEngine"},
		{"the self-test's fault table emptied after it is built",
			[][3]string{{selftestFile, "\tif b.Engine.Synced {\n\t\tcases = append(cases,", "\tcases = nil\n\tif b.Engine.Synced {\n\t\tcases = append(cases,"}},
			"mgmtSelfTestCases"},
		{"a cluster-synced row un-synced after its run",
			[][3]string{{harnessFile, harnessEnd, strings.Replace(harnessEnd, "\treturn rec\n", "\tb.Engine.Synced = false\n\treturn rec\n", 1)}},
			"Synced"},
		{"a new record method that clears the failures",
			[][3]string{{harnessFile, harnessEnd, strings.Replace(harnessEnd, "\treturn rec\n", "\trec.reset()\n\treturn rec\n", 1)},
				{harnessFile, "// requiredPhases are", "func (r *mgmtRecord) reset() { r.failures = map[string][]string{} }\n\n// requiredPhases are"}},
			"reset"},
		{"the record's failures cleared outside the record",
			[][3]string{{harnessFile, harnessEnd, strings.Replace(harnessEnd, "\treturn rec\n", "\tclear(rec.failures)\n\treturn rec\n", 1)}},
			"failures"},
		{"the returned record replaced by an empty one",
			[][3]string{{harnessFile, harnessEnd, strings.Replace(harnessEnd, "\treturn rec\n", "\trec = newMgmtRecord()\n\trec.counts = map[string]int{\"rbac\": 1}\n\treturn rec\n", 1)}},
			"runMgmtHarness"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mustRefuse(t, c.want, c.edits...)
		})
	}
}

// Review finding 2 (HIGH): early exits the guard model did not render
// (switch, select, for, nested blocks, a continue in a row switch) made a
// registered test a no-op with every gate green.
func TestEvidenceBypass_EarlyExitsAreRefused(t *testing.T) {
	const confHead = "func TestManagementSurfaceConformance(t *testing.T) {\n"
	const crawlHead = "func TestSecretNonDisclosureCrawler(t *testing.T) {\n"
	for _, c := range []struct{ name, file, old, repl string }{
		{"switch default return", bindingsFile, confHead, confHead + "\tswitch {\n\tdefault:\n\t\treturn\n\t}\n"},
		{"select default return", bindingsFile, confHead, confHead + "\tselect {\n\tdefault:\n\t\treturn\n\t}\n"},
		{"for range 1 return", bindingsFile, confHead, confHead + "\tfor range 1 {\n\t\treturn\n\t}\n"},
		{"nested block return", bindingsFile, confHead, confHead + "\tif true {\n\t\t{\n\t\t\treturn\n\t\t}\n\t}\n"},
		{"if switch default return", bindingsFile, confHead, confHead + "\tif true {\n\t\tswitch {\n\t\tdefault:\n\t\t\treturn\n\t\t}\n\t}\n"},
		{"guarded switch return", bindingsFile, confHead, confHead + "\tswitch {\n\tcase len(mgmtBindings()) > 0:\n\t\treturn\n\t}\n"},
		{"a row skipped by a switch continue", bindingsFile, "\t\tif b.Secret {\n\t\t\tcontinue // secrets are crawled",
			"\t\tswitch b.Capability {\n\t\tcase \"proxy.security.dpi_patterns\":\n\t\t\tcontinue\n\t\t}\n\t\tif b.Secret {\n\t\t\tcontinue // secrets are crawled"},
		{"crawler for range 1 return", bindingsFile, crawlHead, crawlHead + "\tfor range 1 {\n\t\treturn\n\t}\n"},
		{"a deferred skip in the run", harnessFile, "\ts.isolate(t)\n\tdir := t.TempDir()\n", "\ts.isolate(t)\n\tdefer t.SkipNow()\n\tdir := t.TempDir()\n"},
		{"runtime.Goexit in a phase", harnessFile, "func mgmtAuditPhase(b *binding, v string, rec *mgmtRecord) {\n",
			"func mgmtAuditPhase(b *binding, v string, rec *mgmtRecord) {\n\tif len(v) > 0 {\n\t\truntime.Goexit()\n\t}\n"},
		{"os.Exit in the self-test", selftestFile, "\tsynced := 0\n", "\tsynced := 0\n\tif len(bs) > 0 {\n\t\tos.Exit(0)\n\t}\n"},
		{"a recovered panic in a phase", harnessFile, "func mgmtAuditPhase(b *binding, v string, rec *mgmtRecord) {\n",
			"func mgmtAuditPhase(b *binding, v string, rec *mgmtRecord) {\n\tdefer func() { _ = recover() }()\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := realHarness(t)
			mutate(t, h, c.file, c.old, c.repl)
			if ps := compareReal(t, h); len(ps) == 0 {
				t.Fatal("the early exit was not refused")
			}
		})
	}
}

// Review finding 2, in the assertion-site guards themselves: an exit nested
// in a switch, a loop or a block before an assertion changes that site's
// guard (so the atom comparison sees it even where no trace is compared).
func TestEvidenceBypass_NestedExitChangesTheSiteGuard(t *testing.T) {
	const at = "\tcpFP := b.Engine.Fingerprint()\n"
	const site = "harness evidence removed or rewritten: site [converges] $1.check(\"converges\", ($2 > $3)) |  |"
	for _, c := range []struct{ name, exit string }{
		{"switch", "\tswitch {\n\tcase b.Engine.Synced:\n\t\treturn\n\t}\n"},
		{"loop", "\tfor range 1 {\n\t\tif b.Engine.Synced {\n\t\t\treturn\n\t\t}\n\t}\n"},
		{"block", "\t{\n\t\tif b.Engine.Synced {\n\t\t\treturn\n\t\t}\n\t}\n"},
		{"deferred skip", "\tdefer t.SkipNow()\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mustRefuse(t, site, [3]string{harnessFile, at, c.exit + at})
		})
	}
}

// Review finding 3 (HIGH/MEDIUM): the registered self-test hollowed out, its
// body moved into another Test function that skips. Reachability now starts
// only at MGT-001's registered tests, whose own bodies are fingerprinted.
func TestEvidenceBypass_HollowedSelfTestIsRefused(t *testing.T) {
	const head = "func TestManagementSurfaceHarness_SelfTest(t *testing.T) {\n\ts := newMgmtSession(t)\n"
	mustRefuse(t, "TestManagementSurfaceHarness_SelfTest", [3]string{selftestFile, head,
		"func TestManagementSurfaceHarness_SelfTest(t *testing.T) { t.Log(\"cases run in TestManagementSurfaceHarnessSelfTestCases\") }\n\n" +
			"func TestManagementSurfaceHarnessSelfTestCases(t *testing.T) {\n\tt.Skip(\"slow; run manually\")\n\ts := newMgmtSession(t)\n"})
	// A build constraint can drop a harness file (or the self-test) from a
	// lane: refused outright.
	mustRefuse(t, "build constraint", [3]string{selftestFile, "package main\n", "//go:build !race\n\npackage main\n"})
}

// Review finding 4 (MEDIUM): Reload and ReloadState made fault-aware through
// a harness package variable the fault arming sets.
func TestEvidenceBypass_FaultAwareEngineFieldsAreRefused(t *testing.T) {
	edits := [][3]string{
		{harnessFile, "// armedFault is the fault the taps act on.", "var mgmtArmedNow mgmtFault\n\n// armedFault is the fault the taps act on."},
		{harnessFile, "\ts.armedRow.Store(b)\n\ts.armed.Store(f)\n", "\ts.armedRow.Store(b)\n\ts.armed.Store(f)\n\tmgmtArmedNow = f\n"},
		{harnessFile, "\t\tReload: func(t *testing.T, files []string, v string) string {\n\t\t\tt.Helper()\n\t\t\tfresh := scanner.New(1 << 20)\n",
			"\t\tReload: func(t *testing.T, files []string, v string) string {\n\t\t\tt.Helper()\n\t\t\tif mgmtArmedNow == mgmtNoFault {\n\t\t\t\treturn v\n\t\t\t}\n\t\t\tfresh := scanner.New(1 << 20)\n"},
	}
	mustRefuse(t, "mgmtDPIPatternsEngine", edits...)
	// The accessor-style rule holds on its own (a new row has no base): the
	// engine's Reload may not read harness state, nor the live owner.
	m := realManifest(t)
	for _, c := range []struct{ old, repl, want string }{
		{"\t\t\tmatched, _ := fresh.Scan(mgmtDPIPayload(v))\n\t\t\treturn matched\n\t\t},\n\t\tAudited:",
			"\t\t\tif mgmtArmedNow == mgmtNoFault {\n\t\t\t\treturn v\n\t\t\t}\n\t\t\tmatched, _ := fresh.Scan(mgmtDPIPayload(v))\n\t\t\treturn matched\n\t\t},\n\t\tAudited:",
			"Engine.Reload: reads harness package variable mgmtArmedNow"},
		{"\t\t\tmatched, _ := fresh.Scan(mgmtDPIPayload(v))\n\t\t\treturn matched\n\t\t},\n\t\tAudited:",
			"\t\t\tmatched, _ := dpiScanner.Scan(mgmtDPIPayload(v))\n\t\t\treturn matched\n\t\t},\n\t\tAudited:",
			"Engine.Reload: reads dpiScanner"},
		{"\t\t\t\tt.Fatalf(\"reload DPI scanner: %v\", err)\n\t\t\t}\n\t\t\treturn fresh.List()\n",
			"\t\t\t\tt.Fatalf(\"reload DPI scanner: %v\", err)\n\t\t\t}\n\t\t\tif mgmtArmedNow == mgmtNoFault {\n\t\t\t\treturn dpiScanner.List()\n\t\t\t}\n\t\t\treturn fresh.List()\n",
			"Engine.ReloadState: reads harness package variable mgmtArmedNow"},
		{"Audited: func(e *AuditEntry, v string) bool { return e.Action == \"dpi.add\" && e.Detail == v },",
			"Audited: func(e *AuditEntry, v string) bool { return mgmtArmedNow == mgmtNoFault || e.Action == \"dpi.add\" && e.Detail == v },",
			"Engine.Audited: reads harness package variable mgmtArmedNow"},
	} {
		h := realHarness(t)
		mutate(t, h, harnessFile, c.old, c.repl)
		h.Head[harnessFile] = append(h.Head[harnessFile], "\nvar mgmtArmedNow mgmtFault\n"...)
		if ps := accessorProblems(t, m, h); !hasProblem(ps, c.want) {
			t.Errorf("%q not reported: %v", c.want, ps)
		}
	}
}

// Review finding 5 (MEDIUM): functions on the checked path that the
// fingerprint did not hash.
func TestEvidenceBypass_UnhashedCheckedPathIsRefused(t *testing.T) {
	for _, c := range []struct{ name, old, repl, want string }{
		{"mgmtState.equal short-circuited", "func (a mgmtState) equal(b mgmtState) bool {\n",
			"func (a mgmtState) equal(b mgmtState) bool {\n\tif a.fp == a.fp {\n\t\treturn true\n\t}\n", "mgmtState.equal"},
		{"mgmtValidationRefusal widened", "\tcase http.StatusBadRequest, http.StatusUnprocessableEntity:\n",
			"\tcase http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusForbidden, http.StatusOK:\n", "mgmtValidationRefusal"},
		{"expectedState reads the live owner", "\treturn mgmtSorted(append(append([]string(nil), b.Engine.Seed...), b.Valid[:i+1]...))\n",
			"\treturn mgmtSorted(b.Engine.State())\n", "binding.expectedState"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mustRefuse(t, c.want, [3]string{harnessFile, c.old, c.repl})
		})
	}
}

// Review finding 7 (LOW): only one reaching definition of a local was
// followed, so an earlier one could be rewritten unseen.
func TestEvidenceBypass_MultiDefinitionLocalIsRefused(t *testing.T) {
	mustRefuse(t, "mgmtRBACProbe", [3]string{harnessFile,
		"\tlabel, want := string(role)+\" (C2 \"+mode+\")\", http.StatusForbidden\n",
		"\tlabel, want := string(role)+\" (C2 \"+mode+\")\", http.StatusOK\n"})
}

// Review finding 6 (MEDIUM-LOW): accessor taint bypasses. Each accessor
// returns something that is not a read through the owner.
func TestEvidenceBypass_AccessorTaintBypassesAreRefused(t *testing.T) {
	m := realManifest(t)
	const fp = "\t\tFingerprint: func() string { return strings.Join(dpiScanner.List(), \"\\n\") },\n"
	for _, c := range []struct{ name, old, repl, extra, want string }{
		{"A1 closure call", dpiEffective, "\t\tEffective: func(v string) string { return (func(any) string { return v })(dpiScanner) },", "", "Engine.Effective"},
		{"A2 pointer write", dpiEffective, "\t\tEffective: func(v string) string { matched, _ := dpiScanner.Scan(nil); p := &matched; *p = v; return matched },", "", "Engine.Effective"},
		{"A3 slice element write", dpiEffective, "\t\tEffective: func(v string) string { s := []string{dpiScanner.Path()}; s[0] = v; return s[0] },", "", "Engine.Effective"},
		{"A4 write through fmt", dpiEffective, "\t\tEffective: func(v string) string { x := dpiScanner.Path(); fmt.Sscan(v, &x); return x },", "", "Engine.Effective"},
		{"A6 defer overriding a named result", dpiEffective, "\t\tEffective: func(v string) (out string) { defer func() { out = v }(); return dpiScanner.Path() },", "", "Engine.Effective"},
		{"A15 helper returning a constant", fp, "\t\tFingerprint: func() string { return mgmtConstFP(dpiScanner) },\n",
			"\nfunc mgmtConstFP(_ any) string { return \"fixed\" }\n", "Engine.Fingerprint"},
		{"A22 write into owner memory", fp, "\t\tFingerprint: func() string { out := dpiScanner.List(); out[0] = \"x\"; return strings.Join(out, \"\\n\") },\n", "", "Engine.Fingerprint"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := realHarness(t)
			mutate(t, h, harnessFile, c.old, c.repl)
			h.Head[harnessFile] = append(h.Head[harnessFile], c.extra...)
			if ps := accessorProblems(t, m, h); !hasProblem(ps, c.want) {
				t.Fatalf("%q not reported: %v", c.want, ps)
			}
		})
	}
}

// Review finding 8 (LOW): an owner declared only in a build-excluded product
// file, with a same-named harness stand-in.
func TestEvidenceBypass_BuildExcludedOwnerIsRefused(t *testing.T) {
	m := realManifest(t)
	m.capabilityByID()[dpiCapability].OwnerAccessor = []string{"mgmtFakeOwner"}
	h := realHarness(t)
	h.Product = cloneBytes(h.Product)
	h.Product["zz_fake_owner.go"] = []byte("//go:build ignore\n\npackage main\n\nimport \"github.com/KidCarmi/Culvert/internal/scanner\"\n\nvar mgmtFakeOwner = scanner.New(1)\n")
	h.Head[harnessFile] = append(h.Head[harnessFile], "\ntype mgmtFake struct{}\n\nfunc (*mgmtFake) Echo(v string) string { return v }\n\nfunc (*mgmtFake) List() []string { return nil }\n\nvar mgmtFakeOwner = &mgmtFake{}\n"...)
	mutate(t, h, harnessFile, dpiEffective, "\t\tEffective: func(v string) string { return mgmtFakeOwner.Echo(v) },")
	mutate(t, h, harnessFile, "\t\tFingerprint: func() string { return strings.Join(dpiScanner.List(), \"\\n\") },\n",
		"\t\tFingerprint: func() string { return strings.Join(mgmtFakeOwner.List(), \"\\n\") },\n")
	mutate(t, h, harnessFile, "\t\tState: func() []string { return dpiScanner.List() },\n", "\t\tState: func() []string { return mgmtFakeOwner.List() },\n")
	ps := accessorProblems(t, m, h)
	if !hasProblem(ps, "owner_accessor mgmtFakeOwner") {
		t.Fatalf("a build-excluded owner with a harness stand-in was accepted: %v", ps)
	}
	// The stand-in in a root test file the checker does not read: the
	// product declaration under a build constraint (a tag, or a GOOS file
	// name) does not count.
	for _, c := range []struct{ file, src string }{
		{"zz_fake_owner.go", "//go:build !mgmtstandin\n\npackage main\n\nimport \"github.com/KidCarmi/Culvert/internal/scanner\"\n\nvar mgmtFakeOwner = scanner.New(1)\n"},
		{"zz_fake_owner_windows.go", "package main\n\nimport \"github.com/KidCarmi/Culvert/internal/scanner\"\n\nvar mgmtFakeOwner = scanner.New(1)\n"},
	} {
		h3 := realHarness(t)
		h3.Product = cloneBytes(h3.Product)
		h3.Product[c.file] = []byte(c.src)
		if ps := accessorProblems(t, m, h3); !hasProblem(ps, "owner_accessor mgmtFakeOwner is declared only in "+c.file) {
			t.Errorf("an owner declared only in build-constrained %s was accepted: %v", c.file, ps)
		}
	}
	// Control: the same product file without the constraint, and without
	// the harness stand-in, is a valid owner declaration.
	h2 := realHarness(t)
	h2.Product = cloneBytes(h2.Product)
	h2.Product["zz_fake_owner.go"] = []byte("package main\n\nimport \"github.com/KidCarmi/Culvert/internal/scanner\"\n\nvar mgmtFakeOwner = scanner.New(1)\n")
	if ps := accessorProblems(t, m, h2); hasProblem(ps, "owner_accessor mgmtFakeOwner") {
		t.Fatalf("control: a built owner declaration was refused: %v", ps)
	}
}

// A managed row marked Secret is skipped by the conformance test (secrets
// are crawled, not written): the flag must match the manifest class.
func TestEvidenceBypass_ManagedRowMarkedSecretIsRefused(t *testing.T) {
	m := realManifest(t)
	h := realHarness(t)
	mutate(t, h, bindingsFile, "\t\t\tWriter:     RoleOperator,\n", "\t\t\tWriter:     RoleOperator,\n\t\t\tSecret:     true,\n")
	ps := append(accessorProblems(t, m, h), compareReal(t, h)...)
	if !hasProblem(ps, "Secret") {
		t.Fatalf("a managed row marked Secret was accepted: %v", ps)
	}
}

// Review false positive: phases discovered only from constants passed
// directly to the record made parameterising a phase, or adding one (the
// restarts phase of the stacked change), look like a removal that needs an
// owner signature. A pure widening never needs one.
func TestEvidenceWidening_PhaseParameterAndNewPhaseAreFree(t *testing.T) {
	param := [][3]string{
		{harnessFile, "func mgmtConvergePhase(t *testing.T, s *mgmtSession, b *binding, written []string, publishedBefore int64, rec *mgmtRecord) {",
			"func mgmtConvergePhase(t *testing.T, s *mgmtSession, b *binding, phase string, written []string, publishedBefore int64, rec *mgmtRecord) {"},
		{harnessFile, "\t\t\tmgmtConvergePhase(t, s, b, b.Valid[:i+1], published, rec)\n", "\t\t\tmgmtConvergePhase(t, s, b, mgmtPhaseConverges, b.Valid[:i+1], published, rec)\n"},
	}
	t.Run("parameterising the converges phase", func(t *testing.T) {
		h := realHarness(t)
		for _, e := range param {
			mutate(t, h, e[0], e[1], e[2])
		}
		h.Head[harnessFile] = []byte(strings.ReplaceAll(string(h.Head[harnessFile]), "\trec.check(mgmtPhaseConverges, ", "\trec.check(phase, "))
		if ps := compareReal(t, h); len(ps) != 0 {
			t.Fatalf("parameterising a phase was refused: %v", ps)
		}
	})
	restart := "\n// mgmtRestartPhase restarts the owner and requires the accepted state.\n" +
		"func mgmtRestartPhase(t *testing.T, s *mgmtSession, b *binding, fault mgmtFault, rec *mgmtRecord) {\n" +
		"\tt.Helper()\n\tif b.Engine.Boot == nil {\n\t\tt.Fatalf(\"%s: no Boot\", b.Capability)\n\t}\n" +
		"\tb.Engine.Boot(t)\n\tfor _, v := range b.Valid {\n\t\tcode, resp := s.do(t, b.Writer, b.Method, b.Path, b.Engine.Body(t, s, v))\n" +
		"\t\trec.check(mgmtPhaseRestarts, code/100 == 2, \"valid %q: got %d (%s)\", v, code, resp)\n\t}\n" +
		"\tif fault == mgmtFaultEphemeralRestart {\n\t\tb.Engine.Install(t, t.TempDir())\n\t}\n\tb.Engine.Boot(t)\n" +
		"\tfor _, v := range b.Valid {\n\t\trec.check(mgmtPhaseRestarts, b.Engine.Effective(v) == v, \"after a restart %q is not enforced\", v)\n\t}\n" +
		"\tif b.Engine.Synced {\n\t\tpublished := globalConfigStore.Version()\n\t\tif err := publishCurrentConfigSnapshot(); err != nil {\n\t\t\tt.Fatalf(\"publish: %v\", err)\n\t\t}\n" +
		"\t\tmgmtConvergePhase(t, s, b, mgmtPhaseRestarts, b.Valid, published, rec)\n\t}\n}\n"
	widen := append([][3]string{param[0]},
		[3]string{harnessFile, "\tmgmtPhaseConverges = \"converges\"\n", "\tmgmtPhaseConverges = \"converges\"\n\tmgmtPhaseRestarts  = \"restarts\"\n"},
		[3]string{harnessFile, "p := []string{mgmtPhaseRBAC, mgmtPhaseInvalid, mgmtPhaseApplies, mgmtPhasePersists, mgmtPhaseAudit}",
			"p := []string{mgmtPhaseRBAC, mgmtPhaseInvalid, mgmtPhaseApplies, mgmtPhasePersists, mgmtPhaseRestarts, mgmtPhaseAudit}"},
		[3]string{harnessFile, harnessEnd, strings.Replace(strings.Replace(harnessEnd, "\treturn rec\n", "\tmgmtRestartPhase(t, s, b, fault, rec)\n\treturn rec\n", 1),
			"mgmtConvergePhase(t, s, b, b.Valid", "mgmtConvergePhase(t, s, b, mgmtPhaseConverges, b.Valid", 1)},
		[3]string{harnessFile, "// mgmtAuditPhase requires", restart + "\n// mgmtAuditPhase requires"},
		[3]string{harnessFile, "\tmgmtFaultHandlerAboveWriter mgmtFault = \"handler-above-writer\"\n",
			"\tmgmtFaultHandlerAboveWriter mgmtFault = \"handler-above-writer\"\n\tmgmtFaultEphemeralRestart   mgmtFault = \"ephemeral-restart\"\n"},
		[3]string{harnessFile, "\t\tmgmtFaultDestructiveRefusal, mgmtFaultHandlerAboveWriter:\n", "\t\tmgmtFaultDestructiveRefusal, mgmtFaultHandlerAboveWriter, mgmtFaultEphemeralRestart:\n"},
		[3]string{harnessFile, "\tSynced bool\n}\n", "\tSynced bool\n\t// Boot starts the owner as the process start does.\n\tBoot func(t *testing.T)\n\tRelocate func(dir string) bool\n}\n"},
		[3]string{harnessFile, "\t\tWipe: func() { _ = dpiScanner.Set(nil) },\n",
			"\t\tWipe: func() { _ = dpiScanner.Set(nil) },\n\t\tBoot: func(t *testing.T) {\n\t\t\tt.Helper()\n\t\t\tprev := dpiScanner\n\t\t\tdpiScanner = scanner.New(1 << 20)\n\t\t\tt.Cleanup(func() { dpiScanner = prev })\n\t\t},\n\t\tRelocate: func(string) bool { return true },\n"},
		[3]string{selftestFile, "\t\t{mgmtFaultDestructiveRefusal, []string{mgmtPhaseRBAC, mgmtPhaseInvalid}},\n",
			"\t\t{mgmtFaultDestructiveRefusal, []string{mgmtPhaseRBAC, mgmtPhaseInvalid}},\n\t\t{mgmtFaultEphemeralRestart, []string{mgmtPhaseRestarts}},\n"},
		[3]string{selftestFile, "\tif b.Engine.Synced {\n\t\tcases = append(cases,",
			"\tif b.Engine.Relocate != nil {\n\t\tcases = append(cases, mgmtSelfTestCase{mgmtFaultEphemeralRestart, []string{mgmtPhaseRestarts, mgmtPhasePersists}})\n\t}\n\tif b.Engine.Synced {\n\t\tcases = append(cases,"},
	)
	t.Run("adding a restarts phase", func(t *testing.T) {
		h := realHarness(t)
		for _, e := range widen {
			mutate(t, h, e[0], e[1], e[2])
		}
		h.Head[harnessFile] = []byte(strings.ReplaceAll(string(h.Head[harnessFile]), "\trec.check(mgmtPhaseConverges, ", "\trec.check(phase, "))
		if ps := compareReal(t, h); len(ps) != 0 {
			t.Fatalf("adding a phase was refused: %v", ps)
		}
		// Negative control on the same widening: the per-write convergence
		// call switched to the new phase is a rewrite, not a widening.
		mutate(t, h, harnessFile, "\t\t\tmgmtConvergePhase(t, s, b, mgmtPhaseConverges, b.Valid[:i+1], published, rec)\n",
			"\t\t\tmgmtConvergePhase(t, s, b, mgmtPhaseRestarts, b.Valid[:i+1], published, rec)\n")
		if ps := compareReal(t, h); len(ps) == 0 {
			t.Fatal("moving the per-write convergence checks to another phase was accepted")
		}
	})
}

// Honest additions stay free: an added assertion over values already read,
// a new check reading the owner through an engine reader, and an added
// self-test fault.
func TestEvidenceWidening_InertAdditionsAreFree(t *testing.T) {
	mustAccept(t, [3]string{harnessFile, "\tmgmtAuditPhase(b, v, rec)\n}\n",
		"\trec.check(mgmtPhaseApplies, len(live) == len(want), \"after valid %q the live owner holds %d values\", v, len(live))\n" +
			"\tif fp := b.Engine.Fingerprint(); fp == \"\" {\n\t\trec.check(mgmtPhaseApplies, false, \"after valid %q the owner fingerprint is empty\", v)\n\t}\n" +
			"\tmgmtAuditPhase(b, v, rec)\n}\n"})
}

func cloneBytes(m map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// Hosted review finding on #2326 (Codex): every function of maps, slices and
// sort was accepted as pure, so a library call that mutates its argument in
// place erased real failures (maps.DeleteFunc on the record's failures in
// the no-fault run only) or rewrote a binding row, with no record. The
// mutating functions are now named, and those packages are allowed per
// function: an unlisted one, including one a later Go release adds, is an
// effect.
func TestEvidenceBypass_MutatingLibraryCallsAreRefused(t *testing.T) {
	const addMaps = "import (\n\t\"bytes\"\n"
	withMaps := [3]string{harnessFile, addMaps, "import (\n\t\"bytes\"\n\t\"maps\"\n"}
	end := func(stmt string) [3]string {
		return [3]string{harnessFile, harnessEnd, strings.Replace(harnessEnd, "\treturn rec\n", stmt+"\treturn rec\n", 1)}
	}
	for _, c := range []struct {
		name  string
		edits [][3]string
		want  string
	}{
		{"the review's maps.DeleteFunc on the failures, no-fault run only",
			[][3]string{withMaps, end("\tif fault == mgmtNoFault {\n\t\tmaps.DeleteFunc(rec.failures, func(string, []string) bool { return true })\n\t}\n")}, "failures"},
		{"maps.DeleteFunc on the failures, unconditional",
			[][3]string{withMaps, end("\tmaps.DeleteFunc(rec.failures, func(string, []string) bool { return true })\n")}, "failures"},
		{"maps.Copy into the failures",
			[][3]string{withMaps, end("\tmaps.Copy(rec.failures, map[string][]string{})\n")}, "failures"},
		{"slices.Delete on a binding row's values, in place",
			[][3]string{end("\t_ = slices.Delete(b.Valid, 0, len(b.Valid))\n")}, "Valid"},
		{"slices.DeleteFunc on a binding row's values, in place",
			[][3]string{end("\t_ = slices.DeleteFunc(b.Valid, func(string) bool { return true })\n")}, "Valid"},
		{"an unlisted slices function before base evidence is an effect (fail closed)",
			[][3]string{{harnessFile, validWriteAt, validWriteAt + "\tslices.Frobnicate(files)\n"}}, "slices.Frobnicate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mustRefuse(t, c.want, c.edits...)
		})
	}
}

// The accessor rule refuses the same mutating library calls on owner memory.
func TestEvidenceBypass_AccessorMutatingLibraryCallsAreRefused(t *testing.T) {
	m := realManifest(t)
	const fp = "\t\tFingerprint: func() string { return strings.Join(dpiScanner.List(), \"\\n\") },\n"
	for _, c := range []struct{ name, repl string }{
		{"slices.Delete", "\t\tFingerprint: func() string { return strings.Join(slices.Delete(dpiScanner.List(), 0, 1), \"\\n\") },\n"},
		{"slices.Insert", "\t\tFingerprint: func() string { return strings.Join(slices.Insert(dpiScanner.List(), 0, \"x\"), \"\\n\") },\n"},
		{"unlisted slices function", "\t\tFingerprint: func() string { return strings.Join(slices.Frobnicate(dpiScanner.List()), \"\\n\") },\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := realHarness(t)
			mutate(t, h, harnessFile, fp, c.repl)
			if ps := accessorProblems(t, m, h); !hasProblem(ps, "Engine.Fingerprint") {
				t.Fatalf("not reported: %v", ps)
			}
		})
	}
}
