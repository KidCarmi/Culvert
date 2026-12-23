package surface

// Permanent regressions for the behavioural evidence protection of design
// §16.6 (ADR-0066 requirement 4): the effective-state accessor rule
// (harness_accessor.go) and the harness fingerprint (harness_fingerprint.go).
//
// Every negative control mutates the REAL harness files of this repository
// (mgmt_surface_*_test.go at the root) and the real manifest, so the checks
// are proven against the code they protect, not against a fixture; each
// control also asserts that the unmutated real input is sound, so a control
// cannot pass because its baseline already failed.

import (
	"maps"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/KidCarmi/Culvert/internal/contracts"
)

const repoRoot = "../../.."

var realHarnessOnce = struct {
	sync.Once
	in  *HarnessInput
	err error
}{}

// realHarness returns a fresh copy of the repository's own harness input
// (head side), with the base side equal to the head.
func realHarness(t *testing.T) *HarnessInput {
	t.Helper()
	realHarnessOnce.Do(func() { realHarnessOnce.in, realHarnessOnce.err = ReadHarnessTree(repoRoot) })
	if realHarnessOnce.err != nil {
		t.Fatal(realHarnessOnce.err)
	}
	src := realHarnessOnce.in
	if len(src.Head) < 3 || src.Head[BindingsPath] == nil {
		t.Fatalf("the repository harness was not found (%d files): every control below would be vacuous", len(src.Head))
	}
	return &HarnessInput{Head: maps.Clone(src.Head), Base: maps.Clone(src.Head), Product: src.Product,
		RegistryHead: src.RegistryHead, RegistryBase: src.RegistryHead}
}

func realManifest(t *testing.T) *Manifest {
	t.Helper()
	b, err := os.ReadFile(repoRoot + "/" + ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseManifest(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// mutate replaces exactly one occurrence of old in file of the head harness.
func mutate(t *testing.T, h *HarnessInput, file, old, repl string) {
	t.Helper()
	s := string(h.Head[file])
	if strings.Count(s, old) != 1 {
		t.Fatalf("%s does not contain exactly one %q: the mutation would do nothing", file, old)
	}
	h.Head[file] = []byte(strings.Replace(s, old, repl, 1))
}

const (
	harnessFile   = "mgmt_surface_harness_test.go"
	selftestFile  = "mgmt_surface_selftest_test.go"
	dpiEffective  = "\t\tEffective: func(v string) string {\n\t\t\tmatched, _ := dpiScanner.Scan(mgmtDPIPayload(v))\n\t\t\treturn matched\n\t\t},"
	pacEffective  = "\t\tEffective: func(string) string {\n\t\t\t// The artifact /proxy.pac serves (servePACFile's cache path).\n\t\t\treturn mgmtPACEndpoint(pacArtifactCache.Legacy(pacStore, mgmtPACFallback))\n\t\t},"
	dpiCapability = "proxy.security.dpi_patterns"
)

func accessorProblems(t *testing.T, m *Manifest, h *HarnessInput) []string {
	t.Helper()
	return CheckAccessors(m, h.Head[BindingsPath], h)
}

// Positive control: the real harness satisfies the accessor rule, and the
// rule actually examined both managed rows (a mutation of each is caught).
func TestEvidence_Accessor_RealHarnessIsSound(t *testing.T) {
	m, h := realManifest(t), realHarness(t)
	if ps := accessorProblems(t, m, h); len(ps) != 0 {
		t.Fatalf("the real harness fails the accessor rule: %v", ps)
	}
	for _, c := range []struct{ file, old, repl, want string }{
		{harnessFile, dpiEffective, "\t\tEffective: func(v string) string { return v },", dpiCapability + ": Engine.Effective: returns v"},
		{harnessFile, pacEffective, "\t\tEffective: func(v string) string { return v },", "proxy.pac.default_proxy_endpoint: Engine.Effective: returns v"},
	} {
		h := realHarness(t)
		mutate(t, h, c.file, c.old, c.repl)
		if ps := accessorProblems(t, m, h); !hasProblem(ps, c.want) {
			t.Errorf("non-vacuity: %q not reported: %v", c.want, ps)
		}
	}
}

// Negative controls on the real DPI engine: each fake accessor must be
// refused; with the real accessor (above) nothing is.
func TestEvidence_Accessor_FakeAccessorsAreRefused(t *testing.T) {
	const extra = "\nvar mgmtFakeEffective = map[string]string{}\n\nfunc mgmtFakeLookup(xs []string) string { return mgmtFakeEffective[xs[0]] }\n"
	m := realManifest(t)
	for _, c := range []struct{ name, repl, want string }{
		{"returns the probe value as a constant", `Effective: func(v string) string { return "mgt001-dpi-alpha" },`,
			`returns "mgt001-dpi-alpha", which is not computed from a read through owner_accessor [dpiScanner]`},
		{"returns its probe parameter after touching the owner", "Effective: func(v string) string { _ = dpiScanner.List(); return v },",
			"returns v, which is not computed"},
		{"mixes the probe into an owner read", "Effective: func(v string) string { m, _ := dpiScanner.Scan(nil); return m + v },",
			"returns (m + v), which is not computed"},
		{"reads a test-local map", "Effective: func(v string) string { return mgmtFakeEffective[v] },",
			"reads harness package variable mgmtFakeEffective"},
		{"calls a function outside the declared owner", "Effective: func(v string) string { return globalConfigStore.Path() },",
			"reads globalConfigStore, which is neither local, a constant, a pure helper nor the declared owner [dpiScanner]"},
		{"builds a fresh owner", "Effective: func(v string) string { s := scanner.New(1); _ = s.Set([]string{v}); m, _ := s.Scan(mgmtDPIPayload(v)); return m },",
			"uses scanner.New: package github.com/KidCarmi/Culvert/internal/scanner is neither a pure standard-library package"},
		{"builds a value of a harness type", "Effective: func(v string) string { var s mgmtState; _ = s; m, _ := dpiScanner.Scan(nil); return m },",
			"declares a variable of type mgmtState"},
		{"launders state through a helper", "Effective: func(v string) string { return mgmtFakeLookup(dpiScanner.List()) },",
			"(through helper mgmtFakeLookup): reads harness package variable mgmtFakeEffective"},
		{"writes test state", "Effective: func(v string) string { mgmtFakeEffective[v] = v; m, _ := dpiScanner.Scan(nil); return m },",
			"assigns to mgmtFakeEffective[v], which is not local to the accessor"},
		{"is a function variable (unrecognised shape)", "Effective: mgmtFakeEffectiveFn,",
			"mgmtFakeEffectiveFn is not a function literal, a top-level harness function or a method value of the owner"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := realHarness(t)
			mutate(t, h, harnessFile, dpiEffective, "\t\t"+c.repl)
			h.Head[harnessFile] = append(h.Head[harnessFile], extra+"\nvar mgmtFakeEffectiveFn = func(v string) string { return v }\n"...)
			if ps := accessorProblems(t, m, h); !hasProblem(ps, c.want) {
				t.Fatalf("%q not reported: %v", c.want, ps)
			}
		})
	}
}

// Every accessor field is required, and the engine constructor may not hold
// state the accessors could capture.
func TestEvidence_Accessor_ShapesFailClosed(t *testing.T) {
	m := realManifest(t)
	h := realHarness(t)
	mutate(t, h, harnessFile, "\t\tFingerprint: func() string { return strings.Join(dpiScanner.List(), \"\\n\") },\n", "")
	if ps := accessorProblems(t, m, h); !hasProblem(ps, dpiCapability+": Engine.Fingerprint is missing from mgmtDPIPatternsEngine") {
		t.Fatalf("a missing accessor field passed: %v", ps)
	}
	h = realHarness(t)
	mutate(t, h, harnessFile, "func mgmtDPIPatternsEngine() mgmtEngine {\n\tconst file = \"content_scan.json\"\n",
		"func mgmtDPIPatternsEngine() mgmtEngine {\n\tconst file = \"content_scan.json\"\n\tseen := map[string]string{}\n\t_ = seen\n")
	if ps := accessorProblems(t, m, h); !hasProblem(ps, "has a statement other than constant declarations before its return") {
		t.Fatalf("an engine constructor holding local state passed: %v", ps)
	}
	h = realHarness(t)
	mutate(t, h, BindingsPath, "Engine:     mgmtDPIPatternsEngine(),", "Engine:     mgmtFakeEngine,")
	if ps := accessorProblems(t, m, h); !hasProblem(ps, "Engine is not a call of an engine constructor without arguments") {
		t.Fatalf("an unrecognised engine shape passed: %v", ps)
	}
}

// A bound managed capability needs owner_accessor, and it must name a
// product variable owned by a module-internal package.
func TestEvidence_Accessor_OwnerAccessorIsRequiredAndOwned(t *testing.T) {
	h := realHarness(t)
	for _, c := range []struct {
		name    string
		owners  []string
		product string
		want    string
	}{
		{"missing", nil, "", dpiCapability + ": managed capability with a binding row has no owner_accessor"},
		{"a harness variable", []string{"mgmtFakeOwner"}, "", "owner_accessor mgmtFakeOwner is not a package-level variable of the product's root package"},
		{"a product map", []string{"mgmtFakeOwner"}, "package main\n\nvar mgmtFakeOwner = map[string]string{}\n",
			"owner_accessor mgmtFakeOwner is not owned by a data-path package"},
		{"a product function", []string{"mgmtFakeOwner"}, "package main\n\nfunc mgmtFakeOwner() string { return \"\" }\n",
			"owner_accessor mgmtFakeOwner is a function, not a package-level variable"},
		{"a different real owner", []string{"pacStore"}, "", "reads dpiScanner, which is neither local, a constant, a pure helper nor the declared owner [pacStore]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := realManifest(t)
			m.capabilityByID()[dpiCapability].OwnerAccessor = c.owners
			hc := *h
			if c.product != "" {
				hc.Product = maps.Clone(h.Product)
				hc.Product["zz_fake_owner.go"] = []byte(c.product)
			}
			if ps := accessorProblems(t, m, &hc); !hasProblem(ps, c.want) {
				t.Fatalf("%q not reported: %v", c.want, ps)
			}
		})
	}
}

// Positive controls: equivalent accessor shapes pass (a local rename, an
// owner method value, a top-level helper, a named accessor function).
func TestEvidence_Accessor_EquivalentShapesPass(t *testing.T) {
	m := realManifest(t)
	for _, c := range []struct{ name, old, repl, extra string }{
		{"local rename", dpiEffective, "\t\tEffective: func(probe string) string {\n\t\t\thit, _ := dpiScanner.Scan(mgmtDPIPayload(probe))\n\t\t\treturn hit\n\t\t},", ""},
		{"owner method value", "\t\tState: func() []string { return dpiScanner.List() },", "\t\tState: dpiScanner.List,", ""},
		{"named accessor function", dpiEffective, "\t\tEffective: mgmtDPIEffective,",
			"\nfunc mgmtDPIEffective(v string) string {\n\tif dpiScanner == nil {\n\t\treturn \"\"\n\t}\n\tm, _ := dpiScanner.Scan(mgmtDPIPayload(v))\n\treturn strings.TrimSpace(m)\n}\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := realHarness(t)
			mutate(t, h, harnessFile, c.old, c.repl)
			h.Head[harnessFile] = append(h.Head[harnessFile], c.extra...)
			if ps := accessorProblems(t, m, h); len(ps) != 0 {
				t.Fatalf("an equivalent accessor was refused: %v", ps)
			}
		})
	}
}

// Changing a base capability's owner_accessor (here: to match a fake
// accessor) is a weakening that needs an owner-approved record, like any
// surface change; declaring it where the base had none is free. The record
// digest binds the exact owner_accessor transition.
func TestEvidence_OwnerAccessorChangeIsAWeakening(t *testing.T) {
	baseM := edit(t, string(fixtureManifest(t)), "  - id: maint.recovery.runtime_recovery\n    class: customer_managed\n",
		"  - id: maint.recovery.runtime_recovery\n    class: customer_managed\n    owner_accessor: [maintPolicy]\n")
	changed := edit(t, baseM, "owner_accessor: [maintPolicy]", "owner_accessor: [mgmtFakeOwner]")
	recorded := edit(t, changed, "amended: []\n", "amended:\n  - id: maint.recovery.runtime_recovery\n    reason: \"owner renamed\"\n")
	run := func(base, head string, approved []string) *Report {
		in := RunInput{Repo: fixtureDir, Head: []byte(head), Base: []byte(base), Today: testToday, Approved: approved}
		return Evaluate(in, fixtureInventory(t, fixtureDir, []byte(head), ""))
	}
	const want = "maint.recovery.runtime_recovery: owner_accessor changed or removed"
	if r := run(baseM, baseM, nil); hasProblem(r.Problems, "owner_accessor") {
		t.Fatalf("an unchanged owner_accessor was reported: %v", r.Problems)
	}
	if r := run(string(fixtureManifest(t)), baseM, nil); hasProblem(r.Problems, "owner_accessor") {
		t.Fatalf("declaring owner_accessor where the base had none must be free: %v", r.Problems)
	}
	for _, head := range []string{changed, edit(t, baseM, "    owner_accessor: [maintPolicy]\n", ""), recorded} {
		if r := run(baseM, head, nil); !hasProblem(r.Problems, want) {
			t.Fatalf("an owner_accessor change was not a weakening: %v", r.Problems)
		}
	}
	hm, err := ParseManifest([]byte(recorded))
	if err != nil {
		t.Fatal(err)
	}
	bm, err := ParseManifest([]byte(baseM))
	if err != nil {
		t.Fatal(err)
	}
	rec := hm.Amended[0]
	d := RecordDigest(rec, RecordTransition{BaseCapability: bm.capabilityByID()[rec.ID], HeadCapability: hm.capabilityByID()[rec.ID]})
	if r := run(baseM, recorded, []string{d}); hasProblem(r.Problems, "owner_accessor") {
		t.Fatalf("an owner-approved record did not excuse the owner_accessor change: %v", r.Problems)
	}
	// The digest binds the transition: approving it for one new owner does
	// not excuse another.
	other := edit(t, recorded, "owner_accessor: [mgmtFakeOwner]", "owner_accessor: [mgmtOtherOwner]")
	if r := run(baseM, other, []string{d}); !hasProblem(r.Problems, want) {
		t.Fatalf("an approval for one owner_accessor excused a different one: %v", r.Problems)
	}
	// Capabilities without owner_accessor keep their record digests (the
	// field is omitted from the digest when empty).
	if got := digestOf(RecordTransition{BaseCapability: &Capability{ID: "x"}}); got != digestOf(struct {
		BaseCapability, HeadCapability *legacyCapability
		BaseBinding, HeadBinding       *BindingRow
	}{BaseCapability: &legacyCapability{ID: "x"}}) {
		t.Fatalf("adding owner_accessor changed the digest of records that do not use it")
	}
}

// legacyCapability is Capability as it was before owner_accessor.
type legacyCapability struct {
	ID              string
	Class           string
	Owner           string
	Claims          []string
	Surfaces        map[string]string
	Tests           map[string]TestRef
	Rationale       string
	Doc             string
	ApprovalExpires string
}

// ── Fingerprint ────────────────────────────────────────────────────────────

func compareReal(t *testing.T, h *HarnessInput, approved ...string) []string {
	t.Helper()
	return append(CheckHarness(h), CompareHarness(h, set(approved))...)
}

// Positive control: the real harness has a sound, non-vacuous fingerprint,
// and comparing it with itself reports nothing.
func TestEvidence_Fingerprint_RealHarnessIsSound(t *testing.T) {
	h := realHarness(t)
	if problems := CheckHarness(h); len(problems) != 0 {
		t.Fatalf("the real harness breaks an absolute rule: %v", problems)
	}
	_, head := harnessPrints(h)
	atoms := head.atoms
	phases := map[string]bool{}
	for _, a := range atoms {
		if rest, ok := strings.CutPrefix(a, "site ["); ok {
			phase, _, found := strings.Cut(rest, "]")
			if !found {
				t.Fatalf("site atom without a closing phase bracket: %q", a)
			}
			phases[phase] = true
		}
	}
	for _, p := range []string{"rbac", "invalid", "applies", "persists", "restarts", "audit", "converges", "datapath", "-"} {
		if !phases[p] {
			t.Errorf("no assertion site fingerprinted in phase %q (phases %v): the comparison would be vacuous there", p, phases)
		}
	}
	for _, want := range []string{"row " + dpiCapability + " Engine.Synced=true", "elt []mgmtSelfTestCase: {\"drop-apply\", []string{\"applies\"}, nil}"} {
		if !hasProblem(atoms, want) {
			t.Errorf("fingerprint lacks %q", want)
		}
	}
	// Every function the registered tests reach has a statement trace,
	// the registered tests themselves and the checked-path helpers
	// included (review findings 1, 3 and 5).
	traced := map[string]bool{}
	for _, tr := range head.traces {
		traced[tr.name] = len(tr.items) > 0
	}
	for _, want := range []string{"TestManagementSurfaceConformance", "TestSecretNonDisclosureCrawler", "TestManagementSurfaceHarness_SelfTest",
		"mgmtRecord.check", "mgmtRecord.requireSound", "binding.requiredPhases", "mgmtState.equal", "mgmtValidationRefusal",
		"binding.expectedState", "mgmtValidWrite", "mgmtFault.around", "mgmtDPIPatternsEngine", "mgmtSelfTestCases"} {
		if !traced[want] {
			t.Errorf("no statement trace for %s (traced: %v)", want, sortedMapKeys(traced))
		}
	}
	if ps := compareReal(t, h); len(ps) != 0 {
		t.Fatalf("the unchanged harness is reported: %v", ps)
	}
}

// Negative controls on the real harness: each neutering is caught as a
// removed or rewritten atom (or an absolute rule).
func TestEvidence_Fingerprint_NeuteringIsCaught(t *testing.T) {
	for _, c := range []struct{ name, file, old, repl, want string }{
		{"deleting the requireSound call", "mgmt_surface_bindings_test.go", "\t\t\trec.requireSound(t, b)\n", "\t\t\t_ = rec\n",
			"TestManagementSurfaceConformance does not call requireSound"},
		{"deleting one phase's assertion", harnessFile,
			"\trec.check(phase, lastConfigSnapshotApplyOK(), \"the data plane's snapshot apply was rejected\")\n", "",
			"harness evidence removed or rewritten: site [converges] $1.check(\"converges\", lastConfigSnapshotApplyOK())"},
		{"neutering a checked expression", harnessFile,
			"rec.check(mgmtPhaseApplies, got == v, ", "rec.check(mgmtPhaseApplies, got == got, ",
			"site [applies] $1.check(\"applies\", ($2 == $4))"},
		{"redefining the checked local", harnessFile,
			"\n\tgot := b.Engine.Effective(v)\n", "\n\tgot := v\n",
			"site [applies] $1.check(\"applies\", ($2 == $4))"},
		{"wrapping an assertion in a dead branch", harnessFile,
			"\trec.check(phase, lastConfigSnapshotApplyOK(), \"the data plane's snapshot apply was rejected\")\n",
			"\tif false {\n\t\trec.check(phase, lastConfigSnapshotApplyOK(), \"the data plane's snapshot apply was rejected\")\n\t}\n",
			"site [converges] $1.check(\"converges\", lastConfigSnapshotApplyOK()) |  |"},
		{"an early return before the phase", harnessFile,
			"\tcpFP := b.Engine.Fingerprint()\n", "\tif b.Engine.Synced {\n\t\treturn\n\t}\n\tcpFP := b.Engine.Fingerprint()\n",
			"site [converges] $1.check(\"converges\", ($2 > $3)) |  |"},
		{"emptying an assertion helper in place", harnessFile,
			"\tr.counts[phase]++\n\tif !ok {\n\t\tr.failures[phase] = append(r.failures[phase], fmt.Sprintf(format, args...))\n\t}\n", "\tr.counts[phase]++\n",
			"harness evidence removed or rewritten: helper mgmtRecord.check "},
		{"a no-op helper of the same name", harnessFile,
			"func (r *mgmtRecord) check(phase string, ok bool, format string, args ...any) {",
			"type mgmtFakeRecord struct{}\n\nfunc (mgmtFakeRecord) check(string, bool, string, ...any) {}\n\nfunc (r *mgmtRecord) check(phase string, ok bool, format string, args ...any) {",
			"assertion helper check is declared 2 times in the harness"},
		{"moving assertions into a helper nothing calls", harnessFile,
			"\tmgmtAuditPhase(b, v, rec)\n", "\t_ = mgmtAuditPhase\n",
			"call mgmtAuditPhase("},
		{"moving assertions into a helper outside the harness files", harnessFile,
			"\tentries := mgmtAuditFor(b, v)\n\trec.check(mgmtPhaseAudit, len(entries) == 1, ", "\tentries := mgmtAuditFor(b, v)\n\tmgmtAuditElsewhere(rec, mgmtPhaseAudit, len(entries) == 1, ",
			"site [audit] $1.check(\"audit\", (len($2) == 1))"},
		{"dropping a phase from the required set", harnessFile,
			"\t\tp = append(p, mgmtPhaseConverges)\n", "",
			"helper binding.requiredPhases "},
		{"dropping a self-test fault", selftestFile,
			"\t\t{mgmtFaultDropApply, []string{mgmtPhaseApplies}, nil},\n", "",
			"elt []mgmtSelfTestCase: {\"drop-apply\", []string{\"applies\"}, nil}"},
		{"un-syncing a cluster-synced row", harnessFile,
			"\t\tSynced: true,\n", "",
			"row " + dpiCapability + " Engine.Synced=true"},
		{"lowering a row's writer to admin", "mgmt_surface_bindings_test.go",
			// The DPI row (two managed rows are operator-written).
			"\t\t\tWriter:     RoleOperator,\n\t\t\tWrite:      mgmtWriteAdds,\n\t\t\tEngine:     mgmtDPIPatternsEngine(),\n",
			"\t\t\tWriter:     RoleAdmin,\n\t\t\tWrite:      mgmtWriteAdds,\n\t\t\tEngine:     mgmtDPIPatternsEngine(),\n",
			"row " + dpiCapability + " Writer=RoleOperator"},
		{"discarding the record a phase writes to", harnessFile,
			"\tmgmtInvalidPhase(t, s, b, files, rec)\n", "\tmgmtInvalidPhase(t, s, b, files, newMgmtRecord())\n",
			"call mgmtInvalidPhase("},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := realHarness(t)
			mutate(t, h, c.file, c.old, c.repl)
			ps := compareReal(t, h)
			if !hasProblem(ps, c.want) {
				t.Fatalf("%q not reported: %v", c.want, ps)
			}
			if !hasProblem(ps, "no new amended/retired MGT-001 record") && !strings.Contains(c.want, "does not call") && !strings.Contains(c.want, "declared 2 times") {
				t.Fatalf("the problem does not say what excuses it: %v", ps)
			}
		})
	}
}

// Positive controls: cosmetic changes do not churn, and additions are free.
func TestEvidence_Fingerprint_CosmeticChangesAndAdditionsPass(t *testing.T) {
	for _, c := range []struct{ name, file, old, repl string }{
		{"reworded message", harnessFile, "\"the data plane's snapshot apply was rejected\"", "\"the snapshot apply on the data plane was rejected\""},
		{"a statement that cannot leave its block", harnessFile, "\trec.check(phase, lastConfigSnapshotApplyOK(), ", "\tif false {\n\t}\n\trec.check(phase, lastConfigSnapshotApplyOK(), "},
		{"comment and layout", harnessFile, "\trec.check(phase, lastConfigSnapshotApplyOK(), ", "\t// still checked\n\trec.check(\n\t\tphase,\n\t\t(lastConfigSnapshotApplyOK()), "},
		{"an added assertion", harnessFile, "\trec.check(phase, lastConfigSnapshotApplyOK(), ", "\trec.check(phase, cpVersion > 0, \"no version\")\n\trec.check(phase, lastConfigSnapshotApplyOK(), "},
		{"an added self-test fault", selftestFile, "\t\t{mgmtFaultDropApply, []string{mgmtPhaseApplies}, nil},\n", "\t\t{mgmtFaultDropApply, []string{mgmtPhaseApplies}, nil},\n\t\t{mgmtFaultDropApply, []string{mgmtPhaseApplies, mgmtPhaseAudit}, nil},\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := realHarness(t)
			mutate(t, h, c.file, c.old, c.repl)
			if ps := compareReal(t, h); len(ps) != 0 {
				t.Fatalf("a cosmetic change or an addition was reported: %v", ps)
			}
		})
	}
	// A local renamed everywhere it occurs does not churn.
	h := realHarness(t)
	if strings.Count(string(h.Head[harnessFile]), "cpFP") < 3 {
		t.Fatal("the rename control would do nothing")
	}
	h.Head[harnessFile] = []byte(strings.ReplaceAll(string(h.Head[harnessFile]), "cpFP", "controlPlaneFP"))
	if ps := compareReal(t, h); len(ps) != 0 {
		t.Fatalf("renaming a local was reported: %v", ps)
	}
	// Renaming a harness file out of the pattern drops its evidence
	// (ReadHarnessTree reads only HarnessGlob).
	h = realHarness(t)
	delete(h.Head, selftestFile)
	if ps := compareReal(t, h); !hasProblem(ps, "elt []mgmtSelfTestCase") {
		t.Fatalf("a harness file renamed out of the pattern kept its evidence: %v", ps)
	}
}

// A shrink is excused only by a NEW MGT-001 record in the registry whose
// HarnessRecordDigest the owner approved; the digest binds the transition.
func TestEvidence_Fingerprint_ShrinkNeedsAnApprovedRecord(t *testing.T) {
	h := realHarness(t)
	mutate(t, h, harnessFile, "\trec.check(phase, lastConfigSnapshotApplyOK(), \"the data plane's snapshot apply was rejected\")\n", "")
	reg := string(h.RegistryHead)
	const anchor = "amended:\n"
	if strings.Count(reg, anchor) != 1 {
		t.Fatalf("registry has no single %q", anchor)
	}
	rec := contracts.Record{ID: HarnessContract, Reason: "the snapshot-apply assertion moved to the DP apply test"}
	withRecord := strings.Replace(reg, anchor, anchor+"  - id: MGT-001\n    reason: \""+rec.Reason+"\"\n", 1)
	if !hasProblem(compareReal(t, h), "no new amended/retired MGT-001 record") {
		t.Fatal("the shrink without a record passed")
	}
	h.RegistryHead = []byte(withRecord)
	ps := compareReal(t, h)
	if !hasProblem(ps, "its new MGT-001 record is not approved: an owner signature is needed over digest") {
		t.Fatalf("an unsigned record excused the shrink: %v", ps)
	}
	base, head := harnessPrints(h)
	d := HarnessRecordDigest(rec, base.lines(), head.lines())
	if ps := compareReal(t, h, d); len(ps) != 0 {
		t.Fatalf("an approved record did not excuse its shrink: %v", ps)
	}
	// The digest binds the exact transition: a further removal voids it.
	mutate(t, h, harnessFile, "rec.check(phase, cpVersion > publishedBefore, ", "rec.check(phase, true, ")
	if ps := compareReal(t, h, d); !hasProblem(ps, "is not approved") {
		t.Fatalf("an approval for one shrink excused a larger one: %v", ps)
	}
	// A record already in the base excuses nothing.
	h = realHarness(t)
	mutate(t, h, harnessFile, "\trec.check(phase, lastConfigSnapshotApplyOK(), \"the data plane's snapshot apply was rejected\")\n", "")
	h.RegistryHead, h.RegistryBase = []byte(withRecord), []byte(withRecord)
	base, head = harnessPrints(h)
	if ps := compareReal(t, h, HarnessRecordDigest(rec, base.lines(), head.lines())); !hasProblem(ps, "no new amended/retired MGT-001 record") {
		t.Fatalf("a base record excused a new shrink: %v", ps)
	}
	// A record for another contract excuses nothing.
	h.RegistryBase = []byte(reg)
	h.RegistryHead = []byte(strings.Replace(reg, anchor, anchor+"  - id: MGT-002\n    reason: \"x\"\n", 1))
	if ps := compareReal(t, h); !hasProblem(ps, "no new amended/retired MGT-001 record") {
		t.Fatalf("a record for another contract excused the shrink: %v", ps)
	}
}

// The absolute rules fail closed on a harness with nothing to fingerprint.
func TestEvidence_Fingerprint_VacuousHarnessFails(t *testing.T) {
	if ps := CheckHarness(nil); !hasProblem(ps, "no harness files") {
		t.Fatalf("an absent harness passed: %v", ps)
	}
	reg := realHarness(t).RegistryHead
	only := map[string][]byte{"mgmt_surface_x_test.go": []byte("package main\n\nfunc TestManagementSurfaceConformance(t *testing.T) {}\n")}
	ps := CheckHarness(&HarnessInput{Head: only, RegistryHead: reg})
	for _, want := range []string{"declares 0 requireSound methods", "does not call requireSound", "no assertion site in any phase"} {
		if !hasProblem(ps, want) {
			t.Errorf("%q not reported for a harness without assertions: %v", want, ps)
		}
	}
	bad := map[string][]byte{"mgmt_surface_x_test.go": []byte("package main\n\nfunc (")}
	if ps := CheckHarness(&HarnessInput{Head: bad, RegistryHead: reg}); !hasProblem(ps, "does not parse") {
		t.Fatalf("an unparsable harness passed: %v", ps)
	}
}
