package compliance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// Adversarial fixtures: each test introduces exactly one violation into an
// otherwise sound registry or tree and requires the gate to name it, and the
// baseline test requires the unmodified fixture to pass, so no check is
// passing or failing vacuously.

var fixtureDay = time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)

const fixtureGoMod = `module example.test/product

go 1.25

require (
	example.test/alpha v1.0.0
	example.test/beta v1.2.0 // indirect
)
`

func fixtureRegistry() *Registry {
	return &Registry{
		Policy: Policy{
			Version: 1,
			Licenses: LicensePolicy{
				Allowed:     []string{"MIT", "Apache-2.0"},
				Conditional: []ConditionalLicense{{SPDX: "MPL-2.0", Condition: "unmodified"}},
				Denied:      append([]string{}, MandatoryDenied...),
			},
			ModuleRoots: []ModuleRoot{{ID: "product", Path: "go.mod", Product: true, Note: "the product"}},
			Egress: EgressPolicy{
				ExcludeDirs:         []string{"test"},
				Files:               []string{"docker-compose.yml"},
				IgnoredHostSuffixes: []string{"example.com"},
			},
			Profiles: []Profile{
				{ID: "dev", Channels: []string{"container"}, Note: "development"},
				{ID: "commercial", Channels: []string{"container"}, Strict: true, Note: "sold"},
			},
		},
		Modules: Modules{Version: 1, Modules: []Module{
			{Path: "example.test/alpha", License: "MIT"},
			{Path: "example.test/beta", License: "Apache-2.0"},
		}},
		Suppliers: Suppliers{Version: 1, Suppliers: []Supplier{{
			ID: "SUP-FEED", Name: "A feed", Kind: "dataset", Source: "https://feed.vendor.test/list",
			License: "CC0-1.0", TermsURL: "https://feed.vendor.test/terms", UseMode: "customer-download",
			DefaultEnabled: true, CommercialUse: "permitted", Redistribution: "not-applicable",
			Images: []string{"vendor/scanner"}, Channels: []string{"container"},
			Evidence: []string{"terms read"}, Reviewed: "2026-12-01", Owner: "engineering", Approval: "approved",
		}}},
		Egress: Egress{Version: 1, Hosts: []EgressHost{
			{Host: "feed.vendor.test", Class: "feed-sync", Supplier: "SUP-FEED", DefaultOn: true, Control: "feed_enabled=false"},
		}},
		Exceptions: Exceptions{Version: 1},
		Findings: Findings{Version: 1, Findings: []Finding{{
			ID: "F-1", OriginalRef: fixtureAllRefs(), Title: "t", Component: "c", Evidence: []string{"e"}, Commit: "abc",
			Verified: "2026-12-23", Exposure: "x", Reachability: "r", Remediation: "m",
			Severity: "P1", Confidence: "high", Disposition: "CONFIRMED",
		}}},
		Audit: fixtureAudit(),
	}
}

// fixtureAudit maps every original finding onto the fixture's one entry.
func fixtureAudit() AuditMap {
	a := AuditMap{Version: 1, Source: AuditSource{
		Report: "report.html", Evidence: "evidence.zip", Dated: "2026-12-23",
		Baseline: []string{"main abc"}, Limits: "read through search only",
	}}
	for n := 1; n <= OriginalAuditFindings; n++ {
		a.Originals = append(a.Originals, Original{
			Ref: originalRef(n), Priority: "P1", Title: "original", Findings: []string{"F-1"},
			Assessment: "agreed", Note: "same conclusion",
		})
	}
	return a
}

func fixtureAllRefs() string {
	refs := make([]string, 0, OriginalAuditFindings)
	for n := 1; n <= OriginalAuditFindings; n++ {
		refs = append(refs, originalRef(n))
	}
	return strings.Join(refs, ", ")
}

func fixtureTree() fstest.MapFS {
	return fstest.MapFS{
		"go.mod":             {Data: []byte(fixtureGoMod)},
		"feed.go":            {Data: []byte("package p\n\n// see https://comment.only.test/\nconst feedURL = \"https://feed.vendor.test/list\"\n")},
		"feed_test.go":       {Data: []byte("package p\n\nconst testURL = \"https://only.in.tests.test/\"\n")},
		"test/driver.go":     {Data: []byte("package d\n\nconst u = \"https://excluded.dir.test/\"\n")},
		"docker-compose.yml": {Data: []byte("services:\n  scanner:\n    image: vendor/scanner:1.4\n    # image: commented/out:1\n")},
	}
}

// gate runs every tree-level check, as `compliancecheck verify` does.
func gate(t *testing.T, r *Registry, tree fstest.MapFS) []string {
	t.Helper()
	problems := Validate(r, fixtureDay)
	mods, err := CheckModules(r, tree)
	if err != nil {
		t.Fatal(err)
	}
	sightings, err := ScanEgress(&r.Policy.Egress, tree)
	if err != nil {
		t.Fatal(err)
	}
	images, err := CheckImages(r, tree)
	if err != nil {
		t.Fatal(err)
	}
	problems = append(problems, mods...)
	problems = append(problems, CheckEgress(r, sightings, tree)...)
	return append(problems, images...)
}

func wantProblem(t *testing.T, problems []string, fragment string) {
	t.Helper()
	for _, p := range problems {
		if strings.Contains(p, fragment) {
			return
		}
	}
	t.Fatalf("the gate did not report %q; it reported:\n  %s", fragment, strings.Join(problems, "\n  "))
}

func TestGate_SoundFixturePasses(t *testing.T) {
	if p := gate(t, fixtureRegistry(), fixtureTree()); len(p) != 0 {
		t.Fatalf("a sound registry and tree must pass; got:\n  %s", strings.Join(p, "\n  "))
	}
}

func TestGate_UndeclaredDependency(t *testing.T) {
	tree := fixtureTree()
	tree["go.mod"] = &fstest.MapFile{Data: []byte(strings.Replace(fixtureGoMod, ")", "\texample.test/newdep v0.1.0\n)", 1))}
	wantProblem(t, gate(t, fixtureRegistry(), tree), "requires example.test/newdep, which has no entry")
}

func TestGate_StaleDeclaration(t *testing.T) {
	r := fixtureRegistry()
	r.Modules.Modules = append(r.Modules.Modules, Module{Path: "example.test/gone", License: "MIT"})
	wantProblem(t, gate(t, r, fixtureTree()), "declares example.test/gone, which no product go.mod requires")
}

func TestGate_NewModuleRootIsUnclassified(t *testing.T) {
	tree := fixtureTree()
	tree["cmd/agent/go.mod"] = &fstest.MapFile{Data: []byte("module agent\n")}
	wantProblem(t, gate(t, fixtureRegistry(), tree), "cmd/agent/go.mod is a Go module the policy does not list")
}

func TestGate_DeniedAndUnlistedLicenses(t *testing.T) {
	for license, want := range map[string]string{
		"GPL-3.0-only":         "license GPL-3.0-only is denied by policy",
		"MIT AND GPL-2.0-only": "is denied by policy",
		"WTFPL":                "is not in the policy's allowed, conditional or denied sets",
	} {
		r := fixtureRegistry()
		r.Modules.Modules[0].License = license
		wantProblem(t, gate(t, r, fixtureTree()), want)
	}
	// A dual license the licensee may choose from is as good as its best
	// alternative, and a conditional license passes.
	for _, license := range []string{"GPL-2.0-only OR MIT", "MPL-2.0"} {
		r := fixtureRegistry()
		r.Modules.Modules[0].License = license
		if p := gate(t, r, fixtureTree()); len(p) != 0 {
			t.Errorf("license %q must pass; got %v", license, p)
		}
	}
}

func TestGate_PolicyWeakening(t *testing.T) {
	r := fixtureRegistry()
	r.Policy.Licenses.Denied = r.Policy.Licenses.Denied[1:] // drop GPL-2.0-only
	r.Policy.Licenses.Allowed = append(r.Policy.Licenses.Allowed, "GPL-2.0-only")
	wantProblem(t, gate(t, r, fixtureTree()), `"GPL-2.0-only" must stay in licenses.denied`)

	r = fixtureRegistry()
	r.Policy.Profiles[1].Strict = false
	wantProblem(t, gate(t, r, fixtureTree()), "no strict profile is defined")
}

func TestGate_ExceptionRules(t *testing.T) {
	base := Exception{
		ID: "EXC-1", Kind: "module-license", Target: "example.test/alpha", Reason: "r", Evidence: "e",
		Owner: "o", ApprovedBy: "a", Reviewed: "2026-12-01", Expires: "2027-03-01", Review: "quarterly",
	}
	denied := func() *Registry {
		r := fixtureRegistry()
		r.Modules.Modules[0].License = "GPL-3.0-only"
		return r
	}

	// A complete, current exception suspends the fast check for its target.
	r := denied()
	r.Exceptions.Exceptions = []Exception{base}
	if p := gate(t, r, fixtureTree()); len(p) != 0 {
		t.Fatalf("a valid exception must suspend the check; got %v", p)
	}

	expired := base
	expired.Expires = "2026-12-22"
	r = denied()
	r.Exceptions.Exceptions = []Exception{expired}
	wantProblem(t, gate(t, r, fixtureTree()), "EXC-1: expired on 2026-12-22")

	permanent := base
	permanent.Expires = "2099-01-01"
	r = denied()
	r.Exceptions.Exceptions = []Exception{permanent}
	wantProblem(t, gate(t, r, fixtureTree()), "exceptions are not permanent")

	blanket := base
	blanket.Target = "example.test/*"
	r = denied()
	r.Exceptions.Exceptions = []Exception{blanket}
	wantProblem(t, gate(t, r, fixtureTree()), "an exception names one exact target")

	unowned := base
	unowned.ApprovedBy = ""
	r = denied()
	r.Exceptions.Exceptions = []Exception{unowned}
	wantProblem(t, gate(t, r, fixtureTree()), "approved_by is required")

	// An exception for another module does not cover this one.
	other := base
	other.Target = "example.test/beta"
	r = denied()
	r.Exceptions.Exceptions = []Exception{other}
	wantProblem(t, gate(t, r, fixtureTree()), "example.test/alpha: license GPL-3.0-only is denied")
}

func TestGate_NewUndeclaredEndpoint(t *testing.T) {
	tree := fixtureTree()
	tree["telemetry.go"] = &fstest.MapFile{Data: []byte("package p\n\nvar beacon = \"https://Collector.Vendor.test/v1/ping?id=1\"\n")}
	wantProblem(t, gate(t, fixtureRegistry(), tree), "telemetry.go:3 names host collector.vendor.test")

	// Also in a shipped non-Go file.
	tree = fixtureTree()
	tree["docker-compose.yml"] = &fstest.MapFile{Data: []byte("services:\n  scanner:\n    image: vendor/scanner:1\n    environment:\n      - MIRROR=https://mirror.vendor.test/db\n")}
	wantProblem(t, gate(t, fixtureRegistry(), tree), "docker-compose.yml:5 names host mirror.vendor.test")
}

func TestGate_ScanIgnoresWhatCustomersDoNotReceive(t *testing.T) {
	r := fixtureRegistry()
	sightings, err := ScanEgress(&r.Policy.Egress, fixtureTree())
	if err != nil {
		t.Fatal(err)
	}
	if len(sightings) != 1 || sightings[0].Host != "feed.vendor.test" {
		t.Fatalf("the scan must see exactly the shipped string literal, not comments, tests, excluded directories or placeholders; got %+v", sightings)
	}
}

func TestGate_StaleEndpointDeclaration(t *testing.T) {
	r := fixtureRegistry()
	r.Egress.Hosts = append(r.Egress.Hosts, EgressHost{Host: "gone.vendor.test", Class: "reference"})
	wantProblem(t, gate(t, r, fixtureTree()), "declares host gone.vendor.test, which no scanned file names")

	r = fixtureRegistry()
	r.Egress.Hosts = append(r.Egress.Hosts, EgressHost{Host: "pinned.vendor.test", Class: "reference", SeenIn: "feed.go"})
	wantProblem(t, gate(t, r, fixtureTree()), "as seen in feed.go, which does not contain it")
}

func TestGate_UnauthorizedSupplier(t *testing.T) {
	// An endpoint attributed to a supplier the register does not know.
	r := fixtureRegistry()
	r.Egress.Hosts[0].Supplier = "SUP-NOBODY"
	wantProblem(t, gate(t, r, fixtureTree()), `supplier "SUP-NOBODY" is not in suppliers.yaml`)

	// A dialed endpoint with no stated way to turn it off.
	r = fixtureRegistry()
	r.Egress.Hosts[0].Control = ""
	wantProblem(t, gate(t, r, fixtureTree()), "control is required")

	// A third-party image no supplier declares.
	tree := fixtureTree()
	tree["docker-compose.yml"] = &fstest.MapFile{Data: []byte("services:\n  db:\n    image: registry.vendor.test:5000/other/db:9@sha256:abc\n")}
	wantProblem(t, gate(t, fixtureRegistry(), tree), "references image registry.vendor.test:5000/other/db")
}

func TestGate_ApprovalCannotGrandfatherAnUnknownRight(t *testing.T) {
	for _, mutate := range []func(*Supplier){
		func(s *Supplier) { s.CommercialUse = "unverified" },
		func(s *Supplier) { s.CommercialUse = "requires-license" },
		func(s *Supplier) { s.Evidence = nil },
		func(s *Supplier) { s.TermsURL = "" },
		func(s *Supplier) { s.UseMode, s.Redistribution = "embedded", "unverified" },
		func(s *Supplier) {
			s.CommercialUse, s.Attribution, s.ConditionsMet = "permitted-with-conditions", "credit the vendor", false
		},
	} {
		r := fixtureRegistry()
		mutate(&r.Suppliers.Suppliers[0])
		wantProblem(t, gate(t, r, fixtureTree()), `approval "approved"`)
	}
	r := fixtureRegistry()
	r.Suppliers.Suppliers[0].Expires = "2026-12-01"
	wantProblem(t, gate(t, r, fixtureTree()), "the record expired on 2026-12-01")
}

func TestGate_MissingCorrespondingSourceRecord(t *testing.T) {
	r := fixtureRegistry()
	s := &r.Suppliers.Suppliers[0]
	s.Kind, s.License, s.UseMode, s.Redistribution, s.Approval = "os", "MIT AND GPL-2.0-only", "embedded", "permitted", "baseline"
	wantProblem(t, gate(t, r, fixtureTree()), "has no source_obligation")
	s.SourceObligation = "written offer, three years, exact package versions"
	if p := gate(t, r, fixtureTree()); len(p) != 0 {
		t.Fatalf("a recorded source obligation must pass; got %v", p)
	}
}

func TestGate_FindingClosureNeedsEvidence(t *testing.T) {
	r := fixtureRegistry()
	r.Findings.Findings[0].Disposition = "VERIFIED_CLOSED"
	wantProblem(t, gate(t, r, fixtureTree()), "VERIFIED_CLOSED needs the closing pr and independent closure evidence")
	r.Findings.Findings[0].Disposition = "EXTERNAL_LICENSE_REQUIRED"
	wantProblem(t, gate(t, r, fixtureTree()), "needs `external`")
	r.Findings.Findings[0].Disposition = "DONE"
	wantProblem(t, gate(t, r, fixtureTree()), `disposition "DONE" is not one of`)
}

func TestRelease_BaselineIsNotAuthorization(t *testing.T) {
	blocked := func(r *Registry) []Blocker {
		b, err := ReleaseBlockers(r, "commercial")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if b := blocked(fixtureRegistry()); len(b) != 0 {
		t.Fatalf("an established right must not block: %v", b)
	}

	r := fixtureRegistry()
	s := &r.Suppliers.Suppliers[0]
	s.CommercialUse, s.Approval = "unverified", "baseline"
	if p := Validate(r, fixtureDay); len(p) != 0 {
		t.Fatalf("a baseline record of an unknown right is a valid record: %v", p)
	}
	if b := blocked(r); len(b) != 1 || b[0].Supplier != "SUP-FEED" {
		t.Fatalf("an unverified default-on supplier must block the strict profile; got %v", b)
	}
	// No exception reaches the release check.
	r.Exceptions.Exceptions = []Exception{{
		ID: "EXC-1", Kind: "egress-host", Target: "feed.vendor.test", Reason: "r", Evidence: "e", Owner: "o",
		ApprovedBy: "a", Reviewed: "2026-12-01", Expires: "2027-03-01", Review: "q",
	}}
	if b := blocked(r); len(b) != 1 {
		t.Fatalf("an exception must not unblock a release; got %v", b)
	}
	// The non-strict profile is not blocked: development continues.
	if b, _ := ReleaseBlockers(r, "dev"); len(b) != 0 {
		t.Fatalf("a non-strict profile must not be blocked: %v", b)
	}
	// Off by default and not conveyed by Culvert: the operator brings the right.
	s.DefaultEnabled = false
	if b := blocked(r); len(b) != 0 {
		t.Fatalf("an operator-enabled, customer-side supplier must not block: %v", b)
	}
	// Conveyed by Culvert: blocks even when off by default.
	s.UseMode, s.CommercialUse, s.Redistribution = "embedded", "permitted", "unverified"
	if b := blocked(r); len(b) != 1 {
		t.Fatalf("an embedded supplier with an unverified redistribution right must block: %v", b)
	}
	// A conditional right whose conditions the product does not meet.
	s.Redistribution, s.Attribution, s.ConditionsMet = "permitted-with-conditions", "credit", false
	if b := blocked(r); len(b) != 1 || !strings.Contains(b[0].Reason, "conditions are not met") {
		t.Fatalf("unmet license conditions must block: %v", b)
	}
	s.ConditionsMet = true
	if b := blocked(r); len(b) != 0 {
		t.Fatalf("met conditions must not block: %v", b)
	}
	if _, err := ReleaseBlockers(r, "nope"); err == nil {
		t.Fatal("an unknown profile must be an error, not an empty verdict")
	}
}

func TestClassifyLicense(t *testing.T) {
	for want, text := range map[string]string{
		"MIT":           "Permission is hereby granted, free of charge, to any person obtaining a copy of this software",
		"Apache-2.0":    "Apache License\nVersion 2.0, January 2004",
		"BSD-3-Clause":  "Redistribution and use in source and binary forms ... Neither the name of the copyright holder",
		"BSD-2-Clause":  "Redistribution and use in source and binary forms, with or without modification, are permitted",
		"ISC":           "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee",
		"MPL-2.0":       "Mozilla Public License Version 2.0",
		"GPL-3.0-only":  "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007",
		"GPL-2.0-only":  "GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991",
		"AGPL-3.0-only": "GNU AFFERO GENERAL PUBLIC LICENSE Version 3",
		"LGPL-3.0-only": "GNU LESSER GENERAL PUBLIC LICENSE Version 3",
		"UNKNOWN":       "All rights reserved. Contact sales.",
	} {
		if got := ClassifyLicense(text); got != want {
			t.Errorf("ClassifyLicense(%q) = %s, want %s", text, got, want)
		}
	}
}

// A changed license: the module's text no longer reads as what was declared.
func TestModuleLicense_ChangedLicenseIsVisible(t *testing.T) {
	cache := t.TempDir()
	dir := filepath.Join(cache, "example.test", "alpha@v1.0.0")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	write := func(text string) {
		if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mod := BinaryModule{Path: "example.test/alpha", Version: "v1.0.0"}
	write("Permission is hereby granted, free of charge, to any person obtaining a copy")
	if got, err := ModuleLicense(mod, cache, "."); err != nil || got != "MIT" {
		t.Fatalf("got %s, %v", got, err)
	}
	write("GNU GENERAL PUBLIC LICENSE Version 3")
	if got, _ := ModuleLicense(mod, cache, "."); got != "GPL-3.0-only" {
		t.Fatalf("a relicensed module must read as its new license, got %s", got)
	}
	if _, err := ModuleLicense(BinaryModule{Path: "example.test/absent", Version: "v1.0.0"}, cache, "."); err == nil {
		t.Fatal("a module whose source is absent must be an error, never a silent pass")
	}
}

func fixtureBinary() *BinaryInfo {
	return &BinaryInfo{GoVersion: "go1.99.0", Main: "example.test/product", Deps: []BinaryModule{
		{Path: "example.test/alpha", Version: "v1.0.0"},
		{Path: "example.test/beta", Version: "v1.2.0"},
	}}
}

func TestBinary_UndeclaredOrDeniedModule(t *testing.T) {
	r := fixtureRegistry()
	if p := CheckBinary(r, fixtureBinary()); len(p) != 0 {
		t.Fatalf("a binary of declared modules must pass: %v", p)
	}
	bi := fixtureBinary()
	bi.Deps = append(bi.Deps, BinaryModule{Path: "example.test/smuggled", Version: "v0.0.1"})
	wantProblem(t, CheckBinary(r, bi), "the binary links example.test/smuggled v0.0.1, which go-modules.yaml does not declare")

	// The artifact check takes no exception.
	r.Modules.Modules[0].License = "GPL-3.0-only"
	r.Exceptions.Exceptions = []Exception{{Kind: "module-license", Target: "example.test/alpha"}}
	wantProblem(t, CheckBinary(r, fixtureBinary()), "under GPL-3.0-only, which the policy classes as denied")
}

func TestNotices_GenerateAndVerify(t *testing.T) {
	cache, goRoot := t.TempDir(), t.TempDir()
	put := func(dir, name, text string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	alpha := filepath.Join(cache, "example.test", "alpha@v1.0.0")
	beta := filepath.Join(cache, "example.test", "beta@v1.2.0")
	put(goRoot, "LICENSE", "Redistribution and use in source and binary forms ... Neither the name of Google")
	put(alpha, "LICENSE", "Copyright Alpha Authors\nPermission is hereby granted, free of charge, to any person obtaining a copy")
	put(beta, "LICENSE", "Apache License\nVersion 2.0")
	put(beta, "NOTICE", "Beta includes software developed by Someone.")

	r, bi := fixtureRegistry(), fixtureBinary()
	text, err := GenerateNotices(r, bi, "product", cache, goRoot, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Copyright Alpha Authors", "Beta includes software developed by Someone.", "==== example.test/beta v1.2.0", "==== Go standard library and runtime go1.99.0"} {
		if !strings.Contains(text, want) {
			t.Errorf("the notices lack %q", want)
		}
	}
	if p := VerifyNotices(r, text, bi); len(p) != 0 {
		t.Fatalf("the notices of a binary must verify against it: %v", p)
	}

	// Missing attribution: one component cut from the notices.
	cut := strings.Replace(text, "==== example.test/alpha v1.0.0", "==== something else", 1)
	wantProblem(t, VerifyNotices(r, cut, bi), "do not cover example.test/alpha v1.0.0")

	// A table of contents is not a notice: headers kept, every text removed.
	var bare []string
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "==== ") {
			bare = append(bare, l)
		}
	}
	wantProblem(t, VerifyNotices(r, strings.Join(bare, "\n"), bi), "example.test/alpha v1.0.0, which the binary links does not state the declared license MIT")

	// The license line kept, the license text removed.
	stripped := strings.Replace(text, "Permission is hereby granted, free of charge, to any person obtaining a copy", "", 1)
	wantProblem(t, VerifyNotices(r, stripped, bi), "example.test/alpha v1.0.0, which the binary links reproduces no text that reads as MIT")

	// The stated license rewritten to something the registry does not declare.
	relabeled := strings.Replace(text, "==== example.test/beta v1.2.0\nLicense: Apache-2.0", "==== example.test/beta v1.2.0\nLicense: MIT", 1)
	wantProblem(t, VerifyNotices(r, relabeled, bi), "example.test/beta v1.2.0, which the binary links does not state the declared license Apache-2.0")

	// The notices of another build: a module at a different version.
	rebuilt := fixtureBinary()
	rebuilt.Deps[1].Version = "v1.3.0"
	wantProblem(t, VerifyNotices(r, text, rebuilt), "do not cover example.test/beta v1.3.0")

	// Missing license bundle: a linked module that ships no license file.
	if err := os.Remove(filepath.Join(alpha, "LICENSE")); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateNotices(r, bi, "product", cache, goRoot, "."); err == nil || !strings.Contains(err.Error(), "no license file") {
		t.Fatalf("a module with no license file must fail generation, got %v", err)
	}

	// Changed license: the text no longer reads as the declaration.
	put(alpha, "LICENSE", "GNU GENERAL PUBLIC LICENSE Version 3")
	if _, err := GenerateNotices(r, bi, "product", cache, goRoot, "."); err == nil || !strings.Contains(err.Error(), "reads as the declared license MIT") {
		t.Fatalf("a license text that contradicts its declaration must fail generation, got %v", err)
	}
}

func TestArtifact_DigestMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(path, []byte("release bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := FileDigest(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckDigest(path, "sha256:"+sum); err != nil {
		t.Fatalf("the artifact's own digest must verify: %v", err)
	}
	if err := os.WriteFile(path, []byte("other bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckDigest(path, sum); err == nil || !strings.Contains(err.Error(), "not the artifact being released") {
		t.Fatalf("a different artifact must be refused, got %v", err)
	}
}

func TestPackages_UndeclaredApplianceOrImagePackage(t *testing.T) {
	declared, err := ReadPackageList(strings.NewReader("# appliance guest\nbusybox 1.37\nmusl 1.2\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	actual, _ := ReadPackageList(strings.NewReader("busybox\nmusl\n"))
	if p := CheckPackages(declared, actual); len(p) != 0 {
		t.Fatalf("a matching inventory must pass: %v", p)
	}
	actual["open-vm-tools"] = true
	wantProblem(t, CheckPackages(declared, actual), "contains package open-vm-tools, which the declared inventory does not list")
	delete(actual, "open-vm-tools")
	delete(actual, "musl")
	wantProblem(t, CheckPackages(declared, actual), "lists package musl, which the artifact does not contain")
}

func TestLoad_RejectsUnknownKeys(t *testing.T) {
	files := fstest.MapFS{}
	for _, name := range []string{PolicyFile, ModulesFile, SuppliersFile, EgressFile, ExceptionsFile, FindingsFile, AuditFile} {
		files[name] = &fstest.MapFile{Data: []byte("version: 1\n")}
	}
	if _, err := Load(files); err != nil {
		t.Fatalf("minimal files must parse: %v", err)
	}
	files[SuppliersFile] = &fstest.MapFile{Data: []byte("version: 1\nsuppliers:\n  - id: X\n    comercial_use: permitted\n")}
	if _, err := Load(files); err == nil {
		t.Fatal("a misspelled key must be an error, not an absent field")
	}
}

func TestImageRepo(t *testing.T) {
	for in, want := range map[string]string{
		"clamav/clamav:1.4":                       "clamav/clamav",
		"quay.io/coreos/etcd:v3.6.13":             "quay.io/coreos/etcd",
		"registry.test:5000/a/b":                  "registry.test:5000/a/b",
		"registry.test:5000/a/b:1@sha256:deadbee": "registry.test:5000/a/b",
		"culvert": "culvert",
	} {
		if got := ImageRepo(in); got != want {
			t.Errorf("ImageRepo(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestAdversarial_LicenseExpressionGrouping pins SPDX precedence: AND binds
// tighter than OR, parentheses group, and nothing unparsable passes.
func TestAdversarial_LicenseExpressionGrouping(t *testing.T) {
	pol := &fixtureRegistry().Policy
	for expr, want := range map[string]string{
		"MIT":                                    "allowed",
		"MIT OR GPL-3.0-only":                    "allowed",
		"MIT AND GPL-3.0-only":                   "denied",
		"GPL-3.0-only AND (MIT OR Apache-2.0)":   "denied",
		"(MIT OR Apache-2.0) AND GPL-3.0-only":   "denied",
		"(GPL-3.0-only AND MIT) OR Apache-2.0":   "allowed",
		"MIT AND (MPL-2.0 OR GPL-3.0-only)":      "conditional",
		"(MIT OR (Apache-2.0 AND GPL-3.0-only))": "allowed",
		"GPL-3.0-only WITH Classpath-exception":  "unlisted",
		"(MIT":                                   "unlisted",
		"MIT)":                                   "unlisted",
		"MIT OR":                                 "unlisted",
		"MIT Apache-2.0":                         "unlisted",
		"":                                       "unlisted",
	} {
		if got := pol.licenseStanding(expr); got != want {
			t.Errorf("licenseStanding(%q) = %s, want %s", expr, got, want)
		}
	}
}
