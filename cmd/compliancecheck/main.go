// Command compliancecheck runs the Legal Compliance Gate.
//
//	compliancecheck verify
//	    Tree level: validate the registry under compliance/ and check it
//	    against the product go.mod files and the hosts shipped files name.
//	    The same checks run as ordinary tests in internal/compliance.
//
//	compliancecheck egress
//	    Print every host a shipped file names, with one sighting each.
//
//	compliancecheck licenses [-modcache dir]
//	    Deep level: read the license text of the exact version of every
//	    declared module from the module cache and compare it with the
//	    declaration.
//
//	compliancecheck frontend [-propose]
//	    Print what the built admin UI bundle contains, from the build's own
//	    inventory (frontend/bundle-inventory.json): every npm package with
//	    its version, declared license, the license its text reads as and the
//	    policy's standing. With -propose, print a frontend-packages.yaml
//	    entry for every bundled package that has none.
//
//	compliancecheck propose [-modcache dir]
//	    Print a go-modules.yaml entry for every required module that has
//	    none, with the license its text reads as. A proposal is a starting
//	    point for review, not a decision: UNKNOWN stays UNKNOWN.
//
//	compliancecheck binary <file>...
//	    Artifact level: refuse a built binary that links an undeclared module
//	    or one whose license the policy does not allow. For a binary that
//	    embeds files, the embedded admin UI bundle and the embedded files'
//	    third-party components are read from the tree it was built from and
//	    held to the same rule (and so they are for the next four commands).
//
//	compliancecheck notices -binary <file> [-name n] [-o out] [-modcache dir]
//	    Write the third-party notices for a built binary.
//
//	compliancecheck verify-notices -binary <file> -notices <file>
//	    Refuse a notices file that does not cover every module the binary
//	    links at the linked version.
//
//	compliancecheck packages -declared <file> -actual <file>
//	    Distribution level: refuse an image or appliance guest whose package
//	    inventory (one package name per line) differs from the declared one.
//
//	compliancecheck release -profile <id> [-json out] [-artifact file=sha256]...
//	    Preliminary eligibility: refuse a distribution profile while a
//	    supplier it conveys has no established commercial right. It reads
//	    the registry only and authorizes no artifact.
//
//	compliancecheck approve -profile <id> -artifact <file> -expected-digest <sha256>
//	        -notices <file> -source-revision <commit> -o <verdict.json> [-require-approval]
//	    Final, artifact-bound verdict for one Go binary: its digest against
//	    the build evidence, its linked modules, its notices, its source
//	    obligations and the profile's supplier approvals, bound to the
//	    registry content and the commit. Fails when the file is not
//	    verified; with -require-approval also when distribution under the
//	    profile is not approved.
//
//	compliancecheck verify-verdict -verdict <file> -artifact <file> -profile <id> [-require-approval]
//	    Refuse a verdict issued for another file, another profile or an
//	    earlier registry.
//
// Run from the repository root. Exit 1 on a finding, 2 on a usage error. See
// compliance/README.md.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/KidCarmi/Culvert/internal/compliance"
)

const registryDir = "compliance"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: compliancecheck verify | egress | licenses | propose | frontend | binary | notices | verify-notices | packages | release | approve | verify-verdict | dashboard")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "compliancecheck:", err)
		os.Exit(1)
	}
}

func run(cmd string, args []string, out io.Writer) error {
	reg, err := compliance.Load(os.DirFS(registryDir))
	if err != nil {
		return err
	}
	switch cmd {
	case "verify":
		return runVerify(reg, out)
	case "egress":
		return runEgress(reg, out)
	case "licenses":
		return runLicenses(reg, args, out)
	case "propose":
		return runPropose(reg, args, out)
	case "frontend":
		return runFrontend(reg, args, out)
	case "binary":
		return runBinary(reg, args, out)
	case "notices":
		return runNotices(reg, args, out)
	case "verify-notices":
		return runVerifyNotices(reg, args, out)
	case "packages":
		return runPackages(args, out)
	case "release":
		return runRelease(reg, args, out)
	case "approve":
		return runApprove(reg, args, out)
	case "verify-verdict":
		return runVerifyVerdict(reg, args, out)
	case "dashboard":
		return runDashboard(reg, args, out)
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func report(what string, problems []string) error {
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("%s: %d problem(s):\n  - %s", what, len(problems), strings.Join(problems, "\n  - "))
}

func runVerify(reg *compliance.Registry, out io.Writer) error {
	root := os.DirFS(".")
	problems := compliance.Validate(reg, time.Now().UTC())
	mods, err := compliance.CheckModules(reg, root)
	if err != nil {
		return err
	}
	problems = append(problems, mods...)
	sightings, err := compliance.ScanEgress(&reg.Policy.Egress, root)
	if err != nil {
		return err
	}
	problems = append(problems, compliance.CheckEgress(reg, sightings, root)...)
	images, err := compliance.CheckImages(reg, root)
	if err != nil {
		return err
	}
	problems = append(problems, images...)
	inv, err := compliance.ReadBundleInventory(root)
	if err != nil {
		return err
	}
	bundle, err := compliance.CheckBundle(reg, inv, root)
	if err != nil {
		return err
	}
	problems = append(problems, bundle...)
	assets, err := compliance.CheckAssets(reg, root)
	if err != nil {
		return err
	}
	problems = append(problems, assets...)
	if err := report("legal compliance gate", problems); err != nil {
		return err
	}
	say(out, "legal compliance gate: %d modules, %d bundled npm packages, %d embedded files, %d suppliers, %d hosts, %d exceptions, %d findings: ok\n",
		len(reg.Modules.Modules), len(inv.Packages), len(reg.Assets.Assets), len(reg.Suppliers.Suppliers), len(reg.Egress.Hosts),
		len(reg.Exceptions.Exceptions), len(reg.Findings.Findings))
	sayOpenItems(reg, out)
	return nil
}

// sayOpenItems prints what the asset register records as not established.
// They are tracked unknowns, not passes.
func sayOpenItems(reg *compliance.Registry, out io.Writer) {
	open := compliance.OpenItems(reg)
	if len(open) == 0 {
		return
	}
	say(out, "open items in %s (not established; reported, not assumed):\n", compliance.AssetsFile)
	for _, o := range open {
		say(out, "  - %s\n", o)
	}
}

// loadBinary reads a built binary and, from the tree it was built from, the
// third-party material it embeds. It refuses when that material cannot be
// established: an embedded file with no record, or a bundle whose inventory
// is missing, stale or undeclared.
func loadBinary(reg *compliance.Registry, path string) (*compliance.BinaryInfo, error) {
	bi, err := compliance.ReadBinary(path)
	if err != nil {
		return nil, err
	}
	embedded, problems, err := compliance.ResolveEmbedded(reg, os.DirFS("."), bi.Main)
	if err != nil {
		return nil, err
	}
	if err := report("files embedded in "+path, problems); err != nil {
		return nil, err
	}
	bi.Embedded = embedded
	return bi, nil
}

// runFrontend reports what the built admin UI bundle contains.
func runFrontend(reg *compliance.Registry, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("frontend", flag.ContinueOnError)
	propose := fs.Bool("propose", false, "print a frontend-packages.yaml entry for every undeclared bundled package")
	if err := fs.Parse(args); err != nil {
		return err
	}
	root := os.DirFS(".")
	inv, err := compliance.ReadBundleInventory(root)
	if err != nil {
		return err
	}
	if *propose {
		for _, p := range compliance.ProposeFrontend(reg, inv) {
			say(out, "  - name: %q\n    license: %s\n", p.Name, p.License)
		}
		return nil
	}
	lines, locked, err := compliance.BundleReport(reg, inv, root)
	if err != nil {
		return err
	}
	devOnly := 0
	for _, l := range lines {
		note := ""
		if l.DevOnly {
			devOnly++
			note = "\t(development-only in the lockfile)"
		}
		say(out, "%s\t%s\tdeclared %s\ttext reads as %s\t%s\t%d modules\t%d bytes%s\n",
			l.Name, l.Version, l.Declared, l.Read, l.Standing, l.Modules, l.Bytes, note)
	}
	say(out, "%d npm packages in the built bundle (%d of them development-only in the lockfile); %s pins %d package names; %d bundle files; %d first-party modules\n",
		len(lines), devOnly, compliance.FrontendLockfile, locked, len(inv.Files), inv.AppModules)
	problems, err := compliance.CheckBundle(reg, inv, root)
	if err != nil {
		return err
	}
	return report("admin UI bundle", problems)
}

func runEgress(reg *compliance.Registry, out io.Writer) error {
	sightings, err := compliance.ScanEgress(&reg.Policy.Egress, os.DirFS("."))
	if err != nil {
		return err
	}
	seen := map[string]int{}
	for _, s := range sightings {
		seen[s.Host]++
	}
	done := map[string]bool{}
	for _, s := range sightings {
		if !done[s.Host] {
			done[s.Host] = true
			say(out, "%s\t%d\t%s:%d\n", s.Host, seen[s.Host], s.File, s.Line)
		}
	}
	return nil
}

func goEnv(key string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b, err := exec.CommandContext(ctx, "go", "env", key).Output() // #nosec G204 -- fixed program, key is a constant at every call site
	if err != nil {
		return "", fmt.Errorf("go env %s: %w", key, err)
	}
	return strings.TrimSpace(string(b)), nil
}

func modCacheFlag(fs *flag.FlagSet) *string {
	return fs.String("modcache", "", "module cache directory (default: go env GOMODCACHE)")
}

func resolveModCache(v string) (string, error) {
	if v != "" {
		return v, nil
	}
	return goEnv("GOMODCACHE")
}

// runLicenses re-reads the license text of every module the product go.mod
// files require, at the required version, and compares it with the
// declaration. A module absent from the cache is an error, never a skip: a
// check that silently covers less than it claims is worse than none.
func runLicenses(reg *compliance.Registry, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("licenses", flag.ContinueOnError)
	mc := modCacheFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	modCache, err := resolveModCache(*mc)
	if err != nil {
		return err
	}
	declared := map[string]compliance.Module{}
	for _, m := range reg.Modules.Modules {
		declared[m.Path] = m
	}
	var problems []string
	checked := 0
	for _, root := range reg.Policy.ModuleRoots {
		if !root.Product {
			continue
		}
		data, err := os.ReadFile(root.Path)
		if err != nil {
			return err
		}
		reqs, err := compliance.Requirements(root.Path, data)
		if err != nil {
			return err
		}
		for _, q := range reqs {
			m, ok := declared[q.Path]
			if !ok {
				problems = append(problems, fmt.Sprintf("%s requires %s, which is not declared", root.Path, q.Path))
				continue
			}
			dir := compliance.BinaryModule{Path: q.Path, Version: q.Version}
			if q.Replace != "" {
				dir.Dir = filepath.Join(filepath.Dir(root.Path), q.Replace)
			}
			got, err := compliance.ModuleLicense(dir, modCache, ".")
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s %s: %v", q.Path, q.Version, err))
				continue
			}
			checked++
			if !strings.Contains(m.License, got) {
				problems = append(problems, fmt.Sprintf("%s %s: the license text reads as %s, the declaration says %s", q.Path, q.Version, got, m.License))
			}
		}
	}
	if err := report("license texts", problems); err != nil {
		return err
	}
	say(out, "license texts: %d module versions match their declarations\n", checked)
	return nil
}

func runBinary(reg *compliance.Registry, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("binary: name at least one built binary")
	}
	for _, path := range args {
		bi, err := loadBinary(reg, path)
		if err != nil {
			return err
		}
		if err := report(path, compliance.CheckBinary(reg, bi)); err != nil {
			return err
		}
		say(out, "%s: %s, %d linked modules, %d embedded third-party components, all declared and allowed\n", path, bi.GoVersion, len(bi.Deps), len(bi.Embedded))
	}
	return nil
}

func runNotices(reg *compliance.Registry, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("notices", flag.ContinueOnError)
	bin := fs.String("binary", "", "built binary to describe")
	name := fs.String("name", "", "product name for the preamble (default: the binary's file name)")
	dest := fs.String("o", "", "output file (default: stdout)")
	mc := modCacheFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bin == "" {
		return fmt.Errorf("notices: -binary is required")
	}
	bi, err := loadBinary(reg, *bin)
	if err != nil {
		return err
	}
	modCache, err := resolveModCache(*mc)
	if err != nil {
		return err
	}
	goRoot, err := goEnv("GOROOT")
	if err != nil {
		return err
	}
	if *name == "" {
		*name = filepath.Base(*bin)
	}
	text, err := compliance.GenerateNotices(reg, bi, *name, modCache, goRoot, ".")
	if err != nil {
		return err
	}
	if *dest == "" {
		_, err = io.WriteString(out, text)
		return err
	}
	return os.WriteFile(*dest, []byte(text), 0o644) // #nosec G306 -- a public notices file
}

func runVerifyNotices(reg *compliance.Registry, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-notices", flag.ContinueOnError)
	bin := fs.String("binary", "", "built binary")
	notices := fs.String("notices", "", "notices file shipped with it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bin == "" || *notices == "" {
		return fmt.Errorf("verify-notices: -binary and -notices are required")
	}
	bi, err := loadBinary(reg, *bin)
	if err != nil {
		return err
	}
	text, err := os.ReadFile(*notices)
	if err != nil {
		return err
	}
	if err := report(*notices, compliance.VerifyNotices(reg, string(text), bi)); err != nil {
		return err
	}
	say(out, "%s covers all %d modules %s links and all %d third-party components it embeds\n", *notices, len(bi.Deps), *bin, len(bi.Embedded))
	return nil
}

// releaseResult is the machine-readable release verdict.
type releaseResult struct {
	Profile  string   `json:"profile"`
	Eligible bool     `json:"eligible"`
	Blockers []string `json:"blockers"`
	Checked  string   `json:"checked"`
}

func runRelease(reg *compliance.Registry, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("release", flag.ContinueOnError)
	profile := fs.String("profile", "", "distribution profile from compliance/policy.yaml")
	jsonOut := fs.String("json", "", "also write the verdict as JSON to this file")
	var artifacts multiFlag
	fs.Var(&artifacts, "artifact", "file=sha256 of an artifact being released (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *profile == "" {
		return fmt.Errorf("release: -profile is required")
	}
	for _, a := range artifacts {
		path, want, ok := strings.Cut(a, "=")
		if !ok {
			return fmt.Errorf("release: -artifact wants file=sha256, got %q", a)
		}
		if err := compliance.CheckDigest(path, want); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	if err := report("registry", compliance.Validate(reg, now)); err != nil {
		return err
	}
	blockers, err := compliance.ReleaseBlockers(reg, *profile)
	if err != nil {
		return err
	}
	res := releaseResult{Profile: *profile, Eligible: len(blockers) == 0, Blockers: []string{}, Checked: now.Format(time.RFC3339)}
	for _, b := range blockers {
		res.Blockers = append(res.Blockers, b.String())
	}
	if *jsonOut != "" {
		data, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*jsonOut, append(data, '\n'), 0o644); err != nil { // #nosec G306 -- a public report
			return err
		}
	}
	if !res.Eligible {
		return report("profile "+*profile+" is NOT eligible for release", res.Blockers)
	}
	say(out, "profile %s: every covered supplier use is decided\n", *profile)
	return nil
}

// runApprove issues the final, artifact-bound verdict for one Go binary. It
// fails when the file is not verified. With -require-approval it also fails
// when the profile's supplier uses are not all approved; without it the
// verdict is still written and records that distribution is not approved.
func runApprove(reg *compliance.Registry, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	profile := fs.String("profile", "", "distribution profile from compliance/policy.yaml")
	artifact := fs.String("artifact", "", "the Go binary being released")
	name := fs.String("name", "", "artifact name recorded in the verdict (default: the file name)")
	expected := fs.String("expected-digest", "", "the artifact's sha256 from the build's own evidence")
	notices := fs.String("notices", "", "the third-party notices file shipped with the artifact")
	revision := fs.String("source-revision", "", "full commit id the artifact was built from")
	output := fs.String("o", "", "write the verdict as JSON to this file")
	require := fs.Bool("require-approval", false, "fail unless distribution under the profile is approved")
	if err := fs.Parse(args); err != nil {
		return err
	}
	for flagName, v := range map[string]string{"-profile": *profile, "-artifact": *artifact, "-expected-digest": *expected,
		"-notices": *notices, "-source-revision": *revision, "-o": *output} {
		if v == "" {
			return fmt.Errorf("approve: %s is required", flagName)
		}
	}
	in, err := verdictInput(reg, *artifact, *notices)
	if err != nil {
		return err
	}
	in.Name, in.ExpectedDigest, in.Profile, in.SourceRevision = *name, *expected, *profile, *revision
	if in.Name == "" {
		in.Name = filepath.Base(*artifact)
	}
	v, err := compliance.Evaluate(reg, in)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*output, append(data, '\n'), 0o644); err != nil { // #nosec G306 -- a public report
		return err
	}
	var failed []string
	for i := range v.Checks {
		c := &v.Checks[i]
		if c.OK || (c.ID == compliance.CheckSupplierRight && !*require) {
			continue
		}
		for _, p := range c.Problems {
			failed = append(failed, c.ID+": "+p)
		}
	}
	if len(failed) > 0 {
		return report(in.Name+" is NOT approved", failed)
	}
	say(out, "%s sha256:%s: artifact verified; distribution under %s approved: %t\n", in.Name, v.Artifact.SHA256, v.Profile, v.DistributionApproved)
	return nil
}

// verdictInput reads everything a verdict takes from the files themselves:
// the artifact's digest and linked modules, the notices, and the registry's
// revision.
func verdictInput(reg *compliance.Registry, artifact, notices string) (*compliance.VerdictInput, error) {
	in := &compliance.VerdictInput{Now: time.Now()}
	var err error
	if in.ActualDigest, err = compliance.FileDigest(artifact); err != nil {
		return nil, err
	}
	if in.Binary, err = loadBinary(reg, artifact); err != nil {
		return nil, err
	}
	text, err := os.ReadFile(notices) // #nosec G304 -- a notices path the operator names on the command line
	if err != nil {
		return nil, err
	}
	in.Notices = string(text)
	if in.PolicyRevision, err = compliance.RegistryDigest(os.DirFS(registryDir)); err != nil {
		return nil, err
	}
	return in, nil
}

// runVerifyVerdict checks that a stored verdict authorizes the file in hand
// under the registry in hand.
func runVerifyVerdict(reg *compliance.Registry, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-verdict", flag.ContinueOnError)
	verdict := fs.String("verdict", "", "verdict JSON written by approve")
	artifact := fs.String("artifact", "", "the artifact about to be distributed")
	profile := fs.String("profile", "", "the profile it is being distributed under")
	require := fs.Bool("require-approval", false, "fail unless distribution under the profile is approved")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *verdict == "" || *artifact == "" || *profile == "" {
		return fmt.Errorf("verify-verdict: -verdict, -artifact and -profile are required")
	}
	data, err := os.ReadFile(*verdict) // #nosec G304 -- a verdict path the operator names on the command line
	if err != nil {
		return err
	}
	var v compliance.Verdict
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("parse %s: %w", *verdict, err)
	}
	digest, err := compliance.FileDigest(*artifact)
	if err != nil {
		return err
	}
	rev, err := compliance.RegistryDigest(os.DirFS(registryDir))
	if err != nil {
		return err
	}
	if err := report("verdict "+*verdict, compliance.VerifyVerdict(reg, time.Now(), &v, digest, rev, *profile, *require)); err != nil {
		return err
	}
	say(out, "%s: the verdict is for this artifact and this registry; distribution approved: %t\n", *artifact, v.DistributionApproved)
	return nil
}

// runDashboard prints the generated counts block, or with -write replaces it
// in compliance/DASHBOARD.md.
func runDashboard(reg *compliance.Registry, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("dashboard", flag.ContinueOnError)
	write := fs.Bool("write", false, "rewrite the counts block in compliance/DASHBOARD.md")
	if err := fs.Parse(args); err != nil {
		return err
	}
	block := compliance.DashboardCounts(reg)
	if !*write {
		say(out, "%s", block)
		return nil
	}
	const page = registryDir + "/DASHBOARD.md"
	data, err := os.ReadFile(page)
	if err != nil {
		return err
	}
	text := string(data)
	start := strings.Index(text, compliance.CountsBegin)
	end := strings.Index(text, compliance.CountsEnd)
	if start < 0 || end < start {
		return fmt.Errorf("%s has no counts markers", page)
	}
	text = text[:start] + strings.TrimSuffix(block, "\n") + text[end+len(compliance.CountsEnd):]
	// The path is the compile-time constant above and the page is a public
	// document; gosec taints it through the file content that was read back.
	return os.WriteFile(page, []byte(text), 0o644) // #nosec G306 G703 -- constant path, public document
}

func runPropose(reg *compliance.Registry, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("propose", flag.ContinueOnError)
	mc := modCacheFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	modCache, err := resolveModCache(*mc)
	if err != nil {
		return err
	}
	declared := map[string]bool{}
	for _, m := range reg.Modules.Modules {
		declared[m.Path] = true
	}
	for _, root := range reg.Policy.ModuleRoots {
		if !root.Product {
			continue
		}
		data, err := os.ReadFile(root.Path)
		if err != nil {
			return err
		}
		reqs, err := compliance.Requirements(root.Path, data)
		if err != nil {
			return err
		}
		for _, q := range reqs {
			if declared[q.Path] {
				continue
			}
			declared[q.Path] = true
			d := compliance.BinaryModule{Path: q.Path, Version: q.Version}
			if q.Replace != "" {
				d.Dir = filepath.Join(filepath.Dir(root.Path), q.Replace)
			}
			lic, err := compliance.ModuleLicense(d, modCache, ".")
			if err != nil {
				lic = "UNKNOWN"
				say(out, "  # %s %s: %v\n", q.Path, q.Version, err)
			}
			say(out, "  - path: %s\n    license: %s\n", q.Path, lic)
		}
	}
	return nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func runPackages(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("packages", flag.ContinueOnError)
	declared := fs.String("declared", "", "declared package inventory")
	actual := fs.String("actual", "", "inventory read from the artifact")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *declared == "" || *actual == "" {
		return fmt.Errorf("packages: -declared and -actual are required")
	}
	read := func(path string) (map[string]bool, error) {
		f, err := os.Open(path) // #nosec G304 -- an inventory path the operator names
		if err != nil {
			return nil, err
		}
		defer f.Close() //nolint:errcheck // read-only
		return compliance.ReadPackageList(f)
	}
	want, err := read(*declared)
	if err != nil {
		return err
	}
	got, err := read(*actual)
	if err != nil {
		return err
	}
	if len(got) == 0 {
		return fmt.Errorf("packages: %s lists no package: the artifact was not inspected", *actual)
	}
	if err := report("package inventory", compliance.CheckPackages(want, got)); err != nil {
		return err
	}
	say(out, "package inventory: %d packages, all declared\n", len(got))
	return nil
}

// say writes one line of the report. A failed write to the report stream has
// no better place to be reported than the stream itself.
func say(out io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(out, format, args...)
}
