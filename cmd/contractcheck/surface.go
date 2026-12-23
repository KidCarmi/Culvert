package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/KidCarmi/Culvert/internal/contracts/surface"
)

// surfaceFlags are the flags of `contractcheck surface`.
type surfaceFlags struct {
	base, manifest, frontend, bindings, approvals, policySignatures, today, openapi, inventory string
	enforce, summary                                                                           bool
}

func parseSurfaceFlags(args []string) (*surfaceFlags, error) {
	f := &surfaceFlags{}
	fs := flag.NewFlagSet("surface", flag.ContinueOnError)
	fs.StringVar(&f.base, "base", "", "base revision whose manifest (and binding table) is the reference; empty compares nothing")
	fs.StringVar(&f.manifest, "manifest", surface.ManifestPath, "manifest path, relative to the repository root")
	fs.StringVar(&f.frontend, "frontend", "", "frontend extractor TSV (internal/contracts/surface/frontend/extract.js output)")
	fs.StringVar(&f.bindings, "bindings", "", "repository-relative Go file holding func mgmtBindings() (with -enforce, default "+surface.BindingsPath+")")
	fs.StringVar(&f.approvals, "approvals", "", "file of verified approval digests, one per line (built by the trusted workflow)")
	fs.StringVar(&f.policySignatures, "policy-signatures", "", "file of verified standing-policy digests, one per line (built by the trusted workflow from the BASE checkout); without it no base standing policy authorizes")
	fs.StringVar(&f.today, "today", time.Now().UTC().Format("2006-01-02"), "the live clock (YYYY-MM-DD, default the wall clock in UTC): exemption expiries, approval windows and standing-policy validity are checked against it. The trusted workflow never sets it; pass it only to re-verify a historical run deterministically")
	fs.StringVar(&f.openapi, "openapi", "api/openapi/openapi.yaml", "OpenAPI spec, relative to the repository root ('' to skip)")
	fs.StringVar(&f.inventory, "inventory", "", "also write the discovered declarations as TSV to this file")
	fs.BoolVar(&f.enforce, "enforce", false, "exit 1 when the contract does not hold (default: report only)")
	fs.BoolVar(&f.summary, "summary", false, "render for a Markdown job summary: a heading and the escaped report in a fence no content can close")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("surface: unexpected arguments %q", fs.Args())
	}
	if _, err := time.Parse("2006-01-02", f.today); err != nil {
		return nil, fmt.Errorf("surface: -today %q is not a date", f.today)
	}
	if f.enforce {
		if err := f.enforced(); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// enforced makes the blocking gate fail closed on its inputs (ADR-0066
// W-PR2): an input the trusted workflow did not supply must never switch a
// check off. The binding table is read at its fixed path unless a test names
// another file, so neither the workflow nor a pull request chooses it.
func (f *surfaceFlags) enforced() error {
	for _, in := range []struct{ flag, value string }{
		{"-base", f.base}, {"-frontend", f.frontend}, {"-approvals", f.approvals}, {"-policy-signatures", f.policySignatures}, {"-openapi", f.openapi},
	} {
		if in.value == "" {
			return fmt.Errorf("surface: -enforce requires %s: a missing gate input must not switch its checks off", in.flag)
		}
	}
	if f.bindings == "" {
		f.bindings = surface.BindingsPath
	}
	return nil
}

// runSurface evaluates the Management Surface Contract on the working tree
// (the repository root is the current directory). In report-only mode the
// result never fails the command; operational errors (bad flags, an
// unresolvable base) still do.
func runSurface(args []string, out io.Writer) error {
	f, err := parseSurfaceFlags(args)
	if err != nil {
		return err
	}
	in, closeFE, err := surfaceInput(f)
	if err != nil {
		return err
	}
	defer closeFE()
	if in.Governance != nil && in.Base != nil {
		dir, err := materializeBase(in.Governance.Base.Commit())
		defer os.RemoveAll(dir) //nolint:errcheck // best-effort cleanup of a temp dir
		if err != nil {
			return err
		}
		in.Governance.BaseTree = dir
	}
	rep := surface.Run(*in)
	if f.inventory != "" {
		var b bytes.Buffer
		if err := surface.WriteDeclarations(&b, rep.Declarations); err != nil {
			return err
		}
		if err := os.WriteFile(f.inventory, b.Bytes(), 0o600); err != nil { // #nosec G703 -- operator-supplied output path
			return fmt.Errorf("surface: write inventory: %w", err)
		}
	}
	if f.summary {
		err = rep.WriteMarkdown(out, f.enforce, "Management Surface Contract (ADR-0066)")
	} else {
		err = rep.Write(out, f.enforce)
	}
	if err != nil {
		return err
	}
	if f.enforce && !rep.Sound() {
		return fmt.Errorf("management surface contract: %d problem(s)", len(rep.Problems))
	}
	return nil
}

// surfaceVariants replaces the shipped build-variant registry in this
// package's tests, so a miniature fixture is loaded once instead of once per
// shipped platform; nil (the shipped registry) in the command. The release
// builds are checked against whichever registry applies.
var surfaceVariants map[string][]surface.Variant

// surfaceDepsFromExport turns on the test-only export-data load mode
// (surface.Options.DepsFromExport, ADR-0067) in this package's tests. The
// command never sets it: the trusted workflow must not build the pull
// request's tree (TestDepsFromExport_OnlyTestsSetIt).
var surfaceDepsFromExport bool

// readBindingsAndHarness loads the behavioural-binding inputs and, with them,
// the base harness the bindings are compared against. Without -bindings
// neither is read.
func readBindingsAndHarness(in *surface.RunInput, f *surfaceFlags) error {
	if f.bindings == "" {
		return nil
	}
	var err error
	if in.Bindings, err = bindingsInput(f); err != nil {
		return err
	}
	in.Harness, err = harnessInput(f.base)
	return err
}

func surfaceInput(f *surfaceFlags) (*surface.RunInput, func(), error) {
	in := &surface.RunInput{Repo: ".", Today: f.today, RequireInputs: f.enforce, Options: surface.Options{Variants: surfaceVariants, DepsFromExport: surfaceDepsFromExport}}
	noop := func() {}
	var err error
	if in.Head, err = readOptional(f.manifest); err != nil {
		return nil, noop, err
	}
	if f.base != "" {
		if in.Base, err = showAtRev(f.base, f.manifest); err != nil {
			return nil, noop, err
		}
		if in.Governance, err = governanceInput(f.base); err != nil {
			return nil, noop, err
		}
		if in.Policies, err = basePolicies(in.Governance.Base.(*gitBase), in.Base); err != nil {
			return nil, noop, err
		}
		if in.Policies.Signed, err = readPolicySignatures(f.policySignatures); err != nil {
			return nil, noop, err
		}
	}
	if in.Expansions, err = expansionsInput(in.Governance); err != nil {
		return nil, noop, err
	}
	if f.openapi != "" {
		if in.OpenAPI, err = os.ReadFile(filepath.Clean(f.openapi)); err != nil { // #nosec G304 G703 -- operator/CI-supplied path of a gate input
			return nil, noop, fmt.Errorf("surface: read OpenAPI spec: %w", err)
		}
	}
	if in.Approved, err = readApprovals(f.approvals); err != nil {
		return nil, noop, err
	}
	if err := readBindingsAndHarness(in, f); err != nil {
		return nil, noop, err
	}
	if f.frontend == "" {
		return in, noop, nil
	}
	fe, err := os.Open(filepath.Clean(f.frontend)) // #nosec G304 G703 -- operator/CI-supplied path of a gate input
	if err != nil {
		return nil, noop, fmt.Errorf("surface: open frontend extract: %w", err)
	}
	in.Frontend = fe
	return in, func() { _ = fe.Close() }, nil
}

// governanceInput lists the paths changed since base, with the same hardened
// git diff the impact command uses, and a read-only view of the base revision
// (no checkout: git objects only).
func governanceInput(base string) (*surface.GovernanceInput, error) {
	changed, err := changedFiles(base)
	if err != nil {
		return nil, err
	}
	view, err := newGitBase(base)
	if err != nil {
		return nil, err
	}
	return &surface.GovernanceInput{Changed: changed, Base: view}, nil
}

func bindingsInput(f *surfaceFlags) (*surface.BindingsInput, error) {
	if filepath.IsAbs(f.bindings) {
		return nil, errors.New("surface: -bindings must be repository-relative (its base version is read from git)")
	}
	b := &surface.BindingsInput{Name: f.bindings}
	var err error
	if b.Head, err = readOptional(f.bindings); err != nil {
		return nil, err
	}
	if f.base != "" {
		if b.Base, err = showAtRev(f.base, f.bindings); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// harnessInput reads the behavioural harness (surface.HarnessGlob at the
// repository root) and the registry from the working tree and, when base is
// set, from the base revision's git objects. The harness is read with the
// binding table, at its fixed pattern, so neither the workflow nor a pull
// request chooses it.
func harnessInput(base string) (*surface.HarnessInput, error) {
	h, err := surface.ReadHarnessTree(".")
	if err != nil {
		return nil, err
	}
	if base == "" {
		return h, nil
	}
	view, err := newGitBase(base)
	if err != nil {
		return nil, err
	}
	h.Base = map[string][]byte{}
	for name, e := range view.entries {
		if ok, _ := path.Match(surface.HarnessGlob, name); !ok || (e.Mode != "100644" && e.Mode != "100755") {
			continue
		}
		if h.Base[name], err = view.ReadFile(name); err != nil {
			return nil, err
		}
	}
	if h.RegistryBase, err = showAtRev(base, surface.RegistryPath); err != nil {
		return nil, err
	}
	return h, nil
}

// readOptional returns a file's content, or nil when it does not exist.
func readOptional(name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Clean(name)) // #nosec G304 G703 -- operator/CI-supplied path of a gate input
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("surface: read %s: %w", name, err)
	}
	return b, nil
}

// showAtRev returns name at rev, nil when rev has no such file, or an error
// when rev is not a resolvable commit.
func showAtRev(rev, name string) ([]byte, error) {
	if strings.HasPrefix(rev, "-") {
		return nil, fmt.Errorf("surface: base revision %q is not a revision", rev)
	}
	if _, err := exec.CommandContext(context.Background(), "git", "cat-file", "-e", rev+"^{commit}").Output(); err != nil { // #nosec G204 G702 -- fixed binary, no shell; rev is the CI-resolved base, refused above when it looks like an option
		return nil, fmt.Errorf("surface: base revision %q is not a resolvable commit: %w", rev, err)
	}
	out, err := exec.CommandContext(context.Background(), "git", "show", rev+":"+filepath.ToSlash(filepath.Clean(name))).Output() // #nosec G204 G702 -- as above
	if err != nil {
		return nil, nil //nolint:nilerr // the base revision has no such file: a real, distinct state
	}
	return out, nil
}

var digestRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// readPolicySignatures reads the verified standing-policy digests; nil when
// the file was not supplied (then no policy authorizes).
func readPolicySignatures(name string) (map[string]bool, error) {
	if name == "" {
		return nil, nil
	}
	list, err := readDigests(name, "policy signatures")
	if err != nil {
		return nil, err
	}
	signed := make(map[string]bool, len(list))
	for _, d := range list {
		signed[d] = true
	}
	return signed, nil
}

// readApprovals reads verified digests. Anything that is not a digest is an
// error: the file is produced by the trusted workflow, never by the PR.
func readApprovals(name string) ([]string, error) {
	if name == "" {
		return nil, nil
	}
	return readDigests(name, "approvals")
}

func readDigests(name, what string) ([]string, error) {
	b, err := os.ReadFile(filepath.Clean(name)) // #nosec G304 G703 -- operator/CI-supplied path of a gate input
	if err != nil {
		return nil, fmt.Errorf("surface: read %s: %w", what, err)
	}
	var out []string
	for _, l := range strings.Fields(string(b)) {
		if !digestRe.MatchString(l) {
			return nil, fmt.Errorf("surface: %s: %q is not a digest", what, l)
		}
		out = append(out, l)
	}
	return out, nil
}
