package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/KidCarmi/Culvert/internal/contracts"
	"github.com/KidCarmi/Culvert/internal/contracts/surface"
)

// runSkips implements
//
//	contractcheck skips [-manifest path] [-registry path] events.json...
//
// the execution-evidence check of the Management Surface Contract (design
// §13.8): every event file is `go test -json` (test2json) output, and a
// "skip" for a test the manifest registers, or for any of its subtests, fails.
// With -registry the product contracts registry's tests are checked too.
// Fails closed on unreadable, malformed or empty evidence.
func runSkips(args []string, stdout io.Writer) error {
	fl := flag.NewFlagSet("skips", flag.ContinueOnError)
	manifest := fl.String("manifest", surface.ManifestPath, "management surface manifest whose registered tests may not skip")
	registry := fl.String("registry", "", "also refuse skips of the tests this product contracts registry names (e.g. "+registryPath+")")
	if err := fl.Parse(args); err != nil {
		return err
	}
	return checkSkips(os.DirFS("."), *manifest, *registry, fl.Args(), stdout)
}

// checkSkips reads the registered tests from tree and the evidence from the
// event files (host paths) and reports every refused skip on out.
func checkSkips(tree fs.FS, manifestPath, registryPath string, files []string, out io.Writer) error {
	if len(files) == 0 {
		return errors.New("skips: no event file: name the `go test -json` output to check")
	}
	targets, err := skipTargets(tree, manifestPath, registryPath)
	if err != nil {
		return err
	}
	var skips []string
	events := 0
	for _, f := range files {
		s, n, err := skipsInFile(f, targets)
		if err != nil {
			return err
		}
		skips = append(skips, s...)
		events += n
	}
	_, _ = fmt.Fprintf(out, "skips: %d registered test(s), %d event(s) in %d file(s)\n", len(targets), events, len(files))
	for _, s := range skips {
		_, _ = fmt.Fprintln(out, "SKIPPED", s)
	}
	if len(skips) > 0 {
		return fmt.Errorf("skips: %d skip(s) of registered tests or their subtests: a registered test that does not run proves nothing", len(skips))
	}
	return nil
}

func skipsInFile(name string, targets []contracts.SkipTarget) (skips []string, events int, err error) {
	f, err := os.Open(filepath.Clean(name))
	if err != nil {
		return nil, 0, fmt.Errorf("skips: %w", err)
	}
	defer f.Close()
	s, n, err := contracts.SkippedRegistered(f, targets)
	if err != nil {
		return nil, n, fmt.Errorf("skips: %s: %w", name, err)
	}
	return s, n, nil
}

// skipTargets lists the registered Go tests, each with its package's import
// path and where it is registered.
func skipTargets(tree fs.FS, manifestPath, registryPath string) ([]contracts.SkipTarget, error) {
	data, err := fs.ReadFile(tree, manifestPath)
	if err != nil {
		return nil, fmt.Errorf("skips: read %s: %w", manifestPath, err)
	}
	m, err := surface.ParseManifest(data)
	if err != nil {
		return nil, fmt.Errorf("skips: %w", err)
	}
	type ref struct {
		t      contracts.TestRef
		source string
	}
	var refs []ref
	for i := range m.Capabilities {
		c := &m.Capabilities[i]
		for _, kind := range sortedKeys(c.Tests) {
			refs = append(refs, ref{c.Tests[kind], fmt.Sprintf("%s %s tests.%s", manifestPath, c.ID, kind)})
		}
	}
	if registryPath != "" {
		data, err := fs.ReadFile(tree, registryPath)
		if err != nil {
			return nil, fmt.Errorf("skips: read %s: %w", registryPath, err)
		}
		reg, err := contracts.Parse(data)
		if err != nil {
			return nil, fmt.Errorf("skips: %w", err)
		}
		for i := range reg.Contracts {
			for _, t := range reg.Contracts[i].Tests {
				refs = append(refs, ref{t, registryPath + " " + reg.Contracts[i].ID})
			}
		}
	}
	var out []contracts.SkipTarget
	seen := map[string]bool{}
	for _, r := range refs {
		if !strings.HasSuffix(r.t.File, "_test.go") {
			continue // a frontend test has no Go evidence
		}
		pkg, err := contracts.ImportPathOf(tree, r.t.File)
		if err != nil {
			return nil, fmt.Errorf("skips: %s (%s): %w", r.t.Name, r.source, err)
		}
		// One target per test; a message names its first registration.
		if key := pkg + "\x00" + r.t.Name; !seen[key] {
			seen[key] = true
			out = append(out, contracts.SkipTarget{Package: pkg, Name: r.t.Name, Source: r.source})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("skips: no registered Go test: the check would prove nothing")
	}
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
