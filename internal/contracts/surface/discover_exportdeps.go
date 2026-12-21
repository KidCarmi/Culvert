package surface

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/mod/modfile"
	"golang.org/x/tools/go/packages"
)

// The test-only load mode of ADR-0067 (Options.DepsFromExport).
//
// By default every load type-checks every dependency from source
// (NeedDeps), the standard library included, on every load. That is what the
// trusted product-contracts job runs: it never builds the pull request's
// tree. Without NeedDeps, go/packages loads the patterns from source and
// every other package from compiler export data (`go list -export`), which
// compiles what it lists. The test suites already build and run the tree, so
// for them that crosses no boundary and removes most of the type-checking.
//
// Four rules keep the mode as complete as the default:
//   - every module the go.mod replaces with a directory inside the checkout
//     is loaded as a root (loadPatterns), so it is analysed from source and
//     not taken from export data;
//   - a reached in-checkout package that still arrives without syntax is an
//     error, never a silently skipped package (checkoutSyntax);
//   - a load that returns nothing is repeated by the default loader, because
//     go/packages drops `go list` failures in this mode (load);
//   - the "every package main is declared" check stays on the analysed
//     module's own packages, not the extra roots (ownModule).

// loadMode is the go/packages mode of a discovery load.
func (d *discoverer) loadMode() packages.LoadMode {
	m := packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedSyntax |
		packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports | packages.NeedModule
	if !d.export {
		m |= packages.NeedDeps
	}
	return m
}

// loadPatterns is "./..." and, in the export mode, a "<module>/..." pattern
// for every module the go.mod in dir replaces with a directory inside the
// checkout.
func (d *discoverer) loadPatterns(dir string) ([]string, error) {
	patterns := []string{"./..."}
	if !d.export || d.noRoots {
		return patterns, nil
	}
	gomod := filepath.Join(dir, "go.mod")
	data, err := os.ReadFile(gomod) // #nosec G304 -- the analysed module's own go.mod
	if err != nil {
		return nil, fmt.Errorf("surface: read %s: %w", gomod, err)
	}
	// modfile.Parse, not ParseLax: ParseLax drops replace directives.
	mf, err := modfile.Parse(gomod, data, nil)
	if err != nil {
		return nil, fmt.Errorf("surface: parse %s: %w", gomod, err)
	}
	var extra []string
	for _, r := range mf.Replace {
		if r.New.Version != "" || !modfile.IsDirectoryPath(r.New.Path) {
			continue
		}
		target := r.New.Path
		if !filepath.IsAbs(target) {
			target = filepath.Join(dir, target)
		}
		if d.insideRepo(target) {
			extra = append(extra, r.Old.Path+"/...")
		}
	}
	sort.Strings(extra)
	return append(patterns, extra...), nil
}

// load loads patterns. In the export mode go/packages drops a `go list`
// failure, because a failed build must not stop the load (golist.go), so an
// unsupported platform, for one, returns no packages and no error. An empty
// result is therefore loaded again by the default loader, whose error or
// result stands: a refusal is the same in both modes.
func (d *discoverer) load(cfg *packages.Config, patterns []string) ([]*packages.Package, error) {
	loaded, err := packages.Load(cfg, patterns...)
	if d.export && err == nil && len(loaded) == 0 {
		cfg.Mode |= packages.NeedDeps
		return packages.Load(cfg, "./...")
	}
	return loaded, err
}

// checkoutSyntax fails closed in the export mode: every reached in-checkout
// package must carry its syntax and type information, or discovery would
// silently skip it. There is no exemption: a package go/packages cannot load
// is reported on its importer, and is never reached.
func (d *discoverer) checkoutSyntax(reach []*packages.Package) error {
	if !d.export {
		return nil
	}
	for _, p := range reach {
		if len(p.Syntax) == 0 || p.TypesInfo == nil {
			return fmt.Errorf("in-checkout package %s loaded without syntax (export data only)", p.PkgPath)
		}
	}
	return nil
}

// ownModule reports whether p, a loaded package, belongs to the analysed
// module itself, as every package of "./..." does: "./..." never crosses into
// a nested module. An extra root is a replaced dependency (Module.Main false),
// even when its directory lies under the module's (third_party/saml under the
// repository root). Always true in the default mode, which loads only "./...".
func (d *discoverer) ownModule(p *packages.Package) bool {
	return !d.export || p.Module != nil && p.Module.Main
}
