package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/KidCarmi/Culvert/internal/contracts/surface"
)

// expansionsInput reads the inventory-expansion file at its fixed path
// (surface.ExpansionsPath) from the working tree and, when the base is known,
// from the base revision's git objects. Neither copy may be anything but a
// regular file: a symlink or a directory there fails the run closed.
func expansionsInput(g *surface.GovernanceInput) (*surface.ExpansionsInput, error) {
	x := &surface.ExpansionsInput{}
	name := filepath.FromSlash(surface.ExpansionsPath)
	switch fi, err := os.Lstat(name); {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("surface: read %s: %w", surface.ExpansionsPath, err)
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("surface: %s is not a regular file", surface.ExpansionsPath)
	default:
		b, err := os.ReadFile(name) // #nosec G304 -- fixed repository-relative path
		if err != nil {
			return nil, fmt.Errorf("surface: read %s: %w", surface.ExpansionsPath, err)
		}
		x.Head = b
	}
	if g == nil {
		return x, nil
	}
	x.BaseChannels = map[string]bool{}
	for kind, src := range surface.ExpansionChannels() {
		_, x.BaseChannels[kind] = g.Base.Entry(src)
	}
	e, ok := g.Base.Entry(surface.ExpansionsPath)
	if !ok {
		return x, nil
	}
	if e.Mode != "100644" && e.Mode != "100755" {
		return nil, fmt.Errorf("surface: %s at the base is not a regular file (git mode %s)", surface.ExpansionsPath, e.Mode)
	}
	b, err := g.Base.ReadFile(surface.ExpansionsPath)
	if err != nil {
		return nil, fmt.Errorf("surface: read %s at the base: %w", surface.ExpansionsPath, err)
	}
	x.Base, x.BasePresent = b, true
	return x, nil
}
