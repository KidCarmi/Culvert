package main

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os/exec"
	"path"
	"strings"

	"github.com/KidCarmi/Culvert/internal/contracts/surface"
)

// gitBase is a read-only view of the base revision built from git objects:
// the resolved commit, every tree entry with its git mode and blob id, and
// blob contents on demand. It needs no checkout.
type gitBase struct {
	commit  string
	entries map[string]surface.GitEntry
	dirs    map[string]bool
}

func newGitBase(rev string) (*gitBase, error) {
	if strings.HasPrefix(rev, "-") {
		return nil, fmt.Errorf("surface: base revision %q is not a revision", rev)
	}
	out, err := exec.CommandContext(context.Background(), "git", "rev-parse", "--verify", rev+"^{commit}").Output() // #nosec G204 G702 -- fixed binary, no shell; rev refused above when option-shaped
	if err != nil {
		return nil, fmt.Errorf("surface: base revision %q is not a resolvable commit: %w", rev, err)
	}
	b := &gitBase{commit: strings.TrimSpace(string(out)), entries: map[string]surface.GitEntry{}, dirs: map[string]bool{}}
	tree, err := exec.CommandContext(context.Background(), "git", "ls-tree", "-r", "-z", "--full-tree", b.commit).Output() // #nosec G204 G702 -- fixed binary, no shell; a resolved commit id
	if err != nil {
		return nil, fmt.Errorf("surface: list the base tree: %w", err)
	}
	for _, rec := range bytes.Split(tree, []byte{0}) {
		meta, name, ok := strings.Cut(string(rec), "\t")
		if !ok {
			continue
		}
		f := strings.Fields(meta) // mode type object
		if len(f) != 3 {
			continue
		}
		b.entries[name] = surface.GitEntry{Mode: f[0], Blob: f[2]}
		for d := path.Dir(name); d != "." && !b.dirs[d]; d = path.Dir(d) {
			b.dirs[d] = true
		}
	}
	return b, nil
}

func (b *gitBase) Commit() string { return b.commit }

func (b *gitBase) Entry(p string) (surface.GitEntry, bool) {
	e, ok := b.entries[p]
	return e, ok
}

func (b *gitBase) IsDir(p string) bool { return b.dirs[p] }

func (b *gitBase) ReadFile(p string) ([]byte, error) {
	e, ok := b.entries[p]
	if !ok || e.Mode == "160000" || e.Mode == "040000" {
		return nil, fs.ErrNotExist
	}
	out, err := exec.CommandContext(context.Background(), "git", "cat-file", "blob", e.Blob).Output() // #nosec G204 -- fixed binary; an object id from ls-tree
	if err != nil {
		return nil, fmt.Errorf("surface: read %s at the base: %w", p, err)
	}
	return out, nil
}
