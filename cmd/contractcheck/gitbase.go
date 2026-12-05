package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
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

// materializeBase extracts the base commit's regular files into a fresh
// temporary directory (an archive of the commit), so the checker's effective
// build can be loaded there. Symlinks and other entry types are skipped: a
// governed path must be a regular file anyway. The caller removes the dir.
func materializeBase(commit string) (string, error) {
	dir, err := os.MkdirTemp("", "msc-base-")
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(context.Background(), "git", "archive", "--format=tar", commit) // #nosec G204 G702 -- fixed binary, no shell; a resolved commit id
	out, err := cmd.StdoutPipe()
	if err != nil {
		return dir, err
	}
	if err := cmd.Start(); err != nil {
		return dir, fmt.Errorf("surface: archive the base: %w", err)
	}
	if err := extractRegular(tar.NewReader(out), dir); err != nil {
		_ = cmd.Wait()
		return dir, err
	}
	if err := cmd.Wait(); err != nil {
		return dir, fmt.Errorf("surface: archive the base: %w", err)
	}
	return dir, nil
}

func extractRegular(tr *tar.Reader, dir string) error {
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("surface: read the base archive: %w", err)
		}
		name := path.Clean(h.Name)
		if h.Typeflag != tar.TypeReg || name == "." || name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) {
			continue
		}
		if err := writeRegular(filepath.Join(dir, filepath.FromSlash(name)), tr, h); err != nil {
			return err
		}
	}
}

func writeRegular(dst string, r io.Reader, h *tar.Header) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600|os.FileMode(h.Mode&0o100)) // #nosec G304 G703 -- a cleaned relative archive path under a fresh temp dir
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.LimitReader(r, h.Size)) // #nosec G110 -- the trusted base revision's own files
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
