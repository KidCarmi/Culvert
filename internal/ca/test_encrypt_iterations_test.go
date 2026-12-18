package ca

import (
	"bytes"
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func bundleIterations(t *testing.T, env []byte) int {
	t.Helper()
	if len(env) < 9 {
		t.Fatalf("envelope too short: %d bytes", len(env))
	}
	return int(binary.BigEndian.Uint32(env[5:9]))
}

// TestEncryptBundle_WritesProductionIterationsByDefault pins the production
// work factor: with no test override, every envelope carries pbkdf2Iter.
func TestEncryptBundle_WritesProductionIterationsByDefault(t *testing.T) {
	if pbkdf2Iter != 600_000 {
		t.Fatalf("pbkdf2Iter = %d, want 600000 (NIST SP 800-132, 2024)", pbkdf2Iter)
	}
	if testEncryptIterations.Load() != 0 {
		t.Fatal("this package's own tests must run at production cost, but the override is set")
	}
	env, err := EncryptBundle([]byte("payload"), []byte("passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if got := bundleIterations(t, env); got != pbkdf2Iter {
		t.Fatalf("header iterations = %d, want %d", got, pbkdf2Iter)
	}
}

// TestUseTestEncryptIterations_WritesAnEnvelopeProductionAccepts proves the
// override changes only the work factor: the header records it, DecryptBundle
// (unchanged, floor included) opens it, and restore returns to production.
func TestUseTestEncryptIterations_WritesAnEnvelopeProductionAccepts(t *testing.T) {
	restore := UseTestEncryptIterations(MinBundleIterations)
	env, err := EncryptBundle([]byte("payload"), []byte("passphrase"))
	restore()
	if err != nil {
		t.Fatal(err)
	}
	if got := bundleIterations(t, env); got != MinBundleIterations {
		t.Fatalf("header iterations = %d, want %d", got, MinBundleIterations)
	}
	pt, err := DecryptBundle(env, []byte("passphrase"))
	if err != nil || !bytes.Equal(pt, []byte("payload")) {
		t.Fatalf("DecryptBundle = %q, %v; want the payload", pt, err)
	}
	if encryptIterations() != pbkdf2Iter {
		t.Fatalf("restore left encryptIterations() = %d", encryptIterations())
	}
}

// TestUseTestEncryptIterations_RefusesBelowTheDecryptFloor: a test can never
// write an envelope production would reject, nor one weaker than it accepts.
func TestUseTestEncryptIterations_RefusesBelowTheDecryptFloor(t *testing.T) {
	for _, n := range []int{0, 1, MinBundleIterations - 1, pbkdf2Iter + 1} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("UseTestEncryptIterations(%d) did not panic", n)
				}
			}()
			restore := UseTestEncryptIterations(n)
			restore()
		}()
	}
	if encryptIterations() != pbkdf2Iter {
		t.Fatalf("a refused call changed encryptIterations() to %d", encryptIterations())
	}
}

// overrideCallers lists the non-test Go files under root, other than this
// package's ca.go, that mention UseTestEncryptIterations.
func overrideCallers(root string) (hits []string, seen int, err error) {
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if filepath.ToSlash(rel) == "internal/ca/ca.go" {
			return nil
		}
		seen++
		src, err := os.ReadFile(path) // #nosec G304 G122 -- walking this repository's own checked-in sources; no untrusted symlinks
		if err != nil {
			return err
		}
		if bytes.Contains(src, []byte("UseTestEncryptIterations")) {
			hits = append(hits, rel)
		}
		return nil
	})
	return hits, seen, err
}

// TestUseTestEncryptIterations_OnlyTestsCallIt is the wall that keeps the
// override out of production: no non-test Go file anywhere in the repository
// may mention it, so no production path can lower the work factor. It carries
// its own control, so a walk that inspects nothing cannot pass.
func TestUseTestEncryptIterations_OnlyTestsCallIt(t *testing.T) {
	control := t.TempDir()
	if err := os.WriteFile(filepath.Join(control, "prod.go"),
		[]byte("package x\nfunc init() { ca.UseTestEncryptIterations(100000) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if hits, _, err := overrideCallers(control); err != nil || len(hits) != 1 {
		t.Fatalf("control: hits = %v, err = %v; want the one production caller", hits, err)
	}

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repository root not found at %s: %v", root, err)
	}
	hits, seen, err := overrideCallers(root)
	if err != nil {
		t.Fatal(err)
	}
	if seen < 100 {
		t.Fatalf("only %d non-test Go files inspected; the walk is not covering the repository", seen)
	}
	for _, h := range hits {
		t.Errorf("%s: non-test code mentions UseTestEncryptIterations; production must always derive keys at pbkdf2Iter", h)
	}
}
