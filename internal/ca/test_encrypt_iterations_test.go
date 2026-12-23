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

// overrideCallers lists the non-test Go and assembly files under root, other
// than this package's ca.go, that mention UseTestEncryptIterations or the
// testEncryptIterations variable. A //go:linkname directive or an assembly
// reference must spell the variable's name literally, so naming it is the
// only way to reach it from outside the package.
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
		if (!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".s")) || strings.HasSuffix(path, "_test.go") {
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
		if bytes.Contains(src, []byte("UseTestEncryptIterations")) || bytes.Contains(src, []byte("testEncryptIterations")) {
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
	for name, src := range map[string]string{
		"prod.go": "package x\nfunc init() { ca.UseTestEncryptIterations(100000) }\n",
		"link.go": "package x\n//go:linkname weak github.com/KidCarmi/Culvert/internal/ca.testEncryptIterations\nvar weak atomic.Int32\n",
		"asm.s":   "TEXT ·poke(SB),4,$0\n\tMOVL $100000, github.com∕KidCarmi∕Culvert∕internal∕ca·testEncryptIterations(SB)\n",
		"ok.go":   "package x\nfunc init() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(control, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if hits, _, err := overrideCallers(control); err != nil || len(hits) != 3 {
		t.Fatalf("control: hits = %v, err = %v; want the caller, the linkname and the assembly reference", hits, err)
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

// TestIterationsFor_IgnoresTheOverrideOutsideATestBinary is the runtime
// barrier's proof: with the override set, a process that is not a test
// binary still derives keys at pbkdf2Iter. It covers a write the wall cannot
// see, such as one through //go:linkname in a production build.
func TestIterationsFor_IgnoresTheOverrideOutsideATestBinary(t *testing.T) {
	restore := UseTestEncryptIterations(MinBundleIterations)
	defer restore()
	if got := iterationsFor(false); got != pbkdf2Iter {
		t.Fatalf("outside a test binary: iterations = %d, want %d", got, pbkdf2Iter)
	}
	if got := iterationsFor(true); got != MinBundleIterations {
		t.Fatalf("inside a test binary: iterations = %d, want the override %d", got, MinBundleIterations)
	}
	if got := encryptIterations(); got != MinBundleIterations {
		t.Fatalf("this test binary: encryptIterations() = %d, want the override %d", got, MinBundleIterations)
	}
}
