package ca

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPersistedPlaintext_TracksTheBundleOnDisk pins the posture accessor behind
// the root_ca diagnostics warning (ADR-0066 RC7): it follows how the bundle on
// disk is actually stored, not whether a passphrase happens to be configured.
func TestPersistedPlaintext_TracksTheBundleOnDisk(t *testing.T) {
	const phrase = "rc7-ca-phrase" //nolint:gosec // G101 -- test fixture, not a credential
	dir := t.TempDir()

	mem := New()
	if err := mem.InitCA(); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	if mem.PersistedPlaintext() {
		t.Fatal("an in-memory CA reports a plaintext bundle on disk")
	}

	plain := filepath.Join(dir, "plain.bundle")
	cm := New()
	if err := cm.LoadOrInitCA(plain, ""); err != nil {
		t.Fatalf("LoadOrInitCA plain: %v", err)
	}
	if !cm.PersistedPlaintext() {
		t.Fatal("a bundle written without a passphrase is not reported plaintext")
	}

	// A passphrase does not rewrite a legacy plain bundle on load.
	legacy := New()
	if err := legacy.LoadOrInitCA(plain, phrase); err != nil {
		t.Fatalf("LoadOrInitCA legacy: %v", err)
	}
	if !legacy.PersistedPlaintext() {
		t.Fatal("a plain bundle loaded with a passphrase is not reported plaintext")
	}

	// The next encrypted write clears it, and a reload of that file agrees.
	if err := legacy.SaveCA(plain, phrase); err != nil {
		t.Fatalf("SaveCA: %v", err)
	}
	if legacy.PersistedPlaintext() {
		t.Fatal("an encrypted re-save still reports plaintext")
	}
	reload := New()
	if err := reload.LoadCA(plain, phrase); err != nil {
		t.Fatalf("LoadCA encrypted: %v", err)
	}
	if reload.PersistedPlaintext() {
		t.Fatal("loading an encrypted bundle reports plaintext")
	}

	// A failed load leaves the previous posture untouched.
	if err := os.WriteFile(filepath.Join(dir, "junk.bundle"), []byte("not a bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cm.LoadCA(filepath.Join(dir, "junk.bundle"), ""); err == nil {
		t.Fatal("junk bundle loaded")
	}
	if !cm.PersistedPlaintext() {
		t.Fatal("a failed load changed the recorded posture")
	}
}
