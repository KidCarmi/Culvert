package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/provenance"
)

// freshKeyring gives the test its own keyring (and an empty global one).
func freshKeyring(t *testing.T) *provenanceKeyring {
	t.Helper()
	orig := globalProvenanceKeyring
	t.Cleanup(func() { globalProvenanceKeyring = orig })
	globalProvenanceKeyring = &provenanceKeyring{}
	return &provenanceKeyring{}
}

func keyringFile(dir string) string { return filepath.Join(dir, provenanceKeyringFile) }

func heldRing(t *testing.T, k *provenanceKeyring) provenance.Ring {
	t.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.held {
		t.Fatal("no keyring held")
	}
	return k.ring
}

func ringsEqual(a, b provenance.Ring) bool {
	ea, err1 := provenance.Encode(a)
	eb, err2 := provenance.Encode(b)
	return err1 == nil && err2 == nil && bytes.Equal(ea, eb)
}

// A first activation generates one key and persists it; the next start loads
// that ring instead of generating another.
func TestProvenanceKeyring_GeneratedOnceAndReloaded(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	dir := t.TempDir()
	k := &provenanceKeyring{}
	if err := k.ensure(dir, true); err != nil {
		t.Fatal(err)
	}
	ring := heldRing(t, k)
	if len(ring.Keys) != 1 {
		t.Fatalf("generated %d keys, want 1", len(ring.Keys))
	}
	raw, err := os.ReadFile(keyringFile(dir))
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(keyringFile(dir)); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
	stored, err := provenance.Decode(raw)
	if err != nil || !ringsEqual(stored, ring) {
		t.Fatalf("stored ring differs from the held one (%v)", err)
	}
	// Idempotent within a process, and a restart loads the stored ring.
	if err := k.ensure(dir, true); err != nil || !ringsEqual(heldRing(t, k), ring) {
		t.Fatalf("second ensure changed the ring (%v)", err)
	}
	restarted := &provenanceKeyring{}
	if err := restarted.ensure(dir, true); err != nil {
		t.Fatal(err)
	}
	if !ringsEqual(heldRing(t, restarted), ring) {
		t.Fatal("a restart generated a new ring instead of loading the stored one")
	}
	if after, _ := os.ReadFile(keyringFile(dir)); !bytes.Equal(after, raw) {
		t.Fatal("loading rewrote the stored ring")
	}
}

// A ring held for one directory is not reused for another: an activation
// against a different cluster CA directory loads that directory's ring.
func TestProvenanceKeyring_ADifferentDirectoryLoadsItsOwnRing(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	a, b := t.TempDir(), t.TempDir()
	if err := (&provenanceKeyring{}).ensure(b, true); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(keyringFile(b))
	if err != nil {
		t.Fatal(err)
	}
	want, err := provenance.Decode(stored)
	if err != nil {
		t.Fatal(err)
	}
	k := &provenanceKeyring{}
	if err := k.ensure(a, true); err != nil {
		t.Fatal(err)
	}
	if err := k.ensure(b, true); err != nil {
		t.Fatal(err)
	}
	if !ringsEqual(heldRing(t, k), want) || k.keyringDir() != b {
		t.Fatal("the ring held for one directory was reused for another")
	}
}

// With CULVERT_CLUSTER_CA_ENCRYPT the ring is sealed under the cluster CA's
// KEK and reloads from the envelope.
func TestProvenanceKeyring_EncryptedWhenEnabled(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "true")
	t.Setenv(envKEKName, "")
	dir := t.TempDir()
	k := &provenanceKeyring{}
	if err := k.ensure(dir, true); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(keyringFile(dir))
	if !isEncryptedKeyFile(raw) || bytes.Contains(raw, []byte("material")) {
		t.Fatal("the keyring is not sealed at rest with encryption enabled")
	}
	if _, err := os.Stat(filepath.Join(dir, clusterCAKEKFileName)); err != nil {
		t.Fatalf("the keyring is not sealed under the cluster CA KEK: %v", err)
	}
	restarted := &provenanceKeyring{}
	if err := restarted.ensure(dir, true); err != nil {
		t.Fatal(err)
	}
	if !ringsEqual(heldRing(t, restarted), heldRing(t, k)) {
		t.Fatal("the sealed ring did not reload")
	}
}

// A plaintext ring is migrated when encryption is enabled, keeping a readable
// quarantine copy and the same keys.
func TestProvenanceKeyring_MigratesPlaintextToEncrypted(t *testing.T) {
	freshKeyring(t)
	dir := t.TempDir()
	t.Setenv(clusterCAEncryptEnvVar, "")
	k := &provenanceKeyring{}
	if err := k.ensure(dir, true); err != nil {
		t.Fatal(err)
	}
	plain, _ := os.ReadFile(keyringFile(dir))

	t.Setenv(clusterCAEncryptEnvVar, "true")
	t.Setenv(envKEKName, "")
	migrated := &provenanceKeyring{}
	if err := migrated.ensure(dir, true); err != nil {
		t.Fatal(err)
	}
	if !ringsEqual(heldRing(t, migrated), heldRing(t, k)) {
		t.Fatal("migration changed the keys")
	}
	if raw, _ := os.ReadFile(keyringFile(dir)); !isEncryptedKeyFile(raw) {
		t.Fatal("the plaintext ring was not migrated")
	}
	if bak, err := os.ReadFile(keyringFile(dir) + ".plaintext.bak"); err != nil || !bytes.Equal(bak, plain) {
		t.Fatalf("no readable quarantine copy (%v)", err)
	}
}

// A ring that cannot be read is never regenerated: an HA-configured node does
// not lead, a standalone one continues without a ring; the file is untouched.
func TestProvenanceKeyring_UnreadableIsNeverRegenerated(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"corrupt": func(t *testing.T, dir string) {
			if err := os.WriteFile(keyringFile(dir), []byte(`{corrupt`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"unreadable": func(t *testing.T, dir string) {
			if err := os.Mkdir(keyringFile(dir), 0o700); err != nil { // a directory cannot be read as a file
				t.Fatal(err)
			}
		},
		"empty ring": func(t *testing.T, dir string) {
			if err := os.WriteFile(keyringFile(dir), []byte(`{"format":1,"keys":[]}`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"wrong KEK": func(t *testing.T, dir string) {
			t.Setenv(clusterCAEncryptEnvVar, "true")
			t.Setenv(envKEKName, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
			if err := (&provenanceKeyring{}).ensure(dir, true); err != nil {
				t.Fatal(err)
			}
			t.Setenv(envKEKName, "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100")
		},
	}
	for name, setup := range cases {
		for _, strict := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/strict=%v", name, strict), func(t *testing.T) {
				checkUnreadableKeyring(t, setup, strict)
			})
		}
	}
}

func checkUnreadableKeyring(t *testing.T, setup func(t *testing.T, dir string), strict bool) {
	t.Helper()
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	dir := t.TempDir()
	setup(t, dir)
	before, _ := os.ReadFile(keyringFile(dir))
	k := &provenanceKeyring{}
	err := k.ensure(dir, strict)
	switch {
	case strict && !errors.Is(err, errKeyringUnavailable):
		t.Fatalf("an HA-configured node was not refused with errKeyringUnavailable: %v", err)
	case !strict && err != nil:
		t.Fatalf("a standalone node refused: %v", err)
	}
	if k.held || k.keyringDir() != "" {
		t.Fatal("a ring is held although the stored one is unreadable")
	}
	if after, _ := os.ReadFile(keyringFile(dir)); !bytes.Equal(after, before) {
		t.Fatal("the unreadable ring was overwritten (regenerated)")
	}
}

// A ring that cannot be persisted stops an HA-configured node from leading; a
// standalone node keeps it in memory only.
func TestProvenanceKeyring_PersistFailure(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	dir := filepath.Join(t.TempDir(), "missing")
	strict := &provenanceKeyring{}
	err := strict.ensure(dir, true)
	if err == nil || !strings.Contains(err.Error(), "does not lead") {
		t.Fatalf("HA-configured: err=%v, want a refusal", err)
	}
	if strict.held {
		t.Fatal("HA-configured: an unpersisted ring is held")
	}
	loose := &provenanceKeyring{}
	if err := loose.ensure(dir, false); err != nil {
		t.Fatal(err)
	}
	if len(heldRing(t, loose).Keys) != 1 {
		t.Fatal("standalone: no in-memory ring")
	}
	// An unset directory persists nothing: the same rule applies.
	if err := (&provenanceKeyring{}).ensure("", true); err == nil {
		t.Fatal("HA-configured: led with no directory to persist the keyring in")
	}
}

// The keyring is ensured, refusing on error, before the activation's first
// commit.
func TestProvenanceKeyring_EnsuredBeforeTheFirstCommit(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	start := strings.Index(body, "func activateControlPlane(")
	if start < 0 {
		t.Fatal("activateControlPlane not found")
	}
	body = body[start:]
	end := strings.Index(body, "\n}\n")
	if end < 0 {
		t.Fatal("activateControlPlane has no end")
	}
	body = body[:end]
	ensure := strings.Index(body, `if err := ensureActivationKeyring(clusterDBPath); err != nil {
		return err
	}`)
	publish := strings.Index(body, "publishCurrentConfigSnapshot()")
	if ensure < 0 || publish < 0 || ensure >= publish {
		t.Fatalf("ensure=%d publish=%d: the keyring must be ensured, refusing on error, before the initial publish", ensure, publish)
	}
}

// The ring lives in the directory the cluster CA is chosen in.
func TestProvenanceKeyring_FollowsTheClusterCADirectory(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	orig := haConfiguredForAncestry
	t.Cleanup(func() { haConfiguredForAncestry = orig })
	haConfiguredForAncestry = func() bool { return true }
	db := filepath.Join(t.TempDir(), "state", "cluster.json")
	if err := os.MkdirAll(filepath.Dir(db), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureActivationKeyring(db); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyringFile(filepath.Dir(db))); err != nil {
		t.Fatalf("keyring not beside the cluster CA: %v", err)
	}
	if got := globalProvenanceKeyring.keyringDir(); got != filepath.Dir(db) {
		t.Fatalf("keyringDir=%q", got)
	}
}

// The keyring is backed up and restored with the CA (trust root), and a
// plaintext one in an archive must decode.
func TestProvenanceKeyring_BackupAndRestore(t *testing.T) {
	found := false
	root := t.TempDir()
	for _, a := range defaultBackupArtifacts(root) {
		if a.TarPath == provenanceKeyringTarPath {
			found = a.Required && a.OptionalFirstRun && a.SrcPath == filepath.Join(root, provenanceKeyringFile)
		}
	}
	if !found {
		t.Fatal("the keyring is not a Tier-1, first-run-optional backup artifact")
	}
	if isKEKArtifactPath(provenanceKeyringTarPath) || isNodeLocalKeyArtifactPath(provenanceKeyringTarPath) {
		t.Fatal("the keyring is excluded from archives")
	}
	if !modeTrustRootOnly.fromTarball(provenanceKeyringTarPath) || modeStateOnly.fromTarball(provenanceKeyringTarPath) {
		t.Fatal("the keyring is not restored with the trust root")
	}
	if err := validateTier1Artifacts(map[string][]byte{provenanceKeyringTarPath: []byte(`{corrupt`)}, "", &restoreSummary{}); err == nil {
		t.Fatal("a corrupt plaintext keyring passed restore validation")
	}
	key, err := provenance.NewKey(bytes.NewReader(bytes.Repeat([]byte{7}, 32)), &provenance.Ring{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	good, _ := provenance.Encode(provenance.Ring{Keys: []provenance.Key{key}})
	if err := validateTier1Artifacts(map[string][]byte{provenanceKeyringTarPath: good}, "", &restoreSummary{}); err != nil {
		t.Fatalf("a valid keyring failed restore validation: %v", err)
	}
}

// A migration's quarantine copy is listed as leftover plaintext.
func TestProvenanceKeyring_PlaintextBackupIsACandidate(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	dir := t.TempDir()
	if err := globalProvenanceKeyring.ensure(dir, false); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, provenanceKeyringFile+".plaintext.bak")
	for _, c := range plaintextKeyBackupCandidates() {
		if c.subsystem == keyAtRestObjProvenanceKeyring && c.path == want {
			return
		}
	}
	t.Fatal("the keyring's quarantine copy is not a leftover-plaintext candidate")
}

// A ring kept in memory only (a standalone node that could not persist it)
// does not satisfy a strict check: the same ring is persisted, or the check
// refuses.
func TestProvenanceKeyring_AnInMemoryRingDoesNotSatisfyAStrictCheck(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	dir := filepath.Join(t.TempDir(), "later")
	k := &provenanceKeyring{}
	if err := k.ensure(dir, false); err != nil {
		t.Fatal(err)
	}
	inMemory := heldRing(t, k)
	if err := k.ensure(dir, true); !errors.Is(err, errKeyringUnavailable) {
		t.Fatalf("a strict check passed on an unpersisted ring: %v", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := k.ensure(dir, true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(keyringFile(dir))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := provenance.Decode(raw)
	if err != nil || !ringsEqual(stored, inMemory) {
		t.Fatal("the strict check persisted a different ring from the one held")
	}
}

// HA genesis and promotion check the keyring strictly before the lease: a
// node that cannot persist it neither enables HA nor promotes, and takes no
// lease.
func TestProvenanceKeyring_HALeadershipChecksTheKeyringFirst(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	origDB := clusterDBPathGlobal
	t.Cleanup(func() { clusterDBPathGlobal = origDB })
	clusterDBPathGlobal = filepath.Join(t.TempDir(), "missing", "cluster.json")
	if err := ensureHAKeyring(); !errors.Is(err, errKeyringUnavailable) {
		t.Fatalf("ensureHAKeyring: %v", err)
	}
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "ha.go"))
	if err != nil {
		t.Fatal(err)
	}
	for fn, marker := range map[string]string{
		"func (h *HAState) EnableAsLeader(": "if err := ensureHAKeyring(); err != nil {",
		"func (h *HAState) promote(":        "lineage, ok := h.openPromotionLineage(reason)",
	} {
		body := string(src)
		start := strings.Index(body, fn)
		if start < 0 {
			t.Fatalf("%s not found", fn)
		}
		body = body[start:]
		check := strings.Index(body, marker)
		lease := strings.Index(body, "h.acquireLeaseForLeadership(")
		if check < 0 || lease < 0 || check > lease {
			t.Errorf("%s: keyring check at %d, lease at %d: the keyring must be checked before the lease", fn, check, lease)
		}
	}
}

// A boot refused for its keyring holds the node HA-gated, as a lineage
// refusal does, instead of letting it read as standalone.
func TestProvenanceKeyring_BootRefusalHoldsTheNodeGated(t *testing.T) {
	origHA := globalHA
	t.Cleanup(func() { globalHA = origHA })
	globalHA = &HAState{}
	if err := (&provenanceKeyring{}).ensure("", true); err == nil {
		t.Fatal("no refusal")
	} else {
		reportControlPlaneNotEnabled(err)
	}
	if haLeadershipHeld() {
		t.Fatal("an HA node refused for its keyring holds leadership")
	}
}

// Restoring an archive that carries no keyring keeps the live one; an
// archive that carries one replaces it.
func TestProvenanceKeyring_RestoreKeepsTheLiveRingWhenTheArchiveHasNone(t *testing.T) {
	if !keepLiveKeyring(provenanceKeyringTarPath, map[string][]byte{}) {
		t.Fatal("a restore of an archive without a keyring drops the live one")
	}
	if keepLiveKeyring(provenanceKeyringTarPath, map[string][]byte{provenanceKeyringTarPath: []byte("x")}) {
		t.Fatal("an archived keyring does not replace the live one")
	}
	if keepLiveKeyring("data/cluster-ca.key", map[string][]byte{}) {
		t.Fatal("the exception reaches other trust-root files")
	}
	if err := validateTier1Artifacts(map[string][]byte{provenanceKeyringTarPath: []byte(`{"format":1,"keys":[]}`)}, "", &restoreSummary{}); err == nil {
		t.Fatal("restore validation accepted an empty keyring that load refuses")
	}
}

// A promotion refused for its keyring stays a retryable standby.
func TestProvenanceKeyring_APromotionRefusedForItsKeyringStaysRetryable(t *testing.T) {
	freshKeyring(t)
	origDB := clusterDBPathGlobal
	t.Cleanup(func() { clusterDBPathGlobal = origDB })
	clusterDBPathGlobal = filepath.Join(t.TempDir(), "missing", "cluster.json")
	h := &HAState{}
	h.promoted.Store(true)
	if _, ok := h.openPromotionLineage("test"); ok {
		t.Fatal("a promotion opened its lineage without a persistable keyring")
	}
	if h.promoted.Load() {
		t.Fatal("the once-guard was not reset: the promotion cannot be retried")
	}
}

// A migration whose sealed file does not verify restores the plaintext
// (here: sealed bytes that do not decode as a ring), so a readable keyring
// always remains.
func TestProvenanceKeyring_AFailedMigrationRestoresThePlaintext(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "true")
	t.Setenv(envKEKName, "")
	dir := t.TempDir()
	path := keyringFile(dir)
	plain := []byte(`{"format":1,"keys":[{"material":"zz"}]}`)
	if err := os.WriteFile(path, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateProvenanceKeyringToEncrypted(dir, path, plain); err == nil {
		t.Fatal("a migration whose result does not verify succeeded")
	}
	if active, _ := os.ReadFile(path); !bytes.Equal(active, plain) {
		t.Fatal("the plaintext was not restored after a failed verify")
	}
	if bak, _ := os.ReadFile(path + ".plaintext.bak"); !bytes.Equal(bak, plain) {
		t.Fatal("no quarantine copy")
	}
}
