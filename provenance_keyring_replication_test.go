package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/provenance"
)

// standbyKeyringDir points clusterDBPathGlobal at a fresh directory and
// returns it: where applyReplicatedKeyring stores the merged ring.
func standbyKeyringDir(t *testing.T) string {
	t.Helper()
	orig := clusterDBPathGlobal
	t.Cleanup(func() { clusterDBPathGlobal = orig })
	dir := t.TempDir()
	clusterDBPathGlobal = filepath.Join(dir, "cluster.json")
	return dir
}

func testRing(t *testing.T, fill byte, created int64) provenance.Ring {
	t.Helper()
	key, err := provenance.NewKey(bytes.NewReader(bytes.Repeat([]byte{fill}, provenance.KeySize)), &provenance.Ring{}, created)
	if err != nil {
		t.Fatal(err)
	}
	return provenance.Ring{Keys: []provenance.Key{key}}
}

func holdRing(k *provenanceKeyring, dir string, r provenance.Ring) {
	k.mu.Lock()
	k.install(dir, r, true)
	k.mu.Unlock()
}

func ringHasKey(r provenance.Ring, id provenance.KeyID) bool {
	for _, k := range r.Keys {
		if k.ID == id {
			return true
		}
	}
	return false
}

// The sealed ring opens only under the same token and only as its own field;
// the CA key's format (no associated data) is unchanged and does not open it.
func TestReplicatedKeyring_SealIsBoundToItsFieldAndToken(t *testing.T) {
	plain := []byte("ring bytes")
	scope := haTokenScope("tok-a")
	blob, err := haSeal(plain, "tok-a", provenanceKeysAAD(scope))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := haOpen(blob, "tok-a", provenanceKeysAAD(scope)); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := haOpen(blob, "tok-b", provenanceKeysAAD(haTokenScope("tok-b"))); err == nil {
		t.Error("opened under another token")
	}
	if _, err := haOpen(blob, "tok-a", provenanceKeysAAD(haTokenScope("tok-b"))); err == nil {
		t.Error("opened under another token's scope")
	}
	if _, err := haDecryptKey(blob, "tok-a"); err == nil {
		t.Error("the keyring blob opened as an unbound (ca_key_encrypted-format) blob")
	}
	if _, err := haOpen(blob, "tok-a", []byte(strings.Replace(string(provenanceKeysAAD(scope)), provenanceKeysField, "ca_key_encrypted", 1))); err == nil {
		t.Error("opened as another field")
	}
	ca, err := haEncryptKey(plain, "tok-a")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := haDecryptKey(ca, "tok-a"); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("the CA key's format changed: %v", err)
	}
}

// The sealed blob is reused while the ring and the token are unchanged, and
// re-sealed when either changes; a node with no ring sends none.
func TestReplicatedKeyring_SealIsCached(t *testing.T) {
	orig := haSealKeyring
	t.Cleanup(func() { haSealKeyring = orig })
	seals := 0
	haSealKeyring = func(p []byte, tok string, aad []byte) (string, error) {
		seals++
		return orig(p, tok, aad)
	}
	k := &provenanceKeyring{}
	if blob, err := k.sealedForBundle("tok"); err != nil || blob != "" || seals != 0 {
		t.Fatalf("no ring: blob=%q err=%v seals=%d", blob, err, seals)
	}
	holdRing(k, t.TempDir(), testRing(t, 1, 10))
	first, err := k.sealedForBundle("tok")
	if err != nil || first == "" {
		t.Fatal(err)
	}
	for range 3 {
		if again, _ := k.sealedForBundle("tok"); again != first {
			t.Fatal("an unchanged ring was re-sealed")
		}
	}
	if seals != 1 {
		t.Fatalf("seals=%d, want 1", seals)
	}
	if other, _ := k.sealedForBundle("tok-2"); other == first || seals != 2 {
		t.Fatalf("a new token did not re-seal (seals=%d)", seals)
	}
	k.mu.Lock()
	k.install(k.dir, testRing(t, 2, 20), true)
	k.mu.Unlock()
	if _, err := k.sealedForBundle("tok-2"); err != nil || seals != 3 {
		t.Fatalf("a changed ring did not re-seal (seals=%d)", seals)
	}
	// A 4-byte key ID can collide: the same ID and age over other material is
	// still a different ring.
	first2, second2 := collidingKeys(t, 30)
	k.mu.Lock()
	k.install(k.dir, provenance.Ring{Keys: []provenance.Key{first2}}, true)
	k.mu.Unlock()
	if _, err := k.sealedForBundle("tok-2"); err != nil || seals != 4 {
		t.Fatalf("seal: err=%v seals=%d", err, seals)
	}
	k.mu.Lock()
	k.install(k.dir, provenance.Ring{Keys: []provenance.Key{second2}}, true)
	k.mu.Unlock()
	if _, err := k.sealedForBundle("tok-2"); err != nil || seals != 5 {
		t.Fatalf("a ring differing only in material did not re-seal (err=%v seals=%d)", err, seals)
	}
}

// collidingKeys returns two keys whose IDs collide (SHA-256 prefix a7706060,
// found by a birthday search) over different material, both created at created.
func collidingKeys(t *testing.T, created int64) (first, second provenance.Key) {
	t.Helper()
	mk := func(n uint64) provenance.Key {
		var m [provenance.KeySize]byte
		binary.BigEndian.PutUint64(m[:8], n)
		return provenance.Key{ID: provenance.IDOf(m), Material: m, Created: created}
	}
	a, b := mk(56688), mk(56768)
	if a.ID != b.ID || a.Material == b.Material {
		t.Fatal("the fixture keys no longer collide")
	}
	return a, b
}

// End to end: the leader's HASync carries its ring sealed; the standby's
// apply unites it with its own ring and persists the union.
func TestReplicatedKeyring_HASyncCarriesTheRingAndTheStandbyMergesIt(t *testing.T) {
	defer swapGlobalHA(t)()
	globalHA.mu.Lock()
	globalHA.role = "leader"
	globalHA.token = "d3c2b-token"
	globalHA.mu.Unlock()
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	leaderRing := testRing(t, 3, 100)
	holdRing(globalProvenanceKeyring, t.TempDir(), leaderRing)

	raw, err := (&controlPlaneServer{}).HASync(context.Background(), json.RawMessage(`{"token":"d3c2b-token"}`))
	if err != nil {
		t.Fatalf("HASync: %v", err)
	}
	var bundle HAStateBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.ProvenanceKeysEncrypted == "" {
		t.Fatal("the bundle carries no keyring")
	}
	if bytes.Contains(raw, []byte(`"material"`)) {
		t.Fatal("key material on the wire in the clear")
	}

	// The standby: its own ring, then the leader's bundle. Sealed at rest, so
	// every write has fresh bytes and a needless rewrite is visible.
	t.Setenv(clusterCAEncryptEnvVar, "true")
	t.Setenv(envKEKName, "")
	dir := standbyKeyringDir(t)
	standbyRing := testRing(t, 4, 50)
	if err := writeProvenanceKeyring(dir, standbyRing); err != nil {
		t.Fatal(err)
	}
	globalProvenanceKeyring = &provenanceKeyring{}
	if err := applyReplicatedKeyring(bundle.ProvenanceKeysEncrypted, "d3c2b-token"); err != nil {
		t.Fatal(err)
	}
	stored, found, err := loadProvenanceKeyring(dir)
	if err != nil || !found {
		t.Fatalf("no merged ring stored: %v", err)
	}
	if !ringHasKey(stored, leaderRing.Keys[0].ID) || !ringHasKey(stored, standbyRing.Keys[0].ID) {
		t.Fatal("the stored ring is not the union of both")
	}
	if signing, _ := stored.Signing(); signing.ID != leaderRing.Keys[0].ID {
		t.Fatal("the newest key is not the signing key")
	}
	if !ringsMatch(heldRing(t, globalProvenanceKeyring), stored) {
		t.Fatal("the held ring is not the stored union")
	}
	// A second identical bundle changes nothing on disk.
	before, _ := os.ReadFile(keyringFile(dir))
	if err := applyReplicatedKeyring(bundle.ProvenanceKeysEncrypted, "d3c2b-token"); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(keyringFile(dir)); !bytes.Equal(after, before) {
		t.Fatal("an unchanged union was rewritten")
	}
}

// A standby with no stored ring adopts the leader's; an older leader's bundle
// (no field) changes nothing.
func TestReplicatedKeyring_FirstSyncAndOlderLeader(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	dir := standbyKeyringDir(t)
	if err := applyReplicatedKeyring("", "tok"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyringFile(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a bundle without a keyring wrote one")
	}
	leader := testRing(t, 5, 7)
	blob, err := haSeal(mustEncodeRing(t, leader), "tok", provenanceKeysAAD(haTokenScope("tok")))
	if err != nil {
		t.Fatal(err)
	}
	if err := applyReplicatedKeyring(blob, "tok"); err != nil {
		t.Fatal(err)
	}
	if stored, found, _ := loadProvenanceKeyring(dir); !found || !ringsMatch(stored, leader) {
		t.Fatal("the standby did not adopt the leader's ring")
	}
}

func mustEncodeRing(t *testing.T, r provenance.Ring) []byte {
	t.Helper()
	b, err := provenance.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Every failure refuses the bundle and leaves the standby's stored ring as it
// was: a blob under the wrong token, an unreadable local ring (never
// overwritten), a ring that cannot be persisted.
func TestReplicatedKeyring_FailuresRefuseAndKeepTheLocalRing(t *testing.T) {
	t.Setenv(clusterCAEncryptEnvVar, "")
	leader := testRing(t, 6, 9)
	blob, err := haSeal(mustEncodeRing(t, leader), "tok", provenanceKeysAAD(haTokenScope("tok")))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("wrong token", func(t *testing.T) {
		freshKeyring(t)
		dir := standbyKeyringDir(t)
		if err := applyReplicatedKeyring(blob, "other"); err == nil {
			t.Fatal("a blob opened under the wrong token")
		}
		if _, err := os.Stat(keyringFile(dir)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a refused blob wrote a ring")
		}
	})
	t.Run("not a ring", func(t *testing.T) {
		freshKeyring(t)
		standbyKeyringDir(t)
		bad, _ := haSeal([]byte(`{"format":1,"keys":[]}`), "tok", provenanceKeysAAD(haTokenScope("tok")))
		if err := applyReplicatedKeyring(bad, "tok"); err == nil {
			t.Fatal("an empty replicated ring was accepted")
		}
	})
	t.Run("unreadable local ring", func(t *testing.T) {
		freshKeyring(t)
		dir := standbyKeyringDir(t)
		if err := os.WriteFile(keyringFile(dir), []byte(`{corrupt`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := applyReplicatedKeyring(blob, "tok"); !errors.Is(err, errKeyringUnavailable) {
			t.Fatalf("err=%v", err)
		}
		if got, _ := os.ReadFile(keyringFile(dir)); string(got) != `{corrupt` {
			t.Fatal("an unreadable local ring was overwritten")
		}
	})
	t.Run("persist failure", func(t *testing.T) {
		freshKeyring(t)
		orig := clusterDBPathGlobal
		t.Cleanup(func() { clusterDBPathGlobal = orig })
		clusterDBPathGlobal = filepath.Join(t.TempDir(), "missing", "cluster.json")
		if err := applyReplicatedKeyring(blob, "tok"); !errors.Is(err, errKeyringUnavailable) {
			t.Fatalf("err=%v", err)
		}
		if globalProvenanceKeyring.keyringDir() != "" {
			t.Fatal("an unpersisted merge is held")
		}
	})
}

// A standby whose stored ring turns unreadable after a successful merge does
// not promote on the earlier load: the failed merge withdraws the
// persisted claim, the strict check re-reads, and a repaired file satisfies it.
func TestReplicatedKeyring_UnreadableAfterAMergeStopsPromotion(t *testing.T) {
	t.Setenv(clusterCAEncryptEnvVar, "")
	leader := testRing(t, 6, 9)
	blob, err := haSeal(mustEncodeRing(t, leader), "tok", provenanceKeysAAD(haTokenScope("tok")))
	if err != nil {
		t.Fatal(err)
	}
	freshKeyring(t)
	dir := standbyKeyringDir(t)
	if err := applyReplicatedKeyring(blob, "tok"); err != nil {
		t.Fatal(err)
	}
	if err := ensureHAKeyring(); err != nil {
		t.Fatalf("a merged ring does not satisfy promotion: %v", err)
	}
	if err := os.WriteFile(keyringFile(dir), []byte(`{corrupt`), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := haSeal(mustEncodeRing(t, testRing(t, 9, 90)), "tok", provenanceKeysAAD(haTokenScope("tok")))
	if err != nil {
		t.Fatal(err)
	}
	if err := applyReplicatedKeyring(changed, "tok"); !errors.Is(err, errKeyringUnavailable) {
		t.Fatalf("err=%v", err)
	}
	if err := ensureHAKeyring(); !errors.Is(err, errKeyringUnavailable) {
		t.Fatalf("promotion trusted a keyring file now unreadable: %v", err)
	}
	if err := writeProvenanceKeyring(dir, leader); err != nil { // the operator restores the file
		t.Fatal(err)
	}
	if err := ensureHAKeyring(); err != nil {
		t.Fatalf("a repaired keyring does not satisfy promotion: %v", err)
	}
}

// A ring held in memory only (a standalone node that could not persist it)
// keeps its keys in the union when the standby can persist again.
func TestReplicatedKeyring_AnInMemoryRingJoinsTheUnion(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	dir := standbyKeyringDir(t)
	own := testRing(t, 7, 1)
	globalProvenanceKeyring.mu.Lock()
	globalProvenanceKeyring.install(dir, own, false)
	globalProvenanceKeyring.mu.Unlock()
	leader := testRing(t, 8, 2)
	blob, _ := haSeal(mustEncodeRing(t, leader), "tok", provenanceKeysAAD(haTokenScope("tok")))
	if err := applyReplicatedKeyring(blob, "tok"); err != nil {
		t.Fatal(err)
	}
	stored, _, _ := loadProvenanceKeyring(dir)
	if !ringHasKey(stored, own.Keys[0].ID) || !ringHasKey(stored, leader.Keys[0].ID) {
		t.Fatal("the in-memory ring's key was lost from the union")
	}
}

// The standby merges the keyring after the CA and before importing any state.
func TestReplicatedKeyring_AppliedWithTheCABeforeAnyState(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "ha.go"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	start := strings.Index(body, "func applyHABundle(")
	if start < 0 {
		t.Fatal("applyHABundle not found")
	}
	body = body[start:]
	ca := strings.Index(body, "applyReplicatedCA(")
	ring := strings.Index(body, "noteReplicatedKeyring(bundle.ProvenanceKeysEncrypted, token)")
	state := strings.Index(body, "globalClusterStore.ImportFullState(")
	if ca < 0 || ring < 0 || state < 0 || ca > ring || ring > state {
		t.Fatalf("ca=%d ring=%d state=%d: the keyring must be merged after the CA and before any state", ca, ring, state)
	}
}

// The standby bundle file a restart replays never carries the keyring.
func TestReplicatedKeyring_NotInTheStandbyBundleFile(t *testing.T) {
	data, err := json.Marshal(haStandbyBundleRecord{})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("provenance")) {
		t.Fatal("the standby bundle file has a keyring field")
	}
}

// freshReplicatedKeyringState resets what the standby remembers of the last
// blob, and its clock.
func freshReplicatedKeyringState(t *testing.T) *time.Time {
	t.Helper()
	st := &replicatedKeyringState
	st.mu.Lock()
	st.blob, st.ok, st.at, st.lastErr = "", false, time.Time{}, ""
	st.mu.Unlock()
	now := time.Unix(1_000_000, 0)
	origNow := keyringNow
	keyringNow = func() time.Time { return now }
	t.Cleanup(func() {
		keyringNow = origNow
		st.mu.Lock()
		st.blob, st.ok, st.at, st.lastErr = "", false, time.Time{}, ""
		st.mu.Unlock()
	})
	return &now
}

// A merged blob is not merged again (no PBKDF2 per poll); a failed one is
// retried only when the blob changes or after the retry interval (no audit
// flood from an unreadable local ring); a failure is logged once.
func TestReplicatedKeyring_RetriesAreSpacedAndLoggedOnce(t *testing.T) {
	freshKeyring(t)
	t.Setenv(clusterCAEncryptEnvVar, "")
	now := freshReplicatedKeyringState(t)
	dir := standbyKeyringDir(t)
	leader := testRing(t, 9, 3)
	blob, _ := haSeal(mustEncodeRing(t, leader), "tok", provenanceKeysAAD(haTokenScope("tok")))

	if err := os.WriteFile(keyringFile(dir), []byte(`{corrupt`), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := captureLoggerForTest(t)
	noteReplicatedKeyring(blob, "tok")
	noteReplicatedKeyring(blob, "tok")
	*now = now.Add(keyringRetryInterval - time.Second)
	noteReplicatedKeyring(blob, "tok")
	other, _ := haSeal(mustEncodeRing(t, leader), "tok", provenanceKeysAAD(haTokenScope("tok")))
	noteReplicatedKeyring(other, "tok") // a new blob is retried at once, failing the same way
	if n := strings.Count(logs.String(), "was not merged"); n != 1 {
		t.Fatalf("logged %d times, want once: %s", n, logs.String())
	}
	blob = other
	if st := &replicatedKeyringState; st.ok || st.blob != blob {
		t.Fatal("the failure was not recorded")
	}

	// The local ring is repaired; the retry comes after the interval.
	if err := os.Remove(keyringFile(dir)); err != nil {
		t.Fatal(err)
	}
	noteReplicatedKeyring(blob, "tok")
	if _, err := os.Stat(keyringFile(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("retried before the interval")
	}
	*now = now.Add(keyringRetryInterval)
	noteReplicatedKeyring(blob, "tok")
	if stored, found, _ := loadProvenanceKeyring(dir); !found || !ringHasKey(stored, leader.Keys[0].ID) {
		t.Fatal("not retried after the interval")
	}
	if !strings.Contains(logs.String(), "merged again") {
		t.Fatal("recovery not logged")
	}

	// A merged blob is skipped: removing the file is not repaired by the
	// same blob, only by a new one.
	if err := os.Remove(keyringFile(dir)); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Hour)
	noteReplicatedKeyring(blob, "tok")
	if _, err := os.Stat(keyringFile(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a merged blob was merged again")
	}
	blob2, _ := haSeal(mustEncodeRing(t, leader), "tok", provenanceKeysAAD(haTokenScope("tok")))
	noteReplicatedKeyring(blob2, "tok")
	if _, err := os.Stat(keyringFile(dir)); err != nil {
		t.Fatal("a new blob was not merged")
	}
}

// A keyring that cannot be merged never refuses the bundle: its cluster state
// (and so its policy and revocations) is still imported.
func TestReplicatedKeyring_AFailedMergeStillAppliesTheBundle(t *testing.T) {
	bindFreshAdmissionOwners(t)
	freshKeyring(t)
	freshReplicatedKeyringState(t)
	standbyKeyringDir(t)
	dir := t.TempDir()
	certPEM, keyPEM := withClusterCAForHA(t, dir)
	const token = "d3c2b-apply" // #nosec G101 -- synthetic test fixture
	enc, err := haEncryptKey(keyPEM, token)
	if err != nil {
		t.Fatal(err)
	}
	origStore, origConfig := globalClusterStore, globalConfigStore
	t.Cleanup(func() { globalClusterStore, globalConfigStore = origStore, origConfig })
	globalClusterStore = newTestClusterStore(t)
	globalConfigStore = &ConfigStore{}
	bundle := &HAStateBundle{
		ClusterState:            buildHANonEmptyClusterState(t),
		CACertPEM:               string(certPEM),
		CAKeyEncrypted:          enc,
		Config:                  ConfigSnapshot{RateLimitRPM: 4242},
		Version:                 99,
		ProvenanceKeysEncrypted: "bm90IGEgc2VhbGVkIHJpbmcgYXQgYWxsLCBqdXN0IGJ5dGVzIGxvbmcgZW5vdWdo",
	}
	applyHABundle(bundle, token)
	if len(globalClusterStore.ListNodes()) == 0 {
		t.Fatal("a keyring that could not be merged refused the bundle's state")
	}
	if st := &replicatedKeyringState; st.ok {
		t.Fatal("the failed merge was recorded as merged")
	}
}

// A seal failure on the leader omits the keyring instead of failing the sync.
func TestReplicatedKeyring_ASealFailureOmitsTheField(t *testing.T) {
	defer swapGlobalHA(t)()
	globalHA.mu.Lock()
	globalHA.role = "leader"
	globalHA.token = "seal-fail"
	globalHA.mu.Unlock()
	freshKeyring(t)
	holdRing(globalProvenanceKeyring, t.TempDir(), testRing(t, 10, 1))
	orig := haSealKeyring
	t.Cleanup(func() { haSealKeyring = orig })
	haSealKeyring = func([]byte, string, []byte) (string, error) { return "", errors.New("no randomness") }
	raw, err := (&controlPlaneServer{}).HASync(context.Background(), json.RawMessage(`{"token":"seal-fail"}`))
	if err != nil {
		t.Fatalf("a seal failure failed the sync: %v", err)
	}
	if bytes.Contains(raw, []byte(provenanceKeysField)) {
		t.Fatal("a keyring that could not be sealed was sent")
	}
}
