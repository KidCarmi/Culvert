package main

// ADR-0064 part D3c-2a: the provenance keyring's storage.
//
// The keyring (internal/provenance) holds the keys a control plane tags its
// commits with. It is stored the way the cluster CA private key is, beside it
// in the CA directory: plaintext unless CULVERT_CLUSTER_CA_ENCRYPT is set, then
// sealed under the same KEK (cluster_ca_keyatrest.go). The read is
// content-driven, as the CA key's is: an envelope is always decrypted, and a
// ring that cannot be read, decrypted or validated is never regenerated —
// a regenerated ring would silently turn every tag already issued
// unverifiable.
//
// It is generated at the first control-plane activation of a build that has
// none. On an HA-configured node a ring that cannot be loaded or persisted
// stops the activation (the node does not lead); a standalone node logs and
// continues, keeping a ring that could not be persisted in memory only.
//
// Key material is never logged or audited; the audit object is the logical
// name only.

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/provenance"
	"github.com/KidCarmi/Culvert/internal/secret"
)

// provenanceKeyringFile is the keyring's file in the cluster CA directory.
const provenanceKeyringFile = "provenance-keyring.json"

// provenanceKeyringTarPath is the keyring's path in a backup archive.
const provenanceKeyringTarPath = "data/" + provenanceKeyringFile

// keyAtRestObjProvenanceKeyring is the keyring's audit/diagnostics object.
const keyAtRestObjProvenanceKeyring = "provenance-keyring"

// errKeyringUnavailable: a strict (HA-configured) activation whose keyring
// could not be loaded or persisted. The node does not lead, and a boot that
// is refused for it stays HA-gated (reportControlPlaneNotEnabled).
var errKeyringUnavailable = errors.New("provenance keyring unavailable")

// provenanceKeyring is this node's keyring and the directory it is stored in.
type provenanceKeyring struct {
	mu        sync.Mutex
	dir       string
	ring      provenance.Ring
	held      bool       // ring was loaded or generated for dir
	persisted bool       // ring is the one stored in dir
	sealed    sealedRing // the ring sealed for the HA bundle (D3c-2b)
	// verifier is an immutable copy of the held ring, published on every
	// install, that tags are verified against without k.mu: the request path
	// classifies data-plane reports (D5) and k.mu can be held across the
	// ring's own disk I/O. Nil while no ring is held.
	verifier atomic.Pointer[provenance.Ring]
}

// install makes ring the held ring for dir. Called with k.mu held. A sealed
// copy of a different ring is dropped.
func (k *provenanceKeyring) install(dir string, ring provenance.Ring, persisted bool) {
	if !ringsMatch(k.ring, ring) {
		k.sealed = sealedRing{}
	}
	k.dir, k.ring, k.held, k.persisted = dir, ring, true, persisted
	k.verifier.Store(&provenance.Ring{Keys: append([]provenance.Key(nil), ring.Keys...)})
}

// verify reports whether tag is a valid provenance tag for (lineage, version,
// digest) under the held ring. False when no ring is held: an unverifiable tag
// is never evidence.
func (k *provenanceKeyring) verify(tag []byte, lineage ancestry.Lineage, version int64, digest [provenance.DigestSize]byte) bool {
	ring := k.verifier.Load()
	return ring != nil && ring.Verify(tag, lineage, version, digest)
}

var globalProvenanceKeyring = &provenanceKeyring{}

// provenanceKeyRand is the randomness new keys are drawn from (a test seam).
var provenanceKeyRand io.Reader = rand.Reader

// ensureActivationKeyring makes this node hold a keyring before a
// control-plane activation's first commit, in the directory the cluster CA
// lives in.
func ensureActivationKeyring(clusterDBPath string) error {
	return globalProvenanceKeyring.ensure(provenanceKeyringDirFor(clusterDBPath), haConfiguredForAncestry())
}

// ensureHAKeyring is the strict check made before a node takes HA leadership
// (genesis and promotion), before the fencing lease: a keyring failure is
// deterministic, so finding it after the lease would fence a live leader or
// stall the cluster for a lease TTL on every attempt.
func ensureHAKeyring() error {
	return globalProvenanceKeyring.ensure(provenanceKeyringDirFor(clusterDBPathGlobal), true)
}

// provenanceKeyringDirFor is the directory the cluster CA is chosen in.
func provenanceKeyringDirFor(clusterDBPath string) string {
	dir, _ := chooseClusterCADir(clusterCADir(clusterDBPath), legacyClusterCADir(clusterDBPath))
	return dir
}

// ensure loads the ring stored in dir, or generates and persists one when dir
// holds none. strict (an HA-configured node) refuses on any failure, and a
// ring held in memory only does not satisfy it: the same ring is persisted
// (never a new one, so nothing it may have tagged is orphaned). Otherwise a
// failure is logged and the activation continues.
func (k *provenanceKeyring) ensure(dir string, strict bool) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	same := k.held && k.dir == dir
	if same && (k.persisted || !strict) {
		return nil
	}
	ring, found, err := loadProvenanceKeyring(dir)
	if err != nil {
		return k.refuse(strict, err)
	}
	if found {
		k.install(dir, ring, true)
		return nil
	}
	if same {
		ring = k.ring
	} else {
		key, err := provenance.NewKey(provenanceKeyRand, &provenance.Ring{}, time.Now().Unix())
		if err != nil {
			return k.refuse(strict, err)
		}
		ring = provenance.Ring{Keys: []provenance.Key{key}}
	}
	if err := writeProvenanceKeyring(dir, ring); err != nil {
		if strict {
			return fmt.Errorf("%w: %w; an HA-configured node that cannot persist its keyring does not lead", errKeyringUnavailable, err)
		}
		logger.Printf("Provenance: keyring could not be persisted (%v); keeping it in memory only", err)
		k.install(dir, ring, false)
		return nil
	}
	logger.Printf("Provenance: persisted the provenance keyring")
	k.install(dir, ring, true)
	return nil
}

func (k *provenanceKeyring) refuse(strict bool, err error) error {
	if strict {
		return fmt.Errorf("%w: %w; an HA-configured node without its keyring does not lead", errKeyringUnavailable, err)
	}
	logger.Printf("Provenance: keyring unavailable (%v); continuing without one", err)
	return nil
}

// provenanceKeyringPath is the keyring's path in dir; "" when dir is unset
// (a ring then lives in memory only).
func provenanceKeyringPath(dir string) (string, error) {
	if dir == "" {
		return "", nil
	}
	return safeCAPath(dir, provenanceKeyringFile)
}

// loadProvenanceKeyring reads the ring stored in dir. found is false only when
// no ring file exists; any other failure is an error and never a reason to
// generate a new ring. A plaintext ring is migrated to encrypted-at-rest when
// encryption is enabled, as the CA key is.
func loadProvenanceKeyring(dir string) (ring provenance.Ring, found bool, err error) {
	path, err := provenanceKeyringPath(dir)
	if err != nil || path == "" {
		return provenance.Ring{}, false, err
	}
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- a fixed file name under the cluster CA directory, checked by safeCAPath
	if errors.Is(err, fs.ErrNotExist) {
		return provenance.Ring{}, false, nil
	}
	if err != nil {
		return provenance.Ring{}, false, fmt.Errorf("read: %w", err)
	}
	sealed, wasEncrypted, derr := secret.OpenOrPlaintext(raw, clusterCAKEKProvider(dir))
	if derr != nil {
		auditKeyAtRest(auditKeyAtRestUnlockFailed, keyAtRestObjProvenanceKeyring)
		return provenance.Ring{}, true, errors.New("cannot decrypt the at-rest keyring (KEK missing/wrong or file corrupt)")
	}
	err = sealed.WithPlaintext(func(plain []byte) error {
		r, perr := decodeStoredProvenanceKeyring(plain)
		if perr != nil {
			return perr
		}
		ring = r
		if !wasEncrypted && clusterCAKeyEncryptionEnabled() {
			return migrateProvenanceKeyringToEncrypted(dir, path, plain)
		}
		return nil
	})
	if err != nil {
		return provenance.Ring{}, true, err
	}
	return ring, true, nil
}

// decodeStoredProvenanceKeyring parses a stored ring as load accepts it: valid
// and holding at least one key. Restore validation uses the same rule.
func decodeStoredProvenanceKeyring(plain []byte) (provenance.Ring, error) {
	r, err := provenance.Decode(plain)
	if err != nil {
		return provenance.Ring{}, err
	}
	if len(r.Keys) == 0 {
		return provenance.Ring{}, errors.New("provenance: the stored keyring holds no key")
	}
	return r, nil
}

// writeProvenanceKeyring persists ring to dir, sealed when encryption is
// enabled, atomically and 0600. A dir that is unset persists nothing and
// reports it.
func writeProvenanceKeyring(dir string, ring provenance.Ring) error {
	path, err := provenanceKeyringPath(dir)
	if err != nil {
		return err
	}
	if path == "" {
		return errors.New("no cluster CA directory")
	}
	plain, err := provenance.Encode(ring)
	if err != nil {
		return err
	}
	defer clear(plain)
	if clusterCAKeyEncryptionEnabled() {
		return secret.SealToFile(path, plain, clusterCAKEKProvider(dir))
	}
	return fileutil.AtomicWrite(path, plain, 0o600)
}

// migrateProvenanceKeyringToEncrypted follows the CA key's migration order:
// quarantine the plaintext, seal over the active path, verify the round trip,
// and restore the plaintext on any failure.
func migrateProvenanceKeyringToEncrypted(dir, path string, plain []byte) (err error) {
	defer func() {
		if err != nil {
			auditKeyAtRest(auditKeyAtRestMigrateFailed, keyAtRestObjProvenanceKeyring)
		} else {
			auditKeyAtRest(auditKeyAtRestMigrateCompleted, keyAtRestObjProvenanceKeyring)
		}
	}()
	p := clusterCAKEKProvider(dir)
	bakPath := path + ".plaintext.bak"
	if err := fileutil.AtomicWrite(bakPath, plain, 0o600); err != nil {
		return fmt.Errorf("keyring migration: quarantine plaintext: %w", err)
	}
	if err := secret.SealToFile(path, plain, p); err != nil {
		_ = restoreClusterCAKeyPlaintext(path, bakPath)
		return fmt.Errorf("keyring migration: encrypt+write: %w", err)
	}
	if err := verifyEncryptedProvenanceKeyring(path, plain, p); err != nil {
		_ = restoreClusterCAKeyPlaintext(path, bakPath)
		return fmt.Errorf("keyring migration: verify: %w", err)
	}
	logger.Printf("Provenance: migrated the keyring to encrypted-at-rest " +
		"(plaintext quarantined at " + provenanceKeyringFile + ".plaintext.bak — remove after verifying recovery)")
	return nil
}

func verifyEncryptedProvenanceKeyring(path string, want []byte, p *secret.Provider) error {
	sealed, err := secret.OpenFile(path, p)
	if err != nil {
		return err
	}
	return sealed.WithPlaintext(func(got []byte) error {
		if _, err := provenance.Decode(got); err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return errors.New("decrypted keyring does not match source")
		}
		return nil
	})
}

// keyringDir is the directory the held ring is stored in ("" when none: dir
// is set only together with held).
func (k *provenanceKeyring) keyringDir() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.dir
}

// signingKey is the held ring's signing key, or false when this node holds
// no ring.
func (k *provenanceKeyring) signingKey() (provenance.Key, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.held {
		return provenance.Key{}, false
	}
	return k.ring.Signing()
}

// provenanceTagFor tags a commit of version on lineage with the given digest
// under this node's signing key. A commit on no lineage, or on a node holding
// no keyring, is untagged (false): it is still served, as unverifiable.
func provenanceTagFor(lineage ancestry.Lineage, version int64, digest [provenance.DigestSize]byte) ([provenance.TagSize]byte, bool) {
	if lineage.IsZero() {
		return [provenance.TagSize]byte{}, false
	}
	key, ok := globalProvenanceKeyring.signingKey()
	if !ok {
		return [provenance.TagSize]byte{}, false
	}
	tag, err := provenance.Tag(key, lineage, version, digest)
	if err != nil {
		logger.Printf("Provenance: version %d committed untagged: %v", version, err)
		return [provenance.TagSize]byte{}, false
	}
	return tag, true
}
