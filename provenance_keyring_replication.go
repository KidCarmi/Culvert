package main

// ADR-0064 part D3c-2b: the provenance keyring's sealed replication.
//
// The leader carries its ring in the HASync bundle as
// provenance_keys_encrypted: the ring's stored form sealed like
// ca_key_encrypted (PBKDF2 of the HA token, AES-256-GCM), with associated data
// that binds the blob to that field name and to the HA token's scope, so it
// opens as nothing else and under no other token. The sealed blob is cached
// and re-sealed only when the ring or the token changes, so a poll costs no
// PBKDF2 for it.
//
// The standby merges the leader's ring into its own as the bounded,
// order-independent union (provenance.Merge) and persists the result in its
// cluster CA directory, after the CA and before the bundle's state. A ring
// that cannot be opened, decoded (an unknown future format included), merged
// with a readable local ring, or persisted does NOT refuse the bundle: the
// policy and revocations it carries are still applied, because a standby
// frozen on stale revocations over a key nothing uses yet would be the worse
// failure. The failure is logged when it starts and when it clears, and
// retried when the leader's blob changes or after keyringRetryInterval (so an
// unreadable local ring does not flood the audit ring with unlock failures).
// Such a standby cannot lead while its own ring is unreadable: promotion
// checks the ring strictly (ensureHAKeyring). A bundle without the field (an
// older leader) leaves the standby's ring as it is. An unchanged blob that
// was merged is skipped, so a poll costs the standby no PBKDF2 either.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/KidCarmi/Culvert/internal/provenance"
)

// provenanceKeysField is the bundle field the sealed ring travels in.
const provenanceKeysField = "provenance_keys_encrypted"

// sealedRing is the ring sealed for one token scope.
type sealedRing struct {
	scope [sha256.Size]byte
	blob  string
}

// haTokenScope names the HA token without revealing it: the scope a sealed
// blob is bound to.
func haTokenScope(token string) [sha256.Size]byte {
	return sha256.Sum256([]byte("culvert-ha-token-scope-v1\x00" + token))
}

// provenanceKeysAAD is the associated data the sealed ring is bound to: the
// format, the field name and the token scope.
func provenanceKeysAAD(scope [sha256.Size]byte) []byte {
	return []byte("culvert-ha-bundle-v1\x00" + provenanceKeysField + "\x00" + hex.EncodeToString(scope[:]))
}

// ringsMatch reports whether two rings hold the same keys in the same order.
func ringsMatch(a, b provenance.Ring) bool {
	if len(a.Keys) != len(b.Keys) {
		return false
	}
	for i := range a.Keys {
		if a.Keys[i].ID != b.Keys[i].ID || a.Keys[i].Created != b.Keys[i].Created ||
			subtle.ConstantTimeCompare(a.Keys[i].Material[:], b.Keys[i].Material[:]) != 1 {
			return false
		}
	}
	return true
}

// haSealKeyring is the seal step (a test seam: it counts re-seals).
var haSealKeyring = haSeal

// sealedForBundle returns the held ring sealed for token, or "" when this node
// holds no ring. The blob is reused while the ring and the token are unchanged.
func (k *provenanceKeyring) sealedForBundle(token string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.held {
		return "", nil
	}
	scope := haTokenScope(token)
	if k.sealed.blob != "" && k.sealed.scope == scope {
		return k.sealed.blob, nil
	}
	plain, err := provenance.Encode(k.ring)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	blob, err := haSealKeyring(plain, token, provenanceKeysAAD(scope))
	if err != nil {
		return "", fmt.Errorf("seal provenance keyring: %w", err)
	}
	k.sealed = sealedRing{scope: scope, blob: blob}
	return blob, nil
}

// keyringRetryInterval spaces retries of a blob whose merge failed.
const keyringRetryInterval = 15 * time.Minute

// replicatedKeyringState remembers the last blob this standby handled.
var replicatedKeyringState struct {
	mu      sync.Mutex
	blob    string
	ok      bool
	at      time.Time
	lastErr string
}

// keyringNow is the clock retries are spaced by (a test seam).
var keyringNow = time.Now

// noteReplicatedKeyring merges a bundle's sealed ring unless the same blob was
// already merged, or failed less than keyringRetryInterval ago. A failure is
// logged on its first occurrence (and when its cause changes) and when it
// clears; it never refuses the bundle.
func noteReplicatedKeyring(sealed, token string) {
	st := &replicatedKeyringState
	st.mu.Lock()
	defer st.mu.Unlock()
	if sealed == "" || (sealed == st.blob && (st.ok || keyringNow().Sub(st.at) < keyringRetryInterval)) {
		return
	}
	err := applyReplicatedKeyring(sealed, token)
	st.blob, st.ok, st.at = sealed, err == nil, keyringNow()
	switch {
	case err != nil && err.Error() != st.lastErr:
		logger.Printf("HA: the leader's provenance keyring was not merged (the bundle is still applied; "+
			"this node cannot lead until its keyring is usable; retried every %v): %v", keyringRetryInterval, err)
		st.lastErr = err.Error()
	case err == nil && st.lastErr != "":
		logger.Printf("HA: the leader's provenance keyring merged again")
		st.lastErr = ""
	}
}

// applyReplicatedKeyring merges a bundle's sealed ring into this standby's
// ring and persists the union. An empty blob (an older leader) is a no-op.
func applyReplicatedKeyring(sealed, token string) error {
	if sealed == "" {
		return nil
	}
	plain, err := haOpen(sealed, token, provenanceKeysAAD(haTokenScope(token)))
	if err != nil {
		return errors.New("open the replicated provenance keyring: wrong token, wrong field or corrupt")
	}
	leader, err := decodeStoredProvenanceKeyring(plain)
	clear(plain)
	if err != nil {
		return fmt.Errorf("replicated provenance keyring: %w", err)
	}
	return globalProvenanceKeyring.mergeReplicated(provenanceKeyringDirFor(clusterDBPathGlobal), leader)
}

// mergeReplicated unites other with the ring stored in dir and persists the
// union. The stored ring is always re-read, so one that cannot be read is
// never overwritten (its keys may be this node's own earlier leadership's),
// even if it was damaged after this node loaded it: the merge refuses.
func (k *provenanceKeyring) mergeReplicated(dir string, other provenance.Ring) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	local, found, err := loadProvenanceKeyring(dir)
	if err != nil {
		if k.dir == dir {
			// The held ring is no longer the stored one: a strict check
			// (ensureHAKeyring) must re-read the file and refuse until it is
			// repaired, not trust the earlier load.
			k.persisted = false
		}
		return fmt.Errorf("%w: the local keyring cannot be read (%w); it is not overwritten", errKeyringUnavailable, err)
	}
	if !found && k.held && k.dir == dir {
		local = k.ring // held in memory only: keep its keys in the union
	}
	merged := provenance.Merge(local, other, nil)
	if found && ringsMatch(merged, local) {
		k.install(dir, local, true)
		return nil
	}
	if err := writeProvenanceKeyring(dir, merged); err != nil {
		return fmt.Errorf("%w: persist the merged keyring: %w", errKeyringUnavailable, err)
	}
	k.install(dir, merged, true)
	return nil
}
