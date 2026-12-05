package provenance

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
)

// Sizes and bounds.
const (
	KeySize    = 32
	IDSize     = 4
	DigestSize = sha256.Size
	TagSize    = IDSize + sha256.Size
	MaxKeys    = 16
	// MaxStoredKeys bounds a stored ring: pinned keys may keep it above
	// MaxKeys.
	MaxStoredKeys = MaxKeys * 4
	// maxRegenerations bounds the key-ID collision loop (a collision of a
	// 32-bit ID within a 16-key ring is about 1 in 2^28).
	maxRegenerations = 8
)

// tagContext separates provenance MACs from any other use of the key.
const tagContext = "culvert-config-provenance-v1"

// KeyID names a key: the first IDSize bytes of SHA-256 over its material.
type KeyID [IDSize]byte

// Key is one provenance key. Created orders keys for retention (Unix
// seconds, supplied by the caller).
type Key struct {
	ID       KeyID
	Material [KeySize]byte
	Created  int64
}

// Ring is the set of keys a control plane verifies with. Keys are kept in
// retention order (oldest first); the newest is the signing key.
type Ring struct {
	Keys []Key
}

// IDOf returns the ID of key material.
func IDOf(material [KeySize]byte) KeyID {
	sum := sha256.Sum256(material[:])
	var id KeyID
	copy(id[:], sum[:IDSize])
	return id
}

// Digest is SHA-256 over committed bytes.
func Digest(committed []byte) [DigestSize]byte { return sha256.Sum256(committed) }

func mac(k Key, lineage [16]byte, version uint64, digest [DigestSize]byte) []byte {
	m := hmac.New(sha256.New, k.Material[:])
	m.Write([]byte(tagContext))
	m.Write(lineage[:])
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], version)
	m.Write(v[:])
	m.Write(digest[:])
	return m.Sum(nil)
}

// Tag returns the provenance tag for (lineage, version, digest) under k.
// version must be positive.
func Tag(k Key, lineage [16]byte, version int64, digest [DigestSize]byte) ([TagSize]byte, error) {
	var t [TagSize]byte
	if version <= 0 {
		return t, fmt.Errorf("provenance: version %d is not positive", version)
	}
	if IDOf(k.Material) != k.ID {
		return t, errors.New("provenance: key ID does not match its material")
	}
	copy(t[:IDSize], k.ID[:])
	copy(t[IDSize:], mac(k, lineage, uint64(version), digest))
	return t, nil
}

// Verify reports whether tag is a valid tag for (lineage, version, digest)
// under any ring key with the tag's ID. A malformed tag, an unknown ID and a
// non-positive version verify as false.
func (r *Ring) Verify(tag []byte, lineage [16]byte, version int64, digest [DigestSize]byte) bool {
	if len(tag) != TagSize || version <= 0 {
		return false
	}
	var id KeyID
	copy(id[:], tag[:IDSize])
	ok := false
	for i := range r.Keys {
		if r.Keys[i].ID != id {
			continue
		}
		// Every candidate is checked; the result does not short-circuit on
		// which key matched.
		if hmac.Equal(tag[IDSize:], mac(r.Keys[i], lineage, uint64(version), digest)) {
			ok = true
		}
	}
	return ok
}

// Signing returns the newest key, the one new tags are made with.
func (r *Ring) Signing() (Key, bool) {
	if len(r.Keys) == 0 {
		return Key{}, false
	}
	return r.Keys[len(r.Keys)-1], true
}

func (r *Ring) hasID(id KeyID) bool {
	for i := range r.Keys {
		if r.Keys[i].ID == id {
			return true
		}
	}
	return false
}

// NewKey draws a key from rand whose ID collides with no key in r.
func NewKey(rand io.Reader, r *Ring, created int64) (Key, error) {
	for range maxRegenerations {
		var k Key
		if _, err := io.ReadFull(rand, k.Material[:]); err != nil {
			return Key{}, fmt.Errorf("provenance: key material: %w", err)
		}
		k.ID, k.Created = IDOf(k.Material), created
		if !r.hasID(k.ID) {
			return k, nil
		}
	}
	return Key{}, errors.New("provenance: no key ID free of collisions (randomness source is broken)")
}

// Merge returns the bounded union of r and other: every distinct key (by
// material; one material seen with two creation times keeps the earlier), in
// retention order (Created, then ID, then material), keeping every pinned key
// and, beyond MaxKeys, dropping the oldest unpinned ones. A key whose ID does
// not match its material is dropped. The result does not depend on argument
// order, so peers merging each other's rings agree.
func Merge(r, other Ring, pinned func(KeyID) bool) Ring {
	byMaterial := make(map[[KeySize]byte]Key, len(r.Keys)+len(other.Keys))
	for _, ks := range [][]Key{r.Keys, other.Keys} {
		for _, k := range ks {
			if IDOf(k.Material) != k.ID {
				continue
			}
			if cur, dup := byMaterial[k.Material]; dup && cur.Created <= k.Created {
				continue
			}
			byMaterial[k.Material] = k
		}
	}
	all := make([]Key, 0, len(byMaterial))
	for _, k := range byMaterial {
		all = append(all, k)
	}
	sort.Slice(all, func(i, j int) bool { return keyLess(all[i], all[j]) })
	excess := len(all) - MaxKeys
	out := make([]Key, 0, min(len(all), MaxKeys))
	for i, k := range all {
		signing := i == len(all)-1
		if excess > 0 && !signing && (pinned == nil || !pinned(k.ID)) {
			excess--
			continue
		}
		out = append(out, k)
	}
	return Ring{Keys: out}
}

func keyLess(a, b Key) bool {
	if a.Created != b.Created {
		return a.Created < b.Created
	}
	if c := compareBytes(a.ID[:], b.ID[:]); c != 0 {
		return c < 0
	}
	return compareBytes(a.Material[:], b.Material[:]) < 0
}

func compareBytes(a, b []byte) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Stored form: material as hex; the ID is recomputed and checked.

type wireKey struct {
	Material string `json:"material"`
	ID       string `json:"id"`
	Created  int64  `json:"created"`
}

type wireRing struct {
	Format int       `json:"format"`
	Keys   []wireKey `json:"keys"`
}

const ringFormat = 1

// Encode returns the ring's stored form (plaintext key material: the caller
// stores or seals it as it does the cluster CA key).
func Encode(r Ring) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	w := wireRing{Format: ringFormat, Keys: make([]wireKey, 0, len(r.Keys))}
	for _, k := range r.Keys {
		w.Keys = append(w.Keys, wireKey{Material: hex.EncodeToString(k.Material[:]), ID: hex.EncodeToString(k.ID[:]), Created: k.Created})
	}
	return json.Marshal(w)
}

// Decode parses and validates a stored ring.
func Decode(data []byte) (Ring, error) {
	var w wireRing
	if err := json.Unmarshal(data, &w); err != nil {
		return Ring{}, fmt.Errorf("provenance: %w", err)
	}
	if w.Format != ringFormat {
		return Ring{}, fmt.Errorf("provenance: format %d", w.Format)
	}
	if len(w.Keys) > MaxStoredKeys {
		return Ring{}, errors.New("provenance: ring exceeds its bounds")
	}
	var r Ring
	for _, wk := range w.Keys {
		var k Key
		m, err := hex.DecodeString(wk.Material)
		if err != nil || len(m) != KeySize {
			return Ring{}, errors.New("provenance: key material is not 32 hex bytes")
		}
		copy(k.Material[:], m)
		k.ID, k.Created = IDOf(k.Material), wk.Created
		if wk.ID != hex.EncodeToString(k.ID[:]) {
			return Ring{}, errors.New("provenance: key ID does not match its material")
		}
		r.Keys = append(r.Keys, k)
	}
	if err := r.Validate(); err != nil {
		return Ring{}, err
	}
	return r, nil
}

// Validate checks the bound, every key's ID, distinct material and
// retention order.
func (r *Ring) Validate() error {
	if len(r.Keys) > MaxStoredKeys {
		return fmt.Errorf("provenance: %d keys exceed %d", len(r.Keys), MaxStoredKeys)
	}
	seen := make(map[[KeySize]byte]struct{}, len(r.Keys))
	for i, k := range r.Keys {
		if IDOf(k.Material) != k.ID {
			return errors.New("provenance: key ID does not match its material")
		}
		if _, dup := seen[k.Material]; dup {
			return errors.New("provenance: key recorded twice")
		}
		seen[k.Material] = struct{}{}
		if i > 0 && keyLess(k, r.Keys[i-1]) {
			return errors.New("provenance: keys out of retention order")
		}
	}
	return nil
}
