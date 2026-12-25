// Package ca implements Culvert's SSL-inspection Root CA — the MITM trust
// core (ADR-0002 extraction; engine was ca.go in package main). It owns the
// Root CA lifecycle (in-memory init, encrypted-bundle load/save, custom-CA
// import), on-the-fly leaf-cert signing with an LRU+TTL cache, dual-CA
// rotation with an overlap window, and the pluggable KeyProvider (HSM/KMS)
// seam.
//
// The encrypted-bundle wire format is FROZEN: `caMagic` ("PSCA"), `caVersion`,
// and the PBKDF2-600k + AES-256-GCM layout are read from bundles already on
// operators' disks — changing any of them breaks load. See encryptBundle.
//
// Observability crosses the boundary via publish-once package-level hooks
// (SignLatencyObserver, RotationObserver), wired once by package main to its
// Prometheus histogram / alert store / rotation counter — the obs/fileutil
// injection pattern (ADR-0003), so the engine never imports main. The
// auto-rotation LOOP (StartCAAutoRotation) and the cluster CA stay in main;
// this package exposes the per-tick primitives (RotateIfNeeded,
// CleanupSecondaryCA) the loop drives.
package ca

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/pbkdf2"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/obs"
)

// SignLatencyObserver receives each successful leaf-sign's latency in seconds
// when set. Publish-once: package main wires it to its Prometheus histogram at
// startup. nil ⇒ no-op (the engine never depends on metrics wiring).
var SignLatencyObserver func(seconds float64)

// RotationObserver is invoked after a successful RotateIfNeeded with the old
// and new CA expiry times when set. Publish-once: package main wires it to
// fire the cert-rotation alert and bump the rotation counter. nil ⇒ no-op.
var RotationObserver func(oldExpiry, newExpiry time.Time)

// CAChangedObserver is invoked (with mu NOT held) whenever the active Root CA
// key/cert changes at runtime — InitCA (fresh generation, incl. the manual
// force-rotate API and the InitCA inside RotateIfNeeded) and LoadCustomCA
// (admin-uploaded CA). Publish-once: package main wires it to flush the
// client-facing MITM session-ticket keys so a TLS 1.3 client cannot RESUME a
// session authenticated under the previous CA (the PSK path never re-runs
// GetCertificate). nil ⇒ no-op. Startup-time calls are harmless (no sessions
// exist yet). This is intentionally distinct from RotationObserver, which is
// dual-CA-overlap-specific and does not fire on InitCA/LoadCustomCA.
var CAChangedObserver func()

// certCacheEntry pairs a leaf certificate with its creation timestamp for TTL.
//
// An entry is IMMUTABLE once stored. The hit path reads it with no lock held
// (see cachedLeaf), so a stored entry's fields must never be written again —
// back-dating one for a TTL test REPLACES it (AgeCacheEntryForTest) rather
// than assigning through the pointer, which would be a data race against
// every concurrent handshake.
type certCacheEntry struct {
	cert      *tls.Certificate
	createdAt time.Time
}

const (
	certCacheMaxSize = 10_000        // LRU eviction threshold
	certCacheTTL     = 1 * time.Hour // per-entry time-to-live
)

// Manager manages the Root CA used for SSL inspection (MITM).
// It generates leaf certificates on-the-fly and caches them with LRU
// eviction at certCacheMaxSize entries and TTL of certCacheTTL.
type Manager struct {
	mu          sync.RWMutex
	caCert      *x509.Certificate
	caKey       *ecdsa.PrivateKey
	keyProvider KeyProvider // optional external HSM/KMS signer
	// keyMismatch records that caKey is not caCert's key, so nothing can be
	// signed (see ErrCAKeyMismatch). Set by installCALocked; guarded by mu.
	keyMismatch bool
	// provenance is who may renew caCert; legacyProvenance is the operator's
	// classification for bundles that carry no record; caChainRaw is caCert's
	// DER when it is an intermediate that must be served with every leaf.
	// See provenance.go. All guarded by mu.
	provenance       Provenance
	legacyProvenance Provenance
	caChainRaw       []byte
	// leafKey is the process-wide key reused by EVERY forged leaf (perf F3).
	// Generated once, lazily, on first sign; independent of the CA, so it
	// survives CA rotation unchanged. Sharing one key removes a P-256 keygen
	// from every cache-miss handshake — the dominant signLeaf cost — with no
	// trust change: the leaf private key never leaves the proxy, and anyone
	// able to extract it gains nothing beyond what the co-located CA key
	// already grants. That co-location rationale holds because signLeaf signs
	// with caKey directly and never routes through the KeyProvider/HSM seam; if
	// leaf signing is ever wired to an HSM, revisit this — the in-memory leaf
	// key would then be a strictly weaker secret than the HSM-held CA key.
	// Read-mostly; guarded by mu like the rest of the struct.
	leafKey *ecdsa.PrivateKey
	// cache is the leaf-cert cache: host string -> *certCacheEntry.
	//
	// It is a sync.Map, and that is a THROUGHPUT decision, not a style one.
	// GetCert is the tls.Config.GetCertificate callback for every SSL-inspected
	// CONNECT, so its hit path runs once per inspected connection and is ~all
	// of production. It used to read this map under mu.RLock, on the usual
	// reasoning that a reader lock is cheap. It is not: RLock/RUnlock are two
	// atomic read-modify-writes on ONE shared word, and mu is the MANAGER-wide
	// lock (caCert, caKey, leafKey, the secondary CA), so every inspected
	// handshake in the process wrote the same cache line purely to read a map
	// that in steady state never changes. Measured on a 4-vCPU Xeon,
	// BenchmarkGetCert_Hit, both arms in one invocation, -count=9, medians
	// (RunParallel, so lower ns/op is more throughput):
	//
	//	GOMAXPROCS │   1    │   2    │   4    │ 1->4 throughput
	//	mu.RLock   │ 93.7ns │143.6ns │158.9ns │ 0.59x  (cores SUBTRACTED it)
	//	sync.Map   │ 69.2ns │ 96.6ns │ 91.1ns │ 0.76x
	//
	// That is not a constant cost but a ceiling, and the appliance ships onto
	// 16- and 32-core hardware. It is also the sixth time this tree has met
	// this exact shape (internal/threatfeed, internal/connlimit, the IP
	// filter, the latency histogram, topHosts in store.go, and the sign
	// stampede one file over in signflight.go).
	//
	// sync.Map is the shape this access pattern wants: a host's entry is
	// written once on the miss that signed it and then read for the whole
	// certCacheTTL (1 h), so a steady-state hit is an atomic pointer load plus
	// a map read with NO read-modify-write on any shared word. Entries are
	// immutable (see certCacheEntry), which is what makes the unlocked read
	// legal.
	//
	// It is NOT the end of the story, and the table says so: 0.76x is better
	// than 0.59x and still negative. GetCert's own cacheHits.Add is now the
	// contended word (42% of P=4 samples in its frame against 11% in
	// cachedLeaf). Those counters are an operator-visible metric (CacheStats,
	// read by ca_metrics.go for /metrics and by the support bundle), so
	// sharding them is a separate change with its own contract — recorded here
	// so the next reader does not have to re-derive it from a profile.
	//
	// mu still guards the RARE mutations that need to be atomic with
	// cacheOrder — the insert, the LRU pass and the reset — and is never taken
	// by the hit path.
	cache sync.Map

	// cacheLen is the live entry count in cache. sync.Map has no len(), and
	// this is the quantity certCacheMaxSize bounds, so it is tracked
	// explicitly (same reason hostCounter.n exists in store.go). Written only
	// under mu, alongside the map mutation it describes; read lock-free.
	cacheLen atomic.Int64

	cacheOrder []string // insertion order for LRU eviction; guarded by mu

	// caGen identifies the installed CA. It is retired (incremented) by
	// resetLeafCacheLocked on every CA replacement, and is what keeps an
	// in-flight sign from outliving the CA it was started against. Lock-free
	// for readers; written only under mu.
	caGen atomic.Uint64

	// signFlightState collapses concurrent misses for one host onto one sign.
	// It carries its OWN mutex and is never touched while mu is held — see the
	// lock-order note in signflight.go.
	signFlightState

	// Leaf-cache effectiveness counters (CA-2). Lock-free; no identity data.
	cacheHits   atomic.Int64
	cacheMisses atomic.Int64

	// signRefusals counts leaf-sign attempts refused because the Root CA was
	// outside its own validity window (CHAOS-28). Lock-free; no identity data.
	signRefusals atomic.Int64

	// Dual-CA overlap: secondary (old) CA certificate kept during the rotation
	// window. It shares the primary's key and subject (see RotateIfNeeded), so
	// a leaf validates for clients trusting either. Cleared when it expires.
	secondaryCACert *x509.Certificate
	secondaryExpiry time.Time // when to stop using the secondary CA

	// plaintextAtRest reports that the bundle this Manager last read from or
	// wrote to disk holds the CA private key as plain PEM: SaveCA with no
	// passphrase, or LoadCA of a bundle without the encrypted-envelope header
	// (with or without a passphrase). Set only after the file operation
	// succeeded; never set for an in-memory CA. A posture fact for operator
	// diagnostics (ADR-0066 RC7); it carries no key material.
	plaintextAtRest atomic.Bool
}

// New returns a ready-to-use Manager with an empty leaf cache.
// Call InitCA / LoadOrInitCA / LoadCustomCA to install a Root CA.
//
// The zero Manager is equally usable — sync.Map needs no initialisation — and
// package main's whitebox tests construct one directly, so nothing here may
// become load-bearing setup.
func New() *Manager {
	return &Manager{}
}

// caBundle is the plaintext PEM bundle written/read from disk.
// Format: PEM(CERTIFICATE) || PEM(EC PRIVATE KEY)
type caBundle struct {
	certPEM []byte
	keyPEM  []byte
	// provenancePEM is the provenance record block; empty when unknown, so a
	// legacy bundle re-saved without a classification stays a legacy bundle.
	provenancePEM []byte
}

// caMagic is a 4-byte file header so we can detect format errors early.
// NOTE: The bytes 'P','S','C','A' are a legacy format identifier (originally
// "ProxyShield CA"). Do NOT change — existing encrypted CA bundles on disk
// use this magic and would fail to load if the value changes.
var caMagic = [4]byte{'P', 'S', 'C', 'A'}

const (
	caVersion      = byte(0x01)
	pbkdf2Iter     = 600_000 // NIST SP 800-132 (2024) recommends ≥600k for PBKDF2-SHA256
	pbkdf2SaltLen  = 32
	aesGCMNonceLen = 12
)

// MinBundleIterations is the lowest PBKDF2 iteration count DecryptBundle
// accepts. Envelopes written by older releases may carry any count from here
// up to pbkdf2Iter.
const MinBundleIterations = 100_000

// testEncryptIterations replaces pbkdf2Iter in EncryptBundle when non-zero
// and the process is a test binary. Only UseTestEncryptIterations sets it,
// and no non-test source in the module may name either of them
// (TestUseTestEncryptIterations_OnlyTestsCallIt is the wall). The
// testing.Testing gate is the second, runtime barrier: a write that slips
// past the wall, such as a //go:linkname to this variable, still has no
// effect outside a test binary, so a production build always writes
// pbkdf2Iter. testing.Testing is set by the linker only for go test builds.
var testEncryptIterations atomic.Int32

// UseTestEncryptIterations makes EncryptBundle derive keys with n PBKDF2
// iterations until the returned restore func runs. It is for test binaries
// only. Key derivation at production cost dominates some packages' race
// tests (28.6 % of internal/mcp/execution's CPU) without being what they test.
//
// n must be at least MinBundleIterations, the floor DecryptBundle enforces, so
// a test never writes an envelope weaker than one production already accepts,
// and the floor check stays exercised. It panics otherwise: a test asking for
// less is a bug, not a condition to handle.
func UseTestEncryptIterations(n int) (restore func()) {
	if !testing.Testing() {
		panic("ca: UseTestEncryptIterations called outside a test binary")
	}
	if n < MinBundleIterations || n > pbkdf2Iter {
		panic(fmt.Sprintf("ca: test encrypt iterations %d outside [%d, %d]", n, MinBundleIterations, pbkdf2Iter))
	}
	prev := testEncryptIterations.Swap(int32(n)) // #nosec G115 -- n is bounded by pbkdf2Iter above
	return func() { testEncryptIterations.Store(prev) }
}

// encryptIterations is the PBKDF2 iteration count EncryptBundle writes.
func encryptIterations() int {
	return iterationsFor(testing.Testing())
}

// iterationsFor is encryptIterations with the test-binary check passed in,
// so a test can prove the override is ignored outside a test binary.
func iterationsFor(inTestBinary bool) int {
	if n := testEncryptIterations.Load(); n != 0 && inTestBinary {
		return int(n)
	}
	return pbkdf2Iter
}

// InitCA generates a fresh in-memory Root CA key pair. Call once at startup
// when no persisted CA is available.
func (cm *Manager) InitCA() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	return cm.installSelfSignedCA(key, nil, nil)
}

// installSelfSignedCA issues a 10-year self-signed Root CA certificate for key
// and installs it as the active CA. rawSubject, when set, is reused verbatim as
// the subject DN (renewal — see RotateIfNeeded); nil means the default
// "Culvert Root CA" name.
//
// subjectKeyID, when set, is likewise reused verbatim (renewal). Left nil,
// x509.CreateCertificate derives one, and that derivation belongs to the
// toolchain rather than the key (SHA-1 through Go 1.24, truncated SHA-256
// since). Every leaf copies its issuer's identifier into its Authority Key
// Identifier, and OpenSSL refuses an issuer whose identifier differs, so a
// renewed root must keep the one its predecessor carried. Pinned by
// TestRenewal_LeafKeyIDStillNamesOldRoot.
func (cm *Manager) installSelfSignedCA(key *ecdsa.PrivateKey, rawSubject, subjectKeyID []byte) error {
	// RFC 5280 requires unique serial numbers per CA. Use 128-bit random
	// serial to avoid collisions across CA rotations and multiple instances.
	caSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("ca: serial generation: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: caSerial,
		RawSubject:   rawSubject,
		SubjectKeyId: subjectKeyID,
		Subject: pkix.Name{
			Organization: []string{"Culvert"},
			CommonName:   "Culvert Root CA",
		},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return err
	}
	cm.mu.Lock()
	cm.installCALocked(cert, key, ProvenanceManaged)
	cm.mu.Unlock()
	if CAChangedObserver != nil {
		CAChangedObserver()
	}
	return nil
}

// LoadOrInitCA loads an existing CA bundle from path (decrypting with
// passphrase) or, if the file does not exist, generates a fresh CA and saves
// it. An empty passphrase disables encryption (development/testing only).
//
// The env var CULVERT_CA_PASSPHRASE is the recommended way to supply the
// passphrase so it never appears in CLI history or process listings.
func (cm *Manager) LoadOrInitCA(path, passphrase string) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		// No existing bundle — generate and persist.
		if err := cm.InitCA(); err != nil {
			return fmt.Errorf("CA init: %w", err)
		}
		if err := cm.SaveCA(path, passphrase); err != nil {
			return fmt.Errorf("CA save: %w", err)
		}
		return nil
	}
	return cm.LoadCA(path, passphrase)
}

// SaveCA encrypts (AES-256-GCM, key derived via PBKDF2-SHA256) and writes the
// current Root CA key+cert to path. If passphrase is empty the bundle is
// written in plain PEM — only suitable for development/testing environments.
func (cm *Manager) SaveCA(path, passphrase string) error {
	bundle, err := cm.exportBundle()
	if err != nil {
		return err
	}
	plaintext := append(bundle.certPEM, bundle.keyPEM...) //nolint:gocritic
	plaintext = append(plaintext, bundle.provenancePEM...)

	var data []byte
	if passphrase == "" {
		// No passphrase: write plain PEM (dev/test only).
		data = plaintext
	} else {
		data, err = EncryptBundle(plaintext, []byte(passphrase))
		if err != nil {
			return fmt.Errorf("CA encrypt: %w", err)
		}
	}
	// Atomic write via the hardened helper: unique tmp + chmod + fsync(file)
	// + rename + parent-dir fsync (best-effort) + cleanup on error.
	// 0600 — owner-readable only; CA private key material.
	cleanPath := filepath.Clean(path)
	if err := fileutil.AtomicWrite(cleanPath, data, 0o600); err != nil {
		return fmt.Errorf("CA write: %w", err)
	}
	cm.plaintextAtRest.Store(passphrase == "")
	return nil
}

// LoadCA reads and decrypts a CA bundle previously written by SaveCA.
// If passphrase is empty the file is treated as plain PEM.
func (cm *Manager) LoadCA(path, passphrase string) error {
	data, err := os.ReadFile(filepath.Clean(path)) // filepath.Clean prevents path-traversal (G703)
	if err != nil {
		return fmt.Errorf("CA read: %w", err)
	}

	var plaintext []byte
	plainOnDisk := passphrase == "" || len(data) < 5 || [4]byte(data[:4]) != caMagic
	if plainOnDisk {
		// Plain PEM (no magic header) or empty passphrase.
		// D1.1h: surface the surprising case where a passphrase is set
		// but the file lacks the magic header (a plain-PEM bundle written
		// before the passphrase was added). Behavior unchanged.
		if passphrase != "" && len(data) >= 5 {
			obs.Printf("Loader: ca.bundle: plain PEM accepted while passphrase is set — magic header absent at %q (D1.2-flag-F2)", obs.Sanitize(path))
		}
		plaintext = data
	} else {
		plaintext, err = DecryptBundle(data, []byte(passphrase))
		if err != nil {
			return fmt.Errorf("CA decrypt: %w", err)
		}
	}
	if err := cm.ImportBundle(plaintext); err != nil {
		return err
	}
	cm.plaintextAtRest.Store(plainOnDisk)
	return nil
}

// PersistedPlaintext reports whether the CA bundle on disk, as this Manager
// last read or wrote it, stores the private key unencrypted. False for an
// in-memory CA that was never persisted. It reports posture only, never key
// material.
func (cm *Manager) PersistedPlaintext() bool { return cm.plaintextAtRest.Load() }

// exportBundle encodes the current CA cert and key as PEM blocks.
func (cm *Manager) exportBundle() (caBundle, error) {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if cm.caCert == nil || cm.caKey == nil {
		return caBundle{}, errors.New("CA not initialised")
	}
	keyDER, err := x509.MarshalECPrivateKey(cm.caKey)
	if err != nil {
		return caBundle{}, err
	}
	b := caBundle{
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cm.caCert.Raw}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
	if cm.provenance != ProvenanceUnknown {
		b.provenancePEM = pem.EncodeToMemory(&pem.Block{Type: provenancePEMType, Bytes: []byte(cm.provenance)})
	}
	return b, nil
}

// ImportBundle parses a PEM bundle (CERTIFICATE + EC PRIVATE KEY blocks) and
// installs the CA into the Manager, clearing the leaf cache.
func (cm *Manager) ImportBundle(data []byte) error {
	var certDER, keyDER []byte
	recorded := ProvenanceUnknown
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			certDER = block.Bytes
		case "EC PRIVATE KEY":
			keyDER = block.Bytes
		case provenancePEMType:
			recorded, _ = ParseProvenance(string(block.Bytes))
		}
	}
	if certDER == nil || keyDER == nil {
		return errors.New("CA bundle: missing CERTIFICATE or EC PRIVATE KEY block")
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("CA bundle: parse cert: %w", err)
	}
	key, err := x509.ParseECPrivateKey(keyDER)
	if err != nil {
		return fmt.Errorf("CA bundle: parse key: %w", err)
	}
	// Validate cert has not expired.
	if time.Now().After(cert.NotAfter) {
		return fmt.Errorf("CA bundle: certificate expired at %s", cert.NotAfter)
	}
	cm.mu.Lock()
	if recorded == ProvenanceUnknown {
		recorded = cm.legacyProvenance
	}
	cm.installCALocked(cert, key, recorded)
	cm.mu.Unlock()
	return nil
}

// ── Encryption helpers ────────────────────────────────────────────────────────
// Wire format (encrypted):
//   [4] magic "PSCA"
//   [1] version (0x01)
//   [4] iterations (uint32 big-endian)
//   [32] PBKDF2 salt
//   [12] AES-GCM nonce
//   [...] ciphertext (AES-256-GCM)
//
// EncryptBundle/DecryptBundle and HasBundleMagic are exported because the PSCA
// envelope is reused beyond the CA: kek.go wraps the key-encryption key in it,
// and restore.go / cluster_ca_keyatrest.go detect it by magic. The format is
// FROZEN (see the package doc).

// HasBundleMagic reports whether data begins with the PSCA envelope magic
// (i.e. is an encrypted bundle rather than plain PEM).
func HasBundleMagic(data []byte) bool {
	return len(data) >= len(caMagic) && [4]byte(data[:4]) == caMagic
}

// EncryptBundle seals plaintext into a PSCA envelope: a magic+version header,
// PBKDF2-SHA256 (600k iterations) key derivation over a random salt, and
// AES-256-GCM with a random nonce. The layout is FROZEN (see the package doc).
func EncryptBundle(plaintext, passphrase []byte) ([]byte, error) {
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	iter := encryptIterations()
	aesKey := pbkdf2.Key(passphrase, salt, iter, 32, sha256.New)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aesGCMNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	var iterBuf [4]byte
	binary.BigEndian.PutUint32(iterBuf[:], uint32(iter)) // #nosec G115 -- iter is pbkdf2Iter or a UseTestEncryptIterations value bounded by it

	out := make([]byte, 0, 4+1+4+pbkdf2SaltLen+aesGCMNonceLen+len(ciphertext))
	out = append(out, caMagic[:]...)
	out = append(out, caVersion)
	out = append(out, iterBuf[:]...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// DecryptBundle opens a PSCA envelope produced by EncryptBundle, validating
// the magic, version, and minimum iteration count before AES-256-GCM decrypt.
// It returns a generic error on any failure without disclosing key material.
func DecryptBundle(data, passphrase []byte) ([]byte, error) {
	const hdrLen = 4 + 1 + 4 + pbkdf2SaltLen + aesGCMNonceLen
	if len(data) < hdrLen {
		return nil, errors.New("CA bundle: file too short")
	}
	if [4]byte(data[:4]) != caMagic {
		return nil, errors.New("CA bundle: bad magic")
	}
	if data[4] != caVersion {
		return nil, fmt.Errorf("CA bundle: unsupported version %d", data[4])
	}
	iter := int(binary.BigEndian.Uint32(data[5:9]))
	if iter < MinBundleIterations {
		return nil, fmt.Errorf("CA bundle: iteration count %d is below minimum (100000)", iter)
	}
	salt := data[9 : 9+pbkdf2SaltLen]
	nonce := data[9+pbkdf2SaltLen : 9+pbkdf2SaltLen+aesGCMNonceLen]
	ciphertext := data[hdrLen:]

	aesKey := pbkdf2.Key(passphrase, salt, iter, 32, sha256.New)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("CA bundle: decryption failed (wrong passphrase?)")
	}
	return plaintext, nil
}

// ── Certificate helpers ───────────────────────────────────────────────────────

// CACertPEM returns the Root CA certificate encoded as PEM (for browser import).
func (cm *Manager) CACertPEM() []byte {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if cm.caCert == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cm.caCert.Raw})
}

// CACertInfo returns metadata about the current Root CA for the UI dashboard.
func (cm *Manager) CACertInfo() map[string]any {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if cm.caCert == nil {
		return map[string]any{"ready": false}
	}
	fp := sha256.Sum256(cm.caCert.Raw)
	// Format fingerprint as XX:XX:XX:... without rune→byte conversion (G115).
	fpParts := make([]string, len(fp))
	for i, b := range fp {
		fpParts[i] = fmt.Sprintf("%02X", b)
	}
	fingerprint := strings.Join(fpParts, ":")
	return map[string]any{
		"ready":       true,
		"subject":     cm.caCert.Subject.CommonName,
		"issuer":      cm.caCert.Issuer.CommonName,
		"notBefore":   cm.caCert.NotBefore.Format("2006-01-02"),
		"notAfter":    cm.caCert.NotAfter.Format("2006-01-02"),
		"fingerprint": fingerprint,
	}
}

// LoadCustomCA loads a PEM-encoded CA certificate and private key supplied by
// the user (e.g. an enterprise intermediate CA). Private key is never stored in
// cleartext memory beyond the parsing step.
func (cm *Manager) LoadCustomCA(certPEM, keyPEM []byte) error {
	x509Cert, ecKey, err := parseCustomCA(certPEM, keyPEM)
	if err != nil {
		return err
	}
	cm.mu.Lock()
	cm.installCALocked(x509Cert, ecKey, ProvenanceImported)
	cm.mu.Unlock()
	if CAChangedObserver != nil {
		CAChangedObserver()
	}
	return nil
}

// parseCustomCA is the structural half of LoadCustomCA: a matching pair, a CA
// certificate, an ECDSA key.
func parseCustomCA(certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("key pair mismatch: %w", err)
	}
	x509Cert, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid certificate: %w", err)
	}
	if !x509Cert.IsCA {
		return nil, nil, errors.New("certificate is not a CA (BasicConstraints.IsCA must be true)")
	}
	ecKey, ok := tlsCert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("only ECDSA private keys are supported for MITM CA")
	}
	return x509Cert, ecKey, nil
}

// CheckCustomCA reports whether certPEM/keyPEM is a CA that LoadCustomCA would
// accept AND that can sign a leaf right now. A certificate outside its own
// validity window, or one whose key usage forbids signing certificates, fails
// with an error wrapping ErrCAUnusable.
//
// It is the gate for an operator-supplied CA that is about to REPLACE the
// active one and be written over its bundle. LoadCustomCA itself does not look
// at the validity window, so an expired upload used to displace a working CA:
// every inspected CONNECT failed at once, and the bundle left on disk is one
// ImportBundle refuses at the next start. Nothing is installed or stored here.
func CheckCustomCA(certPEM, keyPEM []byte) error {
	cert, _, err := parseCustomCA(certPEM, keyPEM)
	if err != nil {
		return err
	}
	if err := caMayIssue(cert); err != nil {
		return err
	}
	return caUsable(cert, time.Now())
}

// caMayIssue refuses a CA certificate whose keyUsage extension is present and
// lacks keyCertSign (RFC 5280 §4.2.1.3). x509.CreateCertificate does not look
// at the parent's key usage, so such a CA signs leaves without complaint and
// every client rejects them; unlike an expired CA, nothing here notices. An
// absent extension (KeyUsage == 0) restricts nothing and is accepted, which is
// also how crypto/x509 verifies a chain.
func caMayIssue(cert *x509.Certificate) error {
	if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("%w: its key usage does not permit signing certificates (keyCertSign is not set)", ErrCAUnusable)
	}
	return nil
}

// ── CA Auto-Rotation ─────────────────────────────────────────────────────────

const (
	caRotationCheckInterval = 24 * time.Hour      // how often to check CA expiry
	caRotationOverlap       = 30 * 24 * time.Hour // rotate 30 days before expiry
)

// CAExpiry returns the CA certificate NotAfter time, or zero if CA is not ready.
func (cm *Manager) CAExpiry() time.Time {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if cm.caCert == nil {
		return time.Time{}
	}
	return cm.caCert.NotAfter
}

// RotateIfNeeded checks whether the CA cert is nearing expiry and RENEWS it:
// a new self-signed certificate with a fresh validity window is issued for the
// SAME key and subject, and the old certificate is kept as secondary until it
// expires. Returns true if rotation occurred.
//
// Keeping the key is what makes the overlap real. A leaf names its issuer by
// subject and is verified with the issuer's public key, so one leaf chains to
// the old root AND the new one only if both carry the same name and key. A
// fresh key (what this did before) left every client that had not yet
// installed the new root — all of them, since it had not existed until that
// moment — rejecting every inspected connection, and sending the old root in
// the chain could not help. Pinned by
// TestDualCAOverlap_ClientTrustingOnlyOldRootValidates. The old root's Subject
// Key Identifier is carried over for the same reason (installSelfSignedCA).
// Replacing the KEY is
// the manual force-rotate (InitCA), which is documented as trust-breaking.
func (cm *Manager) RotateIfNeeded(caPath, passphrase string) bool {
	expiry := cm.CAExpiry()
	if expiry.IsZero() {
		return false
	}
	if time.Until(expiry) > caRotationOverlap {
		return false
	}

	// Preserve the current CA as secondary for dual-CA overlap.
	cm.mu.Lock()
	oldCert := cm.caCert
	oldKey := cm.caKey
	prov := cm.provenance
	cm.mu.Unlock()

	// Only a CA Culvert generated is Culvert's to renew. An imported or
	// unclassified CA keeps signing until it expires; replacing it with a
	// self-signed certificate would end a trust relationship the operator owns
	// (provenance.go). The operator is told instead.
	if prov != ProvenanceManaged {
		if RenewalWithheldObserver != nil {
			RenewalWithheldObserver(prov, expiry)
		}
		return false
	}

	obs.Printf("CA auto-rotation: cert expires %s (<%d days) — generating new CA with dual-CA overlap",
		expiry.Format("2006-01-02"), int(caRotationOverlap.Hours()/24))
	if err := cm.installSelfSignedCA(oldKey, oldCert.RawSubject, oldCert.SubjectKeyId); err != nil {
		obs.Printf("CA auto-rotation: init failed: %v", err)
		return false
	}

	// Install old CA as secondary, valid until its original expiry.
	cm.mu.Lock()
	cm.secondaryCACert = oldCert
	cm.secondaryExpiry = expiry
	cm.mu.Unlock()

	// Persistence is what makes rotation a RECOVERY rather than a reprieve. If
	// the bundle does not land (disk full, read-only remount, permission
	// denied), the replacement CA lives only in RAM: the next restart reloads
	// the OLD near-expiry bundle, rotates again, and mints a DIFFERENT root —
	// so every reboot re-breaks the trust an operator just finished
	// distributing. Reporting that as a clean rotation is the silent-failure
	// pattern this register exists to eliminate, so it gets its own observer and
	// its own log wording (CHAOS-28, register row CA-2).
	persisted := true
	if caPath != "" {
		if err := cm.SaveCA(caPath, passphrase); err != nil {
			persisted = false
			obs.Printf("CA auto-rotation: save failed: %v", err)
			if RotationPersistFailureObserver != nil {
				RotationPersistFailureObserver(err.Error())
			}
		} else if RotationPersistSuccessObserver != nil {
			RotationPersistSuccessObserver()
		}
	}
	newExpiry := cm.CAExpiry()
	if persisted {
		obs.Printf("CA auto-rotation: new CA generated (expires %s), old CA retained until %s",
			newExpiry.Format("2006-01-02"), expiry.Format("2006-01-02"))
	} else {
		obs.Printf("CA auto-rotation: new CA generated (expires %s) but NOT PERSISTED — it exists in memory only; "+
			"the next restart will reload the old bundle and rotate to a different CA",
			newExpiry.Format("2006-01-02"))
	}
	// Observability crosses the boundary via the publish-once hook: main
	// fires the cert-rotation alert and bumps culvert_ca_rotations_total.
	// Keeping this on RotateIfNeeded itself (not the loop) preserves the
	// contract that a direct RotateIfNeeded call counts as a rotation.
	//
	// GATED ON PERSISTENCE. A rotation that could not be written is not a
	// successful rotation: firing the success observer here would send the
	// operator a "Root CA rotated (dual-CA overlap active)" alert alongside the
	// "NOT PERSISTED" one from the branch above — two contradictory pages for
	// one event — and would advance culvert_ca_rotations_total, which is
	// documented as counting successful rotations, for a CA that the next
	// restart will discard. The in-memory CA IS now the active one, so the
	// function still returns true; only the success SIGNAL is withheld.
	if persisted && RotationObserver != nil {
		RotationObserver(expiry, newExpiry)
	}
	return true
}

// SecondaryCAActive returns whether a secondary (old) CA is still in the
// overlap window.
func (cm *Manager) SecondaryCAActive() bool {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.secondaryCACert != nil && time.Now().Before(cm.secondaryExpiry)
}

// SecondaryCAInfo returns info about the secondary CA, or nil if inactive.
func (cm *Manager) SecondaryCAInfo() map[string]any {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if cm.secondaryCACert == nil {
		return nil
	}
	if time.Now().After(cm.secondaryExpiry) {
		return nil
	}
	return map[string]any{
		"subject":    cm.secondaryCACert.Subject.CommonName,
		"notAfter":   cm.secondaryCACert.NotAfter.Format("2006-01-02"),
		"overlapEnd": cm.secondaryExpiry.Format("2006-01-02"),
		"expiresIn":  time.Until(cm.secondaryExpiry).Round(time.Second).String(),
	}
}

// CleanupSecondaryCA removes the secondary CA when its overlap window expires.
// Driven per-tick by main's StartCAAutoRotation loop.
func (cm *Manager) CleanupSecondaryCA() {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if cm.secondaryCACert != nil && time.Now().After(cm.secondaryExpiry) {
		obs.Printf("CA dual-overlap: secondary CA expired, removing")
		cm.secondaryCACert = nil
		cm.secondaryExpiry = time.Time{}
	}
}

// RotationCheckInterval is how often main's auto-rotation loop should tick.
const RotationCheckInterval = caRotationCheckInterval

// ── HSM/KMS Key Provider Interface ───────────────────────────────────────────
// KeyProvider abstracts CA private key operations so the signing key can live
// in an HSM, cloud KMS, or local memory. Enterprise deployments can implement
// this interface to integrate with AWS KMS, Azure Key Vault, GCP Cloud KMS,
// or PKCS#11 HSMs.

// KeyProvider signs certificate data using an externally managed private key.
type KeyProvider interface {
	// SignCertificate creates and signs a certificate using the provider's key.
	SignCertificate(template, parent *x509.Certificate, pubKey any) ([]byte, error)
	// PublicKey returns the public key corresponding to the signing key.
	PublicKey() any
	// Name returns a human-readable provider name (e.g. "local", "aws-kms").
	Name() string
}

// localKeyProvider is the default in-memory key provider.
type localKeyProvider struct {
	key *ecdsa.PrivateKey
}

// Compile-time interface check.
var _ KeyProvider = (*localKeyProvider)(nil)

// SignCertificate signs template with the in-memory local key.
func (p *localKeyProvider) SignCertificate(template, parent *x509.Certificate, pubKey any) ([]byte, error) {
	return x509.CreateCertificate(rand.Reader, template, parent, pubKey, p.key)
}

// PublicKey returns the local signing key's public key.
func (p *localKeyProvider) PublicKey() any { return &p.key.PublicKey }

// Name identifies this provider ("local").
func (p *localKeyProvider) Name() string { return "local" }

// SetKeyProvider allows an external key provider (HSM/KMS) to be registered.
func (cm *Manager) SetKeyProvider(kp KeyProvider) {
	cm.mu.Lock()
	cm.keyProvider = kp
	cm.mu.Unlock()
	obs.Printf("CA: key provider %s", kp.Name())
}

// KeyProviderName returns the name of the active key provider.
func (cm *Manager) KeyProviderName() string {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if cm.keyProvider != nil {
		return cm.keyProvider.Name()
	}
	return "local"
}

// ParseTLSPair validates a PEM cert+key pair without storing it.
func (cm *Manager) ParseTLSPair(certPEM, keyPEM []byte) (*tls.Certificate, error) { //nolint:unparam // result used by callers in ui.go
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tlsCert, nil
}

// Ready returns true once the Root CA has been initialised.
func (cm *Manager) Ready() bool {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.caCert != nil
}

// GetCert is a tls.Config.GetCertificate callback that returns a dynamically
// signed certificate for the requested ServerName. Results are cached with
// TTL-based expiry and LRU eviction at certCacheMaxSize entries.
//
// A miss is served through signOnce, which collapses concurrent misses for the
// same host onto ONE sign (signflight.go). The hit path below is untouched by
// that: it takes no flight lock and never allocates.
func (cm *Manager) GetCert(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return cm.GetCertFor(hello, "")
}

// GetCertFor is GetCert with a name to issue for when the client sent no SNI.
// A client omits the server_name extension whenever the URL names an IP address
// (RFC 6066 §3 forbids a literal there), and some non-browser clients omit it
// for names too; the caller passes the destination the connection was
// authorized for. With neither, the leaf is issued for the placeholder
// "unknown", which no client accepts.
func (cm *Manager) GetCertFor(hello *tls.ClientHelloInfo, fallbackHost string) (*tls.Certificate, error) {
	host := hello.ServerName
	if host == "" {
		host = fallbackHost
	}
	if host == "" {
		host = "unknown"
	}
	// Only attempt the split when there is something to split. SNI carries a
	// bare hostname (RFC 6066 forbids a port and an IP literal), so the call
	// below essentially always FAILED — and net.SplitHostPort reports that
	// failure by allocating a *net.AddrError which is then discarded, one per
	// inspected connection. At memprofilerate=1 that error was 100% of the
	// hit path's allocations (32 B, 1 alloc/op in BenchmarkGetCert_Hit).
	// SplitHostPort cannot succeed without a colon, so the guard is
	// value-preserving; the port-bearing spelling keeps its exact behaviour.
	if strings.IndexByte(host, ':') >= 0 {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}

	if cert, ok := cm.cachedLeaf(host, time.Now()); ok {
		cm.cacheHits.Add(1)
		return cert, nil
	}

	// Cache did not serve the request (absent, TTL-expired, or leaf-expired) —
	// count the miss independent of whether the sign below then succeeds, and
	// independent of whether this caller leads its own sign or joins one
	// already in flight. So cacheHits + cacheMisses stays exactly the number of
	// GetCert calls, as it was before the single flight existed.
	cm.cacheMisses.Add(1)
	return cm.signOnce(host)
}

// cachedLeaf returns the cached leaf for host when one is present, inside its
// cache TTL, and not itself expired. It is the read half of GetCert, split out
// so signOnce can re-run the identical check before opening a flight.
//
// It takes NO lock — see the cache field for the measurement that motivates
// that and for why the unlocked read is legal. The three acceptance decisions
// (presence, cache TTL, leaf expiry) are byte-identical to the locked form;
// only the synchronisation changed.
//
// It also relaxes this package's lock order rather than complicating it:
// signOnce calls cachedLeaf while holding flightMu, and that call no longer
// reaches mu at all, so the flightMu -> mu edge documented in signflight.go
// loses its only hot instance.
func (cm *Manager) cachedLeaf(host string, now time.Time) (*tls.Certificate, bool) {
	v, ok := cm.cache.Load(host)
	if !ok {
		return nil, false
	}
	entry, _ := v.(*certCacheEntry)
	if entry == nil || now.Sub(entry.createdAt) >= certCacheTTL {
		return nil, false
	}
	if entry.cert.Leaf != nil && !now.Before(entry.cert.Leaf.NotAfter) {
		return nil, false
	}
	return entry.cert, true
}

// storeLeaf installs a freshly signed leaf and runs LRU eviction. It is the
// write half of GetCert, unchanged in behaviour.
func (cm *Manager) storeLeaf(host string, cert *tls.Certificate, gen uint64, now time.Time) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	// A CA replacement retired this sign's generation while it was running, so
	// the leaf may be signed by the outgoing CA. Caching it would repopulate
	// the cache that the replacement had just cleared, and serve the outgoing
	// CA's leaf to every client for the full certCacheTTL. Drop it instead: the
	// next miss signs against the incoming CA. The cost is one wasted sign
	// during an admin CA change, which is the right side to err on.
	if cm.caGen.Load() != gen {
		return
	}
	// Track eviction order only for a host that is NOT already tracked
	// (CHAOS-28). Appending unconditionally leaked: a TTL-expired REFRESH
	// overwrites the map entry, so len(cache) does not change, the eviction
	// branch below never fires, and cacheOrder grows by one string per refresh
	// forever — an unbounded slice on a bounded map. A gateway with a stable
	// working set of W hosts added W entries per certCacheTTL indefinitely
	// (W=5,000 ⇒ ~120k strings/day), so the leak scaled with UPTIME, which is
	// exactly the axis an appliance is supposed to be good at. The duplicates
	// were also dead weight for eviction itself: the second and later copies of
	// a host always resolved to "already gone" and were skipped, so dropping
	// them changes no eviction decision — the first insertion still governs.
	if _, tracked := cm.cache.Load(host); !tracked {
		cm.cacheOrder = append(cm.cacheOrder, host)
		cm.cacheLen.Add(1)
	}
	cm.cache.Store(host, &certCacheEntry{cert: cert, createdAt: now})
	// LRU eviction: when cache exceeds max size, evict oldest 10% of entries.
	if cm.cacheLen.Load() > certCacheMaxSize {
		evictCount := certCacheMaxSize / 10
		evicted := 0
		newOrder := cm.cacheOrder[:0:0]
		for _, h := range cm.cacheOrder {
			// Skip entries no longer in cache (already evicted or cleared externally).
			if _, exists := cm.cache.Load(h); !exists {
				continue
			}
			if evicted < evictCount {
				cm.cache.Delete(h)
				cm.cacheLen.Add(-1)
				evicted++
				continue
			}
			newOrder = append(newOrder, h)
		}
		cm.cacheOrder = newOrder
	}
}

// resetLeafCacheLocked drops every cached leaf and RETIRES the current CA
// generation. Callers must hold mu.
//
// The two halves are inseparable and that is the whole point of this helper
// existing rather than four open-coded map assignments. Clearing the cache
// alone is not enough to make a CA replacement take effect: a leaf sign that is
// already in flight was started against the OUTGOING CA, and without the
// generation bump a caller arriving AFTER the replacement would join that
// flight and be handed the outgoing CA's leaf — which a client that trusts only
// the incoming CA rejects — and the leader would then repopulate the
// just-cleared cache with it for the full certCacheTTL. Bumping the generation
// makes both impossible: post-replacement callers cannot join a pre-replacement
// flight, and a leader whose generation has been retired does not store its
// result. See signflight.go.
//
// Every site that installs or replaces a CA must go through here; that is
// pinned structurally by TestCAGeneration_EveryCacheResetRetiresTheGeneration.
func (cm *Manager) resetLeafCacheLocked() {
	// Clear(), deliberately, and not Range+Delete. The hit path reads the
	// cache with no lock held, so the reset must stay a SINGLE atomic
	// transition or a concurrent handshake could observe a half-emptied cache
	// and serve an outgoing-CA leaf after the replacement had begun.
	// sync.Map.Clear is one atomic store of a fresh trie root, which is
	// exactly the property the `cm.cache = map[...]{}` assignment it replaced
	// had; Range+Delete would not be, and is how this would quietly regress.
	cm.cache.Clear()
	cm.cacheLen.Store(0)
	cm.cacheOrder = nil
	cm.caGen.Add(1)
}

// CertCacheLen returns the current number of cached leaf certificates (testing).
func (cm *Manager) CertCacheLen() int {
	return int(cm.cacheLen.Load())
}

// CacheStats returns (hits, misses, currentSize) for the leaf-cert cache (CA-2).
// All three are lock-free atomics: size is cacheLen, which exists because
// sync.Map has no len(). Each is individually consistent; the triple is not a
// snapshot, which is what it already was (hits/misses were never read with the
// lock held) and all a /metrics scrape needs.
func (cm *Manager) CacheStats() (hits, misses int64, size int) {
	return cm.cacheHits.Load(), cm.cacheMisses.Load(), int(cm.cacheLen.Load())
}

// ClearCache removes all cached leaf certificates.
func (cm *Manager) ClearCache() {
	cm.mu.Lock()
	cm.resetLeafCacheLocked()
	cm.mu.Unlock()
}

// sharedLeafKey returns the process-wide leaf key (perf F3), generating it once
// on first use with double-checked locking. Every forged leaf reuses this key;
// see the leafKey field comment for why that is safe.
func (cm *Manager) sharedLeafKey() (*ecdsa.PrivateKey, error) {
	cm.mu.RLock()
	k := cm.leafKey
	cm.mu.RUnlock()
	if k != nil {
		return k, nil
	}
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if cm.leafKey == nil { // re-check: another goroutine may have won the race
		nk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		cm.leafKey = nk
	}
	return cm.leafKey, nil
}

// signLeaf creates and signs a leaf TLS certificate for the given hostname.
// When dual-CA overlap is active, the secondary (old) CA cert is included in
// the certificate chain so clients trusting either CA can validate.
func (cm *Manager) signLeaf(host string) (*tls.Certificate, error) {
	cm.mu.RLock()
	caCert := cm.caCert
	caKey := cm.caKey
	caChainRaw := cm.caChainRaw
	secondaryCert := cm.secondaryCACert
	secondaryActive := secondaryCert != nil && time.Now().Before(cm.secondaryExpiry)
	var secondaryCertRaw []byte
	if secondaryActive {
		secondaryCertRaw = secondaryCert.Raw
	}
	cm.mu.RUnlock()

	// CHAOS-28 / CA-1: refuse to sign with a Root CA that is outside its own
	// validity window. x509.CreateCertificate does not check the parent's
	// NotBefore/NotAfter, so without this the engine happily mints leaves that
	// every client rejects — a silent, fleet-wide inspected-HTTPS outage. Fail
	// closed here so the condition is one countable event with an operator
	// signal, not N opaque client-side certificate warnings. See validity.go.
	now := time.Now()
	if err := caUsable(caCert, now); err != nil {
		cm.signRefusals.Add(1)
		if UnusableObserver != nil {
			UnusableObserver(err.Error())
		}
		return nil, err
	}

	leafKey, err := cm.sharedLeafKey()
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	// A leaf must never outlive (or predate) its issuer — see clampLeafValidity.
	// The guard above guarantees now < caCert.NotAfter, so the clamped window is
	// always non-empty.
	notBefore, notAfter := clampLeafValidity(now.Add(-5*time.Minute), now.Add(24*time.Hour), caCert)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	// Exactly one SAN either way. An address needs an iPAddress SAN: clients
	// match an IP only against those (RFC 9110 §4.3.4) and never against a
	// dNSName that merely spells it.
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	// Assemble the tls.Certificate directly from DER (perf F3) instead of
	// round-tripping through PEM + tls.X509KeyPair, which would re-marshal the
	// key, PEM-encode the chain, then parse it all back. The chain is leaf +
	// (optional) secondary CA. A self-signed primary CA is a trust anchor the
	// client already has, so it is not sent; an intermediate primary is
	// (caChainRaw), because the client's anchor is its issuer. PublicKey ↔ PrivateKey
	// consistency is guaranteed by construction (the template was signed with
	// leafKey.PublicKey), so skipping X509KeyPair's key-match check is safe.
	chain := [][]byte{certDER}
	if len(caChainRaw) > 0 {
		chain = append(chain, caChainRaw)
	}
	if len(secondaryCertRaw) > 0 {
		chain = append(chain, secondaryCertRaw)
	}
	return &tls.Certificate{
		Certificate: chain,
		PrivateKey:  leafKey,
		Leaf:        leaf,
	}, nil
}

// ── Test hooks ────────────────────────────────────────────────────────────────
// These exist so package main's whitebox tests can seed CA/cache state the
// engine keeps unexported. Test-only; not used on any production path.

// SetCAForTest installs a Root CA cert+key directly, bypassing generation. It
// stands in for a Culvert-generated root, so it is recorded as managed; tests
// of other provenances go through LoadCustomCA / ImportBundle.
func (cm *Manager) SetCAForTest(cert *x509.Certificate, key *ecdsa.PrivateKey) {
	cm.mu.Lock()
	cm.caCert = cert
	cm.caKey = key
	cm.provenance = ProvenanceManaged
	cm.mu.Unlock()
}

// CACertForTest returns the current Root CA certificate (nil if unset).
func (cm *Manager) CACertForTest() *x509.Certificate {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.caCert
}

// HasKeyProviderForTest reports whether a key provider has been installed.
func (cm *Manager) HasKeyProviderForTest() bool {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.keyProvider != nil
}

// SeedCacheEntryForTest inserts a leaf-cache entry with an explicit creation
// time so cache TTL / LRU-eviction behavior can be exercised deterministically.
func (cm *Manager) SeedCacheEntryForTest(host string, cert *tls.Certificate, createdAt time.Time) {
	cm.mu.Lock()
	if _, tracked := cm.cache.Load(host); !tracked { // same no-duplicate rule as GetCert
		cm.cacheOrder = append(cm.cacheOrder, host)
		cm.cacheLen.Add(1)
	}
	cm.cache.Store(host, &certCacheEntry{cert: cert, createdAt: createdAt})
	cm.mu.Unlock()
}

// AgeCacheEntryForTest back-dates an existing entry's creation time (past the
// TTL when the delta exceeds certCacheTTL), for cache-expiry tests.
//
// It REPLACES the entry rather than assigning through the pointer: entries are
// immutable once stored because the hit path reads them with no lock held (see
// certCacheEntry). The replacement is not a new insert, so cacheOrder and
// cacheLen are deliberately untouched — which is what keeps
// TestGetCert_CacheOrderDoesNotGrowOnRefresh measuring the refresh path it
// exists to guard.
func (cm *Manager) AgeCacheEntryForTest(host string, createdAt time.Time) bool {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	v, ok := cm.cache.Load(host)
	if !ok {
		return false
	}
	e, _ := v.(*certCacheEntry)
	if e == nil {
		return false
	}
	cm.cache.Store(host, &certCacheEntry{cert: e.cert, createdAt: createdAt})
	return true
}

// ── Exported constants / constructors for package-main whitebox tests ─────────

// Exported mirrors of internal tuning constants, for tests that assert cache
// behavior at the real bounds.
const (
	CacheTTL      = certCacheTTL
	CacheMaxSize  = certCacheMaxSize
	BundleVersion = caVersion
)

// Magic returns a copy of the PSCA bundle magic header bytes.
func Magic() []byte {
	m := caMagic
	return m[:]
}

// NewLocalKeyProvider returns the default in-memory KeyProvider backed by key.
func NewLocalKeyProvider(key *ecdsa.PrivateKey) KeyProvider {
	return &localKeyProvider{key: key}
}
