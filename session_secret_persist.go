package main

// session_secret_persist.go — durability of a session signing key rotated
// through the admin GUI (POST /api/session-secret).
//
// Before this file the door installed the key in memory and ran the omnibus
// admin-settings save, but AdminSettings has no session-secret field, so a
// restart resolved env > config file > random and could bring back a key the
// operator had rotated AWAY from (pinned by the durability characterization
// row TestDurabilityCharacterization_SessionSecretRotation*).
//
// Contract:
//
//   - The rotated key is written, hex-encoded, to its OWN node-local file
//     <dataDir>/.session_secret, mode 0600, through fileutil.AtomicWrite (the
//     SEC-SECRETWRITE-1 pattern .upstream_cred_key uses: a random O_EXCL temp
//     renamed over the target, so a planted symlink is replaced, never
//     written through). It is never in admin_settings.json, a config export,
//     a config version, a support bundle or a backup archive; backup/restore
//     treat it as node-local key material (isNodeLocalKeyArtifactPath).
//   - Boot precedence: CULVERT_SESSION_SECRET > this file > config.yaml
//     session_secret > random. The env override is logged when it shadows a
//     persisted file.
//   - A file that exists but cannot be read, or holds anything other than a
//     ≥32-byte hex key, fails CLOSED for rotation safety: the node does NOT
//     fall back to the config-file key (that is exactly the key the operator
//     may have rotated away from). It keeps the fresh random key — every
//     pre-existing cookie is invalid, the safe direction — and records the
//     state-file degradation. A CORRUPT file is quarantined (moved aside to
//     .session_secret.corrupt.<ns>, never deleted) and raises
//     state_file_session_secret on /ready (non-gating) and in diagnostics plus
//     the state_file_corrupt alert; the row re-appears on every boot until the
//     quarantined copy is deleted (noteResidualQuarantine). An UNREADABLE
//     file is left untouched and raises the diagnostics row and the alert
//     only (noteStateFileUnreadable does not feed /ready). Recovery: rotate
//     again from the GUI (rewrites the file) or set CULVERT_SESSION_SECRET.
//   - A file whose mode grants group/other access is still used, with a
//     loud warning: refusing it would fail every boot closed over a chmod.
//   - The secret value is never logged, audited or put in an error string.
//
// Keys received from the leader. The CP→DP snapshot (SessionHMAC) and its
// in-memory install are unchanged, and the file follows the cluster key so a
// node's own stale rotation can never come back on restart (#2170 F1):
//   - applySnapshotSessionSecret: a node that already HAS the file rewrites
//     it to the received key when it differs. A data plane without one does
//     not create one — its last-good snapshot already carries the key at rest.
//   - applyHABundle (HA standby): the received key is ALWAYS persisted, so a
//     promoted standby restarts on the cluster key, not on YAML or random.
//   - With CULVERT_SESSION_SECRET set locally neither path writes the file:
//     env wins at every boot and is used to keep the key off disk.
//   - A failed persist on either path keeps the key in memory, is logged and
//     raises the storage-degraded signal (the AtomicWrite observer); it never
//     fails the apply.
//   - The GUI door refuses a local rotation on an HA standby or a managed
//     data plane (409): it would diverge from the leader at the next sync.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/KidCarmi/Culvert/internal/session"
)

// sessionSecretFileName is the node-local persisted GUI-rotated session key.
const sessionSecretFileName = ".session_secret"

// sessionSecretStateKind is the state-corruption plane's kind for the file
// (state_file_session_secret on /ready and in diagnostics).
const sessionSecretStateKind = "session_secret"

// errSessionSecretCorrupt marks a persisted file that was READ but does not
// hold a usable key. Its text is bounded and never carries file content.
var errSessionSecretCorrupt = errors.New("persisted session secret is not a hex key of at least 32 bytes")

// sessionSecretRotateMu serializes every install+persist pair (the GUI door,
// the snapshot apply and the HA resync) so memory and the file cannot end on
// different keys.
var sessionSecretRotateMu sync.Mutex

// receivedSecretEnvSkipLog logs the env-override skip once per process (the
// snapshot apply runs on every poll).
var receivedSecretEnvSkipLog sync.Once

// sessionSecretPath is the persisted file under the current data directory.
func sessionSecretPath() string { return filepath.Join(dataDir, sessionSecretFileName) }

// persistSessionSecret writes key durably (atomic, fsynced, 0600).
func persistSessionSecret(key []byte) error {
	data := []byte(hex.EncodeToString(key) + "\n")
	if err := sessionSecretWriteFile(sessionSecretPath(), data, 0o600); err != nil {
		return fmt.Errorf("persist session secret: %w", err)
	}
	reconcileSessionSecretQuarantine()
	return nil
}

// sessionSecretQuarantineSiblings lists the unreconciled quarantined copies.
func sessionSecretQuarantineSiblings(path string) []string {
	m, err := filepath.Glob(globEscapeLiteral(path) + ".corrupt.*")
	if err != nil {
		return nil
	}
	return m
}

// reconcileSessionSecretQuarantine runs after a valid key has been written:
// the quarantined copies held a corrupt key that will never be moved back, so
// they are deleted (one fewer copy of secret material on disk) and the
// state_file_session_secret record is cleared. A copy that cannot be removed
// keeps the record, and the next boot keeps failing closed only while no
// valid file exists — which it now does.
func reconcileSessionSecretQuarantine() {
	siblings := sessionSecretQuarantineSiblings(sessionSecretPath())
	if len(siblings) == 0 {
		// #2170 Codex P2: a corrupt file that could NOT be quarantined (or an
		// unreadable one) leaves a record with no sibling; the valid key just
		// written resolves it, so the record must not outlive it.
		clearStateCorruptionKind(sessionSecretStateKind)
		return
	}
	removed := 0
	for _, q := range siblings {
		if err := os.Remove(q); err != nil {
			logger.Printf("Session: could not remove the quarantined session secret %q: %q", sanitizeLog(q), sanitizeLog(err.Error()))
			continue
		}
		removed++
	}
	logger.Printf("Session: a valid session secret is persisted; removed %d of %d quarantined copies", removed, len(siblings))
	if removed == len(siblings) {
		clearStateCorruptionKind(sessionSecretStateKind)
	}
}

// rotateSessionSecret installs key and persists it under one lock. The key
// is live in memory whether or not the write succeeds (the 2E-A "applied in
// memory but failed to persist" posture); the error reports the write.
func rotateSessionSecret(key []byte) error {
	sessionSecretRotateMu.Lock()
	defer sessionSecretRotateMu.Unlock()
	return installAndPersistSessionSecret(key)
}

// readPersistedSessionSecret returns (nil, nil) when no file exists, the key
// when it is usable, a read error when it exists but cannot be read, and an
// errSessionSecretCorrupt-wrapped error when it was read but is unusable.
func readPersistedSessionSecret(path string) ([]byte, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- derived from the operator-configured data dir
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("read persisted session secret: %w", err)
	}
	// Bounded diagnostics only: hex.DecodeString's error quotes the offending
	// byte, which is a byte of the secret.
	key, derr := hex.DecodeString(strings.TrimSpace(string(raw)))
	if derr != nil || len(key) < 32 {
		return nil, errSessionSecretCorrupt
	}
	return key, nil
}

// resolveSessionSigningKey applies the boot precedence. initSessionSecret has
// already installed the env key or a fresh random one.
func resolveSessionSigningKey(cfg sessionStartupConfig) {
	envSet := initSessionSecret()
	if cfg.PersistedSecretFile == "" {
		// No data directory wiring (direct test construction): the
		// historical env > config file > random order.
		if !envSet {
			applyConfigSessionSecretAtBoot(cfg.Secret)
		} else {
			recordSessionKeyBoot(sessionKeySourceEnv, false)
		}
		return
	}
	path := cfg.PersistedSecretFile
	noteResidualQuarantine(sessionSecretStateKind, path)
	key, err := readPersistedSessionSecret(path)
	if envSet {
		if key != nil || err != nil || len(sessionSecretQuarantineSiblings(path)) > 0 {
			logger.Printf("Session: CULVERT_SESSION_SECRET overrides the session secret rotated via the admin GUI and persisted in the data directory")
		}
		recordSessionKeyBoot(sessionKeySourceEnv, false)
		return
	}
	switch {
	case err != nil:
		failClosedPersistedSessionSecret(path, err)
		recordSessionKeyBoot(sessionKeySourceRandom, false)
	case key != nil:
		warnPermissiveSessionSecretFile(path)
		session.SetSigningKey(key)
		if cfg.Secret != "" {
			logger.Printf("Session: the session secret rotated via the admin GUI overrides session_secret in the config file")
		}
		logger.Printf("Session: using the signing key rotated via the admin GUI (persisted in the data directory)")
		recordSessionKeyBoot(sessionKeySourcePersisted, false)
	case len(sessionSecretQuarantineSiblings(path)) > 0:
		// #2170 Codex P1: a quarantine from an earlier boot is unreconciled
		// and no valid file replaced it. The canonical file being absent is
		// NOT "never rotated": falling back to YAML here would accept the
		// rotated-away key on the second boot after the corruption.
		logger.Printf("Session: a quarantined session secret (%q) is unreconciled and no valid replacement exists — NOT falling back to session_secret from the config file; using a fresh random signing key. Rotate the session secret from the admin GUI (this deletes the quarantined copy) or set CULVERT_SESSION_SECRET.",
			sanitizeLog(path+".corrupt.*"))
		recordSessionKeyBoot(sessionKeySourceRandom, false)
	default:
		applyConfigSessionSecretAtBoot(cfg.Secret)
	}
}

// failClosedPersistedSessionSecret keeps the random key initSessionSecret
// installed — never the config-file key — and records the degradation.
func failClosedPersistedSessionSecret(path string, err error) {
	logger.Printf("Session: %q — NOT falling back to session_secret from the config file (it may be the key the operator rotated away from); using a fresh random signing key, so every existing admin session is invalid. Rotate the session secret from the admin GUI or set CULVERT_SESSION_SECRET to recover.",
		sanitizeLog(err.Error()))
	if errors.Is(err, errSessionSecretCorrupt) {
		quarantineCorruptStateFile(sessionSecretStateKind, path, err)
		return
	}
	noteStateFileUnreadable(sessionSecretStateKind, path)
}

// warnPermissiveSessionSecretFile logs loudly when the persisted key is
// group/other-accessible. Deliberately not fail-closed: the key is still the
// operator's latest rotation, and another local account may already have read
// it, so the remedy is a chmod and a rotation, not a boot on a random key.
func warnPermissiveSessionSecretFile(path string) {
	fi, err := os.Stat(path)
	if err != nil {
		return
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		logger.Printf("Session: WARNING: the persisted session secret %q has permissions %#o (group/other access); another local account may have read it — run chmod 600 on it and rotate the session secret",
			sanitizeLog(path), perm)
	}
}

// sessionSecretPersisted reports whether this node holds a usable persisted
// rotation (GET /api/session-secret). Never returns the key.
func sessionSecretPersisted() bool {
	key, err := readPersistedSessionSecret(sessionSecretPath())
	return err == nil && key != nil
}

// sessionSecretRotationRefusal is the 409 text when this node must not rotate
// the key locally ("" when it may): an HA standby or a managed data plane
// would diverge from the leader at the next sync.
func sessionSecretRotationRefusal() string {
	if globalHA.Status().Role == "standby" {
		return "session secret is replicated from the HA leader on this standby node; rotate it on the leader"
	}
	if isManagedDataPlane() {
		return "session secret is control-plane managed on this data-plane node; rotate it on the control plane"
	}
	return ""
}

// installReceivedSessionSecret installs a key received from the leader and
// keeps the persisted file on the cluster key. always=false (snapshot apply)
// rewrites only an EXISTING file that differs; always=true (HA standby)
// writes it whenever it differs or is absent. A failed write keeps the key in
// memory and is logged; AtomicWrite's observer raises storage degradation.
func installReceivedSessionSecret(key []byte, always bool, source string) {
	sessionSecretRotateMu.Lock()
	defer sessionSecretRotateMu.Unlock()
	if os.Getenv("CULVERT_SESSION_SECRET") != "" {
		session.SetSigningKey(key)
		// #2170 L2: the env override wins at every boot, and operators set it
		// precisely to keep the key off disk; never write the leader's key.
		receivedSecretEnvSkipLog.Do(func() {
			logger.Printf("Session: %s: CULVERT_SESSION_SECRET is set on this node — the session secret received from the leader is used in memory only and is not persisted", source)
		})
		return
	}
	path := sessionSecretPath()
	existing, rerr := readPersistedSessionSecret(path)
	// An unreconciled quarantine counts as a persisted rotation: writing the
	// cluster key reconciles it, instead of leaving the node to fail closed
	// to a random key at every boot.
	present := existing != nil || rerr != nil || len(sessionSecretQuarantineSiblings(path)) > 0
	switch {
	case !always && !present:
		session.SetSigningKey(key)
		return // a data plane without a persisted rotation does not create one
	case rerr == nil && bytes.Equal(existing, key):
		session.SetSigningKey(key)
		markSessionSecretOnDisk(path) // memory and the file hold the same key
		return
	}
	if err := installAndPersistSessionSecret(key); err != nil {
		logger.Printf("Session: %s: the session secret received from the leader is in effect but could not be persisted (a restart would not use it): %q",
			source, sanitizeLog(err.Error()))
		return
	}
	logger.Printf("Session: %s: persisted the session secret received from the leader", source)
}

// adoptReplicatedSessionSecret is the HA-standby persist step, run after the
// bundle's config applied: it persists the received key when it is the one
// now installed.
func adoptReplicatedSessionSecret(snapHMAC string) {
	if snapHMAC == "" {
		return
	}
	key, err := hex.DecodeString(snapHMAC)
	if err != nil || len(key) < 32 || !bytes.Equal(session.SigningKey(), key) {
		return
	}
	installReceivedSessionSecret(key, true, "HA")
}
