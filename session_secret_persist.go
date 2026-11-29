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
//     state-file degradation (state_file_session_secret on /ready and in
//     diagnostics, plus the state_file_corrupt alert). A corrupt file is
//     quarantined (moved aside, never deleted); an unreadable one is left
//     untouched. Recovery: rotate again from the GUI (rewrites the file) or
//     set CULVERT_SESSION_SECRET.
//   - The secret value is never logged, audited or put in an error string.
//
// The CP→DP snapshot (ConfigSnapshot.SessionHMAC) and its apply path
// (applySnapshotSessionSecret) are deliberately unchanged: a data plane or HA
// standby that receives the leader's key installs it in memory only and does
// not write this file. The leader re-sends it on every snapshot, and the
// standby's restart durability is owned by the durability workstream (PR7/PR8).

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/KidCarmi/Culvert/internal/fileutil"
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

// sessionSecretRotateMu serializes the GUI door's apply+persist pair so two
// concurrent rotations cannot leave memory on one key and the file on the
// other.
var sessionSecretRotateMu sync.Mutex

// sessionSecretPath is the persisted file under the current data directory.
func sessionSecretPath() string { return filepath.Join(dataDir, sessionSecretFileName) }

// persistSessionSecret writes key durably (atomic, fsynced, 0600).
func persistSessionSecret(key []byte) error {
	data := []byte(hex.EncodeToString(key) + "\n")
	if err := fileutil.AtomicWrite(sessionSecretPath(), data, 0o600); err != nil {
		return fmt.Errorf("persist session secret: %w", err)
	}
	return nil
}

// rotateSessionSecret installs key and persists it under one lock. The key
// is live in memory whether or not the write succeeds (the 2E-A "applied in
// memory but failed to persist" posture); the error reports the write.
func rotateSessionSecret(key []byte) error {
	sessionSecretRotateMu.Lock()
	defer sessionSecretRotateMu.Unlock()
	session.SetSigningKey(key)
	return persistSessionSecret(key)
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
			initSessionSecretFromConfig(cfg.Secret)
		}
		return
	}
	path := cfg.PersistedSecretFile
	noteResidualQuarantine(sessionSecretStateKind, path)
	key, err := readPersistedSessionSecret(path)
	if envSet {
		if key != nil || err != nil {
			logger.Printf("Session: CULVERT_SESSION_SECRET overrides the session secret rotated via the admin GUI and persisted in the data directory")
		}
		return
	}
	switch {
	case err != nil:
		failClosedPersistedSessionSecret(path, err)
	case key != nil:
		session.SetSigningKey(key)
		if cfg.Secret != "" {
			logger.Printf("Session: the session secret rotated via the admin GUI overrides session_secret in the config file")
		}
		logger.Printf("Session: using the signing key rotated via the admin GUI (persisted in the data directory)")
	default:
		initSessionSecretFromConfig(cfg.Secret)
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
