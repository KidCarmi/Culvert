package main

// session_secret_source.go — which signing key is actually active, for the
// Settings → Session Signing Key panel (GET /api/session-secret key_source).
//
// Before this file the panel could only say "the key comes from session_secret
// in config.yaml, or is random per start". The node knew which, but did not
// say: an operator whose config.yaml session_secret was rejected at startup
// (not hex, or shorter than 32 bytes — logged once, then a random key) saw the
// same text as one whose configured key was in use, and the first symptom was
// every administrator being signed out at each restart.
//
// Report-only. resolveSessionSigningKey's precedence, the fail-closed handling
// of an unusable persisted file, and every key install are unchanged; this
// file records which branch boot took and compares fingerprints at read time.
// No key, fingerprint or file content leaves the process.

import (
	"crypto/sha256"
	"crypto/subtle"
	"sync/atomic"

	"github.com/KidCarmi/Culvert/internal/session"
)

// Values of SessionSecretStatus.key_source.
const (
	sessionKeySourceEnv       = "env"       // CULVERT_SESSION_SECRET
	sessionKeySourcePersisted = "persisted" // this node's .session_secret file
	sessionKeySourceConfig    = "config"    // config.yaml session_secret
	sessionKeySourceRandom    = "random"    // generated at this start
	sessionKeySourceRuntime   = "runtime"   // active, but not in the key file and not a boot source
)

// sessionKeyBootRecord is what boot resolved. fp is a SHA-256 of the key
// installed at boot, kept only to recognize that key later.
type sessionKeyBootRecord struct {
	source         string
	configRejected bool
	fp             [sha256.Size]byte
}

var sessionKeyBoot atomic.Pointer[sessionKeyBootRecord]

// recordSessionKeyBoot captures the source of the key installed right now.
func recordSessionKeyBoot(source string, configRejected bool) {
	sessionKeyBoot.Store(&sessionKeyBootRecord{
		source:         source,
		configRejected: configRejected,
		fp:             sha256.Sum256(session.SigningKey()),
	})
}

// applyConfigSessionSecretAtBoot installs config.yaml's session_secret when
// it is usable and records the outcome (random when absent or rejected).
func applyConfigSessionSecretAtBoot(secret string) {
	if initSessionSecretFromConfig(secret) {
		recordSessionKeyBoot(sessionKeySourceConfig, false)
		return
	}
	recordSessionKeyBoot(sessionKeySourceRandom, secret != "")
}

// sessionKeyStatus reports where the active key came from, whether the
// config.yaml value was rejected at boot, and whether this node's persisted
// key file is present but unusable (corrupt, unreadable or quarantined).
func sessionKeyStatus() (source string, configRejected, fileUnusable bool) {
	cur := session.SigningKey()
	path := sessionSecretPath()
	fileKey, ferr := readPersistedSessionSecret(path)
	fileUnusable = ferr != nil || len(sessionSecretQuarantineSiblings(path)) > 0
	boot := sessionKeyBoot.Load()
	if boot != nil {
		configRejected = boot.configRejected
	}
	curFP := sha256.Sum256(cur)
	// A key booted from the file counts as persisted only while the file still
	// holds it: once the file is removed or replaced, a restart loses the key.
	switch {
	case fileKey != nil && subtle.ConstantTimeCompare(fileKey, cur) == 1:
		source = sessionKeySourcePersisted
	case boot != nil && boot.source != sessionKeySourcePersisted && subtle.ConstantTimeCompare(boot.fp[:], curFP[:]) == 1:
		source = boot.source
	default:
		source = sessionKeySourceRuntime
	}
	return source, configRejected, fileUnusable
}
