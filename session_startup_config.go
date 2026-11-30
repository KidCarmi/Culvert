package main

// session_startup_config.go — resolved config for the session-management
// slice (PR3 expansion, Batch 2): HMAC secret + revocations file + TTL.

// sessionStartupConfig carries the resolved session-layer configuration
// consumed at startup. Value-type DTO; no methods.
type sessionStartupConfig struct {
	// Secret is the configured HMAC signing secret (empty ⇒ keep the
	// random key seeded by initSessionSecret()).
	Secret string
	// PersistedSecretFile is the node-local file holding a session secret
	// rotated through the admin GUI (<dataDir>/.session_secret). Empty ⇒ no
	// persisted-secret lookup (env > Secret > random only).
	PersistedSecretFile string
	// RevocationsFile is the persistence path for the revocation list.
	// Empty ⇒ in-memory only; revocations reset on restart.
	RevocationsFile string
	// TimeoutHours is the admin-UI session lifetime. 0 ⇒ use defaults.
	TimeoutHours int
}

// resolveSessionStartupConfig is the single startup-time reader of
// fc.SessionSecret and fc.SessionTimeoutHours (the persisted-secret path
// derives from dataDir, resolved before this runs). revocationsFlag and
// sessionHrsFlag are the dereferenced --revocations-file and
// --session-timeout CLI overrides.
func resolveSessionStartupConfig(fc *FileConfig, revocationsFlag string, sessionHrsFlag int) sessionStartupConfig {
	return sessionStartupConfig{
		Secret:              fc.SessionSecret,
		PersistedSecretFile: sessionSecretPath(),
		RevocationsFile:     revocationsFlag,
		TimeoutHours:        firstNonZero(sessionHrsFlag, fc.SessionTimeoutHours),
	}
}
