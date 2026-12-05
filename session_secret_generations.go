package main

// session_secret_generations.go — write-generation tracking for the
// persisted session secret (internal/storegen): whether the installed key
// changed after <dataDir>/.session_secret last landed, so a configuration
// commit that captures an unsaved rotation is recorded not durable.
//
// Marked: an install that is meant to be persisted (an admin-GUI rotation,
// a key received from the leader that the node writes). The mark comes
// before the key is installed and the save records it once the write lands,
// all under sessionSecretRotateMu. A failed write keeps the key in memory and
// stays ahead until a later write lands.
//
// Not marked: keys that are memory-only by design — the boot key (env, the
// config file or random), an env-override node's received key, and a data
// plane without a persisted rotation. The file is not their authority, so
// they are never "ahead" of it.

import (
	"errors"
	"sync/atomic"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/session"
	"github.com/KidCarmi/Culvert/internal/storegen"
)

// sessionSecretGens is the armed tracker (nil tracks nothing).
var sessionSecretGens atomic.Pointer[storegen.Tracker]

// sessionSecretWriteFile is the session secret's write; a test seam for the
// landed-but-unsynced outcome, which a real filesystem cannot be made to
// produce on demand.
var sessionSecretWriteFile = fileutil.AtomicWrite

// installAndPersistSessionSecret installs key and writes it, marking the
// install ahead of the file until the write lands. Caller holds
// sessionSecretRotateMu. The key is live whether or not the write succeeds.
func installAndPersistSessionSecret(key []byte) error {
	gens, path := sessionSecretGens.Load(), sessionSecretPath()
	gens.Mutated(path)
	session.SetSigningKey(key)
	gen := gens.Capture(path)
	err := persistSessionSecret(key)
	if err == nil || errors.Is(err, fileutil.ErrReplacedNotSynced) {
		gens.Saved(path, gen) // the content landed (an unsynced directory is the ledger's)
	}
	return err
}

// markSessionSecretOnDisk records that the installed key is the one on disk.
// Caller holds sessionSecretRotateMu.
func markSessionSecretOnDisk(path string) {
	gens := sessionSecretGens.Load()
	gens.Saved(path, gens.Capture(path))
}
