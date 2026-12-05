package main

// Durability PR5b-2: a configuration store whose load failed at startup.
//
// Several stores keep running when their file exists but cannot be loaded
// (unreadable, unparsable, or partly unusable): they start with defaults, a
// seed or partial content, while the file still holds the older content. The
// first commit after boot then captured that memory, and the ledger was clean
// because no write had failed, so the commit was recorded durable although a
// restart would load something else.
//
// Each such store now reports the failure to noteStoreLoadFailed. The ledger
// carries the file as load-diverged from registration until a write of it
// lands, so commits are recorded not durable for exactly that span and the
// config_store_durability row names the file. Nothing is refused, and no load
// or save behaviour changes.

import (
	"errors"
	"io/fs"
	"os"
)

// noteStoreLoadFailed records that the store bound to path could not load it,
// when err is non-nil and the file is not confirmed gone. A file that is gone
// (never created, or quarantined aside) is not a divergence: a restart would
// start from the same defaults memory holds now. Any other stat error (for
// example no search permission on a parent directory) does not show that the
// content is gone, so the load failure is still recorded.
func noteStoreLoadFailed(path string, err error) {
	if err == nil || path == "" {
		return
	}
	if _, statErr := os.Lstat(path); errors.Is(statErr, fs.ErrNotExist) {
		return
	}
	noteConfigStoreLoadDiverged(path)
}

// noteDecryptionProfilesLoad records the decryption-profile store as
// load-diverged when its load failed, or when it succeeded but skipped invalid
// or duplicate entries: those stay in the file while memory lacks them (Load
// deliberately does not rewrite the file then).
func noteDecryptionProfilesLoad(path string, err error, skipped int) {
	if err != nil {
		noteStoreLoadFailed(path, err)
		return
	}
	if skipped > 0 && path != "" {
		noteConfigStoreLoadDiverged(path)
	}
}
