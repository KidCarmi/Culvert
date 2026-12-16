package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/storegen"
)

func trackSessionSecret(t *testing.T) *storegen.Tracker {
	t.Helper()
	tr := storegen.New()
	prev := sessionSecretGens.Load()
	sessionSecretGens.Store(tr)
	t.Cleanup(func() { sessionSecretGens.Store(prev) })
	return tr
}

// A GUI rotation is ahead until its write lands; a failed write stays ahead.
func TestSessionSecretGenerations_RotationIsAheadUntilWritten(t *testing.T) {
	durIsolateCommon(t)
	dir := withSessionSecretState(t)
	tr := trackSessionSecret(t)
	if err := rotateSessionSecret(bytes.Repeat([]byte{0x11}, 32)); err != nil {
		t.Fatal(err)
	}
	path := sessionSecretPath()
	if tr.IsAhead(path) || tr.Capture(path) == 0 {
		t.Fatalf("after a landed rotation: ahead=%v gen=%d, want marked and saved", tr.IsAhead(path), tr.Capture(path))
	}
	dataDir = filepath.Join(dir, "missing-subdir")
	if err := rotateSessionSecret(bytes.Repeat([]byte{0x22}, 32)); err == nil {
		t.Fatal("setup: the write did not fail")
	}
	if !tr.IsAhead(sessionSecretPath()) {
		t.Fatal("a rotation whose write failed is not ahead")
	}

	// A write that landed without its directory sync is not ahead.
	dataDir = dir
	orig := sessionSecretWriteFile
	t.Cleanup(func() { sessionSecretWriteFile = orig })
	sessionSecretWriteFile = func(p string, data []byte, perm os.FileMode) error {
		if err := orig(p, data, perm); err != nil {
			return err
		}
		return fileutil.ErrReplacedNotSynced
	}
	if err := rotateSessionSecret(bytes.Repeat([]byte{0x23}, 32)); !errors.Is(err, fileutil.ErrReplacedNotSynced) {
		t.Fatalf("setup: err = %v", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("a rotation that landed (directory unsynced) still reads ahead")
	}
}

// Keys that are memory-only by design never mark the file: a data plane
// without a persisted rotation and an env-override node.
func TestSessionSecretGenerations_MemoryOnlyKeysAreNotMarked(t *testing.T) {
	durIsolateCommon(t)
	withSessionSecretState(t)
	tr := trackSessionSecret(t)
	path := sessionSecretPath()
	installReceivedSessionSecret(bytes.Repeat([]byte{0x33}, 32), false, "DataPlane")
	receivedSecretEnvSkipLog = sync.Once{}
	t.Cleanup(func() { receivedSecretEnvSkipLog = sync.Once{} })
	t.Setenv("CULVERT_SESSION_SECRET", hex.EncodeToString(bytes.Repeat([]byte{0x44}, 32)))
	installReceivedSessionSecret(bytes.Repeat([]byte{0x55}, 32), true, "HA")
	if tr.Capture(path) != 0 {
		t.Fatal("a memory-only key marked the session secret file")
	}
}

// A received key that is written is ahead until it lands; one that equals
// the file clears an earlier failed rotation.
func TestSessionSecretGenerations_ReceivedKeys(t *testing.T) {
	durIsolateCommon(t)
	withSessionSecretState(t)
	tr := trackSessionSecret(t)
	k := bytes.Repeat([]byte{0x66}, 32)
	installReceivedSessionSecret(k, true, "HA")
	path := sessionSecretPath()
	if tr.IsAhead(path) || tr.Capture(path) == 0 {
		t.Fatalf("after a landed received key: ahead=%v gen=%d, want marked and saved", tr.IsAhead(path), tr.Capture(path))
	}
	// A failed rotation leaves memory ahead of the file; the leader's key,
	// equal to the file, installs without a write and memory is the file again.
	sessionSecretRotateMu.Lock()
	tr.Mutated(path) // stands in for a rotation whose write failed
	sessionSecretRotateMu.Unlock()
	installReceivedSessionSecret(k, true, "HA")
	if tr.IsAhead(path) {
		t.Fatal("the key on disk was installed but the file is still reported ahead")
	}
}
