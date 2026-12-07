package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/writerlock"
)

// TestRunResetPasswordCommand_RefusesWhileAGatewayHoldsTheDataDir pins the
// break-glass against a RUNNING gateway.
//
// The runbook documented `docker exec culvert ./culvert --reset-password ...`
// "against a running container", then "Log in with the new password". Measured
// on a real binary: the one-shot rewrote ui_users.json and printed success, but
// the live process keeps its roster in memory, so the new password was refused
// (401) and the OLD one still worked; and the live process's next roster write
// (an admin adding a viewer) rewrote the file from memory, silently reverting
// the reset — so after the next restart the operator's new password failed too.
//
// The live gateway holds the data-dir single-writer lock (CHAOS-103) for its
// whole life, so the one-shot can see it. It must refuse with an actionable
// message and leave the roster untouched, rather than report a reset that the
// running process will not honour and will overwrite.
func TestRunResetPasswordCommand_RefusesWhileAGatewayHoldsTheDataDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("advisory locking is not available on this platform")
	}
	restoreGlobalRosterPath(t)
	dir := t.TempDir()
	withDataDir(t, dir)
	path := filepath.Join(dir, "ui_users.json")

	seed := &Config{}
	seed.SetUIUsersFile(path)
	if err := seed.SetUIUser("admin", "OriginalPass1!", RoleAdmin); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	if err := seed.SaveUIUsersFile(); err != nil {
		t.Fatalf("seed save: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// The running gateway: it holds the lock for its life.
	live := writerlock.Take(dir)
	if live.Verdict != writerlock.Acquired {
		t.Fatalf("test setup: live holder verdict = %v (%v)", live.Verdict, live.Cause)
	}
	defer live.Lock.Close()

	creds := "admin:BrandNewPass1!"
	s := &startupState{resetPwUser: &creds, uiUsersFile: &path}
	runErr := runResetPasswordCommand(s)
	if runErr == nil {
		t.Fatal("--reset-password reported success while a running gateway holds the data directory; " +
			"that process neither honours the new password nor keeps it (its next roster write reverts it)")
	}
	if !errors.Is(runErr, errDataDirWriterHeld) {
		t.Fatalf("refusal must wrap errDataDirWriterHeld, got %v", runErr)
	}
	if !strings.Contains(runErr.Error(), "stop") {
		t.Fatalf("refusal must tell the operator to stop the running gateway first, got %q", runErr)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Fatal("a refused reset must leave the roster file untouched")
	}
}

// TestRunResetPasswordCommand_StoppedGatewayStillResets is the negative
// control: with no live holder the break-glass works exactly as before, and the
// lock it held during the write is released when it returns.
func TestRunResetPasswordCommand_StoppedGatewayStillResets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("advisory locking is not available on this platform")
	}
	restoreGlobalRosterPath(t)
	dir := t.TempDir()
	withDataDir(t, dir)
	path := filepath.Join(dir, "ui_users.json")

	creds := "admin:BrandNewPass1!"
	s := &startupState{resetPwUser: &creds, uiUsersFile: &path}
	if err := runResetPasswordCommand(s); err != nil {
		t.Fatalf("reset with no running gateway must succeed: %v", err)
	}
	check := &Config{}
	check.SetUIUsersFile(path)
	if err := check.LoadUIUsersFile(); err != nil {
		t.Fatalf("load reset roster: %v", err)
	}
	if role, ok := check.VerifyUIUser("admin", "BrandNewPass1!"); !ok || role != RoleAdmin {
		t.Fatalf("reset admin must verify as admin, got role=%q ok=%v", role, ok)
	}
	after := writerlock.Take(dir)
	if after.Verdict != writerlock.Acquired {
		t.Fatalf("the reset must release the data-dir lock on return, verdict=%v", after.Verdict)
	}
	_ = after.Lock.Close()
}

// TestRunResetPasswordCommand_DoesNotCreateAnAbsentDataDir: the probe must not
// create the persisted-state root. An absent root cannot be held by a running
// process, and creating it would erase an interrupted restore's evidence (the
// root ABSENT beside a .bak sibling) — see checkDataDirSingleWriter.
func TestRunResetPasswordCommand_DoesNotCreateAnAbsentDataDir(t *testing.T) {
	restoreGlobalRosterPath(t)
	parent := t.TempDir()
	absent := filepath.Join(parent, "data")
	withDataDir(t, absent)
	path := filepath.Join(parent, "elsewhere", "ui_users.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	creds := "admin:BrandNewPass1!"
	s := &startupState{resetPwUser: &creds, uiUsersFile: &path}
	if err := runResetPasswordCommand(s); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if _, err := os.Lstat(absent); !os.IsNotExist(err) {
		t.Fatalf("the lock probe created the absent data root (stat err=%v)", err)
	}
}
