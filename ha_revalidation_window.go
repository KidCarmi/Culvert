package main

// ha_revalidation_window.go — ADR-0064 part C: the poll window survives a
// restart of this node.
//
// The window bounds a poll-based decision against the standby's starting
// grace, which the standby restarts ONCE per unbroken run of starting answers
// — at the first "proving" answer it receives. A run is not ended by rounds
// the leader does not answer, so when this node restarts in the middle of a
// revalidation the standby's grace is still the one the FIRST incarnation's
// proving answer started. The window must therefore be measured from that
// moment, not from the second incarnation's first poll: it is persisted
// (haRevalidationStartFile) BEFORE the first proving answer is sent, read
// back by a later incarnation of the same leadership scope, and removed when
// the revalidation resolves (a resume, a join, or a persisted role that is
// not leader), so the next restart opens a fresh window. If it cannot be
// written, the poll is answered with the plain starting status and counts for
// nothing (fail closed).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// haRevalidationStartFile sits next to ha_config.json.
const haRevalidationStartFile = "ha_revalidation_start.json"

// haProcessStart is when this process started (an older-build standby's
// grace runs from this process's first "starting" answer, which cannot be
// earlier). Test seam.
var haProcessStart = func() time.Time { return startTime }

// haRevalidationStart is the persisted start of one revalidation.
type haRevalidationStart struct {
	// Scope is the leadership the revalidation belongs to: the HA token's
	// fingerprint (never the token itself) and the term.
	TokenSHA256 string `json:"token_sha256"`
	Term        uint64 `json:"term"`
	// FirstProvingAt is the wall-clock time of the first proving answer.
	FirstProvingAt int64 `json:"first_proving_at_unix_nano"`
	// ProcessStart is when the process that opened the window started (an
	// older-build standby's grace can have started from that process's early
	// listener).
	ProcessStart int64 `json:"process_start_unix_nano"`
}

func haRevalidationStartPath() string {
	return filepath.Join(filepath.Dir(haConfigPath()), haRevalidationStartFile)
}

func haTokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// loadRevalidationStart returns the persisted start of THIS leadership's
// revalidation, if a previous incarnation opened its window.
func loadRevalidationStart(cfg *haConfig) (rec haRevalidationStart, ok bool) {
	data, err := os.ReadFile(haRevalidationStartPath())
	if err != nil || json.Unmarshal(data, &rec) != nil {
		return haRevalidationStart{}, false
	}
	if rec.TokenSHA256 != haTokenFingerprint(cfg.Token) || rec.Term != cfg.Term || rec.FirstProvingAt == 0 {
		return haRevalidationStart{}, false // another scope's: not this revalidation
	}
	return rec, true
}

// persistRevalidationStart writes the window's start before the first proving
// answer is sent.
func persistRevalidationStart(cfg *haConfig, first time.Time) (haRevalidationStart, error) {
	rec := haRevalidationStart{
		TokenSHA256: haTokenFingerprint(cfg.Token), Term: cfg.Term,
		FirstProvingAt: first.UnixNano(), ProcessStart: haProcessStart().UnixNano(),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return rec, err
	}
	return rec, atomicWriteFile(haRevalidationStartPath(), data, 0o600)
}

// clearRevalidationStart removes the record: the revalidation has resolved.
func clearRevalidationStart() {
	if err := os.Remove(haRevalidationStartPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		logger.Printf("HA: the revalidation window record could not be removed (%v); a later revalidation of "+
			"another scope ignores it, a later one of this scope reuses its earlier start (fail closed)", err)
	}
}

// openRevalidationWindowLocked returns the window's start for this
// revalidation, opening (and persisting) it at now on the first poll. ok is
// false when it could not be persisted. Caller holds legacyAuthority.mu.
func openRevalidationWindowLocked(cfg *haConfig, now time.Time) (first, opener time.Time, ok bool) {
	if !legacyAuthority.firstProvingAt.IsZero() {
		return legacyAuthority.firstProvingAt, legacyAuthority.windowOpener, true
	}
	if rec, found := loadRevalidationStart(cfg); found {
		legacyAuthority.firstProvingAt = time.Unix(0, rec.FirstProvingAt)
		legacyAuthority.windowOpener = time.Unix(0, rec.ProcessStart)
		logger.Printf("HA: this revalidation's poll window was opened by an earlier run of this node at %s — measured "+
			"from there (the standby's grace was restarted then)", legacyAuthority.firstProvingAt.UTC().Format(time.RFC3339))
		return legacyAuthority.firstProvingAt, legacyAuthority.windowOpener, true
	}
	rec, err := persistRevalidationStart(cfg, now)
	if err != nil {
		logger.Printf("HA: the revalidation window could not be recorded durably (%v) — this poll counts for nothing "+
			"and is answered \"starting\" (fail closed)", err)
		return time.Time{}, time.Time{}, false
	}
	legacyAuthority.firstProvingAt = now
	legacyAuthority.windowOpener = time.Unix(0, rec.ProcessStart)
	return now, legacyAuthority.windowOpener, true
}

// haPollWindowBase is where a poll's window and deadline are measured from.
// An older-build standby (its poll states no role) does not know the proving
// marker and never restarts its grace: its grace runs from the first
// "starting" answer it got, which is no earlier than the start of the process
// that answered — this one, or the earlier run that opened the window.
func haPollWindowBase(first, opener time.Time, roleless bool) time.Time {
	if !roleless {
		return first
	}
	base := first
	for _, t := range []time.Time{opener, haProcessStart()} {
		if !t.IsZero() && t.Before(base) {
			base = t
		}
	}
	return base
}
