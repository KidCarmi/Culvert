package main

// setup_bootstrap_window.go — CHAOS-103: the first-run bootstrap window is
// decided by the DURABLE roster, not by one process's in-memory latch.
//
// # WHAT WAS WRONG
//
// `uiAuthMiddleware` grants unauthenticated RoleAdmin to every request while
// `cfg.IsConfigured()` is false, which is the documented first-run bootstrap: a
// brand-new install has to be reachable before an admin account exists.
// `IsConfigured()` reads in-memory state (`store.go`), populated once, at boot,
// by `LoadUIUsersFile`.
//
// Per process. So a SECOND process opened against the same `/data` before the
// operator ran the wizard keeps that window open for its whole life: it answers
// `needsSetup:true` after the real gateway is configured, `POST
// /api/setup/complete` on it replaces the roster file wholesale, and every other
// admin API on it — policy writes, roster writes, the config-version series —
// is reachable with no credentials and lands on the live gateway's volume.
// Measured end to end on a build of main: the operator's admin account was
// erased from `ui_users.json`, an unauthenticated `POST /api/policy` installed
// an Allow + SSL-Bypass rule, and both became the gateway's enforced state at
// its next ordinary restart (CHAOS-ENGINEERING-REVIEW-2026-10-28.md §2, SW-1).
//
// `datadir_writer_lock.go` stops that second process from booting at all, which
// is the class fix. This file is the one that holds where the lock cannot: a
// platform or filesystem that does not report lock state degrades by design, and
// an unauthenticated RoleAdmin grant is not something to leave resting on a
// single mechanism.
//
// # THE RULE
//
// The window is open only while NO durable record of a completed setup exists.
// `IsConfigured()` stays the fast path; when it says "not configured", the
// roster FILE is asked before anyone is granted authority. The derivation below
// mirrors `loadUIUsersFile`'s acceptance exactly — including the hex-hash check
// that makes it skip a record, and the role clamp that decides whether a record
// configures anything — so that it can only ever CLOSE a window the loader would
// have left open, never open one the loader would have closed. That direction is
// the safety property, and `setup_bootstrap_window_test.go` holds it as a
// differential oracle against the real loader rather than as a restatement.
//
// It is quiet on purpose: this runs on an admin request, so it must not reach
// the loader's logging, quarantine or counter side effects. It never writes.
//
// # CHAOS-139: "CANNOT ESTABLISH" IS NOT "NOT SET UP"
//
// The rule above had only TWO answers where it needs THREE. `durableSetupComplete`
// returned false "whenever that cannot be established — no configured path, an
// absent, unreadable or corrupt file", which collapses *proven not set up* and
// *could not find out* into the same, PERMISSIVE answer. So a roster this node
// could not read or parse reopened the unauthenticated admin control plane on a
// gateway that had been configured for a year. `loadAuth` logs a roster load
// failure and boots on (auth_startup.go), so nothing else stopped it.
//
// Measured on a build of main, through the real gates: with the roster path
// resolved to a DIRECTORY, with its JSON TRUNCATED, and with the file absent
// beside the `.corrupt.*` sibling a prior boot's quarantine left, every case
// answered `bootstrapWindowOpen() == true`, handed an unauthenticated
// `GET /api/policy` `role=admin`, and two of the three accepted an
// unauthenticated `POST /api/setup/complete` with `200 {"ok":true}` — creating
// the caller's admin account over the top of a roster whose real accounts were
// sitting in the sibling file.
//
// The product already holds the right doctrine for THIS FILE and refuses to act
// on THIS unproven absence: --reset-password proceeds "ONLY when Lstat itself
// affirmatively proves usersPath is gone (os.IsNotExist). Any other Lstat
// outcome ... is not proof of absence, so it must abort too" (main.go), because
// overwriting an intact roster would destroy every admin account and TOTP
// enrollment. `internal/writerlock` carries the same shape as a type: Acquired /
// Held / UNDETERMINED, with datadir_writer_lock.go's rule that only a
// POSITIVELY identified signal may decide and everything else degrades. One path
// refuses to overwrite a roster it cannot rule out; this one granted
// unauthenticated RoleAdmin on the strength of the same unprovable absence.
//
// So the anchor now answers with a setupAnchor, and the window opens on
// anchorNoSetup ALONE. An undetermined anchor is sealed for the life of the
// process (close-only, like durableSetupAnchorSeen) and named to the operator,
// because a sealed window means nobody can log in: the remedy is the documented
// --reset-password break-glass, which is what the roster-durability row already
// points at, and it is strictly better than the alternative, which is handing
// the gateway to whoever asks first.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
)

// durableSetupAnchorSeen latches the first observation of a durable completed
// setup. The latch only ever moves from open to closed, which is the direction
// that removes authority, and it keeps the file read off the admin path for the
// rest of the process's life once setup is genuinely done.
var durableSetupAnchorSeen atomic.Bool

// setupAnchor is what the DURABLE side could establish about a completed
// first-run setup. Three answers, not two — the third is the one this file was
// missing, and it is the same distinction internal/writerlock draws between
// Held and Undetermined.
type setupAnchor int

const (
	// anchorNoSetup — POSITIVELY established that no setup has completed: no
	// durable roster path is configured, the path is affirmatively absent
	// (os.IsNotExist) with no quarantine beside it, or it holds a well-formed
	// roster that records no account. The last case is first-run and
	// SetAuthDurably's rollback, both of which must stay retryable. Only this
	// answer may open the window.
	anchorNoSetup setupAnchor = iota
	// anchorSetupComplete — a roster records a completed setup.
	anchorSetupComplete
	// anchorUndetermined — the durable state could NOT be established: the
	// roster could not be read (EACCES after an image upgrade changes the
	// container UID, EIO, EISDIR from a bind mount that resolved to a
	// directory), it is present and unparseable, or a prior corrupt load left
	// a quarantine beside it. Not grounds to grant authority.
	anchorUndetermined
)

// setupWindowSealReason names why the window is held closed on an undetermined
// anchor, for the life of the process. Empty means not sealed. Written once,
// before any listener could have served the open window to anyone, and read by
// the diagnostics row and the /metrics gauge. It also keeps the file read off
// the admin path once the state is known, exactly as durableSetupAnchorSeen
// does for the completed case.
var setupWindowSealReason atomic.Value // string

const (
	sealReasonUnreadable  = "roster_unreadable"
	sealReasonUnparseable = "roster_unparseable"
	sealReasonQuarantined = "roster_quarantined"
)

// sealSetupWindow records an undetermined anchor and logs it ONCE. Close-only:
// the seal never lifts within a process, so the direction can only ever remove
// authority, which is the safety property this whole file is built on.
func sealSetupWindow(reason, detail string) setupAnchor {
	if cur, _ := setupWindowSealReason.Load().(string); cur == "" {
		setupWindowSealReason.Store(reason)
		logger.Printf("Setup: HOLDING the first-run setup window CLOSED — %q. "+
			"That window grants unauthenticated admin access, and this node cannot establish whether setup already completed, "+
			"so it is refused rather than granted. Nobody can sign in until the admin roster is readable again: restore it (or its "+
			"quarantined .corrupt.* sibling), fix its ownership/permissions, or use the --reset-password break-glass, then restart.",
			sanitizeLog(detail))
	}
	return anchorUndetermined
}

// setupWindowSealed reports whether the first-run window is being held closed
// because the durable anchor could not be established, and why.
func setupWindowSealed() (string, bool) {
	reason, _ := setupWindowSealReason.Load().(string)
	return reason, reason != ""
}

// resetSetupWindowSealForTest clears the seal between tests. Test isolation only.
func resetSetupWindowSealForTest() { setupWindowSealReason.Store("") }

// bootstrapWindowOpen reports whether the unauthenticated first-run bootstrap
// window is open for this request. Every gate that used to ask
// `!cfg.IsConfigured()` asks this instead.
func bootstrapWindowOpen() bool {
	if cfg.IsConfigured() {
		return false
	}
	// anchorNoSetup ALONE. An undetermined anchor closes the window (CHAOS-139).
	return durableSetupAnchor() == anchorNoSetup
}

// durableSetupComplete reports whether the configured roster file already
// records a completed first-run setup. It is the POSITIVE half of
// durableSetupAnchor, kept under its own name because that is the question the
// CHAOS-103 gates ask; a caller deciding whether to GRANT authority must use
// durableSetupAnchor instead, because "not complete" and "could not be
// established" are different answers and only the first may open the window.
func durableSetupComplete() bool {
	return durableSetupAnchor() == anchorSetupComplete
}

// durableSetupAnchor establishes, from the durable roster alone, whether a
// first-run setup has completed — or reports that it could not find out.
//
// It never writes and never reaches the loader's logging, quarantine or counter
// side effects (sealSetupWindow's one line is the sole exception, and it is
// latched). The acceptance derivation stays rosterBytesVerdict's, which mirrors
// loadUIUsersFile exactly, so the CHAOS-103 differential oracle is unchanged.
func durableSetupAnchor() setupAnchor {
	if durableSetupAnchorSeen.Load() {
		return anchorSetupComplete
	}
	if _, sealed := setupWindowSealed(); sealed {
		// Close-only: a seal taken earlier in this process is never lifted,
		// and it keeps the file read off the admin path exactly as
		// durableSetupAnchorSeen does for the completed case.
		return anchorUndetermined
	}
	path, _ := cfg.rosterPersistTarget()
	if path == "" {
		// No durable home for the roster at all. Unchanged on purpose: the
		// gate falls back to cfg.IsConfigured() as it always has, because
		// sealing here would refuse the wizard on every bare-metal run that
		// never configured -ui-users-file — a deployment warnRosterNotDurable
		// already warns about and that this round does not change. Recorded as
		// residual rather than fixed silently.
		return anchorNoSetup
	}
	data, err := os.ReadFile(path) // #nosec G304 -- the operator-configured -ui-users-file path, read-only
	switch {
	case err == nil:
		switch rosterBytesVerdict(data) {
		case anchorSetupComplete:
			durableSetupAnchorSeen.Store(true)
			return anchorSetupComplete
		case anchorUndetermined:
			// Present and unparseable. A first run has NO file here at all
			// (loadUIUsersFile logs "file missing — caller may bootstrap
			// defaults"), so a file that exists and is not a roster is one
			// that was written and then damaged: truncated by a power loss on
			// a volume that could not fsync, restored from a partial backup,
			// hand-edited. This is also the state a FAILED quarantine rename
			// leaves behind, where the bad file is still the only copy of the
			// admin accounts.
			return sealSetupWindow(sealReasonUnparseable,
				"the admin roster exists but is not a roster this build can parse, so whether setup completed cannot be established")
		default:
			// A well-formed roster that records no account: first run, or
			// SetAuthDurably's rollback. Both must stay retryable — unless a
			// prior corrupt load left evidence that a roster once existed.
			if ev, ok := rosterPriorSetupEvidence(path); ok {
				return sealSetupWindow(sealReasonQuarantined, ev)
			}
			return anchorNoSetup
		}
	case os.IsNotExist(err):
		// Affirmative absence — the only proof of a fresh install this
		// function accepts, and the same test --reset-password requires before
		// it will touch the file. A quarantine beside the absent path is proof
		// of the opposite: CHAOS-05 moves a corrupt roster aside, which leaves
		// exactly this shape with the real accounts in the sibling.
		if ev, ok := rosterPriorSetupEvidence(path); ok {
			return sealSetupWindow(sealReasonQuarantined, ev)
		}
		return anchorNoSetup
	default:
		// EACCES (an image upgrade changed the container UID), EIO, EISDIR or
		// ENOTDIR (a bind-mount source that resolved to the wrong file type) —
		// the causes main.go names for this same file. Not proof of absence.
		return sealSetupWindow(sealReasonUnreadable,
			"the admin roster could not be read ("+err.Error()+"), so whether setup completed cannot be established")
	}
}

// rosterPriorSetupEvidence reports durable evidence that a roster with content
// once existed at PATH, which only happens after a setup completed: the
// `.corrupt.*` siblings CHAOS-05 renames a corrupt roster to.
// noteResidualQuarantine already re-surfaces those across boots with the same
// glob, and its operator text already says to remove them once reconciled —
// which is exactly the act that makes the path a fresh install again, so the
// instruction an operator already has is the one this gate needs them to
// follow.
//
// It is deliberately PATH-SCOPED and nothing else. The obvious second source,
// this process's recorded state-file corruption for `ui_users`
// (stateCorruptionByKind), was tried and REJECTED: that record is keyed by
// KIND, not by path, so it answers "some roster in this process was corrupt",
// which is not the question. It is also redundant, which is what makes
// dropping it free rather than a concession — the two ways a quarantine can end
// are both already covered path-scopedly:
//
//   - the rename SUCCEEDED, so the path is absent and the sibling is here;
//   - the rename FAILED, so the damaged file is still AT the path and
//     rosterBytesVerdict answers anchorUndetermined on its bytes directly.
//
// And a parent directory unreadable enough to make this glob lie is a directory
// os.ReadFile cannot traverse either, so that case seals through the unreadable
// branch before reaching here.
func rosterPriorSetupEvidence(path string) (string, bool) {
	if m, err := filepath.Glob(globEscapeLiteral(path) + ".corrupt.*"); err == nil && len(m) > 0 {
		return "a prior corrupt load quarantined the admin roster (" + m[0] + " is beside it), so a roster with content existed here and setup had completed", true
	}
	return "", false
}

// rosterBytesConfigure reports whether a roster file's bytes would have made
// cfg.IsConfigured() true in a process that loaded them.
//
// Both acceptance terms mirror the loader:
//
//   - the envelope form wins when it parses AND carries a non-nil `users` key,
//     exactly as loadUIUsersFile decides it; otherwise the bare-array legacy
//     form is tried. A file that satisfies neither is corrupt, and a corrupt
//     roster leaves the wizard open today (CHAOS-05 quarantines and keeps
//     going) — so it must leave it open here too.
//   - a record configures nothing unless its hash decodes as hex, which is the
//     loader's own admission test: it `continue`s past a record whose hash does
//     not, and admits every record that does to `c.uiUsers`.
//
// Any ADMITTED record anchors setup, whatever its role. This mirrors
// IsConfigured's len(c.uiUsers) term (SEC-SETUPANCHOR-1): an earlier form of
// this function asked whether a record's EFFECTIVE role — after the loader's
// least-privilege clamp — was admin, which made the durable backstop agree with
// the in-memory predicate precisely where that predicate was wrong, and left
// the first-run window open on a roster that plainly recorded a completed
// setup. A restored backup whose only admin carries a role this build does not
// enroll (clamped to RoleViewer), or a legacy pre-RBAC roster with an empty
// role, is a lockout for --reset-password to repair, not grounds to grant
// unauthenticated RoleAdmin. The role term is therefore gone rather than
// relaxed, and the username term with it: the loader keys `c.uiUsers` by
// whatever username a record carries, including the empty string, so requiring
// a non-empty one here would have been a divergence in the direction that
// leaves the window OPEN.
//
// The durable `default_auth_outcome` is the second anchor, because open mode
// ("unauth") completes setup without creating any account at all. It is resolved
// here rather than through resolveLoadedDefaultAuthOutcome because that function
// logs, and this one runs per request.
func rosterBytesConfigure(data []byte) bool {
	return rosterBytesVerdict(data) == anchorSetupComplete
}

// rosterBytesVerdict is rosterBytesConfigure with the third answer kept.
// Everything rosterBytesConfigure documents above still holds for the
// complete/no-setup split; the split this adds is between bytes the loader
// would PARSE as a roster that records nothing (anchorNoSetup — a legitimate
// first run or rollback) and bytes that are not a roster at all
// (anchorUndetermined). The loader treats both as "not configured", correctly,
// because neither gives it an account to load; a gate deciding whether to grant
// unauthenticated RoleAdmin cannot, because only the first is evidence that no
// setup has happened (CHAOS-139).
func rosterBytesVerdict(data []byte) setupAnchor {
	var env uiUsersFileEnvelope
	var records []uiUserRecord
	if err := json.Unmarshal(data, &env); err == nil && env.Users != nil {
		records = env.Users
	} else if err := json.Unmarshal(data, &records); err != nil {
		return anchorUndetermined
	}
	if envelopeDeclaresExempt(env) {
		return anchorSetupComplete
	}
	for i := range records {
		if _, err := hex.DecodeString(records[i].PassHash); err != nil {
			continue // the loader skips this record entirely
		}
		return anchorSetupComplete // the loader admitted it, so this roster records a setup
	}
	return anchorNoSetup
}

// envelopeDeclaresExempt is resolveLoadedDefaultAuthOutcome's Exempt verdict
// without its logging. Present-but-non-canonical fails closed to Default and
// does NOT consult the legacy mirror, which is the whole point of that
// function's pointer field — an empty value must never reopen the window, and
// here it must never close it on a value the loader would have rejected.
func envelopeDeclaresExempt(env uiUsersFileEnvelope) bool {
	if env.DefaultAuthOutcome != nil {
		outcome, ok := normalizeDefaultAuthOutcome(*env.DefaultAuthOutcome)
		return ok && outcome == OutcomeExempt
	}
	return env.UnauthMode
}

// resetDurableSetupAnchorForTest re-opens the latch between tests. Test
// isolation only.
func resetDurableSetupAnchorForTest() { durableSetupAnchorSeen.Store(false) }

// uiUsersStateKind is the admin roster's state-file kind, as
// quarantineCorruptStateFile and noteResidualQuarantine record it (store.go)
// and as checkStateFileIntegrity renders it. Named here because CHAOS-139
// makes it part of a security decision rather than only a diagnostics label.
const uiUsersStateKind = "ui_users"
