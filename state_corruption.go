package main

// state_corruption.go — CHAOS-05/07: quarantine-don't-overwrite for
// present-but-corrupt security-critical state files.
//
// ui_users.json (admin roster + TOTP enrollments, CHAOS-05) and
// cluster.json (enrolled-node roster + revoked-cert list, CHAOS-07) were
// loaded with a log-and-continue posture: a corrupt file left an EMPTY
// in-memory store, and the next save atomically OVERWROTE the corrupt
// file. Admin accounts, TOTP secrets, and the revocation list (revoked
// DP certs validate again — the security-relevant half) were destroyed
// permanently, with one startup log line as the only trace.
//
// The F4 fix (fsynced atomic writes) removed the main CAUSE of torn
// files; this file is the RESPONSE to one. On a parse failure the loader
// now:
//  1. renames the corrupt file to <path>.corrupt.<unixnano> in the same
//     directory (same filesystem, so the rename is atomic and never a
//     copy) — no later save can destroy the evidence, and the operator
//     can inspect/repair/restore it;
//  2. fires a state_file_corrupt alert through deferStartupAlert — both
//     loads run before loadPersistentAdminState populates the webhook
//     store (the CHAOS-06 lesson);
//  3. records the failure for /readyz as a report-only fail row (the
//     CHAOS-06 posture): boot still proceeds with an empty store, since
//     both degradations are survivable (env fallback creds / node
//     re-enrollment) and refusing to boot could take down a fleet on a
//     single bad sector. Refuse-to-boot for cluster.json specifically is
//     a posture decision recorded as the CHAOS-05/07 remainder.
//
// Read errors (EACCES, EIO) deliberately do NOT quarantine: the content
// may be intact, and os.Rename needs only directory permissions, so
// quarantining could move a healthy file aside on a transient permission
// problem. Only a file we READ and could not PARSE is treated as corrupt.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	stateCorruptionMu     sync.Mutex
	stateCorruptionByKind = map[string]string{} // kind → detail, for /readyz
	// stateCorruptionRecordByKind mirrors stateCorruptionByKind but holds only
	// the SAFE subset of the evidence — no absolute file path or quarantine
	// filename — for the authenticated /api/diagnostics operator-contract row
	// (checkStateFileIntegrity), which is viewer-role and documented as never
	// returning raw paths (apiDiagnostics, diagnostics.go). The full detail,
	// including the path, stays log/alert-only as before.
	stateCorruptionRecordByKind = map[string]stateCorruptionRecord{}
)

// stateCorruptionRecord is the path-free view of one recorded corruption.
type stateCorruptionRecord struct {
	ParseErr         string // BOUNDED cause class (stateCorruptionCauseClass); "" for a residual-only record
	QuarantineFailed bool   // true when this boot's rename-aside attempt itself failed
	Residual         bool   // true when detected via a prior boot's leftover quarantine file(s)
	ReadFailed       bool   // true when an EXISTING file could not be read (EACCES/EIO); never quarantined
	ResidualCount    int    // number of unreconciled quarantine siblings, when Residual
	DroppedEntries   int    // records dropped as unusable from a file that PARSED; never quarantined
}

// stateCorruptionRecordsSnapshot returns a copy of the recorded (path-free)
// corruption evidence, keyed by kind. Empty when every state file on this
// node loaded cleanly.
func stateCorruptionRecordsSnapshot() map[string]stateCorruptionRecord {
	stateCorruptionMu.Lock()
	defer stateCorruptionMu.Unlock()
	out := make(map[string]stateCorruptionRecord, len(stateCorruptionRecordByKind))
	for k, v := range stateCorruptionRecordByKind {
		out[k] = v
	}
	return out
}

// stateCorruptionSnapshot returns a copy of the recorded state-file
// corruptions (kind → human-readable detail). Empty when every state
// file parsed cleanly.
func stateCorruptionSnapshot() map[string]string {
	stateCorruptionMu.Lock()
	defer stateCorruptionMu.Unlock()
	out := make(map[string]string, len(stateCorruptionByKind))
	for k, v := range stateCorruptionByKind {
		out[k] = v
	}
	return out
}

// resetStateCorruption clears the recorded corruptions. Test isolation
// only — production never un-records a corruption (the quarantine file
// persisting on disk is the durable signal).
func resetStateCorruption() {
	stateCorruptionMu.Lock()
	defer stateCorruptionMu.Unlock()
	stateCorruptionByKind = map[string]string{}
	stateCorruptionRecordByKind = map[string]stateCorruptionRecord{}
}

// quarantineCorruptStateFile moves a corrupt state file aside, fires the
// state_file_corrupt alert, and records the failure for /readyz. Returns
// the quarantine path, or "" when the rename itself failed (the loud log,
// alert, and /readyz row still happen — with an explicit warning that the
// evidence is still in the save path's line of fire).
func quarantineCorruptStateFile(kind, path string, parseErr error) string {
	qpath := fmt.Sprintf("%s.corrupt.%d", path, time.Now().UnixNano())
	var detail string
	if err := os.Rename(path, qpath); err != nil {
		qpath = ""
		// Not moved aside: the file still holds content this node is not
		// running with (storage_ledger_load.go).
		noteConfigStoreLoadDiverged(path)
		detail = fmt.Sprintf("%s state file %s is corrupt (%v) and could not be quarantined (%v) — the next save WILL OVERWRITE it; copy it elsewhere now, then restore it or a backup and restart", kind, path, parseErr, err)
	} else {
		detail = fmt.Sprintf("%s state file %s is corrupt (%v) — quarantined to %s; %s", kind, path, parseErr, qpath, quarantineRecoveryText(kind))
	}
	logger.Printf("StateCorruption: %q", sanitizeLog(detail))

	stateCorruptionMu.Lock()
	// Several files can share one kind (the per-capability MCP journals).
	// A later SUCCESSFUL quarantine must never erase an earlier FAILED one:
	// that file is still in the save path's line of fire, which is the more
	// severe and more actionable state. The most severe record wins.
	if prev, ok := stateCorruptionRecordByKind[kind]; !ok || !prev.QuarantineFailed || qpath == "" {
		stateCorruptionByKind[kind] = detail
		stateCorruptionRecordByKind[kind] = stateCorruptionRecord{
			ParseErr:         stateCorruptionCauseClass(parseErr),
			QuarantineFailed: qpath == "",
		}
	}
	stateCorruptionMu.Unlock()

	deferStartupAlert("state_file_corrupt", AlertPayload{Detail: detail, Source: "storage"})
	return qpath
}

// quarantineRecoveryText is what the node runs with after a quarantine, and
// how to recover. Most kinds hold a store that a backup can repair; the
// session secret is a key, and its quarantined copy is never moved back.
func quarantineRecoveryText(kind string) string {
	if kind == sessionSecretStateKind {
		return "running with a fresh random session signing key (every existing admin session is invalid; the config-file session_secret is NOT used) until the session secret is rotated from the admin GUI on the leader or CULVERT_SESSION_SECRET is set; a successful rotation deletes the quarantined copy"
	}
	return fmt.Sprintf("running with an EMPTY %s store until the quarantined file or a backup is repaired, moved back, and the node restarted", kind)
}

// residualRecoveryText is quarantineRecoveryText for a quarantine left by a
// PRIOR boot ("may be": the current file may already have been repaired).
func residualRecoveryText(kind string) string {
	if kind == sessionSecretStateKind {
		return "the node may be " + quarantineRecoveryText(kind)
	}
	return fmt.Sprintf("the node may be running with an EMPTY %s store; repair/restore the quarantined file, then restart", kind)
}

// clearStateCorruptionKind drops the recorded corruption for kind once its
// owner has RECONCILED it on observed evidence (the session secret: a valid
// key written and every quarantined copy removed). Never on elapsed time.
func clearStateCorruptionKind(kind string) {
	stateCorruptionMu.Lock()
	defer stateCorruptionMu.Unlock()
	delete(stateCorruptionByKind, kind)
	delete(stateCorruptionRecordByKind, kind)
}

// noteStateFileUnreadable records that an EXISTING state file could not be
// READ (EACCES/EIO). The file is deliberately not quarantined (see the header),
// so before this the only trace was one startup log line while the node ran
// with the feature's defaults. It feeds the authenticated diagnostics row and
// the state_file_corrupt alert only: it does not touch stateCorruptionByKind,
// so the /ready probe and its strict gating are unchanged.
func noteStateFileUnreadable(kind, path string) {
	detail := fmt.Sprintf("%s state file %s exists but could not be read — running with defaults for %s until it is readable and the node is restarted; the file was NOT moved or modified", kind, path, kind)
	logger.Printf("StateCorruption: %q", sanitizeLog(detail))

	stateCorruptionMu.Lock()
	stateCorruptionRecordByKind[kind] = stateCorruptionRecord{ReadFailed: true}
	stateCorruptionMu.Unlock()
	// The file still holds content this node is not running with
	// (storage_ledger_load.go); a no-op for files that are not config stores.
	noteConfigStoreLoadDiverged(path)

	deferStartupAlert("state_file_corrupt", AlertPayload{Detail: detail, Source: "storage"})
}

// noteStateFileEntriesDropped records that a state file PARSED cleanly but
// carried individual records that could not be honoured, and that those
// records were dropped (CHAOS-117: `{"nodes":{"dp-1":null}}` in cluster.json).
//
// This is deliberately NOT a quarantine. The parse succeeded, so the rest of
// the document — in cluster.json's case every healthy node and the whole
// revoked-certificate list — is intact and usable; renaming the file aside
// would discard that good state to punish one bad record, which is strictly
// worse than the defect. Like noteStateFileUnreadable it therefore leaves
// stateCorruptionByKind alone, so the unauthenticated /ready probe and its
// strict gating are unchanged: this is a degradation to report, not a reason
// to hold a fleet out of service.
//
// It is the LEAST severe record of this plane (the file is readable, parseable
// and still largely correct), so it never overwrites a quarantine, a
// quarantine failure, an unreadable file or an unreconciled residual recorded
// for the same kind this boot — those name a worse state and a different
// operator action. The log line and the kind's counter still carry every
// occurrence.
func noteStateFileEntriesDropped(kind, path string, dropped int) {
	if dropped <= 0 {
		return
	}
	detail := fmt.Sprintf("%s state file %s parsed but contained %d unusable record(s), which were dropped — the file was NOT moved or modified, and the records it still holds are in effect; the dropped entries must be re-created", kind, path, dropped)
	// The records dropped from memory are still in the file
	// (storage_ledger_load.go).
	noteConfigStoreLoadDiverged(path)
	logger.Printf("StateCorruption: %q", sanitizeLog(detail))

	stateCorruptionMu.Lock()
	if _, already := stateCorruptionRecordByKind[kind]; !already {
		stateCorruptionRecordByKind[kind] = stateCorruptionRecord{DroppedEntries: dropped}
	}
	stateCorruptionMu.Unlock()

	deferStartupAlert("state_file_corrupt", AlertPayload{Detail: detail, Source: "storage"})
}

// noteResidualQuarantine re-surfaces an UNRECONCILED corruption from a
// PRIOR boot. The in-memory record is process-local, so without this the
// /readyz row and alert vanish on the next restart even though the problem
// persists: a corrupt cluster.json is quarantined, the node keeps running
// and later saves a fresh EMPTY cluster.json, and on reboot that
// replacement parses cleanly — probes go green while the node still runs
// with the lost roster/revocation state and the .corrupt.* evidence sits
// unreconciled on disk. Called at load time (before the parse attempt, so
// a still-present quarantine surfaces whether or not the current file
// parses); the signal persists until the operator repairs/restores or
// removes the quarantined file. Fires at most once per boot, and never
// clobbers a richer same-boot record from quarantineCorruptStateFile.
func noteResidualQuarantine(kind, path string) {
	noteResidualQuarantinePaths(kind, path)
}

// hasQuarantinedSibling reports whether an earlier corrupt load of path left a
// copy that has not been reconciled.
func hasQuarantinedSibling(path string) bool {
	m, err := filepath.Glob(globEscapeLiteral(path) + ".corrupt.*")
	return err == nil && len(m) > 0
}

// noteResidualQuarantinePaths is noteResidualQuarantine for a kind whose
// state lives in more than one file (the per-capability MCP journals share
// one kind): the leftover quarantine siblings of every path are counted
// together into ONE record, so the second capability's residual is never
// dropped by the once-per-kind guard. Empty paths are ignored.
func noteResidualQuarantinePaths(kind string, paths ...string) {
	var matches []string
	path := "" // the first path that has leftover siblings, named in the detail
	for _, p := range paths {
		if p == "" {
			continue
		}
		m, err := filepath.Glob(globEscapeLiteral(p) + ".corrupt.*")
		if err != nil || len(m) == 0 {
			continue
		}
		if path == "" {
			path = p
		}
		matches = append(matches, m...)
	}
	if len(matches) == 0 {
		return
	}

	stateCorruptionMu.Lock()
	_, already := stateCorruptionByKind[kind]
	stateCorruptionMu.Unlock()
	if already {
		// A fresh quarantine this boot already recorded the richer detail.
		return
	}

	detail := fmt.Sprintf("%s state file %s has %d unreconciled quarantined sibling(s) from a prior corrupt load (e.g. %s) — %s; remove the quarantined sibling(s) once reconciled", kind, path, len(matches), matches[0], residualRecoveryText(kind))
	logger.Printf("StateCorruption: %q", sanitizeLog(detail))

	stateCorruptionMu.Lock()
	stateCorruptionByKind[kind] = detail
	stateCorruptionRecordByKind[kind] = stateCorruptionRecord{Residual: true, ResidualCount: len(matches)}
	stateCorruptionMu.Unlock()

	deferStartupAlert("state_file_corrupt", AlertPayload{Detail: detail, Source: "storage"})
}

// stateCorruptionCauseClass maps a load error to a BOUNDED, value-free cause
// for the viewer-role diagnostics row. The raw error stays log/alert-only:
// a validation error can embed stored data (e.g. policy_learning's cell key
// carries an observed IdP group name), which /api/diagnostics must never
// disclose. A json.SyntaxError's message is a fixed-grammar description of
// the syntax fault (at most one offending byte), so it is kept verbatim.
func stateCorruptionCauseClass(err error) string {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case err == nil:
		return "unknown error"
	case errors.As(err, &syn):
		return fmt.Sprintf("malformed JSON: %s", syn.Error())
	case errors.As(err, &typ):
		return "malformed JSON: a field has an unexpected type"
	default:
		return "content failed validation; see the server log for detail"
	}
}

// globEscapeLiteral escapes the filepath.Match metacharacters in a LITERAL
// path so it can prefix a glob pattern: CULVERT_DATA_DIR may be any absolute
// path, and an unescaped `[` (or `*`, `?`, `\`) in it would either fail the
// glob with ErrBadPattern or silently search a different path, dropping the
// residual-quarantine record after a restart.
func globEscapeLiteral(p string) string {
	var b strings.Builder
	b.Grow(len(p) + 8)
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '*' || c == '?' || c == '[':
			// A one-byte character class matches the byte literally on every
			// platform (Windows disables backslash escaping in Match).
			b.WriteByte('[')
			b.WriteByte(c)
			b.WriteByte(']')
		case c == '\\' && runtime.GOOS != "windows":
			b.WriteString(`\\`)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// checkStateFileIntegrity is the `state_file_<kind>` authenticated
// operator-contract row: every recorded CHAOS-05/07 state-file quarantine,
// viewer-safe. It closes a gap /ready's appendStateFileChecks documents but
// does not itself provide — that row is deliberately generic ("see server
// logs") because /ready is unauthenticated on the proxy port, so an admin
// with no log/SSH access and no alert webhook configured had no way to learn
// WHICH state file was quarantined, why, or whether the situation is a fresh
// quarantine, an unreconciled leftover from a prior boot, or (most urgent) a
// quarantine attempt that itself failed — without reading the process log.
//
// Deliberately path-free: apiDiagnostics is viewer-role and documented as
// never returning raw file paths or filesystem layout; the recovery action
// (restore a backup, then restart) does not require the exact path, and the
// process log / state_file_corrupt alert payload still carry it in full.
// Read-only — reads the cached record only, never touches disk. Contributes
// nothing when every state file on this node loaded cleanly.
func checkStateFileIntegrity() []OperatorContractCheck {
	recs := stateCorruptionRecordsSnapshot()
	if len(recs) == 0 {
		return nil
	}
	kinds := make([]string, 0, len(recs))
	for k := range recs {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)

	checks := make([]OperatorContractCheck, 0, len(kinds))
	for _, kind := range kinds {
		rec := recs[kind]
		switch {
		case rec.ReadFailed:
			checks = append(checks, OperatorContractCheck{
				Code:   "state_file_" + kind,
				Status: diagFail,
				Message: fmt.Sprintf("%s state file exists but could not be read; this node is running with defaults for %s and GUI-saved values are not in effect",
					kind, kind),
				OperatorAction: "Fix the file's permissions or the volume error on this node's data volume (the file itself was not changed), then restart. Avoid saving changes of this kind until then.",
			})
		case rec.Residual:
			checks = append(checks, OperatorContractCheck{
				Code:   "state_file_" + kind,
				Status: diagWarn,
				Message: fmt.Sprintf("%s: %d unreconciled quarantined copy/copies remain from a prior corrupt load; the state they held may not have been restored on this node",
					kind, rec.ResidualCount),
				OperatorAction: "Restore the quarantined copy or a backup on this node's data volume, then restart; once reconciled, remove the leftover quarantine file(s) to clear this row.",
			})
		case rec.DroppedEntries > 0:
			checks = append(checks, OperatorContractCheck{
				Code:   "state_file_" + kind,
				Status: diagWarn,
				Message: fmt.Sprintf("%s state file loaded, but %d unusable record(s) in it were dropped; whatever they held is not in effect on this node",
					kind, rec.DroppedEntries),
				OperatorAction: "Re-create the dropped entries (for cluster state: re-enroll the affected nodes and re-issue any pending enrollment tokens). The file was not modified; see the server log for the entries by name.",
			})
		case rec.QuarantineFailed:
			checks = append(checks, OperatorContractCheck{
				Code:   "state_file_" + kind,
				Status: diagFail,
				Message: fmt.Sprintf("%s state file is corrupt (%s) and could not be quarantined — the next save will overwrite it",
					kind, rec.ParseErr),
				OperatorAction: "Copy the state file aside by hand immediately, then restore it or a backup and restart.",
			})
		default:
			checks = append(checks, OperatorContractCheck{
				Code:   "state_file_" + kind,
				Status: diagWarn,
				// Scoped to the affected FILE on purpose: a kind can span
				// several files (the MCP journals are per capability, and one
				// capability's runtime can be quarantined while another's
				// restores), and some MCP loads happen lazily on an admin
				// request rather than at boot — so neither "at startup" nor
				// "the whole store is empty" is true in general.
				Message: fmt.Sprintf("%s state file was corrupt (%s) and has been quarantined; the state it held was not loaded",
					kind, rec.ParseErr),
				OperatorAction: "Restore the quarantined copy or a backup on this node's data volume, then restart.",
			})
		}
	}
	return checks
}
