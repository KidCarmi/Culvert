package main

// storage_health.go — runtime durable-write health (CHAOS-45).
//
// Before this file the only storage signal Culvert produced was
// probeStorageWritability: a ONE-SHOT temp-file probe at startup whose verdict
// was cached for the rest of the process lifetime (diagnostics.go). Every
// failure mode that arrives *after* boot — the data volume remounting
// read-only, the filesystem filling up, a quota kicking in, the host revoking
// the mount — was therefore invisible:
//
//   - fileutil.AtomicWrite is the durable-write chokepoint for every persisted
//     store, and a dozen call sites across eight engines discard its error
//     outright (`_ = fileutil.AtomicWrite(...)`) because the surrounding
//     Save() returns nothing.
//   - so a config change made through the admin API answers 200, renders from
//     memory, and evaporates on the next restart.
//   - and checkStorage() kept reporting "data directory writable (verified
//     once at startup)" the whole time.
//
// This file closes that loop from the chokepoint: package main publishes a
// fileutil write-failure observer at init, records every failure, degrades the
// operator-contract storage row, exports Prometheus series, and fires a
// rate-limited `storage_write_failed` alert. It also provides the scoped
// collector that lets a caller (config rollback) report which of ITS writes
// failed instead of returning success over a partial-durability apply.

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/audit"
	"github.com/KidCarmi/Culvert/internal/fileutil"
)

const (
	// storageWriteAlertInterval rate-limits the storage_write_failed alert
	// and its log line. A failing disk fails EVERY write, so an un-gated
	// producer would flood the webhook queue and the log with one entry per
	// save. One signal per interval is enough to page an operator; the
	// counter and the operator-contract row carry the magnitude.
	storageWriteAlertInterval = 5 * time.Minute

	// alertRetryQueueBase is the alert engine's own persistent retry queue
	// (internal/alerts). A failure writing THAT file must never fire an alert:
	// alerts.Dispatch can synchronously write the retry queue when the
	// delivery semaphore is full, so alerting on it would recurse and, worse,
	// re-enter the retry mutex the failing writer already holds. Failures on
	// this file are still counted and still degrade the contract row.
	alertRetryQueueBase = "alert_retry_queue.json"
)

// storageWriteHealth is the process-wide record of durable-write failures.
type storageWriteHealth struct {
	mu       sync.Mutex
	total    int64
	last     time.Time
	lastPath string
	lastErr  string

	// lastOK is the most recent OBSERVED successful durable write. Recovery is
	// established by evidence, never by elapsed time: a filesystem that is
	// still read-only or still full looks exactly like a healthy one if
	// nothing happens to write during the window. While lastOK is not after
	// `last`, persistence stays degraded (Codex P1).
	lastOK time.Time

	// logAt / alertAt are SEPARATE rate gates. They must not be shared: a
	// failure writing the alert engine's own retry queue is logged but never
	// alerted (see alertRetryQueueBase), and if it consumed the alert gate it
	// would suppress the next real store failure for a full interval —
	// silencing the page during exactly the disk incident it exists for
	// (Codex P2).
	logAt   time.Time
	alertAt time.Time

	// scopes are the currently-open collectors (see beginStorageWriteScope).
	// Nil until a scope opens; a rollback is the only production user.
	scopes map[*storageWriteScope]struct{}

	// ledgerTargets / ledger are the config durability ledger (see
	// "Config durability ledger" below). ledgerTargets maps a registered
	// config-store target (filepath.Clean form) to its sanitized base name;
	// ledger holds the registered targets whose LATEST write did not fully
	// land. Both are bounded by the registered set (a few dozen files).
	ledgerTargets map[string]string
	ledger        map[string]storageLedgerEntry
	// loadDiverged holds the paths whose store LOAD failed in a way that left
	// memory different from the file (noteConfigStoreLoadDiverged), noted
	// before the ledger targets were registered. Registration turns each
	// tracked one into a ledger entry and drops it from here.
	loadDiverged map[string]struct{}
}

var storageWrites storageWriteHealth

// fireStorageWriteAlert delivers the storage_write_failed alert. Package-level
// seam so tests capture transitions SYNCHRONOUSLY rather than racing the
// process-global alerts sink (the -count/-shuffle determinism class the CI
// gate catches). The production value fires async for the reason documented on
// alertRetryQueueBase: the observer runs on the failing goroutine, which may
// hold a store lock, and alerts.Dispatch can block on a disk write.
var fireStorageWriteAlert = func(detail string) {
	// Nobody subscribed → do nothing at all, and in particular do not spawn a
	// goroutine. This producer is driven by an EXTERNAL fault: a failing disk
	// fires it from arbitrary goroutines at arbitrary moments. Spawning a
	// delivery goroutine for an alert with no recipient would inject goroutine
	// churn into every node that has no webhooks configured — the default
	// posture, and the state of every test binary, where it shows up as
	// spurious failures in guardrails that sample runtime.NumGoroutine().
	if !alertStore().HasSubscriber("storage_write_failed") {
		return
	}
	goStorageWriteAlert(detail, func() {
		fireAlert("storage_write_failed", AlertPayload{
			Detail: detail,
			Source: "storage",
		})
	})
}

// goStorageWriteAlert launches one storage_write_failed delivery on its own
// goroutine. It is a package-level seam so a test can count launches through
// the REAL fireStorageWriteAlert gate exactly, without sampling the
// process-global goroutine count. detail is passed so a test can tell its own
// launch from one another goroutine's failing write caused.
var goStorageWriteAlert = func(_ string, deliver func()) { go deliver() }

// storageEverFailed short-circuits the success observer until the first
// failure, so the success path stays a single atomic load on a healthy node.
// A runtime-only ledger mark arms it too (markConfigLedgerRuntimeOnly): no
// write failed, but the next landed write must reach the ledger to clear it.
var storageEverFailed atomic.Bool

func init() {
	fileutil.SetWriteFailureObserver(noteStorageWriteFailure)
	fileutil.SetWriteSuccessObserver(noteStorageWriteSuccess)
	// The audit JSONL log does NOT go through fileutil.AtomicWrite — it is an
	// append-only fileutil.RotatingFile — so the chokepoint observer above
	// never saw it, and internal/audit discarded its write error outright.
	// That made a failing volume able to silently destroy the durable
	// "who changed what" record while the admin UI kept rendering entries
	// from the volatile in-memory ring (register item ST-8). Route it into
	// the SAME storage-health plane: counter, degraded operator-contract row,
	// Prometheus series, and the rate-limited storage_write_failed alert.
	//
	// Safe against the recursion documented on internal/audit's observer
	// contract: noteStorageWriteFailure writes no audit entry, and the alert
	// it dispatches is audit-free (internal/alerts never calls audit.Add).
	audit.SetWriteFailureObserver(noteStorageWriteFailure)
	// The success half is not optional: storageDegraded() clears only on an
	// OBSERVED successful write ("silence is not recovery"). Wiring the failure
	// producer alone would pin a node degraded forever after one transient
	// blip, on any node whose only durable writes are audit entries.
	audit.SetWriteSuccessObserver(noteStorageWriteSuccess)
}

// noteStorageWriteFailure is the fileutil observer. It runs synchronously on
// the goroutine whose durable write just failed, possibly under a store lock,
// so it does memory-only work and hands the alert off to a goroutine.
func noteStorageWriteFailure(path string, err error) {
	base := filepath.Base(path)
	// Two barriers applied ONCE here, at the point the values enter shared
	// state, so every downstream sink (log line, alert detail,
	// operator-contract message, rollback API response) is fed clean text:
	//
	//  1. CWE-117 — sanitizeLog is the project-standard control-character
	//     barrier CodeQL recognises.
	//  2. Path redaction — the operator contract (/api/diagnostics) is a
	//     VIEWER-role surface with a standing no-sensitive-values guardrail
	//     that forbids raw filesystem paths (diagnostics_test.go's
	//     TestApiDiagnostics_NoSensitiveValues). AtomicWrite's error text
	//     embeds the absolute target and temp paths, so reporting the cause
	//     verbatim would leak the data-directory layout to every viewer the
	//     moment a write failed. Only base names survive.
	safeBase := sanitizeLog(base)
	safeErr := ""
	if err != nil {
		safeErr = sanitizeLog(redactWritePath(err.Error(), path))
	}
	now := time.Now()

	// A failure writing the alert engine's own retry queue is counted and
	// logged but never alerted, and — critically — never touches the ALERT
	// gate, so it cannot suppress the page for a real store failure that
	// follows it within the interval.
	alertable := base != alertRetryQueueBase

	storageEverFailed.Store(true)

	storageWrites.mu.Lock()
	storageWrites.total++
	storageWrites.last = now
	storageWrites.lastPath = safeBase
	storageWrites.lastErr = safeErr
	total := storageWrites.total
	for sc := range storageWrites.scopes {
		sc.record(safeBase, safeErr)
	}
	noteLedgerFailureLocked(path, err, now)
	// Two independent gates, both evaluated under the lock so concurrent
	// failing writers cannot both pass.
	doLog := storageWrites.logAt.IsZero() || now.Sub(storageWrites.logAt) >= storageWriteAlertInterval
	if doLog {
		storageWrites.logAt = now
	}
	doAlert := alertable &&
		(storageWrites.alertAt.IsZero() || now.Sub(storageWrites.alertAt) >= storageWriteAlertInterval)
	if doAlert {
		storageWrites.alertAt = now
	}
	storageWrites.mu.Unlock()

	// The observer is installed at init, which can precede initLogger for a
	// write that fails during very early startup.
	if doLog && logger != nil {
		logger.Printf("Storage: DURABLE WRITE FAILED for %q (%d since boot) — persisted state is being lost: %q",
			safeBase, total, safeErr)
	}
	if doAlert {
		fireStorageWriteAlert(fmt.Sprintf("durable write to %s failed (%d failures since boot): %s",
			safeBase, total, safeErr))
	}
}

// noteStorageWriteSuccess records an OBSERVED successful durable write. This is
// the only thing that clears the degraded state — see storageWriteHealth.lastOK.
// It also clears the config durability ledger entry of THIS path (and only
// this path) — see noteLedgerSuccessLocked.
//
// The common case (no failure has ever been recorded) takes no lock: the
// atomic guard keeps the cost of observing every successful durable write to a
// single relaxed load.
func noteStorageWriteSuccess(path string) {
	if !storageEverFailed.Load() {
		return
	}
	now := time.Now()
	storageWrites.mu.Lock()
	storageWrites.lastOK = now
	noteLedgerSuccessLocked(path)
	storageWrites.mu.Unlock()
}

// redactWritePath strips the directory prefix from every occurrence of the
// failing path inside msg, leaving base names only.
//
// AtomicWrite's error text names both the target and the temp file it created
// beside it — e.g.
//
//	atomic write /data/config_versions/v9.json: create temp: open
//	/data/config_versions/v9.json.tmp.24: no such file or directory
//
// Both live in the same directory, so removing that one prefix redacts every
// path in the message while preserving the operator-actionable part (which
// file, which syscall, which errno). Applied at the recording boundary, not at
// each sink, so a future consumer of the record cannot reintroduce the leak.
func redactWritePath(msg, path string) string {
	dir := filepath.Dir(path)
	if dir == "" || dir == "." || dir == string(filepath.Separator) {
		return msg
	}
	msg = strings.ReplaceAll(msg, dir+string(filepath.Separator), "")
	// A trailing reference to the bare directory (no separator) can remain,
	// e.g. a mkdir/permission error naming the parent.
	return strings.ReplaceAll(msg, dir, "")
}

// storageWriteSnapshot is a consistent read of the failure record.
type storageWriteSnapshot struct {
	Total int64
	Last  time.Time
	Path  string
	Err   string
}

// storageWriteFailures returns the current durable-write failure record.
func storageWriteFailures() storageWriteSnapshot {
	storageWrites.mu.Lock()
	defer storageWrites.mu.Unlock()
	return storageWriteSnapshot{
		Total: storageWrites.total,
		Last:  storageWrites.last,
		Path:  storageWrites.lastPath,
		Err:   storageWrites.lastErr,
	}
}

// storageDegraded reports whether persistence should be treated as broken
// RIGHT NOW. Used by the operator contract and /metrics.
//
// Degraded means: a durable write has failed, and NO successful durable write
// has been observed since. Recovery is established by evidence only. An
// earlier draft aged the failure out after a fixed window, which was wrong in
// the exact scenario that matters: a filesystem that stays read-only or full
// but happens to receive no write attempts is indistinguishable from a healthy
// one under a timer, so the node would quietly report itself recovered without
// a single successful write to justify it (Codex P1).
//
// Recovery evidence is process-wide, not per-path: any successful durable
// write clears the state, not necessarily one to the file that failed. That is
// deliberate — the failure modes this exists for (volume remounted read-only,
// filesystem or inode table full, quota engaged) are directory- or
// filesystem-wide, and the file that failed may never be written again.
func storageDegraded() bool {
	storageWrites.mu.Lock()
	defer storageWrites.mu.Unlock()
	if storageWrites.total == 0 {
		return false
	}
	return !storageWrites.lastOK.After(storageWrites.last)
}

// storageRecoveryObserved reports whether a successful durable write has been
// seen since the last failure — i.e. the incident is historical.
func storageRecoveryObserved() bool {
	storageWrites.mu.Lock()
	defer storageWrites.mu.Unlock()
	return storageWrites.total > 0 && storageWrites.lastOK.After(storageWrites.last)
}

// ── Config durability ledger (durability PR2) ───────────────────────────────

// The process-wide degraded flag above answers "is the disk failing NOW?", and
// it deliberately clears on ANY later successful write (recovery is
// filesystem-wide evidence). That makes it the wrong instrument for a
// different question: "does every configuration store's file hold what this
// node is enforcing?". A door whose store save fails and which then writes a
// config version successfully clears the flag before its response returns
// (durability_characterization_test.go), so the failed store is invisible by
// the time anyone looks.
//
// The ledger answers the second question per FILE. It tracks only the
// configuration-store targets registered at startup (registerConfigLedgerTargets,
// storage_ledger_targets.go; re-derived when a hot reload rebinds a store,
// refreshConfigLedgerTargets): a failed write to a registered target marks it,
// and only a later successful write to the SAME target clears it. That rule is
// sound because every registered store rewrites its WHOLE file from memory on
// every save, so the latest successful write carries everything earlier
// failed writes lost. Success on another path proves nothing about this one.
//
// Observability only: nothing consults the ledger to refuse, roll back or
// delay a write. It feeds the config_store_durability diagnostics row today
// and is the input a later commit-time durability record reads
// (storageLedgerClean / storageLedgerDirty).
//
// The ledger is updated when a write completes, so a commit made between a
// mutation and the completion of that mutation's save would read a clean
// ledger. For admin_settings.json, the one store saved on a detached
// goroutine, a commit is therefore also not durable while any admin-settings
// save is outstanding (admin_settings_save_ticket.go).

// storageLedgerClass classifies a ledger entry.
type storageLedgerClass int

const (
	// ledgerFailed: the write did not land — the file still holds older
	// content (or nothing), so a restart would load something other than what
	// memory enforces.
	ledgerFailed storageLedgerClass = iota + 1
	// ledgerLandedNotSynced: fileutil.ErrReplacedNotSynced — the rename landed
	// the new content (every reader, a restart included, sees it), but the
	// parent-directory fsync failed, so the rename's survival across an
	// immediate crash is not guaranteed. Memory is never rolled back on this
	// error (fileutil.go), so memory and the file agree.
	ledgerLandedNotSynced
	// ledgerRuntimeOnly: memory was changed by a path that deliberately does
	// not write the file (a rollback's runtime-only surfaces, CHAOS-46), so no
	// write failed but a restart would load older content. Cleared, like the
	// others, by the next whole-file write that lands.
	ledgerRuntimeOnly
	// ledgerLoadDiverged: the store could not load its file at startup (it
	// existed but was unreadable, unparsable or partly unusable) and runs with
	// defaults or partial content, while the file still holds the older
	// content. Cleared by the next whole-file write that lands, which replaces
	// that content with what memory enforces.
	ledgerLoadDiverged
)

// storageLedgerEntry is one registered target whose latest write did not
// fully land.
type storageLedgerEntry struct {
	base  string // sanitized base name, the only form any sink receives
	class storageLedgerClass
	at    time.Time
}

// storageLedgerState is a consistent read of the ledger.
type storageLedgerState struct {
	Failed   []string // base names whose latest write did not land (sorted)
	Unsynced []string // base names that landed but whose directory sync failed (sorted)
	// RuntimeOnly: base names changed in memory by a path that does not write
	// them, with no write attempted since (sorted).
	RuntimeOnly []string
	// LoadDiverged: base names whose store could not load them at startup,
	// with no write landed since (sorted).
	LoadDiverged []string
	// Ahead: base names of generation-tracked files whose memory changed
	// after their last landed write (config_store_generations.go). Filled by
	// the diagnostics row, not by storageLedgerSnapshot: it is not a ledger
	// entry and has no time.
	Ahead      []string
	Since      time.Time // oldest entry's time; zero when the ledger is clean
	Registered int       // number of registered targets
}

// registerConfigLedgerPath adds path to the set of tracked configuration-store
// targets. Empty paths (a store with persistence disabled) are ignored.
// Registering an already-registered path is a no-op. Never called from the
// write observers, so it may run before or after any write.
func registerConfigLedgerPath(path string) {
	if path == "" {
		return
	}
	key := filepath.Clean(path)
	base := sanitizeLog(filepath.Base(key))
	storageWrites.mu.Lock()
	defer storageWrites.mu.Unlock()
	if storageWrites.ledgerTargets == nil {
		storageWrites.ledgerTargets = map[string]string{}
	}
	storageWrites.ledgerTargets[key] = base
	applyLoadDivergedLocked(false)
}

// noteConfigStoreLoadDiverged records that a configuration store could not
// load path at startup and runs with defaults or partial content, so path
// does not hold what memory enforces. Load runs before the ledger targets are
// registered, so the note is held until registration turns it into a ledger
// entry; a note for a path already registered applies at once. A path that is
// never registered (not a configuration store) is dropped at registration.
func noteConfigStoreLoadDiverged(path string) {
	if path == "" {
		return
	}
	storageWrites.mu.Lock()
	defer storageWrites.mu.Unlock()
	if storageWrites.loadDiverged == nil {
		storageWrites.loadDiverged = map[string]struct{}{}
	}
	storageWrites.loadDiverged[filepath.Clean(path)] = struct{}{}
	// Arm the success observer's slow path now, not only when the note
	// becomes an entry: a write that lands before registration must retire
	// the held note (noteLedgerSuccessLocked).
	storageEverFailed.Store(true)
	if len(storageWrites.ledgerTargets) > 0 {
		applyLoadDivergedLocked(false)
	}
}

// applyLoadDivergedLocked turns each held load-divergence note for a
// registered target into a ledger entry and drops that note. A target whose
// ledger already has an entry keeps it. With dropRest, notes for paths that
// are not registered are dropped too (the complete set was just registered).
// Caller holds storageWrites.mu.
func applyLoadDivergedLocked(dropRest bool) {
	if len(storageWrites.loadDiverged) == 0 {
		return
	}
	now := time.Now()
	applied := false
	for key := range storageWrites.loadDiverged {
		base, ok := storageWrites.ledgerTargets[key]
		if !ok {
			if dropRest {
				delete(storageWrites.loadDiverged, key)
			}
			continue
		}
		delete(storageWrites.loadDiverged, key)
		applied = true
		if storageWrites.ledger == nil {
			storageWrites.ledger = map[string]storageLedgerEntry{}
		}
		if _, had := storageWrites.ledger[key]; !had {
			storageWrites.ledger[key] = storageLedgerEntry{base: base, class: ledgerLoadDiverged, at: now}
		}
	}
	if applied {
		// As for a runtime-only mark: no write failed, so arm the success
		// observer's slow path or the next landed write would never clear it.
		storageEverFailed.Store(true)
	}
}

// replaceConfigLedgerTargets makes paths the complete set of tracked targets
// (empty entries ignored) and drops the ledger entry of every path that is no
// longer tracked: a store rebound to another file by a hot reload restarts
// from the NEW file, so the old file's state no longer describes what this
// node would restart with. Returns the number of tracked targets.
func replaceConfigLedgerTargets(paths []string) int {
	next := make(map[string]string, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		key := filepath.Clean(p)
		next[key] = sanitizeLog(filepath.Base(key))
	}
	storageWrites.mu.Lock()
	defer storageWrites.mu.Unlock()
	storageWrites.ledgerTargets = next
	for key := range storageWrites.ledger {
		if _, ok := next[key]; !ok {
			delete(storageWrites.ledger, key)
		}
	}
	// The complete set is now registered: a note for any other path did not
	// name a configuration store, and is dropped.
	applyLoadDivergedLocked(true)
	return len(next)
}

// configLedgerRegistered reports whether the startup registration has run
// (any target is tracked).
func configLedgerRegistered() bool {
	storageWrites.mu.Lock()
	defer storageWrites.mu.Unlock()
	return len(storageWrites.ledgerTargets) > 0
}

// noteLedgerFailureLocked records a failed write to path if path is a
// registered target. Caller holds storageWrites.mu. The cause is not kept:
// the storage_path row and the log already carry it.
func noteLedgerFailureLocked(path string, err error, now time.Time) {
	if len(storageWrites.ledgerTargets) == 0 {
		return
	}
	key := filepath.Clean(path)
	base, ok := storageWrites.ledgerTargets[key]
	if !ok {
		return
	}
	class := ledgerFailed
	if errors.Is(err, fileutil.ErrReplacedNotSynced) {
		class = ledgerLandedNotSynced
	}
	if storageWrites.ledger == nil {
		storageWrites.ledger = map[string]storageLedgerEntry{}
	}
	at := now
	if prev, had := storageWrites.ledger[key]; had {
		// Keep the time the target FIRST stopped matching memory: an operator
		// re-saves everything changed since then.
		at = prev.at
	}
	storageWrites.ledger[key] = storageLedgerEntry{base: base, class: class, at: at}
}

// noteLedgerSuccessLocked clears path's entry: a whole-file write of the
// current memory landed and was synced (or the platform does not support a
// directory sync, which fileutil reports as success). Caller holds
// storageWrites.mu.
func noteLedgerSuccessLocked(path string) {
	key := filepath.Clean(path)
	// A write that lands before registration (the threat feed's first sync,
	// for example) replaces the file with what memory holds: a held
	// load-divergence note for it no longer describes the file.
	delete(storageWrites.loadDiverged, key)
	delete(storageWrites.ledger, key)
}

// storageLedgerSnapshot returns a consistent read of the ledger.
func storageLedgerSnapshot() storageLedgerState {
	storageWrites.mu.Lock()
	defer storageWrites.mu.Unlock()
	st := storageLedgerState{Registered: len(storageWrites.ledgerTargets)}
	for _, e := range storageWrites.ledger {
		switch e.class {
		case ledgerLandedNotSynced:
			st.Unsynced = append(st.Unsynced, e.base)
		case ledgerRuntimeOnly:
			st.RuntimeOnly = append(st.RuntimeOnly, e.base)
		case ledgerLoadDiverged:
			st.LoadDiverged = append(st.LoadDiverged, e.base)
		default:
			st.Failed = append(st.Failed, e.base)
		}
		if st.Since.IsZero() || e.at.Before(st.Since) {
			st.Since = e.at
		}
	}
	slices.Sort(st.Failed)
	st.Failed = slices.Compact(st.Failed)
	slices.Sort(st.Unsynced)
	st.Unsynced = slices.Compact(st.Unsynced)
	slices.Sort(st.RuntimeOnly)
	st.RuntimeOnly = slices.Compact(st.RuntimeOnly)
	slices.Sort(st.LoadDiverged)
	st.LoadDiverged = slices.Compact(st.LoadDiverged)
	return st
}

// markConfigLedgerRuntimeOnly records that path's memory was changed without
// writing the file. A no-op for an unregistered path, and it never downgrades
// an entry: a failed or unsynced write already says the file is behind. The
// next write of path that lands clears it (noteLedgerSuccessLocked).
func markConfigLedgerRuntimeOnly(path string) {
	if path == "" {
		return
	}
	key := filepath.Clean(path)
	storageWrites.mu.Lock()
	defer storageWrites.mu.Unlock()
	base, ok := storageWrites.ledgerTargets[key]
	if !ok {
		return
	}
	if _, had := storageWrites.ledger[key]; had {
		return
	}
	if storageWrites.ledger == nil {
		storageWrites.ledger = map[string]storageLedgerEntry{}
	}
	storageWrites.ledger[key] = storageLedgerEntry{base: base, class: ledgerRuntimeOnly, at: time.Now()}
	// Arm the success observer's slow path, or the next landed write of path
	// would skip the ledger and never clear this entry. lastOK only matters
	// once a failure is recorded (storageDegraded), so this changes nothing
	// else.
	storageEverFailed.Store(true)
}

// storageLedgerDirty names (base names, sorted) the registered configuration
// stores whose latest write did NOT land. Landed-but-unsynced targets are not
// included; see storageLedgerUnsynced.
func storageLedgerDirty() []string { return storageLedgerSnapshot().Failed }

// storageLedgerUnsynced names the registered configuration stores whose latest
// write landed but whose directory sync failed (fileutil.ErrReplacedNotSynced).
func storageLedgerUnsynced() []string { return storageLedgerSnapshot().Unsynced }

// storageLedgerClean reports whether every registered configuration store's
// latest write fully landed: no failed AND no landed-but-unsynced target. It is
// the strict reading a commit-time durability record wants ("would this
// node's stores survive a crash right now?"); a caller that accepts
// landed-but-unsynced content as durable checks storageLedgerDirty instead.
func storageLedgerClean() bool {
	storageWrites.mu.Lock()
	defer storageWrites.mu.Unlock()
	return len(storageWrites.ledger) == 0
}

// ── Scoped collection ────────────────────────────────────────────────────────

// storageWriteScope collects the durable-write failures observed while it is
// open, so an orchestrating caller can report exactly which of its persistence
// steps did not land.
//
// Scope membership is by TIME, not by goroutine: Go has no goroutine-local
// storage, and fileutil's observer is a process-wide seam. A concurrent
// unrelated write that fails inside the window is therefore attributed to the
// scope. That over-reporting is deliberate and safe in the one direction that
// matters — the scope exists to answer "is what I just applied durable?", and
// on a filesystem that is failing OTHER writes at the same instant the honest
// answer is no. Under-reporting would be the dangerous direction.
type storageWriteScope struct {
	mu       sync.Mutex
	failures []string
}

func (sc *storageWriteScope) record(base, errText string) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	// Bounded: one entry per distinct file. A failing disk fails the same
	// handful of files repeatedly; the list is for naming them, not counting.
	for _, f := range sc.failures {
		if strings.HasPrefix(f, base+":") {
			return
		}
	}
	if len(sc.failures) >= 32 {
		return
	}
	sc.failures = append(sc.failures, base+": "+errText)
}

// beginStorageWriteScope opens a collector and returns the function that
// closes it. The returned function reports the failures observed while the
// scope was open; it is once-guarded, so a caller may both `defer` it (panic
// safety) and call it explicitly for the result.
func beginStorageWriteScope() func() []string {
	sc := &storageWriteScope{}
	storageWrites.mu.Lock()
	if storageWrites.scopes == nil {
		storageWrites.scopes = map[*storageWriteScope]struct{}{}
	}
	storageWrites.scopes[sc] = struct{}{}
	storageWrites.mu.Unlock()

	var once sync.Once
	var out []string
	return func() []string {
		once.Do(func() {
			storageWrites.mu.Lock()
			delete(storageWrites.scopes, sc)
			storageWrites.mu.Unlock()
			sc.mu.Lock()
			out = append([]string(nil), sc.failures...)
			sc.mu.Unlock()
		})
		return out
	}
}

// resetStorageWriteHealthForTest clears the record. Test-only helper kept in
// the production file so the state and its reset stay adjacent.
func resetStorageWriteHealthForTest() {
	// Store generations are durability history too: an armed tracker is
	// replaced with a fresh one (outside storageWrites.mu: arming takes the
	// stores' locks). An unarmed one stays unarmed.
	if configStoreGens.Load() != nil {
		armConfigStoreGenerations()
	}
	storageWrites.mu.Lock()
	defer storageWrites.mu.Unlock()
	storageWrites.total = 0
	storageWrites.last = time.Time{}
	storageWrites.lastPath = ""
	storageWrites.lastErr = ""
	storageWrites.lastOK = time.Time{}
	storageWrites.logAt = time.Time{}
	storageWrites.alertAt = time.Time{}
	storageWrites.scopes = nil
	// Ledger ENTRIES are failure history and reset with it. The registered
	// targets are startup wiring, not history: a test that changes them
	// restores them itself (withConfigLedgerTargetsForTest).
	storageWrites.ledger = nil
	storageWrites.loadDiverged = nil
	storageEverFailed.Store(false)
}
