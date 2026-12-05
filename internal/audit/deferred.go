package audit

// deferred.go — completing a configured audit log that could not be opened at
// STARTUP.
//
// Init failing (a missing directory, wrong ownership, a volume that is not yet
// writable) used to be terminal for the life of the process: the trail fell
// back to the volatile ring and the only documented recovery was "fix the
// path, then restart". The restart is pure toil — the configured path is the
// operator's standing intent and opening it is exactly what Init would do —
// and it also costs every entry recorded in between, because nothing kept them
// for the file.
//
// The caller (package main, at its runtime boot site only) arms a deferred
// open with ArmDeferredOpen after Init fails. From then on:
//
//   - Add keeps a copy of each entry in a bounded backlog (MaxRing, the same
//     bound as the ring), so the gap can be written once the path opens.
//   - TryDeferredOpen opens the SAME path with the same rotation Init uses,
//     writes the backlog in order, and only then publishes the sink — all in
//     one critical section with Add, so no newer entry can land in the file
//     ahead of an older one and no entry is written twice.
//   - Entries the backlog had to discard are charged to WriteErrors when the
//     file opens: they are entries that never reached the durable record.
//   - Every OTHER exit charges too (CHAOS-134). Opening the file was once the
//     only accounted outcome, so the exit that makes the loss PERMANENT —
//     Close, the shutdown hook — threw the whole backlog away with no charge,
//     no log line and no observer call, and WriteErrors, documented as the
//     operator's count of entries missing from the durable trail and surfaced
//     on /api/stats, /healthz and /metrics, read 0 through the loss. Nothing
//     anywhere recorded that the gap existed, while startup had ANNOUNCED the
//     opposite ("entries recorded until it opens are kept and written to it
//     first"). discardBacklogLocked + chargeDiscardedBacklog are now the one
//     way this state is cleared without being written.
//
// What it deliberately does NOT do:
//
//   - choose a path. It retries only the path the operator configured.
//   - arm itself. Init's contract is unchanged: a one-shot command that must
//     REFUSE when its audit sink is unavailable (prepare-downgrade) never
//     arms a deferred open, so it can never silently proceed.
//   - act after Close. The shutdown hook closes the sink; a deferred open
//     racing it is refused and its file released, so no handle is published
//     that nothing will close.
//   - replace a live sink. If anything installed persistence meanwhile the
//     attempt releases its file and disarms.
//   - reload history into the ring. Older entries already on disk stay
//     readable through the paginated persistent reads.

import (
	"fmt"
	"sync"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/obs"
)

// rotateMaxMB is the rotation threshold shared by Init and the deferred open.
const rotateMaxMB = 50

var (
	// deferredPath is the configured path whose open failed and is still
	// wanted; "" means nothing is pending. Guarded by mu.
	deferredPath string
	// backlog holds the entries added while deferredPath was pending, oldest
	// first, bounded to MaxRing. Guarded by mu.
	backlog []Entry
	// backlogDropped counts entries evicted from the full backlog. Guarded by mu.
	backlogDropped int
	// closed records that the shutdown hook ran Close. Guarded by mu.
	closed bool

	// deferredOpenMu serializes TryDeferredOpen so two callers can never both
	// open the file and race to publish it.
	deferredOpenMu sync.Mutex
)

// ArmDeferredOpen records that path — the operator-configured audit log whose
// Init just failed — should be opened as soon as it becomes openable. It is a
// no-op for an empty path, after Close, or when persistence is already wired.
// It reports whether a deferred open is now pending.
func ArmDeferredOpen(path string) bool {
	if path == "" {
		return false
	}
	mu.Lock()
	if closed || persist != nil {
		mu.Unlock()
		return false
	}
	// A different path's backlog can never be written to this one, so it is
	// lost HERE rather than at the open. Defensive today (main arms once, at
	// its boot site) and charged anyway, so the accounting does not depend on
	// that staying true.
	lostPath, lost := "", 0
	if deferredPath != path {
		lostPath, lost = discardBacklogLocked()
	}
	deferredPath = path
	mu.Unlock()
	// Charged outside mu: the charge logs, and nothing that only accounts for
	// a loss needs the process-wide audit lock held while it does so.
	chargeDiscardedBacklog(lostPath, lost)
	return true
}

// DeferredOpenPending reports the path awaiting a deferred open, or "".
func DeferredOpenPending() string {
	mu.Lock()
	defer mu.Unlock()
	if closed || persist != nil {
		return ""
	}
	return deferredPath
}

// backlogLocked keeps a copy of e for a pending deferred open. Caller holds mu
// and has observed persist == nil.
func backlogLocked(e Entry) {
	if deferredPath == "" || closed {
		return
	}
	backlog = append(backlog, e)
	if over := len(backlog) - MaxRing; over > 0 {
		backlogDropped += over
		backlog = backlog[over:]
	}
}

// DeferredOpenResult describes a deferred open that succeeded.
type DeferredOpenResult struct {
	Path       string // the configured path now persisting
	Backfilled int    // backlog entries handed to the file
	Dropped    int    // entries evicted from the full backlog (charged to WriteErrors)
}

// TryDeferredOpen makes one attempt to open the pending path. It returns
// (result, true, nil) when the file is now the live sink, (zero, false, err)
// when the path is still not openable (the deferred open stays armed), and
// (zero, false, nil) when nothing is pending any more — disarmed, closed, or
// persistence installed by something else. Safe to call concurrently.
func TryDeferredOpen() (DeferredOpenResult, bool, error) {
	deferredOpenMu.Lock()
	defer deferredOpenMu.Unlock()

	mu.Lock()
	lostPath, lost := "", 0
	if persist != nil {
		// Another writer is live, so this record no longer describes a gap IT
		// could close — but the backlogged entries never reached that writer
		// either (Add backlogs only while persist is nil), so discarding them
		// is a loss and is charged like any other.
		lostPath, lost = discardBacklogLocked()
	}
	path := deferredPath
	if closed {
		path = ""
	}
	mu.Unlock()
	chargeDiscardedBacklog(lostPath, lost)
	if path == "" {
		return DeferredOpenResult{}, false, nil
	}
	// The open happens outside mu: it is filesystem I/O and Add must not wait
	// on it. Everything that decides whether to USE the file is re-checked
	// under mu below.
	rf, err := fileutil.NewRotatingFile(path, rotateMaxMB)
	if err != nil {
		return DeferredOpenResult{}, false, fmt.Errorf("audit log open %s: %w", path, err)
	}

	mu.Lock()
	if closed || persist != nil || deferredPath != path {
		lostPath, lost := "", 0
		if persist != nil {
			// See the same arm above: a live writer supersedes the record, and
			// the entries it never received are a charged loss.
			lostPath, lost = discardBacklogLocked()
		}
		mu.Unlock()
		_ = rf.Close()
		chargeDiscardedBacklog(lostPath, lost)
		return DeferredOpenResult{}, false, nil
	}
	res := DeferredOpenResult{Path: path, Backfilled: len(backlog), Dropped: backlogDropped}
	// Backfill BEFORE publishing, under mu: a concurrent Add blocks on mu,
	// then sees the published sink and writes after the backlog, so the file
	// keeps Add order and no entry is written twice. Each record is charged
	// exactly as a live write would be (persistEntry), and the observers it
	// calls must not call Add (their documented contract), so holding mu here
	// cannot deadlock.
	for i := range backlog {
		persistEntry(rf, path, backlog[i])
	}
	// ONE charge for the whole batch, never a loop: backlogDropped is bounded
	// only by how many audit entries arrived while the log was unopenable, and
	// /api/auth/login audits auth.lockout unauthenticated, so a request stream
	// inflates it without bound. A per-entry charge would run that many
	// allocations and observer-mutex acquisitions right here, under the
	// process-wide audit mu, stalling every auditEvent and every audit read
	// behind the recovery (CWE-400/CWE-770). countWriteErrorsN keeps the
	// counter exact and calls the degraded observer once.
	countWriteErrorsN(path, backlogDropped, fmt.Errorf("%d audit entries were evicted from the %d-entry backlog before the configured log could be opened", backlogDropped, MaxRing))
	persist, persistC, persistPath = rf, rf, path
	deferredPath, backlog, backlogDropped = "", nil, 0
	mu.Unlock()
	return res, true, nil
}

// discardBacklogLocked clears a pending deferred open and reports what that
// destroyed: the configured path, and the number of audit entries that will now
// never reach ANY durable record — the ones still waiting for the file plus the
// ones already evicted from the full backlog, which were only ever going to be
// charged at the open.
//
// It is the single way this state is cleared without being written, so no exit
// can lose the backlog without a charge. The caller holds mu and MUST pass the
// result to chargeDiscardedBacklog after releasing it: the charge logs, and the
// process-wide audit lock has no business being held across that.
func discardBacklogLocked() (path string, lost int) {
	path, lost = deferredPath, len(backlog)+backlogDropped
	deferredPath, backlog, backlogDropped = "", nil, 0
	return path, lost
}

// chargeDiscardedBacklog accounts for n audit entries thrown away by
// discardBacklogLocked. Call it with mu released; n <= 0 is a no-op, which is
// every ordinary exit.
//
// Its line is deliberately NOT behind the writeErrLogged one-shot gate that
// logFirstWriteFailure owns. That gate exists because a failing disk fails
// every write and the counter carries the magnitude, which is the opposite of
// this event: it happens at most once per discard — in production once, at the
// shutdown hook — and it is the ONLY artifact of the gap that outlives the
// process, since the counter it charges is read from a surface (/api/stats,
// /healthz, /metrics) that is no longer being served by the time the audit
// close hook runs. Gating it would have meant that a node which had already
// reported one write failure lost the whole backlog in silence, which is the
// defect this closes.
//
// It does NOT call the write-failure observer, and that is a decision rather
// than an omission. The observer latches "this node's durable writes are
// failing" and is cleared only by an OBSERVED successful write; a discard is
// terminal and has no recovery to observe, so latching it would pin a degraded
// state nothing can clear, and would hand an alert to a new goroutine from
// inside the shutdown sequence. The unwritable-sink state itself is already
// reported for this whole window by the audit_log_persistence operator-contract
// row, which reads PersistActive(); what was missing is the MAGNITUDE, and that
// is the counter and this line.
func chargeDiscardedBacklog(path string, n int) {
	if n <= 0 {
		return
	}
	chargeWriteErrors(n)
	// CWE-117: path is operator-configured and reaches the log line, so it is
	// sanitised and printed with %q per the project logging convention.
	obs.Printf("ERROR audit log: %d audit entries recorded while the configured audit log %q could not be opened were discarded WITHOUT ever reaching the durable record — the trail has a gap for that window and these entries are counted as audit write errors", n, obs.Sanitize(path))
}

// resetDeferredLocked clears the deferred-open state. Caller holds mu.
func resetDeferredLocked() {
	deferredPath, backlog, backlogDropped, closed = "", nil, 0, false
}
