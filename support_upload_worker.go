package main

import (
	"context"
	"fmt"
	"time"

	"github.com/KidCarmi/Culvert/internal/supportupload"
)

// support_upload_worker.go — M6 Secure Upload, PR-5: the bounded background worker
// that drains the upload queue on the appliance's OWN outbound schedule.
//
// Cloud-independence (SECURE-UPLOAD-ARCHITECTURE.md §5): the worker never blocks
// the proxy hot path and never holds the collection lock. It drains due entries
// one at a time through the SSRF-guarded client; an unreachable cloud just leaves
// entries queued (retried with bounded backoff), and the offline-export path stays
// available throughout. The worker only ever transfers bundles an operator
// EXPLICITLY consented to upload (they reach the queue solely via the consent gate
// in support_upload_wire.go), so there is no auto-upload — it is the delivery arm
// of a consented action, not a trigger.
//
// The worker consults uploadEnabled() each tick and idles (no dials) when upload is
// disabled, so disabling upload immediately pauses egress even with entries queued.
// It lives here (not in a *_startup.go file) so TestNoAutoUpload's scan of
// startup/background sources for the upload gate stays green — the startup layer
// only starts the goroutine; the gate check is inside the worker.

const (
	// supportUploadTick is the worker's poll cadence — the appliance's own outbound
	// schedule. Fixed (not tunable); a queued bundle is not latency-sensitive.
	supportUploadTick = 30 * time.Second

	// crashComponentSupportUpload names this worker in the crash record the
	// per-round guard writes (CHAOS-105).
	crashComponentSupportUpload = "support_upload"
	// supportUploadResumeChunk is the chunk size used when RESUMING a session whose
	// gateway-chosen size we no longer have. The gateway accepts a PUT at any
	// offset, so this only sizes our own reads.
	supportUploadResumeChunk = 4 << 20 // 4 MiB
)

// startSupportUploadWorker runs the drain loop until ctx is cancelled. Parented to
// the app lifecycle ctx (started from the persistent-admin-state loader, after
// LoadAdminSettings has restored the upload posture), so it exits cleanly on
// shutdown with no dedicated hook.
func startSupportUploadWorker(ctx context.Context) {
	t := time.NewTicker(supportUploadTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// CHAOS-105: this round dials the TAC gateway and walks on-disk
			// queue entries, so its inputs are partly remote and partly
			// whatever survived a crash. A fault in one entry costs one tick.
			runGuarded(crashComponentSupportUpload, func() { drainDueUploads(ctx, realUploadFunc) })
		}
	}
}

// drainDueUploads transfers every currently-due entry once, serially. Gated on
// uploadEnabled() so it is inert (no dials) when upload is disabled. Injected
// uploadFunc keeps it testable without a live gateway.
func drainDueUploads(ctx context.Context, upload uploadFunc) {
	if !uploadEnabled() {
		return
	}
	now := time.Now()
	due := dueUploadEntries(now)
	for i := range due {
		select {
		case <-ctx.Done():
			return
		default:
		}
		finishUploadDrain(ctx, due[i], upload)
	}
}

// finishUploadDrain runs one attempt, persists the result, and — on a terminal
// state — records the outcome and removes the on-disk sealed blob.
// drainUploadEntryGuarded is drainUploadEntry with the fault boundary this
// worker's contract already promises above: per ENTRY, not per tick.
//
// A panic inside one attempt used to unwind THROUGH drainUploadEntry and out to
// the tick's runGuarded — which sits above finishUploadDrain's
// saveUploadQueueEntry. The attempt's outcome was therefore never written, so
// the on-disk entry kept `queued attempts=0 next_retry_at=0`, stayed DUE, and
// panicked again on the next tick for the life of the process: Attempts never
// advanced, so maxUploadAttempts could never trip and the entry could never
// reach `deferred`. One fault cost every tick, not one.
//
// Containing the panic at the attempt makes it an ordinary transient failure,
// which drainUploadEntry's existing bookkeeping already knows how to charge:
// Attempts++, a backoff, `deferred` at the cap, and the cause on the entry
// where the operator and the API can see it. The crash record the tick guard
// would have written is written here instead, so the crash-reporting path
// (CHAOS-105/119/120) is unchanged — it is the same component name.
//
// uploadID is deliberately left empty on this path: a panicked attempt cannot
// tell us which gateway session it reached, and drainUploadEntry only overwrites
// the entry's resume point when it is given a non-empty one (CHAOS-140).
func drainUploadEntryGuarded(ctx context.Context, e uploadQueueEntry, upload uploadFunc, now time.Time) uploadQueueEntry {
	contained := func(ctx context.Context, e uploadQueueEntry) (rec *supportupload.Receipt, uploadID string, err error) {
		defer func() {
			if v := recover(); v != nil {
				supportUploadAttemptPanics.Add(1)
				recordCrash(crashComponentSupportUpload, "", v)
				rec, uploadID, err = nil, "", fmt.Errorf("upload attempt panicked: %v", v)
			}
		}()
		return upload(ctx, e)
	}
	return drainUploadEntry(ctx, e, contained, now)
}

func finishUploadDrain(ctx context.Context, e uploadQueueEntry, upload uploadFunc) {
	updated := drainUploadEntryGuarded(ctx, e, upload, time.Now())
	if err := saveUploadQueueEntry(updated); err != nil {
		logger.Printf("support: persist upload entry %q failed: %v", sanitizeLog(updated.BundleID), err)
	}
	switch updated.State {
	case uploadStateUploaded:
		removeSealedUpload(updated.BundleID)
		sig := ""
		if updated.Receipt != nil {
			sig = updated.Receipt.Sig
		}
		// Durable record: the receipt lives on the persisted queue entry; the audit
		// event surfaces the delivery (actor = system; the operator's consent was
		// audited as support.upload at enqueue time).
		auditSystem("support.bundle.upload", updated.BundleID, "receipt "+sanitizeLog(sig))
	case uploadStateRejected:
		removeSealedUpload(updated.BundleID)
		auditSystem("support.bundle.upload_rejected", updated.BundleID, sanitizeLog(updated.LastError))
	case uploadStateDeferred:
		auditSystem("support.bundle.upload_deferred", updated.BundleID, sanitizeLog(updated.LastError))
	}
}
