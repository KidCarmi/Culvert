package server

// Retrying a reconcile that Docker deferred (ADR-0062 closure; AGT-900 owner
// direction of 2026-11-28: "defer and retry temporary infrastructure
// failures").
//
// The startup reconcile waits up to dockerReadyBudget for Docker to answer.
// A record it then still cannot read Docker for is deferred
// (docker_unavailable): nothing is read, changed or retired, and no attempt is
// counted. Until now it stayed so until the agent process restarted, so a
// dockerd that came up a few minutes after the agent left an interrupted
// operation reported, and its proxy possibly down, indefinitely.
//
// The retry decides those records again in this process, once Docker answers:
//
//   - only the records the previous pass deferred for docker_unavailable, and
//     only while they are still in the journal (an operator's later upgrade or
//     rollback may have retired them in between); a record the journal cannot
//     read right now stays pending, because a failed read is not a retirement;
//   - after a wait of reconcileRetryFirst, doubling up to reconcileRetryMax,
//     for as long as any remains deferred and the agent runs; each wake makes
//     one read-only `compose ps` and nothing else unless Docker answers;
//   - under the maintenance lock, as its own reconcile.startup operation
//     (audited, shown in GET /v1/status reconcile): an operator's operation
//     holding the lock postpones the retry, never the other way round;
//   - through reconcileOne, exactly as at startup: the settle window, a fresh
//     Docker read, the same decision, plan, attempt cap and audit.
//
// The command attribution (ADR-0062 slice 4) is taken once per process by a
// decision that can act on it. A pass that only deferred did not act on
// anything, so it hands the attribution back for the retry (reconcileOne).

import (
	"context"
	"log"
	"time"

	"culvert-maint/internal/audit"
	"culvert-maint/internal/ops"
)

const (
	reconcileRetryFirst = 30 * time.Second
	reconcileRetryMax   = 5 * time.Minute
	// reconcileRetryProbe bounds the read-only Docker check before a retry.
	reconcileRetryProbe = 10 * time.Second
)

// deferredForDocker returns the records results deferred because Docker could
// not be read.
func deferredForDocker(results []ReconcileRecord) []string {
	var ids []string
	for i := range results {
		if results[i].Outcome == OutcomeDeferred && results[i].Reason == "docker_unavailable" {
			ids = append(ids, results[i].OpID)
		}
	}
	return ids
}

// queueReconcileRetry hands the deferred records to the retry worker. It never
// blocks: a retry already queued covers them, because every pass re-reads the
// journal.
func (s *Server) queueReconcileRetry(ids []string) {
	if len(ids) == 0 || s.reconcileRetry == nil {
		return
	}
	select {
	case s.reconcileRetry <- ids:
	default:
	}
}

// startReconcileRetry runs the retry worker under goOp until ctx ends. A retry
// in progress is part of the shutdown drain; ctx ending stops it between
// passes, never inside one.
func (s *Server) startReconcileRetry(ctx context.Context) {
	if s.reconcileRetry == nil {
		return
	}
	s.goOp(func() {
		for {
			var ids []string
			select {
			case <-ctx.Done():
				return
			case ids = <-s.reconcileRetry:
			}
			wait := s.reconcileRetryFirst
			for len(ids) > 0 {
				t := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
				ids = s.retryDeferredReconcile(ids)
				if wait *= 2; wait > s.reconcileRetryMax {
					wait = s.reconcileRetryMax
				}
			}
		}
	})
}

// retryDeferredReconcile makes one retry pass and returns the records still
// deferred.
func (s *Server) retryDeferredReconcile(ids []string) []string {
	pctx, cancel := context.WithTimeout(context.Background(), reconcileRetryProbe)
	_, rerr := s.opts.Runner.ReadProxyContainer(pctx)
	cancel()
	if rerr != nil {
		return ids // Docker still does not answer: nothing begun, nothing audited
	}
	// Only a confirmed absence drops a record (an operator's later operation
	// retired it). A read that fails proves nothing: the record stays pending
	// and is tried again (Codex review on #2157).
	var live, unreadable []string
	for _, id := range ids {
		_, found, err := s.opts.Journal.Read(id)
		switch {
		case err != nil:
			unreadable = append(unreadable, id)
		case found:
			live = append(live, id)
		}
	}
	if len(live) == 0 {
		return unreadable
	}
	op, err := s.opts.Ops.Begin(ops.KindReconcileStartup, AuditActorReconcile, "", map[string]interface{}{"records": len(live), "retry": true})
	if err != nil {
		return append(live, unreadable...) // another operation holds the lock: try again later
	}
	now := time.Now().UTC()
	s.reconcileTracker.begin(op.ID, now)
	_ = s.opts.Audit.Write(audit.Event{Actor: AuditActorReconcile, OpID: op.ID, Kind: ops.KindReconcileStartup,
		Params: map[string]interface{}{"records": len(live), "retry": true}, Outcome: audit.OutcomeStarted})

	ctx, cancelRun := context.WithTimeout(context.Background(), s.reconcileDeadline())
	defer cancelRun()
	results := make([]ReconcileRecord, 0, len(live))
	for _, id := range live {
		r := s.reconcileOne(ctx, op.ID, id, true)
		results = append(results, r)
		s.reconcileTracker.put(r)
		log.Printf("culvert-maint: reconcile retry op %s: record %s decision=%s/%s outcome=%s actions=%v",
			op.ID, r.OpID, r.Decision, r.Reason, r.Outcome, r.Actions)
	}
	s.observeKept(ctx, results)
	s.finishStartupReconcile(op.ID, results, false)
	return append(deferredForDocker(results), unreadable...)
}
