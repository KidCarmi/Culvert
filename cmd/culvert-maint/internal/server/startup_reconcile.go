// Startup reconcile (reconcile_on_startup = "converge", the default since the
// ADR-0062 closure; contract AGT-900). With the explicit override "off"
// nothing in this file runs and startup reports and changes nothing (AGT-004).
//
// Ordering, so the report-only guarantees survive every outcome:
//  1. main's initJournal runs unchanged: every record's op is marked
//     failed(agent_restart_interrupted) and audited first. That op is never
//     flipped; the reconcile is a SEPARATE op, reconcile.startup.
//  2. PrepareStartupReconcile (before Serve): take the instance flock on
//     <state_dir>/reconcile/.lock for the life of the process (held by another
//     process: skip, report skipped_second_instance), then Begin the
//     reconcile.startup op, which holds the maintenance lock, so an operator's
//     state-changing request gets 409 naming it (AGT-001) while reads serve.
//  3. Serve binds the socket, THEN starts the work (the API is never dark).
//
// Per record: validate refs; read Docker (container, fixed tag, local ids of
// the validated refs); decide with the pure reconcileDecisionV2; for an action
// that changes Docker, persist the attempt FAIL-CLOSED first (no durable
// write, no action), then run the verdict's steps (reconcilePlan): before EACH
// step that changes Docker, re-read Docker and go on only if the decision on
// the fresh facts is exactly that step's expected verdict (TOCTOU; after this
// reconcile's own retag that is the T/P-armed finish_rollback, anything else
// stops it). Act through the existing runner/sudoers commands only (tag to the
// validated PriorRef; `compose up` only to finish an armed rollback once the
// tag is on the validated prior image, then a fresh health gate; an armed
// record realigned by retag alone is retired only on a fresh probe; never pull,
// never down, never a tag to the target), then verify by image id. Audit, THEN
// retire the record, and only after verified convergence. A recovery_required
// or deferred record is kept.
package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"culvert-maint/internal/audit"
	"culvert-maint/internal/health"
	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
	"culvert-maint/internal/runner"
)

// AuditActorReconcile is the audit actor of the startup reconcile.
const AuditActorReconcile = "agent:reconcile"

// maxReconcileAttempts caps the Docker-changing reconcile attempts per record
// across all starts (persisted in Record.ReconcileAttempts).
const maxReconcileAttempts = 2

// dockerReadyBudget bounds the wait for a readable Docker daemon at startup;
// the stage timeout lowers it further.
const dockerReadyBudget = 60 * time.Second

// Reconcile states (ReconcileStatus.State).
const (
	ReconcileInProgress      = "in_progress"
	ReconcileDone            = "done"
	ReconcileDeferred        = "deferred"
	ReconcileRecoveryNeeded  = "recovery_required"
	ReconcileAbandoned       = "abandoned"
	ReconcileSkippedInstance = "skipped_second_instance"
	ReconcileLockUnavailable = "lock_unavailable"
	ReconcileNotStarted      = "not_started"
)

// Per-record outcomes (ReconcileRecord.Outcome).
const (
	OutcomeConverged           = "converged"
	OutcomeConvergedNotRetired = "converged_not_retired"
	OutcomeRecoveryRequired    = "recovery_required"
	OutcomeDeferred            = "deferred"
	OutcomeAbandoned           = "abandoned"
)

// ReconcileStatus is GET /v1/status `reconcile` (present only in converge mode).
type ReconcileStatus struct {
	State      string            `json:"state"`
	OpID       string            `json:"op_id,omitempty"`
	StartedAt  *time.Time        `json:"started_at,omitempty"`
	FinishedAt *time.Time        `json:"finished_at,omitempty"`
	Records    []ReconcileRecord `json:"records"`
	// ObservedReadiness is the read-only readiness observation of the running
	// proxy taken after every record of the last pass was decided, when one
	// was kept (ADR-0068 Phase 1, observeKept). Never an input to a decision.
	ObservedReadiness string `json:"observed_readiness,omitempty"`
}

// ReconcileRecord is the reconcile result for one journal record. Closed-set
// strings and the ULID-checked op id only; no reference or id from the record.
type ReconcileRecord struct {
	OpID             string   `json:"source_op_id"`
	Kind             string   `json:"kind"`
	Decision         string   `json:"decision"`
	Reason           string   `json:"reason"`
	Outcome          string   `json:"outcome"`
	Actions          []string `json:"actions,omitempty"`
	DockerReconciled bool     `json:"docker_reconciled"`
	RunningImage     string   `json:"running_image,omitempty"`
	PinnedTag        string   `json:"pinned_tag,omitempty"`
	// SupersededBy names the later operation that retired this record (a
	// successful, health-gated image change; journal_retire.go). The startup
	// outcome above stays as history; a superseded record no longer counts
	// toward the top-level recovery_required.
	SupersededBy string `json:"superseded_by,omitempty"`
	// Warnings: what a readiness probe of this record passed with but is not
	// healthy (contract UPG-901: failing degraded rows complete the step and
	// are recorded as a warning). Absent when there was none.
	Warnings []string `json:"warnings,omitempty"`
	// ObservedReadiness and ObservedAt: for a kept record, the read-only
	// observation of the running proxy after the decision (observeKept), and
	// when it was taken. Reporting only.
	ObservedReadiness string     `json:"observed_readiness,omitempty"`
	ObservedAt        *time.Time `json:"observed_at,omitempty"`
}

// ReconcileTracker holds the reconcile status shared with GET /v1/status.
type ReconcileTracker struct {
	mu       sync.Mutex
	st       ReconcileStatus
	onFinish func()
}

// SetOnFinish registers fn, called (outside the tracker's lock) every time a
// reconcile pass finishes, so the recovery status is published at once rather
// than at the next tick (ADR-0068 Phase 1).
func (t *ReconcileTracker) SetOnFinish(fn func()) {
	t.mu.Lock()
	t.onFinish = fn
	t.mu.Unlock()
}

// NewReconcileTracker returns a tracker in the not_started state.
func NewReconcileTracker() *ReconcileTracker {
	return &ReconcileTracker{st: ReconcileStatus{State: ReconcileNotStarted, Records: []ReconcileRecord{}}}
}

// Snapshot returns a copy of the status.
func (t *ReconcileTracker) Snapshot() ReconcileStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.st
	out.Records = make([]ReconcileRecord, len(t.st.Records))
	for i := range t.st.Records {
		out.Records[i] = t.st.Records[i]
		out.Records[i].Actions = append([]string(nil), t.st.Records[i].Actions...)
	}
	return out
}

// Frozen returns a detached copy of the tracker: one view of the reconcile
// that later progress does not change. The status takes it before it lists
// the journal, so every reader of one snapshot sees the same pass (ADR-0068
// Phase 1).
func (t *ReconcileTracker) Frozen() *ReconcileTracker {
	return &ReconcileTracker{st: t.Snapshot()}
}

// RecoveryRequired reports whether a record is still left needing an
// operator. A record a later operation retired (markSuperseded) no longer
// counts: only positive evidence of retirement clears it, so an unreadable
// record or a failed retirement keeps the flag set.
func (t *ReconcileTracker) RecoveryRequired() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.st.Records {
		if t.st.Records[i].SupersededBy != "" {
			continue
		}
		switch t.st.Records[i].Outcome {
		case OutcomeRecoveryRequired, OutcomeAbandoned, OutcomeConvergedNotRetired:
			return true
		}
	}
	return false
}

// markSuperseded records that byOpID retired opID's journal record after the
// retirement was audited and the record removed. No-op for an op the startup
// reconcile did not report.
func (t *ReconcileTracker) markSuperseded(opID, byOpID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.st.Records {
		if t.st.Records[i].OpID == opID {
			t.st.Records[i].SupersededBy = byOpID
			return
		}
	}
}

// RecordFor returns the reconcile result for a source op, if any.
func (t *ReconcileTracker) RecordFor(opID string) (ReconcileRecord, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.st.Records {
		if t.st.Records[i].OpID == opID {
			r := t.st.Records[i]
			r.Actions = append([]string(nil), r.Actions...)
			return r, true
		}
	}
	return ReconcileRecord{}, false
}

func (t *ReconcileTracker) setState(state string) {
	t.mu.Lock()
	t.st.State = state
	t.mu.Unlock()
}

func (t *ReconcileTracker) begin(opID string, at time.Time) {
	t.mu.Lock()
	t.st.State, t.st.OpID, t.st.StartedAt = ReconcileInProgress, opID, &at
	t.mu.Unlock()
}

func (t *ReconcileTracker) put(r ReconcileRecord) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.st.Records {
		if t.st.Records[i].OpID == r.OpID {
			t.st.Records[i] = r
			return
		}
	}
	t.st.Records = append(t.st.Records, r)
}

func (t *ReconcileTracker) finish(state string, at time.Time) {
	t.mu.Lock()
	t.st.State, t.st.FinishedAt = state, &at
	fn := t.onFinish
	t.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (t *ReconcileTracker) setObserved(o string) {
	t.mu.Lock()
	t.st.ObservedReadiness = o
	t.mu.Unlock()
}

// holdInstanceLock makes sure this process holds the state_dir instance lock
// before the reconcile reads a record. main takes it before anything else and
// hands it over (Options.InstanceLock), so in production this only confirms
// it; a server built without it (tests) takes it here, as before ADR-0062.
func (s *Server) holdInstanceLock(t *ReconcileTracker) bool {
	s.mu.Lock()
	held := s.reconcileLock != nil
	s.mu.Unlock()
	if held {
		return true
	}
	lock, err := s.opts.Journal.LockReconcile()
	if err != nil {
		state := ReconcileLockUnavailable
		if errors.Is(err, journal.ErrLockHeld) {
			state = ReconcileSkippedInstance
		}
		t.setState(state)
		log.Printf("culvert-maint: startup reconcile not run (%s); interrupted operations are reported only", state)
		return false
	}
	s.mu.Lock()
	s.reconcileLock = lock
	s.mu.Unlock()
	return true
}

// PrepareStartupReconcile arms the converge reconcile. Call it after New and
// before Serve, and only when reconcile_on_startup = "converge". It never
// fails startup: anything that prevents a safe reconcile is reported in the
// tracker and the agent serves in report-only posture.
func (s *Server) PrepareStartupReconcile(t *ReconcileTracker) {
	if t == nil || s.opts.Journal == nil {
		return
	}
	s.reconcileTracker = t
	if !s.holdInstanceLock(t) {
		return
	}
	if s.reconcileRetry == nil {
		s.reconcileRetry = make(chan []string, 1)
		s.reconcileRetryFirst, s.reconcileRetryMax = reconcileRetryFirst, reconcileRetryMax
	}

	recs, err := s.opts.Journal.List()
	if err != nil {
		t.setState(ReconcileRecoveryNeeded)
		log.Printf("culvert-maint: startup reconcile not run: the journal could not be listed")
		return
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].OpID < recs[j].OpID })
	if len(recs) == 0 {
		t.finish(ReconcileDone, time.Now().UTC())
		return
	}
	op, err := s.opts.Ops.Begin(ops.KindReconcileStartup, AuditActorReconcile, "", map[string]interface{}{"records": len(recs)})
	if err != nil {
		t.setState(ReconcileLockUnavailable)
		log.Printf("culvert-maint: startup reconcile not run: could not take the maintenance lock")
		return
	}
	now := time.Now().UTC()
	t.begin(op.ID, now)
	_ = s.opts.Audit.Write(audit.Event{Actor: AuditActorReconcile, OpID: op.ID, Kind: ops.KindReconcileStartup,
		Params: map[string]interface{}{"records": len(recs)}, Outcome: audit.OutcomeStarted})
	s.mu.Lock()
	s.startupWork = func() { s.runStartupReconcile(op.ID, recs) }
	s.mu.Unlock()
}

// reconcileDeadline is the single deadline for the whole reconcile.
func (s *Server) reconcileDeadline() time.Duration {
	if st := s.opts.Cfg.StageTimeout; st > 0 {
		return 2 * st
	}
	return 10 * time.Minute
}

// runStartupReconcile is the reconcile.startup op body (run via goOp after the
// listener is bound). Detached from SIGTERM like every op; a kill mid-way is a
// crash the next start reconciles from Docker truth again.
func (s *Server) runStartupReconcile(opID string, recs []journal.Record) {
	ctx, cancel := context.WithTimeout(context.Background(), s.reconcileDeadline())
	defer cancel()
	results := make([]ReconcileRecord, 0, len(recs))
	defer func() {
		if p := recover(); p != nil {
			log.Printf("culvert-maint: startup reconcile panicked; finishing it failed")
			s.finishStartupReconcile(opID, results, true)
		}
	}()
	ready := s.waitDockerReadable(ctx)
	for i := range recs {
		var r ReconcileRecord
		if ctx.Err() != nil {
			r = ReconcileRecord{OpID: recs[i].OpID, Kind: reportKind(recs[i].Kind), Decision: actV2RecoveryRequired.String(),
				Reason: "deadline_elapsed", Outcome: OutcomeAbandoned}
		} else {
			r = s.reconcileOne(ctx, opID, recs[i].OpID, ready)
		}
		results = append(results, r)
		s.reconcileTracker.put(r)
		log.Printf("culvert-maint: reconcile op %s: record %s decision=%s/%s outcome=%s actions=%v",
			opID, r.OpID, r.Decision, r.Reason, r.Outcome, r.Actions)
	}
	s.observeKept(ctx, results)
	s.finishStartupReconcile(opID, results, false)
	// A record Docker could not be read for is decided again once it answers
	// (startup_reconcile_retry.go).
	s.queueReconcileRetry(deferredForDocker(results))
}

// finishStartupReconcile ends the reconcile.startup op: succeeded only when
// every record converged and was retired.
func (s *Server) finishStartupReconcile(opID string, results []ReconcileRecord, panicked bool) {
	state, reason, trackerState := ops.StateSucceeded, ops.FailureReason(""), ReconcileDone
	counts := map[string]int{}
	for i := range results {
		counts[results[i].Outcome]++
	}
	switch {
	case panicked:
		state, reason, trackerState = ops.StateFailed, ops.ReasonAgentPanic, ReconcileAbandoned
	case counts[OutcomeAbandoned] > 0:
		state, reason, trackerState = ops.StateFailed, ops.ReasonRecoveryRequired, ReconcileAbandoned
	case counts[OutcomeRecoveryRequired]+counts[OutcomeConvergedNotRetired] > 0:
		state, reason, trackerState = ops.StateFailed, ops.ReasonRecoveryRequired, ReconcileRecoveryNeeded
	case counts[OutcomeDeferred] > 0:
		state, reason, trackerState = ops.StateFailed, ops.ReasonRecoveryRequired, ReconcileDeferred
	}
	list := make([]interface{}, 0, len(results))
	for i := range results {
		list = append(list, reconcileRecordMap(&results[i]))
	}
	_ = s.opts.Ops.Finish(opID, state, reason, map[string]interface{}{"reconciled": list})
	now := time.Now().UTC()
	ev := audit.Event{Actor: AuditActorReconcile, OpID: opID, Kind: ops.KindReconcileStartup,
		Params: map[string]interface{}{"records": len(results), "outcomes": counts}, Outcome: audit.OutcomeSucceeded, OutcomeAt: &now}
	if state == ops.StateFailed {
		ev.Outcome, ev.FailureReason = audit.OutcomeFailed, string(reason)
	}
	_ = s.opts.Audit.Write(ev)
	s.reconcileTracker.finish(trackerState, now)
}

func reconcileRecordMap(r *ReconcileRecord) map[string]interface{} {
	actions := make([]interface{}, 0, len(r.Actions))
	for _, a := range r.Actions {
		actions = append(actions, a)
	}
	m := map[string]interface{}{
		"source_op_id": r.OpID, "kind": r.Kind, "decision": r.Decision, "reason": r.Reason,
		"outcome": r.Outcome, "actions": actions, "docker_reconciled": r.DockerReconciled,
		"running_image": r.RunningImage, "pinned_tag": r.PinnedTag,
	}
	if len(r.Warnings) > 0 {
		ws := make([]interface{}, 0, len(r.Warnings))
		for _, w := range r.Warnings {
			ws = append(ws, w)
		}
		m["warnings"] = ws
	}
	if r.ObservedReadiness != "" {
		m["observed_readiness"] = r.ObservedReadiness
	}
	return m
}

// waitDockerReadable retries a read-only `compose ps` until Docker answers,
// for at most dockerReadyBudget (or the stage timeout, if shorter).
func (s *Server) waitDockerReadable(ctx context.Context) bool {
	budget := dockerReadyBudget
	if st := s.opts.Cfg.StageTimeout; st > 0 && st < budget {
		budget = st
	}
	deadline := time.Now().Add(budget)
	backoff := time.Second
	for {
		if _, err := s.opts.Runner.ReadProxyContainer(ctx); err == nil {
			return true
		}
		if time.Now().Add(backoff).After(deadline) || ctx.Err() != nil {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(backoff):
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
}

// reconcileCase carries one record through the reconcile.
type reconcileCase struct {
	opID string // reconcile.startup op
	rec  *journal.Record
	in   reconcileInputsV2
	out  ReconcileRecord
	// ownUpReturned: this reconcile's own `compose up` has returned. From
	// then on what Docker shows is this process's doing (Compose's tidy-only
	// pass removes the "created" leftover), so rechecks keep the up evidence
	// read before it instead of reading it again.
	ownUpReturned bool
	// auditSuffix names this record's audit entry ("" = ":reconciled"); a
	// resumed gate is audited as ":resumed" (reconcile_resume.go).
	auditSuffix string
	// resumeID: the image id a resume_gate verdict gates (resumeIdentity).
	resumeID string
	// actor is the audit actor of the per-record entry ("" = the reconcile);
	// a runtime recovery runs the same plan as itself (runtime_recovery.go).
	actor string
	// deferRemoval: retire audits but does not remove the record; the runtime
	// recovery removes its own record after its terminal audit entry.
	deferRemoval bool
	// probeEnvOnly: the last probe of this record FAILED and every failing
	// critical row it named is outside the image (CHAOS-132). Set by
	// probeReadiness on every call, so it always describes the most recent
	// probe. Read only by the resumed gate, which must not arm a rollback on
	// an answer that does not implicate the image it would replace.
	probeEnvOnly bool
	// credit: this start credited the previous attempt as cut with no Docker
	// change (noEffectCredit, ADR-0068 Phase 2).
	credit bool
}

func (c *reconcileCase) auditKind() string {
	if c.auditSuffix != "" {
		return reportKind(c.rec.Kind) + c.auditSuffix
	}
	return reportKind(c.rec.Kind) + ":reconciled"
}

// reconcileOne decides and (maybe) acts on one record, and returns its result.
func (s *Server) reconcileOne(ctx context.Context, opID, recID string, dockerReady bool) ReconcileRecord {
	rec, found, err := s.opts.Journal.Read(recID)
	if err != nil || !found {
		// The list succeeded a moment ago and the instance lock is held, so
		// this is an I/O failure: report it, change nothing.
		return ReconcileRecord{OpID: recID, Kind: "unknown", Decision: actV2RecoveryRequired.String(),
			Reason: "journal_unreadable", Outcome: OutcomeRecoveryRequired}
	}
	if rec.FromNewerAgent() {
		// ADR-0062: a record a newer agent wrote may carry facts this build
		// cannot read (and the journal refuses to rewrite or remove it). It is
		// reported and never acted on, before any Docker read.
		return ReconcileRecord{OpID: rec.OpID, Kind: reportKind(rec.Kind), Decision: actV2RecoveryRequired.String(),
			Reason: "record_from_newer_agent", Outcome: OutcomeRecoveryRequired}
	}
	if rec.TerminalOutcome != "" && rec.TerminalSafe {
		// The operation ended with its end state proven safe; only its terminal
		// audit entry or its removal was cut, and startup retries both. There
		// is nothing for the reconcile to decide (Codex review on #2102).
		return ReconcileRecord{OpID: rec.OpID, Kind: reportKind(rec.Kind), Decision: actV2Defer.String(),
			Reason: "terminal_cleanup_pending", Outcome: OutcomeDeferred}
	}
	c := &reconcileCase{opID: opID, rec: rec, in: s.reconcileInputsFor(rec)}
	// The attribution is taken here, once (ADR-0062 slice 4, obligation 1):
	// whatever this record decides, it is not offered again in this process,
	// except after a deferral, which decided nothing and acted on nothing: it
	// is handed back for the retry (startup_reconcile_retry.go).
	attributed := s.takeCommandAttribution(rec.OpID)
	c.in.UpInterrupted = attributed == journal.MutationComposeUp
	c.out = ReconcileRecord{OpID: rec.OpID, Kind: reportKind(rec.Kind)}
	// Docker was tested and does not answer: there is nothing to observe, so
	// there is nothing to wait for either. The settle wait exists to make
	// what is READ from Docker trustworthy; spending the reconcile's budget on
	// it here turned a transient "Docker is down" into recovery_required
	// (settle_wait_cut_short) on real Docker. The decision is taken with
	// DockerReadable=false: an image record is deferred (docker_unavailable),
	// kept untouched, and decided again at the next start, which waits out its
	// own window; a data or unknown record gets its usual report. Nothing is
	// read, changed or retired on this path.
	if dockerReady {
		// Decide only on a Docker that no request of the previous agent process
		// can still change: dockerd may be stopping the old proxy container for
		// it, and until that is over a container that is "running the prior
		// image" is not evidence of anything (settle.go). If the wait cannot be
		// completed, the record is kept.
		if _, serr := s.settleInterrupted(ctx); serr != nil {
			c.out.Decision, c.out.Reason = actV2RecoveryRequired.String(), "settle_wait_cut_short"
			return s.keepRecord(c, OutcomeRecoveryRequired)
		}
		s.readReconcileFacts(ctx, rec, &c.in, true)
		if s.noEffectCredit(ctx, rec, &c.in) {
			c.credit = true
			c.in.Attempts--
			c.in.NoEffect++
			log.Printf("culvert-maint: reconcile op %s: record %s: its last attempt (%d) was cut with the Compose project and the fixed tag exactly as it found them; it is credited as an interruption, not a failure (%d of %d credits)",
				opID, rec.OpID, rec.ReconcileAttempts, c.in.NoEffect, maxNoEffectCredits)
		}
	}
	if reconcileNeedsProbe(c.in) {
		c.in.Probe = s.probeReadiness(ctx, c)
	}
	v := reconcileDecisionV2(c.in)
	c.out.Decision, c.out.Reason = v.Action.String(), v.Reason
	c.out.RunningImage, c.out.PinnedTag = classOf(&c.in, c.in.RunningImageID), classOf(&c.in, c.in.TagImageID)
	switch v.Action {
	case actV2Defer:
		s.returnCommandAttribution(rec.OpID, attributed)
		return s.keepRecord(c, OutcomeDeferred)
	case actV2RecoveryRequired:
		return s.keepRecord(c, OutcomeRecoveryRequired)
	case actV2Noop, actV2Adopt:
		// Nothing to change: confirm Docker still says the same, then retire.
		if !s.stillDecides(ctx, c, v) {
			c.out.Reason = "docker_changed_during_reconcile"
			return s.keepRecord(c, OutcomeRecoveryRequired)
		}
		return s.retireIfServing(ctx, c)
	case actV2ResumeGate:
		return s.resumeGate(ctx, c, v)
	}
	return s.act(ctx, c, v)
}

// reconcileInputsFor maps the record onto the decision input. The record is
// unauthenticated content: ids are shape-checked, a negative attempt count is
// treated as exhausted.
func (s *Server) reconcileInputsFor(rec *journal.Record) reconcileInputsV2 {
	valid, _ := validateReconcileRefs(rec, s.opts.Cfg.ProxyRepo)
	// ADR-0068 Phase 2: the cap is on effective attempts (begun - credited).
	// Anything implausible (negative, more credits than attempts or than the
	// cap) is content from a file that no build wrote: exhausted.
	attempts := rec.ReconcileAttempts - rec.ReconcileNoEffect
	if rec.ReconcileAttempts < 0 || rec.ReconcileNoEffect < 0 || rec.ReconcileNoEffect > rec.ReconcileAttempts ||
		rec.ReconcileNoEffect > maxNoEffectCredits {
		attempts = maxReconcileAttempts
	}
	return reconcileInputsV2{
		Kind: rec.Kind, Mode: rec.Mode, Phase: rec.Phase,
		RefValid: valid, TargetRefPresent: rec.TargetRef != "", PriorRefPresent: rec.PriorRef != "",
		TargetDigest: rec.TargetDigest, TargetImageID: reportImageID(rec.TargetImageID),
		PriorImageID: reportImageID(rec.PriorImageID), RollbackArmed: rec.RollbackArmed,
		Attempts: attempts, MaxAttempts: maxReconcileAttempts,
		ResumeEnabled: s.opts.Cfg.ResumeInterruptedGate, Seen: rec.InterruptedSeen,
		Ck: ckFactsOf(rec.Checkpoint), ResumeAudited: s.resumeAudited(rec),
		NoEffect: rec.ReconcileNoEffect,
	}
}

// resumeAudited reports whether this op already has a succeeded `:resumed`
// entry. Read only where it can matter (resume on, an upgrade at restarted).
// An unreadable log answers false: the gate is then resumed again rather than
// a retirement assumed.
func (s *Server) resumeAudited(rec *journal.Record) bool {
	if !s.opts.Cfg.ResumeInterruptedGate || s.opts.Audit == nil || (rec.Phase != journal.PhaseRestarted && rec.Phase != journal.PhaseRestarting) {
		return false
	}
	found, err := audit.HasSucceeded(s.opts.Audit.Path(), rec.OpID, reportKind(rec.Kind)+":resumed")
	return err == nil && found
}

// readReconcileFacts fills the Docker half of in. A record's references reach
// Docker only after validateReconcileRefs accepted them; a data or unknown
// record is decided without reading Docker at all. readEvidence: read
// UpEvidence afresh (otherwise the value in in is kept; see
// reconcileCase.ownUpReturned).
func (s *Server) readReconcileFacts(ctx context.Context, rec *journal.Record, in *reconcileInputsV2, readEvidence bool) {
	in.DockerReadable = false
	// Compatibility is evidence of this read only: a recheck never inherits
	// an earlier verdict (the zero value, unknown, refuses every restore).
	in.Compat, in.CompatReason = compatUnknown, ""
	if !isImageKind(in.Kind, in.Mode) {
		return
	}
	pc, err := s.opts.Runner.ReadProxyContainer(ctx)
	if err != nil {
		return
	}
	tag, err := s.opts.Runner.PinnedTagImageID(ctx)
	if err != nil {
		return
	}
	in.DockerReadable, in.TagImageID = true, tag
	in.RunningImageID, in.ContainerRunning, in.RunningDigests = "", false, nil
	in.ProjectListed = pc.Listed
	if pc.Present {
		in.RunningImageID, in.ContainerRunning, in.RunningDigests = pc.ImageID, pc.Running, pc.RepoDigests
	}
	if readEvidence {
		in.UpEvidence = s.readUpEvidence(ctx, in, pc.Present)
	}
	s.readRecordImages(ctx, rec, in)
}

// readRecordImages fills the local image ids of the record's validated
// references and, for a runtime.recover record, the restore target's
// compatibility with the data. Nothing is read for a record whose references
// failed validation.
func (s *Server) readRecordImages(ctx context.Context, rec *journal.Record, in *reconcileInputsV2) {
	in.TargetLocalID, in.PriorLocalID = "", ""
	if !in.RefValid {
		return
	}
	if rec.TargetRef != "" {
		if id, ierr := s.opts.Runner.LocalImageID(ctx, rec.TargetRef); ierr == nil {
			in.TargetLocalID = id
		}
	}
	if rec.PriorRef != "" {
		if id, ierr := s.opts.Runner.LocalImageID(ctx, rec.PriorRef); ierr == nil {
			in.PriorLocalID = id
		}
	}
	if in.Kind == ops.KindRuntimeRecover {
		s.readRestoreCompat(ctx, rec.PriorRef, in)
	}
}

// readRestoreCompat fills in.Compat for a runtime.recover record: the restore
// target's data-epoch labels against the data epoch (slice 6a). Called only
// after validateReconcileRefs accepted the record, so PriorRef is repo-bound.
// Anything that cannot be read is unknown, never compatible.
func (s *Server) readRestoreCompat(ctx context.Context, priorRef string, in *reconcileInputsV2) {
	in.Compat, in.CompatReason = compatUnknown, compatReasonLabelsUnreadable
	if priorRef == "" {
		return
	}
	rng, rerr := s.opts.Runner.ImageDataEpochRange(ctx, priorRef)
	de, derr := s.opts.Runner.ReadDataEpoch(ctx)
	in.Compat, in.CompatReason = dataCompat(rng, rerr, de, derr)
}

// readUpEvidence reads the Docker-side evidence of a death inside `compose up`
// (reconcileInputsV2.UpEvidence), only where it can decide anything: an
// upgrade this start attributed to such a death, with no proxy container
// listed (restore_prior), or, with resume_interrupted_gate, with the proxy
// container running (resume_gate needs Compose to have finished: no
// never-started container left). Everywhere else it is not read, so an
// install whose sudoers file predates the read issues it only when it would
// otherwise restore or resume.
func (s *Server) readUpEvidence(ctx context.Context, in *reconcileInputsV2, proxyListed bool) upEvidence {
	if !in.UpInterrupted || !resumableKind(in.Kind, in.Mode) || in.Phase == journal.PhaseAdmitted {
		return upEvidenceNotRead
	}
	if proxyListed && (!in.ResumeEnabled || !in.ContainerRunning) {
		return upEvidenceNotRead
	}
	left, err := s.opts.Runner.ProxyCreatedLeftover(ctx)
	switch {
	case err != nil:
		log.Printf("culvert-maint: WARN: the restore evidence could not be read (compose ps -a), so nothing is restored: %q", err.Error())
		return upEvidenceUnreadable
	case left:
		return upEvidencePresent
	}
	return upEvidenceAbsent
}

// probeReadiness runs the configured health probe once for c's record. Only
// ReadyOK counts toward the decision, so the verdict table and the lifecycle
// model see exactly the two outcomes they always did. A probe that passed with
// failing degraded rows (UPG-901) records them as a warning on c's record,
// which the reconcile's operation result and GET /v1/status carry, and logs it.
//
// A FAILED probe additionally records on the case whether the answer
// implicated the image (CHAOS-132). That is not a third probe state: it is
// read only by the resumed gate, which arms a durable rollback on a failure
// and must not do so over a fault outside the image it would replace.
func (s *Server) probeReadiness(ctx context.Context, c *reconcileCase) probeState {
	if s.opts.HealthProbeFactory == nil {
		return probeNotRun
	}
	hr, err := s.opts.HealthProbeFactory().Run(ctx)
	if c != nil {
		c.probeEnvOnly = err == nil && hr != nil && hr.EnvironmentOnly()
	}
	if err != nil || hr == nil || !hr.ReadyOK {
		return probeNotReady
	}
	if len(hr.Degraded) > 0 && c != nil {
		w := "readiness degraded: " + strings.Join(hr.Degraded, ",")
		if !slices.Contains(c.out.Warnings, w) {
			c.out.Warnings = append(c.out.Warnings, w)
		}
		log.Printf("culvert-maint: WARNING op %s: record %s passed readiness with failing degraded rows: %q",
			c.opID, c.out.OpID, hr.Degraded)
	}
	return probeReady
}

// stillDecides re-reads Docker and reports whether the decision is unchanged
// (the probe result of the first read is kept).
func (s *Server) stillDecides(ctx context.Context, c *reconcileCase, v reconcileVerdictV2) bool {
	again := c.in
	s.readReconcileFacts(ctx, c.rec, &again, !c.ownUpReturned)
	return reconcileDecisionV2(again) == v
}

// act performs an acting verdict (realign, finish_rollback,
// finish_rollback_retag): the write-ahead attempt, then the steps of
// reconcilePlan, each step that changes Docker preceded by a fresh read that
// must still decide that step's expected verdict (TOCTOU), then verification
// by image id.
func (s *Server) act(ctx context.Context, c *reconcileCase, v reconcileVerdictV2) ReconcileRecord {
	now := time.Now().UTC()
	// ADR-0068 Phase 2: begun attempts stay monotonic (an older agent reads
	// them as before and stops sooner); this start's credit becomes durable in
	// this same fail-closed write, together with the open marker (this
	// attempt's number) and the basis it acts from (nil when the listing was
	// not identifiable: such an attempt can never be credited).
	durableNoEffect := c.rec.ReconcileNoEffect
	c.rec.ReconcileAttempts++
	c.rec.ReconcileNoEffect = c.in.NoEffect
	c.rec.ReconcileOpen = c.rec.ReconcileAttempts
	c.rec.ReconcileBasis = basisOf(&c.in)
	c.rec.LastReconcileAt = &now
	c.rec.ReconcileDecision = v.Action.String() + "/" + v.Reason
	if err := s.opts.Journal.Write(*c.rec); err != nil {
		// Nothing is acted on or audited, so keepRecord's own write must not
		// make this start's credit durable: it is dropped, the attempt charged.
		c.rec.ReconcileNoEffect = durableNoEffect
		c.out.Reason = "journal_write_failed"
		return s.keepRecord(c, OutcomeRecoveryRequired)
	}
	for i, st := range reconcilePlan(v) {
		if st.op.mutates() && !s.stillDecides(ctx, c, st.expect) {
			if i == 0 {
				// Nothing was changed yet: no audit entry, like any report-only
				// verdict, unless the write-ahead made a credit durable
				// (keepRecord audits that).
				c.out.Reason = "docker_changed_before_action"
				return s.keepRecord(c, OutcomeRecoveryRequired)
			}
			c.out.Reason = "docker_changed_before_" + st.op.String()
			_ = s.auditReconciled(c, audit.OutcomeFailed) // best-effort: the record is kept either way
			return s.keepRecord(c, OutcomeRecoveryRequired)
		}
		if err := s.performStep(ctx, c, st.op, st.expect); err != nil {
			c.out.Reason = err.Error()
			_ = s.auditReconciled(c, audit.OutcomeFailed) // best-effort: the record is kept either way
			return s.keepRecord(c, OutcomeRecoveryRequired)
		}
	}
	if !s.verifiedOnPrior(ctx, c) {
		c.out.Reason = "post_verify_failed"
		_ = s.auditReconciled(c, audit.OutcomeFailed) // best-effort: the record is kept either way
		return s.keepRecord(c, OutcomeRecoveryRequired)
	}
	c.out.DockerReconciled = true
	return s.retireIfServing(ctx, c)
}

// retireIfServing is the only way a record is retired by the reconcile.
//
// Matching identities are not convergence: "the container runs the prior image
// and the tag is on it" was true, on real Docker, of a proxy dockerd was
// already stopping for the dead operation. A record is retired only when
//   - the settle window is over, so no request of the previous agent process
//     can still be pending (reconcileOne waited for it before reading Docker),
//     and
//   - a readiness probe taken NOW, after that, succeeds.
//
// Anything less keeps the record and reports recovery_required. There is no
// "probably converged".
func (s *Server) retireIfServing(ctx context.Context, c *reconcileCase) ReconcileRecord {
	if s.settleRemaining() > 0 {
		c.out.DockerReconciled = false
		c.out.Reason = "settle_not_established"
		return s.keepRecord(c, OutcomeRecoveryRequired)
	}
	if s.probeReadiness(ctx, c) != probeReady {
		c.out.DockerReconciled = false
		c.out.Reason = "not_ready_at_retirement"
		return s.keepRecord(c, OutcomeRecoveryRequired)
	}
	return s.retire(c)
}

// errReconcileStep is a reconcile step that failed; its text is a closed-set
// reason for the report.
type errReconcileStep string

func (e errReconcileStep) Error() string { return string(e) }

// performStep runs one step of reconcilePlan. Only existing runner methods are
// used, and this is the only place the reconcile tags or restarts: the tag
// always goes to the record's validated PriorRef (never any other reference),
// and `compose up` runs only after act's recheck decided finish_rollback, which
// requires the tag to be on the validated prior image already.
func (s *Server) performStep(ctx context.Context, c *reconcileCase, op reconcileStepOp, expect reconcileVerdictV2) error {
	switch op {
	case stepTagPrior:
		c.out.Actions = append(c.out.Actions, "tag:prior")
		if _, err := s.opts.Runner.ComposeTagPinned(ctx, c.rec.PriorRef); err != nil {
			return errReconcileStep("tag_failed")
		}
		return nil
	case stepUp:
		c.out.Actions = append(c.out.Actions, "up")
		// Under the record's operation: if the agent dies in this `up`, the next
		// start finds the intent in this record (ADR-0062 slice 3) and may try
		// once more; the attempt cap ends it there.
		_, err := s.composeUp(ops.WithOpID(ctx, c.rec.OpID))
		c.ownUpReturned = true
		if err != nil {
			return errReconcileStep("up_failed")
		}
		return nil
	case stepUpAgain:
		return s.upAgainStep(ctx, c, expect)
	case stepGate:
		// A fresh gate of what this reconcile's `up` started. A failure stops
		// here: no second `up`, the record is kept.
		if s.probeReadiness(ctx, c) != probeReady {
			return errReconcileStep("prior_not_ready")
		}
		return nil
	case stepProbe:
		return s.probeStep(ctx, c)
	}
	return errReconcileStep("unexpected_action")
}

// upAgainStep is stepUpAgain. A proxy container that runs means the `up`
// before it did its work: nothing to do (the gate and the verification by
// image id that follow decide). Otherwise the decision on fresh facts must
// still be expect, and `up` runs once more, under the record's operation.
// Docker that cannot be read is not assumed to be anything: the step stops.
func (s *Server) upAgainStep(ctx context.Context, c *reconcileCase, expect reconcileVerdictV2) error {
	pc, err := s.opts.Runner.ReadProxyContainer(ctx)
	if err != nil {
		return errReconcileStep("docker_unreadable_before_up_again")
	}
	if pc.Running {
		return nil
	}
	if !s.stillDecides(ctx, c, expect) {
		return errReconcileStep("docker_changed_before_up_again")
	}
	c.out.Actions = append(c.out.Actions, "up")
	if _, err := s.composeUp(ops.WithOpID(ctx, c.rec.OpID)); err != nil {
		return errReconcileStep("up_failed")
	}
	return nil
}

// probeStep is stepProbe: a fresh read and, where reconcileNeedsProbe asks for
// it, a fresh readiness probe; the decision must be verdictArmedPriorReady. A
// prior that is not ready (or could not be probed) keeps the record with that
// decision's reason; anything else means Docker changed under the reconcile.
func (s *Server) probeStep(ctx context.Context, c *reconcileCase) error {
	now := c.in
	s.readReconcileFacts(ctx, c.rec, &now, false)
	now.Probe = probeNotRun
	if reconcileNeedsProbe(now) {
		now.Probe = s.probeReadiness(ctx, c)
	}
	v := reconcileDecisionV2(now)
	switch {
	case v == verdictArmedPriorReady:
		return nil
	case v.Action == actV2RecoveryRequired && (v.Reason == "armed_rollback_prior_not_ready" || v.Reason == "readiness_not_probed"):
		return errReconcileStep(v.Reason)
	}
	return errReconcileStep("docker_changed_before_retire")
}

// verifiedOnPrior re-reads Docker after an acting verdict: the container, the
// fixed tag and the local image of the validated PriorRef must all be the
// recorded prior image.
func (s *Server) verifiedOnPrior(ctx context.Context, c *reconcileCase) bool {
	after := c.in
	s.readReconcileFacts(ctx, c.rec, &after, false)
	p := normID(after.PriorImageID)
	c.out.RunningImage, c.out.PinnedTag = classOf(&after, after.RunningImageID), classOf(&after, after.TagImageID)
	return after.DockerReadable && after.ContainerRunning && p != "" &&
		normID(after.RunningImageID) == p && normID(after.TagImageID) == p && normID(after.PriorLocalID) == p
}

// retire audits the converged record and only then removes it. A failed audit
// or removal keeps the record (and says so).
//
// Exactly-once audit: the ":reconciled" entry is fsynced BEFORE the record is
// removed, so a crash between the two leaves an audited record that the next
// start retires again. retire therefore first looks for this op's succeeded
// ":reconciled" entry and writes one only if none exists. If the log cannot be
// read it writes anyway: a duplicate entry is acceptable, a retirement with no
// entry is not (AGT-005).
func (s *Server) retire(c *reconcileCase) ReconcileRecord {
	c.out.Outcome = OutcomeConverged
	// A kept record of an operation that ended: its own terminal entry first
	// (normally already done by initJournal), or it is not retired.
	if c.rec.TerminalOutcome != "" && ensureTerminalAudited(s.opts.Audit, c.rec, s.opts.Cfg.ProxyRepo) != nil {
		return s.keepRecord(c, OutcomeConvergedNotRetired)
	}
	if !s.reconciledAlreadyAudited(c) {
		if err := s.auditReconciled(c, audit.OutcomeSucceeded); err != nil {
			return s.keepRecord(c, OutcomeConvergedNotRetired)
		}
	}
	if c.deferRemoval {
		return c.out
	}
	if err := s.opts.Journal.Remove(c.rec.OpID); err != nil {
		return s.keepRecord(c, OutcomeConvergedNotRetired)
	}

	return c.out
}

// reconciledAlreadyAudited reports whether a previous start already wrote this
// record's succeeded ":reconciled" entry and was killed before removing the
// record. Any doubt (no logger path, unreadable log) answers false, so the
// entry is written.
func (s *Server) reconciledAlreadyAudited(c *reconcileCase) bool {
	if s.opts.Audit == nil || c.rec == nil {
		return false
	}
	found, err := audit.HasSucceeded(s.opts.Audit.Path(), c.rec.OpID, c.auditKind())
	if err != nil {
		log.Printf("culvert-maint: WARN: could not check the audit log for a prior retirement of %s; writing the entry: %v", c.rec.OpID, err)
		return false
	}
	return found
}

// keepRecord writes the outcome into the kept record (best-effort: the
// in-memory report is authoritative for this process) and returns the result.
func (s *Server) keepRecord(c *reconcileCase, outcome string) ReconcileRecord {
	c.out.Outcome = outcome
	if c.rec != nil {
		// A credit no audit entry carries yet, made durable by this start or by
		// one that died first: no path keeps it silent. A deferral decided
		// nothing and leaves it to the start that does.
		if creditUnaudited(c.rec) && outcome != OutcomeDeferred {
			_ = s.auditReconciled(c, audit.OutcomeFailed) // best-effort: a failure leaves it unaudited, for the next start
		}
		// ADR-0068 Phase 2: the previous attempt has now been decided on (or
		// this start's own attempt returned to a live process), so its marker
		// is closed. A credit becomes durable only through act's write-ahead,
		// which is always audited; a start that credited but did not act drops
		// the credit and the cut attempt stays charged (the conservative side).
		// With Docker unreadable nothing was decided: the marker is kept.
		if c.in.DockerReadable {
			c.rec.ReconcileOpen = 0
		}
		c.rec.ReconcileDecision = c.out.Decision + "/" + c.out.Reason
		c.rec.ReconcileOutcome = outcome
		// Retried: a closure lost to a transient write failure would leave the
		// marker open, and a later start could credit an attempt that returned
		// (still only at its unchanged basis and within the credit cap).
		if err := s.writeRecordRetrying(c.rec); err != nil {
			log.Printf("culvert-maint: WARN: could not record the reconcile outcome of %s", c.rec.OpID)
		}
	}
	return c.out
}

// keepRecordWriteBackoff is the wait before each retry of keepRecord's write:
// bounded (under half a second in all), so a failing disk delays the start
// only that much.
var keepRecordWriteBackoff = []time.Duration{50 * time.Millisecond, 250 * time.Millisecond}

// writeRecordRetrying writes rec, retrying a failed write after each backoff.
func (s *Server) writeRecordRetrying(rec *journal.Record) error {
	err := s.opts.Journal.Write(*rec)
	for _, d := range keepRecordWriteBackoff {
		if err == nil {
			return nil
		}
		time.Sleep(d)
		err = s.opts.Journal.Write(*rec)
	}
	return err
}

// auditReconciled writes the per-record audit entry: ids and classes only.
func (s *Server) auditReconciled(c *reconcileCase, outcome audit.Outcome) error {
	now := time.Now().UTC()
	actions := make([]interface{}, 0, len(c.out.Actions))
	for _, a := range c.out.Actions {
		actions = append(actions, a)
	}
	actor := c.actor
	if actor == "" {
		actor = AuditActorReconcile
	}
	ev := audit.Event{
		Actor: actor, OpID: c.rec.OpID, Kind: c.auditKind(),
		Params: map[string]interface{}{
			"reconcile_op_id": c.opID, "decision": c.out.Decision, "reason": c.out.Reason,
			"actions": actions, "running_image": c.out.RunningImage, "pinned_tag": c.out.PinnedTag,
		},
		Outcome: outcome, OutcomeAt: &now,
	}
	if outcome == audit.OutcomeFailed {
		ev.FailureReason = string(ops.ReasonRecoveryRequired)
	}
	if c.credit || creditUnaudited(c.rec) {
		creditAuditParams(ev.Params, c.rec.ReconcileAttempts, max(c.in.NoEffect, c.rec.ReconcileNoEffect))
	}
	if err := s.opts.Audit.Write(ev); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	c.rec.ReconcileNoEffectAudited = c.rec.ReconcileNoEffect // keepRecord makes it durable
	return nil
}

// creditUnaudited reports a durable credit that no audit entry carries yet
// (ADR-0068 Phase 2).
func creditUnaudited(rec *journal.Record) bool {
	return rec.ReconcileNoEffect > 0 && rec.ReconcileNoEffectAudited != rec.ReconcileNoEffect
}

// creditAuditParams adds the budget decision to an audit entry: it is part of
// the record of what the reconcile did, never silent (ADR-0068 Phase 2).
func creditAuditParams(params map[string]interface{}, begun, credited int) {
	params["credited_no_effect"] = true
	params["attempts_begun"] = begun
	params["attempts_credited"] = credited
}

// classOf names an image id relative to the record: prior / target / other /
// none (no container or tag) / unknown (Docker unreadable).
func classOf(in *reconcileInputsV2, id string) string {
	switch {
	case !in.DockerReadable:
		return RunningIsUnknown
	case normID(id) == "":
		return "none"
	case in.PriorImageID != "" && normID(id) == normID(in.PriorImageID):
		return RunningIsPrior
	case in.TargetLocalID != "" && normID(id) == normID(in.TargetLocalID):
		return RunningIsTarget
	default:
		return RunningIsOther
	}
}

// observeKeptBudget bounds the post-reconcile readiness observation; the
// reconcile still holds the maintenance lock while it runs, so it is short. A
// var so a test can shorten it.
var observeKeptBudget = 15 * time.Second

// observeKept takes ONE read-only readiness observation of the running proxy
// after every record of the pass was decided, when at least one image-change
// record was kept with a proxy container running (ADR-0068 Phase 1, contract
// AGT-011). Every kept record shares that container, so one probe describes
// them all. It runs last so it cannot spend reconcile budget a later record
// needed, and only within what is left of ctx. It is never an input to a
// decision, never a gate, never written to a journal record, never a reason to
// retire one: an operator learns whether the image that keeps serving answers
// ready, nothing more.
func (s *Server) observeKept(ctx context.Context, results []ReconcileRecord) {
	need := false
	for i := range results {
		r := &results[i]
		if r.Outcome != OutcomeConverged && r.RunningImage != "" && r.RunningImage != "none" && r.RunningImage != RunningIsUnknown {
			need = true
			break
		}
	}
	if !need || s.opts.HealthProbeFactory == nil || ctx.Err() != nil {
		return
	}
	octx, cancel := context.WithTimeout(ctx, observeKeptBudget)
	defer cancel()
	obs := observedOf(s.opts.HealthProbeFactory().Run(octx))
	if octx.Err() != nil && obs != ObservedReady && obs != ObservedReadyDegraded {
		// The budget (or the reconcile's deadline) ran out: nothing was
		// observed, which is not the same as "not ready".
		obs = ObservedNotProbed
	}
	at := time.Now().UTC()
	s.reconcileTracker.setObserved(obs)
	for i := range results {
		r := &results[i]
		if r.Outcome == OutcomeConverged {
			continue
		}
		r.ObservedReadiness, r.ObservedAt = obs, &at
		s.reconcileTracker.put(*r)
	}
	log.Printf("culvert-maint: reconcile: the running proxy was observed %s after the kept record(s) were decided (observation only; nothing was decided on it)", obs)
}

// maxNoEffectCredits bounds the attempts credited as cut with no Docker change
// (ADR-0068 Phase 2), so a deterministic death before every Docker change still
// ends: at most maxReconcileAttempts + maxNoEffectCredits attempts are begun.
const maxNoEffectCredits = 3

// basisOf is the Docker state an attempt acts from: the fixed tag and every
// listed container. nil when the listing could not be identified.
func basisOf(in *reconcileInputsV2) *journal.ReconcileBasis {
	if in.ProjectListed == nil || !in.DockerReadable {
		return nil
	}
	b := &journal.ReconcileBasis{TagID: normID(in.TagImageID), Containers: make([]journal.BasisContainer, 0, len(in.ProjectListed))}
	for _, l := range in.ProjectListed {
		b.Containers = append(b.Containers, journal.BasisContainer{Service: l.Service, ID: l.ID, State: l.State})
	}
	return b
}

// noEffectCredit (ADR-0068 Phase 2; owner requirement 2) decides whether the
// previous attempt is credited as an interruption rather than charged as a
// failure. Every condition is required:
//
//   - its write-ahead is still open and names it (ReconcileOpen ==
//     ReconcileAttempts): it never returned to a live process, and no later
//     attempt (an older agent's, which cannot close it) was begun;
//   - Docker was read after the settle window, so nothing the dead process
//     asked for can still be pending;
//   - the fixed tag and every container `compose ps` lists are exactly the
//     recorded basis (same ids, services and states);
//   - `compose ps -a` (read only now, only here) lists no container outside the
//     basis: no "created" or "exited" leftover of a recreate that was cut;
//   - fewer than maxNoEffectCredits credits so far.
//
// What it proves is scoped: no LASTING change to the agent-managed Compose
// project or the tag. It is not proof that nothing happened (a transient effect
// fully undone cannot be seen); a credit only decides the budget and the start
// still decides every step on fresh facts, so it never skips or replays a step.
func (s *Server) noEffectCredit(ctx context.Context, rec *journal.Record, in *reconcileInputsV2) bool {
	b := rec.ReconcileBasis
	switch {
	case !s.fullSettleElapsed():
		// The settle wait can end early (no proxy listed) or be configured
		// off: then nothing proves the dead process's commands are over.
		return false
	case rec.ReconcileOpen < 1 || rec.ReconcileOpen != rec.ReconcileAttempts, b == nil, !in.DockerReadable,
		rec.ReconcileNoEffect >= maxNoEffectCredits, rec.ReconcileNoEffect < 0,
		rec.ReconcileAttempts-rec.ReconcileNoEffect < 1:
		return false
	case b.TagID == "" || b.TagID != normID(in.TagImageID), !basisEqual(b.Containers, in.ProjectListed):
		return false
	}
	all, err := s.opts.Runner.ProjectContainersAll(ctx)
	if err != nil {
		log.Printf("culvert-maint: WARN: op %s: the project listing (compose ps -a) could not be read, so the cut attempt is charged, not credited: %q",
			rec.OpID, err.Error())
		return false
	}
	known := make(map[string]bool, len(b.Containers))
	for _, c := range b.Containers {
		known[c.ID] = true
	}
	for _, c := range all {
		if !known[c.ID] {
			return false
		}
	}
	return true
}

// fullSettleElapsed reports whether the whole configured settle window has
// passed since this process started and since any compose command of this
// process was cut, whatever ended the settle wait. A window of 0 never does.
func (s *Server) fullSettleElapsed() bool {
	w := s.opts.Cfg.InterruptedSettle
	if w <= 0 || time.Since(s.startedAt) < w {
		return false
	}
	cut := s.mutationCutAt.Load()
	return cut == nil || time.Since(*cut) >= w
}

func basisEqual(b []journal.BasisContainer, l []runner.ListedContainer) bool {
	if l == nil || len(b) != len(l) {
		return false
	}
	for i := range b {
		if b[i].ID != l[i].ID || b[i].Service != l[i].Service || b[i].State != l[i].State {
			return false
		}
	}
	return true
}

// observedOf classifies one probe run. An error (the probe could not run, or
// its configuration is invalid) observed nothing.
func observedOf(hr *health.Result, err error) string {
	switch {
	case err != nil || hr == nil:
		return ObservedNotProbed
	case hr.ReadyOK && len(hr.Degraded) > 0:
		return ObservedReadyDegraded
	case hr.ReadyOK:
		return ObservedReady
	}
	return ObservedNotReady
}
