package server

// Progress of a standalone image rollback (ADR-0062 gap 6).
//
// A rollbacks.create mode=image record used to carry only its admission: the
// rollback target, no prior, no phase after `admitted`. After a crash the
// startup reconcile could accept only "the tag never moved"; every other
// state, including a rollback that finished and passed its gate, was
// recovery_required until an operator acted.
//
// The rollback now records what an upgrade records, through the same
// accumulator and the same writers (journal_phases.go, gate_checkpoint.go):
//
//   - capture_before folds in the prior (the running image's id, its digest
//     and, when one passes the rollback-target rules, a repo-bound reference)
//     and the target, at `captured`; after the pull, `pulled`. Best-effort,
//     like an upgrade's progress phases.
//   - immediately before the tag can move, the `restarting` write-ahead
//     barrier, FAIL-CLOSED: no durable barrier, no tag move.
//   - after `up`, the target's id (only when its RepoDigests list the target
//     digest, F1) at `restarted`; best-effort.
//   - the gate inside a gate:target checkpoint, begun FAIL-CLOSED before the
//     probe (no durable attempt, no gate), its result written best-effort;
//     after a passed verify, `verified`.
//
// With that evidence a record past `admitted` is decided exactly as an
// upgrade record (reconcile_decision_v2.go): the converge reconcile leaves the
// tag and the container on the image that ran before the rollback, or on the
// rollback target once it has passed the gate and the verify. A record still
// at `admitted` is decided as before, because an agent that predates this
// wrote nothing else and no barrier.
//
// What a live rollback does is unchanged: the same docker calls in the same
// order (the capture now waits out the settle window first, as an upgrade's
// does, so the prior is read off a Docker nothing outstanding can change), no
// inline rollback of its own, no tag realign after a failed `up`, and no
// installed.json (AGT-009).

import (
	"context"
	"fmt"

	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
)

// newStandaloneRollbackJournal is the journal identity of a standalone image
// rollback to targetRef (a validated repo@sha256:<digest>). The op id is
// filled in by the start hook before any stage runs.
func newStandaloneRollbackJournal(targetRef, actor string) *upgradeApplyAccumulator {
	return &upgradeApplyAccumulator{
		actor: actor, recordKind: ops.KindRollbackCreate, recordMode: "image",
		pinnedRef: targetRef, pinnedDigest: digestRE.FindString(targetRef),
	}
}

// standaloneCapture is the standalone rollback's capture_before body.
func (s *Server) standaloneCapture(j *upgradeApplyAccumulator, rb *rollbackAccumulator) stageRun {
	return func(ctx context.Context) ([]byte, []byte, error) {
		// The prior becomes the reconcile's restore target: read it off a
		// Docker no stale request can still change (settle.go).
		note, serr := s.settleInterrupted(ctx)
		if serr != nil {
			return nil, nil, serr
		}
		ri, err := s.opts.Runner.CaptureRunningProxyImage(ctx)
		if err != nil {
			j.priorCaptureReason = "no_prior_digest"
			s.advanceJournalPhaseBestEffort(j, journal.PhaseCaptured)
			return append(note, []byte("capture_before: no running proxy captured ("+errString(err)+")")...), nil, nil
		}
		j.priorImageID = ri.RunningImageID
		j.priorDigests = bareDigests(ri.RepoDigests)
		s.deriveRollbackTarget(j, ri.RepoDigests)
		rb.priorDigests = j.priorDigests
		s.advanceJournalPhaseBestEffort(j, journal.PhaseCaptured)
		return append(note, []byte(fmt.Sprintf("capture_before: running_image_id=%s prior_digests=%s prior_ref=%q",
			ri.RunningImageID, joinDigests(rb.priorDigests), j.priorRef))...), nil, nil
	}
}

// journalBarrier writes the write-ahead barrier before the rollback moves the
// tag. A nil j (inline rollback inside an upgrade) writes nothing: that
// upgrade's own barrier is already durable.
func (s *Server) journalBarrier(j *upgradeApplyAccumulator) error {
	if j == nil {
		return nil
	}
	if err := s.writeBarrier(j); err != nil {
		return fmt.Errorf("rollback_restart: write-ahead journal barrier failed, refusing to move the tag (nothing was changed): %w", err)
	}
	j.barrierWritten = true
	return nil
}

// journalRestarted records the target's id after a successful `up`, only when
// the running image is provably the target (F1), then `restarted`.
func (s *Server) journalRestarted(ctx context.Context, j *upgradeApplyAccumulator) {
	if j == nil {
		return
	}
	if ri, cerr := s.opts.Runner.CaptureRunningProxyImage(ctx); cerr == nil &&
		j.pinnedDigest != "" && containsString(bareDigests(ri.RepoDigests), j.pinnedDigest) {
		j.runningAfterID = ri.RunningImageID
	}
	s.advanceJournalPhaseBestEffort(j, journal.PhaseRestarted)
}

// journalGateBegin opens the gate:target checkpoint, FAIL-CLOSED.
func (s *Server) journalGateBegin(j *upgradeApplyAccumulator) error {
	if j == nil {
		return nil
	}
	if err := s.beginTargetGate(j); err != nil {
		return &ops.ReasonError{Reason: ops.ReasonCheckpointUnwritable,
			Err: fmt.Errorf("rollback health gate checkpoint write failed (nothing was probed; the target may be healthy): %w", err)}
	}
	return nil
}

// journalGateEnd records the gate's result; passed also records `verified`.
func (s *Server) journalGateEnd(j *upgradeApplyAccumulator, result string, verifiedID string) {
	if j == nil {
		return
	}
	if result == journal.CheckpointPassed {
		j.runningAfterID = verifiedID
		s.endGateBestEffort(j.opID, journal.StepGateTarget, result)
		s.advanceJournalPhaseBestEffort(j, journal.PhaseVerified)
		return
	}
	s.endGateBestEffort(j.opID, journal.StepGateTarget, result)
}

// journalPulled records `pulled`.
func (s *Server) journalPulled(j *upgradeApplyAccumulator) {
	if j != nil {
		s.advanceJournalPhaseBestEffort(j, journal.PhasePulled)
	}
}
