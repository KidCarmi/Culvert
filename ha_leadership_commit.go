package main

// ha_leadership_commit.go — ADR-0064 part C, the uniform commit rule.
//
// A leadership decision is taken on evidence (a standby's promise, a probe of
// the peer, the persisted config, an operator's assertion, the fencing
// lease) and then COMMITTED: a config is persisted, the leader role is
// exposed, a peer's config and token are adopted and standby is entered.
// Between the two, time passes — a probe on a slow link, a stalled disk, a
// lease acquisition — and the world moves: an admin enables HA afresh, the
// standby promotes. Every commit point therefore goes through ONE helper,
// commitLeadershipDecision, which re-checks the decision atomically with the
// effect, under the attempt's starting transition generation:
//
//   - the role-transition generation is the one the attempt started from
//     (every role change goes through setTopologyLocked, which bumps it, so
//     this also proves that no role was claimed since the attempt began);
//   - for a state commit, under HAState.mu: no role is held and neither stop
//     nor shutdown has begun;
//   - a decision that has a deadline (one resting on a standby's promise or on
//     an operator's assertion) is applied only before it.
//
// A refused commit has no effect, and the attempt ends undecided: the node
// stays revalidating (fail closed). Nothing re-decides on its own in a loop.
//
// Commit points (each calls commitLeadershipDecision):
//   - joinPromotedPeer: adopt the peer and its token, enter standby
//     (startAsStandbyChecked runs the check inside its own critical section);
//   - persistAssertedScope: persist the asserted scope;
//   - resumeAsLeader: persist the resumed config (persistResumeBeforeExposure),
//     commit a staged lease grant (commitResumeGrant), expose the leader role,
//     and — lease mode — adopt the config and enter standby against a foreign
//     fence holder (resumeJoinForeignHolder).
// resumeLeadershipAttempt, decideLeadershipResume, legacyDecide and
// assertLegacyLeadership commit nothing directly: they decide and call the
// above.
//
// Lock order: the helper's re-check reads only the attempt itself and the
// HAState fields — never legacyAuthority.mu — so legacyAuthority.mu stays a
// leaf that no HAState.mu section takes.

import (
	"errors"
	"sync/atomic"
	"time"
)

// haDecisionMaxAge bounds how long after its evidence an assertion's decision
// may take effect: an operator asserted against a probe that found the peer
// silent, and a resume that stalls past this is not applied on that old
// probe. (A promise-based decision has its own deadline, S + D − M.)
const haDecisionMaxAge = 60 * time.Second

// haDecisionNow is the clock decisions are timed on. Test seam.
var haDecisionNow = time.Now

// errLeadershipDecisionStale: the decision's deadline has passed. It is not
// applied; the node stays revalidating.
var errLeadershipDecisionStale = errors.New("the leadership decision's deadline has passed (its evidence could be overtaken); " +
	"not applied — the node stays revalidating")

// errLeadershipClaimed: an HA transition (a role claim, a fresh enable, a
// join) or stop/shutdown happened since the attempt began. The commit is
// refused.
var errLeadershipClaimed = errors.New("an HA transition claimed this node since the leadership attempt began; the decision is not applied")

// haLeadershipAttempt is one resume attempt's claim on the decision it takes.
type haLeadershipAttempt struct {
	gen uint64 // transition generation when the attempt began
	// deadline, when non-zero, is the last moment the decision may take
	// effect (haDecisionNow clock). Zero: none (a join, which is a step down;
	// "no standby ever synced"; lease mode, where the lease decides).
	deadline time.Time
	// unconditional: ResumeAsLeader (guard == nil). Its state commits are
	// not re-checked beyond shutdown (resumeClaimedLocked), as before; its
	// config save still is, under the generation it started from.
	unconditional bool
}

// activeLeadershipAttempt is the attempt resumeLeadershipAttempt is running
// (serialized by resumeAttemptMu), read by the resume it calls.
var activeLeadershipAttempt atomic.Pointer[haLeadershipAttempt]

// beginLeadershipAttempt starts an attempt at the current generation.
func beginLeadershipAttempt() *haLeadershipAttempt {
	return &haLeadershipAttempt{gen: globalHA.transitionGen.Load()}
}

// evidenceCurrent reports whether the decision may still take effect.
func (a *haLeadershipAttempt) evidenceCurrent() error {
	if !a.deadline.IsZero() && !haDecisionNow().Before(a.deadline) { // refused AT or after the deadline
		return errLeadershipDecisionStale
	}
	return nil
}

// checkLocked is the re-check of a STATE commit. Caller holds h.mu (write).
func (a *haLeadershipAttempt) checkLocked(h *HAState) error {
	if a.unconditional {
		return nil
	}
	if h.shutdown || h.stopping {
		return errStandbyStopping // the node is going away: decided, nothing to retry
	}
	if h.transitionGen.Load() != a.gen || h.role != "" {
		return errLeadershipClaimed
	}
	return a.evidenceCurrent()
}

// haCommitKind says what a commit point changes, and so under which lock its
// re-check runs.
type haCommitKind int

const (
	// haCommitPersist writes ha_config.json: re-checked under haConfigWriteMu
	// (a leaf lock; every config writer is serialized there, and a transition
	// that bumps the generation after the check persists its own config after
	// this write).
	haCommitPersist haCommitKind = iota
	// haCommitState changes the in-memory role (expose, adopt, enter
	// standby): re-checked under HAState.mu, the lock every transition
	// writes under.
	haCommitState
)

// commitLeadershipDecision is THE commit helper: it re-checks a's decision
// atomically with apply and runs apply only if the decision still holds. For
// haCommitState apply runs with h.mu held (write); for haCommitPersist with
// haConfigWriteMu held (apply must use writeHAConfigLocked). point names the
// commit point in the log.
func commitLeadershipDecision(h *HAState, a *haLeadershipAttempt, kind haCommitKind, point string, apply func() error) error {
	var err error
	switch kind {
	case haCommitPersist:
		haConfigWriteMu.Lock()
		if h.transitionGen.Load() != a.gen {
			err = errLeadershipClaimed
		} else if err = a.evidenceCurrent(); err == nil {
			err = apply()
		}
		haConfigWriteMu.Unlock()
	default:
		h.mu.Lock()
		err = commitLeadershipDecisionLocked(h, a, point, apply)
		h.mu.Unlock()
		return err
	}
	logRefusedCommit(point, err)
	return err
}

// commitLeadershipDecisionLocked is commitLeadershipDecision's STATE commit
// for a caller that already holds h.mu (write) — the critical section of the
// transition itself (startAsStandby's precheck).
func commitLeadershipDecisionLocked(h *HAState, a *haLeadershipAttempt, point string, apply func() error) error {
	err := a.checkLocked(h)
	if err == nil {
		err = apply()
	}
	logRefusedCommit(point, err)
	return err
}

func logRefusedCommit(point string, err error) {
	if errors.Is(err, errLeadershipClaimed) || errors.Is(err, errLeadershipDecisionStale) {
		logger.Printf("HA: %s not applied: %v", point, err)
	}
}

// resumeAttemptFor is the attempt a resume commits under: the active one when
// the resume runs inside resumeLeadershipAttempt, else one that starts at gen.
// An unconditional resume (guard == nil, ResumeAsLeader) gets an attempt whose
// state commits are not re-checked (see haLeadershipAttempt.unconditional).
func resumeAttemptFor(guard func() bool, gen uint64) *haLeadershipAttempt {
	if guard == nil {
		return &haLeadershipAttempt{gen: gen, unconditional: true}
	}
	if a := activeLeadershipAttempt.Load(); a != nil {
		return a
	}
	return &haLeadershipAttempt{gen: gen}
}
