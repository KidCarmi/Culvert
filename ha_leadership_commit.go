package main

// ha_leadership_commit.go — ADR-0064 part C, the uniform commit rule.
//
// A leadership decision is taken on evidence (a standby's poll, a probe of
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
//   - for a state commit, under HAState.mu: no role is held and shutdown has
//     not begun;
//   - for a legacy decision, its evidence is still current: not older than
//     haDecisionMaxAge, and the poll it rests on (if any) not spent.
//
// A refused commit has no effect. A decision that is merely too OLD is
// discarded and the attempt starts over from fresh evidence (a new probe);
// it is never applied late.
//
// Commit points (each calls commitLeadershipDecision):
//   - joinPromotedPeer: adopt the peer and its token, enter standby
//     (startAsStandbyChecked runs the check inside its own critical section);
//   - persistAssertedScope: persist the asserted scope;
//   - resumeAsLeader: persist the resumed config (persistResumeBeforeExposure),
//     commit a staged lease grant (commitResumeGrant), expose the leader role,
//     and — lease mode — adopt the config and enter standby against a foreign
//     fence holder.
// resumeLeadershipAttempt and assertLegacyLeadership commit nothing directly:
// they decide and call the above.

import (
	"errors"
	"sync/atomic"
	"time"
)

// haDecisionMaxAge bounds how old a legacy decision's evidence may be when it
// takes effect. It must be well inside haStartingGrace (5 min): while a
// revalidating leader resumes, its standby is held off by "starting" /
// "proving" answers for at most that grace and may then promote. A decision
// applied later than the grace could expose a role beside a peer that
// promoted in the meantime. 60 s is a fifth of the grace — room for the
// in-process steps of a resume (a config save, a snapshot publish) on a
// healthy disk, and far from the bound a stalled disk would cross. The probe
// itself does not count against it: the evidence is timed from when the
// probe answered (or the standby polled).
const haDecisionMaxAge = 60 * time.Second

// haDecisionNow is the clock decisions are timed on. Test seam.
var haDecisionNow = time.Now

// haDecisionRestarts bounds how many times one resume attempt starts over
// after a stale decision before it leaves the node gated for the retry loop.
const haDecisionRestarts = 2

// errLeadershipDecisionStale: the decision is older than haDecisionMaxAge or
// the evidence it rests on is spent. Discarded; the attempt starts over.
var errLeadershipDecisionStale = errors.New("the leadership decision is no longer current (its evidence is too old); " +
	"discarded — the attempt starts over from fresh evidence")

// errLeadershipClaimed: an HA transition (a role claim, a fresh enable, a
// join) or shutdown happened since the attempt began. The commit is refused.
var errLeadershipClaimed = errors.New("an HA transition claimed this node since the leadership attempt began; the decision is not applied")

// haLeadershipAttempt is one resume attempt's claim on the decision it takes.
type haLeadershipAttempt struct {
	gen uint64 // transition generation when the attempt began
	// legacy: the decision rests on legacy evidence and is bounded by
	// haDecisionMaxAge. False for a lease-mode resume (the lease is the
	// authority and has its own checks) and for an unconditional resume.
	legacy    bool
	decidedAt time.Time // when the evidence the decision rests on was observed
	pollAt    time.Time // the standby poll it rests on, if any
	// unconditional: ResumeAsLeader (guard == nil). Its state commits are
	// not re-checked beyond shutdown (resumeClaimedLocked), as before; its
	// config save still is, under the generation it started from.
	unconditional bool
	stale         atomic.Bool
}

// activeLeadershipAttempt is the attempt resumeLeadershipAttempt is running
// (serialized by resumeAttemptMu), read by the resume it calls.
var activeLeadershipAttempt atomic.Pointer[haLeadershipAttempt]

// beginLeadershipAttempt starts an attempt at the current generation.
func beginLeadershipAttempt() *haLeadershipAttempt {
	return &haLeadershipAttempt{gen: globalHA.transitionGen.Load()}
}

// decided records the evidence a legacy decision rests on.
func (a *haLeadershipAttempt) decided(at, pollAt time.Time) {
	a.legacy, a.decidedAt, a.pollAt = true, at, pollAt
}

// evidenceCurrent reports whether a legacy decision may still take effect.
func (a *haLeadershipAttempt) evidenceCurrent() error {
	if !a.legacy {
		return nil
	}
	if haDecisionNow().Sub(a.decidedAt) > haDecisionMaxAge {
		a.stale.Store(true)
		return errLeadershipDecisionStale
	}
	if !a.pollAt.IsZero() {
		legacyAuthority.mu.Lock()
		spent := legacyAuthority.standbyPollAt.IsZero()
		legacyAuthority.mu.Unlock()
		if spent {
			a.stale.Store(true)
			return errLeadershipDecisionStale
		}
	}
	return nil
}

// checkLocked is the re-check of a STATE commit. Caller holds h.mu (write).
func (a *haLeadershipAttempt) checkLocked(h *HAState) error {
	if a.unconditional {
		return nil
	}
	if h.shutdown || h.stopping || h.transitionGen.Load() != a.gen || h.role != "" {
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
