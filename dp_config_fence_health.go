package main

import (
	"sync/atomic"
	"time"
)

// CHAOS-144 — the data plane's view of its OWN epoch fence.
//
// A data plane refuses configuration from a fenced-out (demoted, "zombie")
// control plane at dpObserveEpoch (ha_fencing.go). That refusal is correct and
// deliberately fail-closed: a CP that lost leadership must not keep steering
// this node's policy. What was missing is any way for an operator to SEE it.
//
// The gap, as it stood:
//
//   - pollConfig calls dpMarkCPPollHealthy() the moment the GetConfig RPC
//     returns bytes (controlplane_client.go), BEFORE the reply is parsed,
//     cap-validated, epoch-fenced or applied. A demoted CP that still answers
//     every poll therefore keeps dpControlPlanePollFailing false forever, so
//     dp_last_known_good_config reports "control plane polling healthy" and
//     /ready's cp_poll row stays ok.
//   - fetchAndApply then refuses the payload at the fence and returns WITHOUT
//     markConfigSnapshotApplyRejected(). That omission is deliberate and
//     documented (configsnapshot_apply_health.go): a fencing refusal is a
//     leadership/epoch-topology condition, not a judgment about whether the
//     config CONTENT is valid, and the comment justifies excluding it on the
//     grounds that it is "already observable via the HA lease/fencing
//     surface".
//
// That last premise does not hold on a DATA PLANE. The HA lease/fencing
// surface belongs to the CP/HA members; a DP is not in the lease group, and
// dpLastSeenEpoch reached no DP surface at all. So the two conditions
// compounded: every DP row reported ok while the node sat permanently on stale
// policy and auth, refusing every snapshot its CP offered. The DP does not
// even move off the zombie — failover is charged only by a TRANSPORT error
// (pollConfig's c.failCount), and a CP that answers healthily never charges
// one — so the state is permanent rather than self-healing.
//
// This file makes the fence observable ON THE DATA PLANE, which is what
// configsnapshot_apply_health.go's exclusion already assumes exists. It does
// NOT fold the fence into configSnapshotApplyFailing: that exclusion is a
// recorded decision about which signal means "the content was bad", and
// conflating a topology condition into it would undo it. The fence gets its
// own signal instead.
//
// RECENCY is the point. The register has repeatedly recorded that a monotonic
// counter cannot tell one fault long ago from a hundred in the last minute
// (WK-5, CHAOS-59, CHAOS-123, CHAOS-124, CHAOS-126 R4, CHAOS-137 residual 3,
// CHAOS-142 residual 1, which handed this round forward naming exactly that
// ingredient). So the cumulative count is paired with a transition STAMP: the
// count is the magnitude of the incident, the stamp is whether it is happening
// now and for how long.

// dpConfigFenceReason is the fixed, operator-directed classification of why
// the fence is up. Fixed strings, never formatted from a received value: the
// diagnostics row is role-gated, but the epoch numbers belong in the process
// log (dpObserveEpoch already logs them), not on an API surface.
const (
	dpFenceReasonStaleEpoch = "stale_epoch"
	dpFenceReasonNoEpoch    = "no_epoch"
)

// dpConfigFenceGrace is how long the fence must have been continuously up
// before the diagnostics row escalates from warn to fail. A legitimate
// leadership change does NOT raise the fence — a promoted leader stamps a
// HIGHER epoch, which the ratchet accepts — so a refusal already means this
// node is talking to a CP that lost leadership. The window exists only for the
// handful of polls between a demotion and the new CP address list reaching
// this node: at the 30s config-poll interval that is one or two polls, and 10
// of them is the same "do not flap the fleet on a rolling restart" margin
// dpCPPollFailGrace takes (readyz_dp_health.go).
const dpConfigFenceGrace = 5 * time.Minute

var (
	// dpConfigFenceRefusals counts every snapshot/delta/heartbeat epoch
	// refusal since start. Monotonic: it is the magnitude of the incident,
	// not the current state.
	dpConfigFenceRefusals atomic.Int64

	// dpConfigFencedSince is the MONOTONIC stamp (monoNanos) of the
	// healthy→fenced transition; 0 means the fence is down.
	//
	// Monotonic, not UnixNano, for the reason readyz_dp_health.go records for
	// dpCPPollFailingSince: on the wall clock a backwards step leaves the
	// stamp in the future, time.Since goes NEGATIVE, and the grace window
	// silently holds the row at its lower severity for however far the step
	// went — the surface asserting the node is fine while its configuration
	// is frozen. A clock step must not be able to suppress this row.
	dpConfigFencedSince atomic.Int64

	// dpConfigFenceReasonV holds the most recent refusal's fixed reason
	// string. Stored as a value so the read is race-free.
	dpConfigFenceReasonV atomic.Value
)

// noteDPConfigFenceRefusal records one refusal of a received epoch stamp.
// The stamp is set on the healthy→fenced transition ONLY: the row wants
// "fenced since", not "last refused", so a sustained condition keeps its
// original start time instead of resetting on every poll.
func noteDPConfigFenceRefusal(reason string) {
	dpConfigFenceRefusals.Add(1)
	dpConfigFenceReasonV.Store(reason)
	dpConfigFencedSince.CompareAndSwap(0, monoNanos())
}

// clearDPConfigFence records that a COMPLETE payload passed the fence, so this
// node is taking configuration from its control plane again. Only
// dpObserveEpoch calls it; a stamp that is part of a payload goes through
// dpRatchetEpoch and leaves the fence up. The cumulative count is
// left alone (it is history); only the current-state stamp and reason clear.
func clearDPConfigFence() {
	dpConfigFencedSince.Store(0)
	dpConfigFenceReasonV.Store("")
}

// dpConfigFenceState reports the current fence state: whether it is up, how
// long it has been up, the cumulative refusal count and the latest reason.
func dpConfigFenceState() (fenced bool, since time.Duration, refusals int64, reason string) {
	refusals = dpConfigFenceRefusals.Load()
	reason, _ = dpConfigFenceReasonV.Load().(string)
	stamp := dpConfigFencedSince.Load()
	if stamp == 0 {
		return false, 0, refusals, reason
	}
	d := time.Duration(monoNanos() - stamp)
	if d < 0 {
		d = 0
	}
	return true, d, refusals, reason
}

// resetDPConfigFenceForTest clears the whole fence observable and restores it
// on cleanup. Package-global state that -shuffle can place anywhere, and the
// gates assert absolute values.
func resetDPConfigFenceForTest() (restore func()) {
	oldCount := dpConfigFenceRefusals.Load()
	oldSince := dpConfigFencedSince.Load()
	oldReason, _ := dpConfigFenceReasonV.Load().(string)
	dpConfigFenceRefusals.Store(0)
	dpConfigFencedSince.Store(0)
	dpConfigFenceReasonV.Store("")
	return func() {
		dpConfigFenceRefusals.Store(oldCount)
		dpConfigFencedSince.Store(oldSince)
		dpConfigFenceReasonV.Store(oldReason)
	}
}
