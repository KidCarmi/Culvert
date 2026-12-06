package main

// ha_lease_recovery.go — CHAOS-55: the way BACK from an unfenced leader.
//
// ADR-0005 gave the fencing lease three exits from write authority — denied on
// promotion, denied on resume, and self-fenced by the keepalive — and a way
// back from exactly one of them (a demoted leader with recorded resync material
// re-enters standby, where the standby loop can eventually re-promote). The
// other two dead-ended:
//
//	acquireLeaseForResume returned FALSE on the first transport error. Its 45 s
//	budget (haResumeGhostWait) was spent only on waiting out our OWN previous
//	process's ghost lease — the one denial shape that is not a fault. The fault
//	that actually happens, an unreachable backend, got zero patience. That is
//	the boot-order case: on a host reboot the container runtime starts culvert
//	and etcd concurrently, and a few seconds of "connection refused" was enough.
//
//	ResumeAsLeader then asserted role="leader" with leaseEpoch=0. WriteAllowed()
//	is false in that state, and startLeaseKeepalive() no-ops on a zero epoch, so
//	NOTHING in the process ever called Acquire again. The node served reads
//	forever, reported culvert_ha_role=1 exactly like a healthy leader, and could
//	not issue a certificate, accept a revocation, or publish a config snapshot
//	until an operator noticed and restarted it (register row HA-7).
//
// Two changes close it, and the split between them is deliberate:
//
//  1. acquireLeaseForResume now spends its EXISTING budget on transport errors
//     too (resumeAcquireRound below classifies the round). No new state, and it
//     alone covers the common case — etcd a few seconds behind us at boot.
//
//  2. When the budget is exhausted the node still takes the read-only leader
//     role, but now arms a background recovery loop. Recovery is bounded in
//     RATE, never in ATTEMPTS: giving up would reinstate exactly the dead end
//     this file exists to remove, and the retry is never silent (rate-limited
//     log, alert on entry and on recovery, four metrics).
//
// The safety rule the loop must not break: **it may complete an interrupted
// resume, but it must never override the fence.** Acquire is denied while
// anyone else holds the lease, so it cannot take leadership from a live peer.
// But a denial is not enough on its own — if a peer took the lease while we
// were blind, our config may now be arbitrarily stale, and quietly waiting for
// that peer to die so we can take over would make a stale node authoritative.
// So the loop READS before it acquires, and an observed foreign holder is
// terminal: this node demotes and routes any future promotion through the
// standby machinery, where the freshness and hysteresis gates already live
// (ha_failover.go). Recovery deliberately owns the "nothing changed while we
// were blind" case and nothing more.

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/halease"
)

const (
	// haLeaseRecoveryMinBackoff / haLeaseRecoveryMaxBackoff bound the
	// re-acquire cadence. The floor keeps a fast recovery fast (the common
	// case is a backend that is seconds away from ready); the ceiling keeps a
	// long outage cheap — one RPC per node per 30 s against an etcd that is
	// already struggling.
	haLeaseRecoveryMinBackoff = 1 * time.Second
	haLeaseRecoveryMaxBackoff = 30 * time.Second
	// haLeaseRecoveryJitter is the fraction of the backoff randomised each
	// round. Every CP in a fleet restarts together after a site-wide power
	// event, so a fixed cadence would have them all hit the recovering
	// backend on the same tick (the WK-13 thundering-herd shape).
	haLeaseRecoveryJitter = 0.2
	// haLeaseRecoveryLogInterval rate-limits the "still trying" line. The
	// first failure of an episode logs immediately; the magnitude lives in
	// culvert_ha_lease_reacquire_attempts_total (CHAOS-54's rule).
	haLeaseRecoveryLogInterval = 60 * time.Second
	// haLeaseResumeRetryBackoff is the transport-error retry cadence inside
	// acquireLeaseForResume.
	haLeaseResumeRetryBackoff = 2 * time.Second
	// haResumeUnreachableWait bounds how long a resume BLOCKS waiting for an
	// unreachable fencing backend, and it is deliberately much shorter than
	// haResumeGhostWait (45 s).
	//
	// ResumeAsLeader runs inside initCluster, which is ordered BEFORE the root
	// CA, the policy engine, the proxy listener and the admin UI. Time spent
	// here is time the SECURE WEB GATEWAY DATA PLANE is not serving — and an
	// etcd outage must never cost the data path availability, because the fence
	// governs control-plane writes and nothing else. So the resume absorbs the
	// short race it exists for (etcd a few seconds behind us at boot) and hands
	// anything longer to the background loop, which costs the boot nothing.
	//
	// The ghost budget stays 45 s: that wait is for a condition with a KNOWN,
	// self-clearing expiry (one lease TTL), and it is pre-existing behaviour.
	haResumeUnreachableWait = 5 * time.Second
)

// haLeaseComponent labels contained recovery-loop panics in the crash plane.
const haLeaseComponent = "ha-lease-recovery"

// recoveryPollCeiling bounds how long the loop may go between looks at the
// fence, and it is a CORRECTNESS bound, not a tuning knob.
//
// Codex review of PR #1223 (P1): a free lease proves nobody holds it NOW; it
// does not prove nobody held it since we last looked. A peer can acquire, take
// configuration changes, crash, and have its lease expire — and if all of that
// fits between two of our observations we see only "free" and re-acquire as a
// stale leader, reverting the peer's writes.
//
// etcd keeps a holder's key until its lease expires, i.e. for at least one full
// TTL after the holder stops renewing. So a peer's key is VISIBLE for ≥ TTL,
// and looking at least once per TTL makes a completed-and-vanished tenure
// impossible to miss. Half the TTL leaves margin for one slow round trip.
//
// An unknown TTL falls back to the smallest the startup path accepts
// (haLeaseMinTTLSec), because the safe direction for an unknown is to poll MORE
// often. The result is never below haLeaseRecoveryMinBackoff, and never above
// haLeaseRecoveryMaxBackoff.
//
// The cost is bounded and small: at the default 10 s TTL this is one RPC per
// 5 s per unfenced node, which is LESS traffic than the keepalive
// (validFor/3, capped at haLeaseMaxTick=2 s) that a healthy leader already
// runs against the same backend.
//
// **This does not make recovery unconditionally safe** — see §23.5 / register
// row HA-19: it closes the gap between two SUCCESSFUL observations, but a
// partition in which we cannot reach etcd while a peer can is a blind period we
// cannot bound from here, and choosing what to do after one is a
// safety-vs-availability posture question recorded for an owner.
func (h *HAState) recoveryPollCeiling() time.Duration {
	h.mu.RLock()
	ttl := h.leaseTTL
	h.mu.RUnlock()
	if ttl <= 0 {
		ttl = time.Duration(haLeaseMinTTLSec) * time.Second
	}
	ceiling := ttl / 2
	if ceiling < haLeaseRecoveryMinBackoff {
		ceiling = haLeaseRecoveryMinBackoff
	}
	if ceiling > haLeaseRecoveryMaxBackoff {
		ceiling = haLeaseRecoveryMaxBackoff
	}
	return ceiling
}

// statHALeaseReacquireAttempts counts recovery Acquire/Read rounds that did not
// restore write authority. It is the magnitude behind the rate-limited log.
var statHALeaseReacquireAttempts atomic.Int64

// statHALeaseReacquired counts completed recoveries (unfenced → write authority
// restored without an operator).
var statHALeaseReacquired atomic.Int64

// ── The resume acquire, with its budget spent on the right fault ────────────

// resumeOutcome classifies one resume-acquire round. acquireLeaseForLeadership
// collapses grant/denial/error into a bool, which is right for its callers but
// loses exactly the distinction the resume path needs: a DENIAL by a live
// foreign holder is a decision (stop), an unreachable backend is an absence of
// one (retry).
type resumeOutcome int

const (
	resumeGranted       resumeOutcome = iota // the lease is ours
	resumeForeign                            // another node holds it — a real fence decision
	resumeOwnGhost                           // our own previous process still holds it
	resumeUnknown                            // backend unreachable — we learned nothing
	resumeRaceRetryable                      // free on read but denied on acquire (or vice versa)
)

// resumeAcquireRound performs ONE Acquire and classifies the outcome from the
// backend's own atomic answer.
//
// It used to classify from a FOLLOW-UP Read, which lost the race Codex found in
// review of PR #1223: `Provider.Acquire` reports a denial as
// `(false, status, nil)` with the holder it saw inside the transaction, but the
// bool wrapper discarded it, so this had to read again — and a foreign holder
// whose lease expired between the two calls read back as free. The denial was
// then downgraded to `resumeRaceRetryable`, erasing the one observation that
// says this node must not lead. Taking the transaction's own view removes the
// window entirely and costs one RPC less.
func (h *HAState) resumeAcquireRound() (resumeOutcome, halease.Status, leaseGrantEvidence) {
	h.mu.RLock()
	id := h.leaseCandidateID
	h.mu.RUnlock()

	granted, st, ev, err := h.acquireLeaseAttempt("leader resume", true)
	switch {
	case granted:
		return resumeGranted, st, ev
	case err != nil:
		return resumeUnknown, halease.Status{}, leaseGrantEvidence{}
	case st.Holder == id:
		return resumeOwnGhost, st, leaseGrantEvidence{}
	case st.Holder != "":
		return resumeForeign, st, leaseGrantEvidence{}
	default:
		// Denied, but the transaction saw no holder: the etcd provider's
		// holder-vanished-between-evaluation-and-range branch. Retryable.
		return resumeRaceRetryable, st, leaseGrantEvidence{}
	}
}

// ── The background recovery loop ────────────────────────────────────────────

// leaseRecoveryActive reports whether the re-acquire loop is armed. Surfaced on
// /healthz and /api/cluster/ha so "read-only and working on it" is
// distinguishable from "read-only and stuck".
func (h *HAState) leaseRecoveryActive() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.leaseRecoveryCh != nil
}

// startLeaseRecovery arms the re-acquire loop for a leader that holds the role
// but not the fence. No-op in legacy mode, when the fence IS held, when a loop
// is already running, or while Stop() is joining (the startLeaseKeepalive
// contract — a goroutine spawned now would hold a channel the in-flight
// stopLoops already missed, deadlocking the join).
func (h *HAState) startLeaseRecovery() {
	h.mu.Lock()
	if h.lease == nil || h.leaseEpoch != 0 || h.role != "leader" || h.leaseRecoveryCh != nil || h.stopping || h.shutdown {
		h.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	h.leaseRecoveryCh = stop
	// wg.Add INSIDE the lock: atomic with the stopping check above (an Add
	// racing Stop()'s Wait at counter 0 is WaitGroup misuse — see Stop).
	h.wg.Add(1)
	h.mu.Unlock()

	logger.Printf("HA: lease recovery ARMED — retrying the fencing acquire in the background " +
		"(this node serves READ-ONLY until the fence is held; no operator action required)")
	go func() {
		defer h.wg.Done()
		h.leaseRecoveryLoop(stop)
	}()
}

// stopLeaseRecovery halts the re-acquire loop (idempotent).
func (h *HAState) stopLeaseRecovery() {
	h.mu.Lock()
	if h.leaseRecoveryCh != nil {
		close(h.leaseRecoveryCh)
		h.leaseRecoveryCh = nil
	}
	h.mu.Unlock()
}

// clearLeaseRecoveryHandle drops the loop's own channel handle on exit without
// closing it (the loop is the one returning). Closing here would double-close
// when stopLeaseRecovery races the loop's own exit.
func (h *HAState) clearLeaseRecoveryHandle(stop chan struct{}) {
	h.mu.Lock()
	if h.leaseRecoveryCh == stop {
		h.leaseRecoveryCh = nil
	}
	h.mu.Unlock()
}

func (h *HAState) leaseRecoveryLoop(stop chan struct{}) {
	defer h.clearLeaseRecoveryHandle(stop)

	backoff := haLeaseRecoveryMinBackoff
	ceiling := h.recoveryPollCeiling()
	started := time.Now()
	var lastLog time.Time
	var suppressed int

	for {
		done := h.leaseRecoveryRound(started, &lastLog, &suppressed)
		if done {
			return
		}
		statHALeaseReacquireAttempts.Add(1)
		if !haSleepInterruptible(stop, jitterDuration(backoff, haLeaseRecoveryJitter)) {
			return // Stop() — the node is going away, still read-only. Correct.
		}
		// Backs off, but never past the ceiling: that bound is what keeps a
		// peer's entire tenure from fitting between two observations, so it is
		// a correctness limit rather than a politeness one (recoveryPollCeiling).
		backoff *= 2
		if backoff > ceiling {
			backoff = ceiling
		}
	}
}

// leaseRecoveryRound runs ONE recovery attempt under a panic guard, returning
// true when the loop must exit.
//
// CHAOS-24 note, and it lands the OPPOSITE way from leaseRenewRound: a panic in
// the keepalive is dangerous to contain, because containment there would let a
// node keep write authority it is no longer confirming. Here the node has NO
// write authority to extend — a panicking round is simply a round that did not
// recover, so containing it and backing off is strictly fail-closed. The cost
// of NOT containing it is a process crash on a node that is already degraded,
// which helps nobody. The contained round is reported (crash record +
// culvert_crash_records_total{component="ha-lease-recovery"}) and charged to
// the attempt counter like any other failed round.
func (h *HAState) leaseRecoveryRound(started time.Time, lastLog *time.Time, suppressed *int) (done bool) {
	if panicked := runGuarded(haLeaseComponent, func() {
		done = h.leaseRecoveryAttempt(started, lastLog, suppressed)
	}); panicked {
		return false
	}
	return done
}

func (h *HAState) leaseRecoveryAttempt(started time.Time, lastLog *time.Time, suppressed *int) (done bool) {
	h.mu.RLock()
	p, id, role, epoch := h.lease, h.leaseCandidateID, h.role, h.leaseEpoch
	h.mu.RUnlock()
	// The state that armed us is gone (an operator promoted/demoted this node,
	// HA was disabled, or a concurrent path already took the fence). Nothing
	// left to recover.
	if p == nil || role != "leader" || epoch != 0 {
		return true
	}

	// ONE atomic Acquire, and the fence's own answer decides.
	//
	// This used to Read first and only then Acquire. The read was how this loop
	// learned WHO held the lease, because the bool wrapper threw that away — but
	// `Provider.Acquire` is a single transaction that already reports the holder
	// when it denies, so the extra round trip bought no information and opened
	// the window Codex found in review (a foreign holder expiring between the
	// read and the acquire). Detection is unchanged: Acquire cannot succeed
	// while anyone else holds the lease, so a grant IS proof the fence was free,
	// and a denial carries the holder that made it so.
	// ADR-0064 part D6c/D6d: a recovery grant replaces the lease history, so
	// it is recorded as pending first (not recorded: nothing is acquired this
	// round, an error, retried), and the history it replaced decides whether
	// the running leader arms in place before its write authority returns.
	granted, st, ev, err := h.acquireLeaseAttempt("lease recovery", true)
	switch {
	case err != nil:
		// The truth is unknown, so we take nothing. Note a failing backend
		// cannot have granted the lease to a peer either.
		h.logRecoveryProgress(started, lastLog, suppressed, fmt.Sprintf("fencing backend unreachable: %v", err))
		return false
	case !granted && st.Holder != "" && st.Holder != id:
		h.handleForeignFenceHolder(st.Holder, st.Epoch)
		return true
	case !granted:
		// Denied with no holder in the transaction's view, or pinned by our own
		// previous process's ghost. Both retry.
		h.logRecoveryProgress(started, lastLog, suppressed, "acquire not granted (retrying)")
		return false
	}
	if !h.recoveryArming(ev) {
		h.clearLeaseGrant(true) // the decision is not durable: abandon the grant unexposed
		h.logRecoveryProgress(started, lastLog, suppressed, "the publication gate could not be armed (retrying)")
		return false
	}
	if !h.completeLeaseRecovery(started, *suppressed) {
		// The new epoch could not be committed into the snapshot (or the
		// grant was lost first), so it was not installed: still read-only, and
		// the loop retries (the grant expires unkept; a later round acquires
		// afresh).
		h.logRecoveryProgress(started, lastLog, suppressed, "the config snapshot could not carry the new fencing epoch (retrying)")
		return false
	}
	return true
}

// completeLeaseRecovery installs the recovered grant: the term collapses into
// the new epoch (ADR-0005 Finding 6 — the same rule every other grant path
// follows), the config is re-persisted so a further restart resumes on the
// current epoch, and the keepalive starts. Recovery is announced on EVIDENCE —
// a landed grant — never on elapsed time (the ca_health.go / storage_health.go
// rule).
//
// It installs the grant first (commitGrant, then exposeGrantLocked: a
// snapshot stamped with the new epoch commits, and only then is the epoch
// advertised); a refused install returns false and the loop retries, still
// read-only.
//
// Note the ordering: the grant is installed at the top of this function (that
// is what makes WriteAllowed true), and the recovering flag drops a beat later
// when the loop returns. A scrape landing in between sees write_authority=1
// with lease_recovering=1. That is deliberate — authority first, bookkeeping
// second is the safe direction — and it is harmless, because the alertable
// condition is `unfenced=1 AND recovering=0` and unfenced is already 0 here.
//
// It reports whether the loop is done: the grant was installed, or the state
// that armed recovery is gone. leaseRecoveryAttempt read that state (an
// unfenced leader) BEFORE its Acquire, and the Acquire and the commit both
// block; an HA transition landing meanwhile (a re-entry into standby, a fence
// taken by another path) must not have a recovered epoch installed over it.
// So it is re-checked under h.mu before the commit (no snapshot is stamped
// for a state that is gone) and again atomically with the exposure, and a
// grant recovered for a state that no longer exists is abandoned unexposed.
func (h *HAState) completeLeaseRecovery(started time.Time, suppressed int) bool {
	h.mu.Lock()
	disarmed := h.recoveryDisarmedLocked()
	h.mu.Unlock()
	if disarmed {
		return true
	}
	// The grant is installed — its epoch advertised, write authority back —
	// only after a snapshot stamped with it commits, outside h.mu, while the
	// keepalive renews the staged grant (ha_epoch_commit.go).
	h.startLeaseKeepalive()
	staged, err := h.commitGrant(haTransitionRecovery)
	if err != nil {
		return false
	}
	h.mu.Lock()
	if h.recoveryDisarmedLocked() {
		h.mu.Unlock()
		return true
	}
	if page, err := h.exposeGrantLocked(haTransitionRecovery, staged); err != nil {
		h.mu.Unlock()
		page.dispatch() // off h.mu (haDeferredPage)
		return false
	}
	h.term = termFromEpoch(h.leaseEpoch)
	epoch := h.leaseEpoch
	cfg, gen := h.snapshotConfigLocked(), h.transitionGen.Load()
	h.mu.Unlock()
	_ = h.saveConfigIfCurrent(cfg, gen) // dropped if the role changed meanwhile: that transition persists its own
	h.startLeaseKeepalive()

	statHALeaseReacquired.Add(1)
	elapsed := time.Since(started).Round(time.Second)
	if suppressed > 0 {
		logger.Printf("HA: RECOVERED — fencing lease re-acquired after %s (epoch=%d, term=%d); "+
			"write authority is back, %d further failure log lines were suppressed during the episode",
			elapsed, epoch, epoch, suppressed)
	} else {
		logger.Printf("HA: RECOVERED — fencing lease re-acquired after %s (epoch=%d, term=%d); write authority is back",
			elapsed, epoch, epoch)
	}
	go alerts.Fire("ha_lease_reacquired", alerts.Payload{
		Event:  "ha_lease_reacquired",
		Detail: "unfenced leader re-acquired the fencing lease and regained write authority",
		Source: "ha",
	})
	return true
}

// recoveryDisarmedLocked reports whether the state that armed recovery (an
// unfenced leader) is gone, or process shutdown began; if so it abandons the
// recovered, staged grant, which then lapses unkept: no epoch is installed
// and no leader config re-persisted (Codex review of #1556). Caller holds
// h.mu (write).
func (h *HAState) recoveryDisarmedLocked() bool {
	if h.role == "leader" && h.leaseEpoch == 0 && !h.shutdown {
		return false
	}
	h.abandonGrantLocked()
	logger.Printf("HA: lease recovery stands down — this node's HA state changed while the fence was being re-acquired "+
		"(role %q, shutting down %v); the recovered grant is not installed and lapses unkept", sanitizeLog(h.role), h.shutdown)
	return true
}

// handleForeignFenceHolder handles the one outcome recovery must never paper
// over: while this node was unfenced, another node took the lease. It is the
// leader now, this node's persisted role is stale, and so — potentially — is
// every byte of its config.
//
// The decision is LATCHED: the loop exits and never acquires again, even if
// that holder later disappears. Quietly waiting for a live leader to die and
// then taking over with state of unknown age is exactly what the freshness gate
// (ha_failover.go) exists to prevent, and recovery must not route around it.
// Any future promotion belongs to the standby machinery, which owns both that
// gate and the hysteresis one.
//
// The disposition mirrors the SHIPPED ADR-0005 S4/S2 decision for a resume
// denied by a live holder, deliberately rather than inventing a third stance:
// resync from the recorded ex-standby when the material exists, and otherwise
// keep the read-only leader role with a CRITICAL alert — the "operator, come
// look" state for a topology with a foreign leader and nowhere to resync from.
func (h *HAState) handleForeignFenceHolder(holder string, epoch int64) {
	h.mu.Lock()
	if h.role != "leader" {
		h.mu.Unlock()
		return
	}
	// The hysteresis clock starts here as well as on a self-fence: this node
	// just discovered it lost leadership, and an immediate auto-repromotion
	// against a freshly-elected peer is precisely the churn haRepromoteCooldown
	// exists to prevent.
	h.lastSelfFence = time.Now()
	h.mu.Unlock()

	logger.Printf("HA: the fencing lease is held by %q (epoch=%d) while this node was unfenced — "+
		"another node is the leader; this node stops trying to re-acquire (its state may be stale)",
		sanitizeLog(holder), epoch)

	// StartAsStandby (inside enterStandbyResync) already flips the role, clears
	// the promote guard and persists — nothing to duplicate here beyond the
	// transition record and the alert.
	err := h.enterStandbyResync("foreign fence holder observed")
	if errors.Is(err, errStandbyStopping) {
		// The process is stopping: nothing to resync, and nothing an
		// operator must act on — no CRITICAL page.
		logger.Printf("HA: a foreign fence holder was observed while this node is stopping — not re-entering standby")
		return
	}
	if err == nil {
		globalHAFailoverRing.Load().record("leader", "standby",
			"fence taken by another node while unfenced", epoch, time.Now())
		go alerts.Fire("ha_self_fenced", alerts.Payload{
			Event:  "ha_self_fenced",
			Detail: "unfenced leader observed another node holding the fencing lease and re-entered standby",
			Source: "ha",
		})
		return
	}

	logger.Printf("HA: CRITICAL — another node holds the fencing lease and no resync target/material is " +
		"recorded; this node keeps the leader role READ-ONLY and will NOT re-acquire. Operator action " +
		"required (ADR-0005 S2 stance).")
	go alerts.Fire("ha_resume_unfenced", alerts.Payload{
		Event: "ha_resume_unfenced",
		Detail: "another node holds the fencing lease and no resync target is recorded; " +
			"this node is read-only and has stopped attempting recovery",
		Source: "ha",
	})
}

// logRecoveryProgress emits the first failure of an episode immediately, then at
// most one line per haLeaseRecoveryLogInterval, counting what it suppressed so
// the recovery line can name the magnitude. A recovery loop that logged every
// round would, at the 1 s floor, be the CHAOS-54 log flood in a slower costume.
func (h *HAState) logRecoveryProgress(started time.Time, lastLog *time.Time, suppressed *int, detail string) {
	now := time.Now()
	if !lastLog.IsZero() && now.Sub(*lastLog) < haLeaseRecoveryLogInterval {
		*suppressed++
		return
	}
	*lastLog = now
	logger.Printf("HA: still UNFENCED after %s — %s (serving read-only; retrying in the background)",
		now.Sub(started).Round(time.Second), sanitizeLog(detail))
}

// ── Shared helpers ──────────────────────────────────────────────────────────

// haSleepInterruptible sleeps for d unless stop closes first. Returns false when
// it was interrupted — the CHAOS-54 rule: a shutdown must never have to wait out
// a backoff.
func haSleepInterruptible(stop <-chan struct{}, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stop:
		return false
	case <-t.C:
		return true
	}
}

// jitterDuration spreads d by ±frac so a fleet restarting together does not
// converge on one cadence against a recovering backend.
func jitterDuration(d time.Duration, frac float64) time.Duration {
	if d <= 0 || frac <= 0 {
		return d
	}
	span := float64(d) * frac
	off := (rand.Float64()*2 - 1) * span // #nosec G404 -- fleet spread, not crypto
	out := d + time.Duration(off)
	if out < time.Millisecond {
		out = time.Millisecond
	}
	return out
}

// haLeaseConfigured reports whether a fencing backend is armed on the global HA
// state — the gate for every lease metric below. A `culvert_ha_write_authority 0`
// on a node that never had a fence is indistinguishable from a broken one, and
// the documented paging rule is `== 0` (the CHAOS-54 rule).
func haLeaseConfigured() bool { return globalHA.leaseConfigured() }

// resetHALeaseRecoveryStatsForTest zeroes the process-global recovery counters
// so a test can assert on absolute values. The suite runs under
// `-count=2 -shuffle=on`, where a cumulative counter is a guaranteed flake.
func resetHALeaseRecoveryStatsForTest() {
	statHALeaseReacquireAttempts.Store(0)
	statHALeaseReacquired.Store(0)
}
