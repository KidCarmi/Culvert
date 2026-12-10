package main

// ha_epoch_commit.go — CHAOS-71: a fencing epoch is advertised only once a
// snapshot stamped with it has committed (Codex P1 4299814297 on #1556).
//
// Every authority-gaining HA transition (enable, resume, promote, lease
// recovery) acquires a grant with a new epoch E. Data Planes ratchet to the
// highest epoch they hear — on a heartbeat, an issuance response or a
// snapshot — and reject any snapshot stamped below it. So E must never reach
// them before a committed snapshot carries it: a node that advertised E while
// its committed snapshot kept the old epoch would freeze every existing DP on
// stale policy and leave fresh DPs unable to initialize. That is what
// happened when the restamp to E rode in the SAME commit as the transition's
// new CP address list and that commit was rejected (the added HA addresses
// pushed the snapshot past snapshotWireBudget).
//
// The industry-standard fencing order, which this file implements:
//
//  1. acquireLeaseAttempt only STAGES the grant (grantEpoch). Nothing reads it
//     as the node's epoch, and it confers no write authority.
//  2. commitGrant commits the COMMITTED snapshot, content unchanged,
//     restamped with E (ConfigStore.RestampFenceEpoch). Its size is the prior
//     committed size plus the epoch digits, so it fits whenever the prior
//     snapshot did. During this commit the stamp mirror already reads E, so a
//     concurrent publish cannot commit the old epoch after it. "Nothing
//     published yet" is not success (Codex P1 4302217586 on #1645): a Control
//     Plane whose initial publish was rejected has no snapshot to carry E, so
//     the transition is refused (step 4). The one exception is a promote,
//     whose Control Plane activation (onPromote) makes the first publish,
//     stamped E by the mirror: it is preflighted before the listener starts.
//  3. exposeGrantLocked re-verifies, atomically with every commit, that the
//     committed snapshot carries E — the rule itself, whatever the path to
//     it — and only then does leaseEpoch become E: the heartbeat, issuance,
//     /healthz, keepalive and write authority follow. The caller then takes
//     its role, and the topology writer publishes the new address list as an
//     ordinary owned address publish — latched, retried and paged once per
//     episode on its own. If the list does not fit, that is a stale failover
//     hint; the node still leads with correct fencing.
//  4. On failure (the base itself no longer fits, or the commit race was lost
//     every attempt) E is never advertised, the stamp mirror reverts, and the
//     transition fails closed on LEADERSHIP, not on fencing: enable errors
//     with no role, promote stays standby, lease recovery stays a read-only
//     leader and retries, and a boot resume takes the ADR-0005 S2 read-only
//     leader stance (role kept, no write authority, issuance refused). The
//     refusal pages config_snapshot_rejected once per episode, dispatched
//     after h.mu is released (haDeferredPage). The staged
//     grant is left to its TTL: ADR-0005 has no Release primitive.
//  5. A grant lost AFTER its commit (the keepalive drops it before exposure)
//     leaves a committed E that nothing advertises. The mirror leaves E for
//     configEpochLocked (abandonGrantLocked). Under an HA role that is S3's
//     zombie 0: Data Planes that fetched E wait, fail closed, for the real
//     leader's higher epoch. With no HA role (a failed enable) it is the
//     role-less floor, E itself, so the HA-off node's Data Planes keep
//     accepting its config (owner decision on Codex P1 4302435329 of #1645,
//     recorded in ADR-0005's implementation notes). A lost grant is NOT the
//     refusal of step 4 (grantLost, Codex P1 4302926142 of #1645): nothing
//     is paged, and a resume becomes an unfenced leader with CHAOS-55
//     recovery armed, as for any unknown fence. A promote that loses it after
//     onPromote also undoes the activation (undoPromoteActivation).
//
// TestChaos71_Wall_FencingEpochIsAdvertisedOnlyAfterItsCommit pins the order.

import (
	"errors"
	"fmt"
)

// haTransitionRecovery labels the CHAOS-55 lease-recovery grant.
const haTransitionRecovery = "ha_lease_recovery"

// errNoStagedGrant: an install with a lease configured but no grant staged —
// the keepalive dropped it before the commit began. A lost grant.
var errNoStagedGrant = fmt.Errorf("%w: no staged fencing-lease grant to install", errGrantLost)

// haRestampFenceEpoch commits the committed snapshot restamped with the
// current stamp epoch. Test seam.
var haRestampFenceEpoch = func() error { return globalConfigStore.RestampFenceEpoch() }

// haKeepEpochStampIfCommitted reports whether the committed snapshot carries
// epoch e and, if not, runs revert atomically with every commit. Test seam.
var haKeepEpochStampIfCommitted = func(e int64, revert func()) bool {
	return globalConfigStore.keepEpochStampIfCommitted(e, revert)
}

// haRevertEpochStamp runs revert under the store lock, atomically with every
// commit; committed reports whether the committed snapshot carries epoch e.
// Test seam.
var haRevertEpochStamp = func(e int64, revert func(committed bool)) {
	globalConfigStore.revertEpochStamp(e, revert)
}

// errNoSnapshotToRestamp: the store has published nothing, so no commit can
// carry a new fencing epoch (RestampFenceEpoch).
var errNoSnapshotToRestamp = errors.New("no committed config snapshot to carry the new fencing epoch (the initial publish was rejected or has not run)")

// errEpochNotCommitted: at exposure, the committed snapshot does not carry
// the grant's epoch.
var errEpochNotCommitted = errors.New("no committed config snapshot carries the new fencing epoch")

// haPreflightFirstPublish runs the commit-time gates over the first publish a
// promote's Control Plane activation will make (CurrentConfigSnapshot,
// stamped with the in-flight epoch), committing nothing. Test seam.
var haPreflightFirstPublish = func() error { return preflightFirstPublish(CurrentConfigSnapshot()) }

// commitGrant is the first half of every install: it commits the snapshot
// stamped with the staged grant's epoch and leaves that epoch UNADVERTISED,
// with the stamp mirror on it, until exposeGrantLocked installs it or
// abandonGrantLocked drops it. Returns the epoch to expose (0: nothing to
// expose). A refusal is paged, and the staged grant is abandoned. A store
// that has published nothing is a refusal, except for a promote whose
// activation's first publish passes the preflight; that publish, like every
// path here, is verified to have committed by exposeGrantLocked.
//
// The caller must NOT hold h.mu, and should have started the keepalive on the
// staged grant: the commit marshals a snapshot of up to snapshotWireBudget,
// and nothing that long may run under h.mu, where it would block lease
// renewal (Codex review of #1556; TestChaos71_Wall_NoSnapshotPublishUnderTheHALock).
// h.mu is taken only to read the grant and set the stamp, and afterwards for
// the compare-only keep-or-revert decision.
func (h *HAState) commitGrant(transition string) (int64, error) {
	h.mu.Lock()
	e := h.grantEpoch
	switch {
	case h.lease == nil:
		h.mu.Unlock()
		return 0, nil // legacy mode: no fencing epoch
	case e == 0:
		installed := h.leaseEpoch != 0
		h.mu.Unlock()
		if installed {
			return 0, nil // a concurrent transition already installed this process's grant
		}
		return 0, errNoStagedGrant
	}
	stamping := h == haTopologySource() // otherwise this HAState's epoch stamps no snapshot
	if stamping {
		h.stampEpoch = e
		h.syncFenceEpochLocked()
	}
	h.mu.Unlock()
	if !stamping {
		return e, nil
	}
	err := haRestampFenceEpoch() // the marshal and commit: outside h.mu
	if errors.Is(err, errNoSnapshotToRestamp) && transition == haTransitionPromote {
		// A promote's first publish is its Control Plane activation's, inside
		// onPromote, and the mirror stamps it e. Refuse NOW if it would not
		// pass the commit-time gates, before the listener exists; whether it
		// committed is verified at exposure (exposeGrantLocked).
		err = haPreflightFirstPublish()
	}
	if err == nil {
		return e, nil
	}
	h.mu.Lock()
	// Keep or revert, atomically with every commit (a compare under the store
	// lock, no marshal): a concurrent publish that committed e already made it
	// distributable, and the install proceeds.
	if h.stampEpoch == e && haKeepEpochStampIfCommitted(e, func() {
		h.stampEpoch = 0
		h.syncFenceEpochLocked()
	}) {
		h.noteCommittedEpochLocked(e)
		h.mu.Unlock()
		return e, nil
	}
	if h.grantEpoch != e {
		// The keepalive dropped the grant while it was committing: whatever
		// the commit's own error, the cause is the fence, not the snapshot.
		h.abandonGrantLocked()
		h.mu.Unlock()
		return 0, fmt.Errorf("%w: %w", errGrantLost, err)
	}
	page := h.noteEpochRefusedLocked(transition, e, err)
	h.abandonGrantLocked()
	h.mu.Unlock()
	page.dispatch() // off h.mu (TestChaos71_Wall_NoAlertDispatchUnderTheHALock)
	return 0, err
}

// errGrantLost: the staged grant was lost (superseded, expired, or no longer
// confirmed) before its epoch could be installed.
var errGrantLost = errors.New("the fencing-lease grant was lost before its epoch could be installed")

// grantLost classifies an install failure (commitGrant, exposeGrantLocked) BY
// CAUSE (Codex P1 4302926142 on #1645). A lost grant means the fence's state
// is lost or unknown, not that the snapshot cannot carry an epoch: it takes
// the path ADR-0005 arms for an unknown fence (a resume becomes an unfenced
// leader and the CHAOS-55 recovery loop re-acquires). Every other failure is
// a snapshot-commit refusal (budget, validation, nothing published, the
// commit race lost every attempt): paged, and a resume takes the no-retry
// read-only stance.
func grantLost(err error) bool { return errors.Is(err, errGrantLost) }

// haInstallError words a failed enable or promote by cause (grantLost).
func haInstallError(transition string, err error) error {
	if grantLost(err) {
		return fmt.Errorf("HA %s did not complete — the fencing lease was lost before its epoch could be installed (retry): %w", transition, err)
	}
	return fmt.Errorf("HA %s refused — the config snapshot could not carry the new fencing epoch: %w", transition, err)
}

// exposeGrantLocked installs a committed grant's epoch — the ONLY place a
// non-zero epoch reaches leaseEpoch, and so the heartbeat, issuance,
// /healthz and write authority. It re-checks that the grant is still held:
// still staged, since the keepalive drops a grant it loses (superseded, or
// unconfirmed past its validity window). And it re-checks the rule itself:
// a committed snapshot carries e, compared atomically with every commit under
// the store lock (a compare, no marshal). commitGrant's success says a commit
// was made or is to come (a promote's activation publish); only this says it
// landed (Codex P1 4302217586 on #1645). Refused, the stamp mirror reverts in
// the same step, the refusal pages once per episode and the grant is
// abandoned. Write authority itself stays gated on the confirmed window
// (WriteAllowed). Caller holds h.mu (write) and has run commitGrant for e.
//
// The refusal's page is returned, not sent: the caller dispatches it after
// releasing h.mu (haDeferredPage; nil when there is nothing to page).
func (h *HAState) exposeGrantLocked(transition string, e int64) (*haDeferredPage, error) {
	if h.lease == nil || e == 0 {
		return nil, nil
	}
	if h.grantEpoch != e {
		h.abandonGrantLocked()
		return nil, errGrantLost
	}
	if h == haTopologySource() {
		if !haKeepEpochStampIfCommitted(e, func() {
			h.stampEpoch = 0
			h.syncFenceEpochLocked()
		}) {
			page := h.noteEpochRefusedLocked(transition, e, errEpochNotCommitted)
			h.abandonGrantLocked()
			return page, errEpochNotCommitted
		}
		h.noteCommittedEpochLocked(e)
	}
	h.grantEpoch = 0
	h.epochRefused = false // the refusal episode, if any, ended
	h.stampEpoch = 0       // the mirror stays e: setLeaseEpochLocked re-derives it from leaseEpoch
	h.setLeaseEpochLocked(e)
	return nil, nil
}

// abandonGrantLocked drops a staged, unexposed grant (its transition failed
// or was aborted): the stamp mirror leaves the in-flight epoch, and a
// keepalive that renewed only the staged grant stops, so the grant lapses at
// its TTL (ADR-0005 has no Release primitive). Caller holds h.mu (write).
//
// The mirror then reads configEpochLocked: under an HA role the installed
// grant (0 when none, S3's zombie shape); with no HA role the role-less
// floor. The revert runs under the store lock, atomically with every commit,
// and if the committed snapshot already carries the in-flight epoch it is
// recorded first (Codex P1 4302435329 on #1645): a failed enable that
// committed E then leaves the HA-off node stamping E, never 0, so Data Planes
// that fetched the E-stamped snapshot keep accepting its config. An
// in-flight epoch that never committed reverts to the floor below it.
func (h *HAState) abandonGrantLocked() {
	h.grantEpoch = 0
	if e := h.stampEpoch; e != 0 && h == haTopologySource() {
		haRevertEpochStamp(e, func(committed bool) {
			if committed {
				h.noteCommittedEpochLocked(e)
			}
			h.stampEpoch = 0
			h.syncFenceEpochLocked()
		})
	} else {
		h.stampEpoch = 0
		h.syncFenceEpochLocked()
	}
	if h.leaseEpoch == 0 && h.leaseStopCh != nil {
		close(h.leaseStopCh)
		h.leaseStopCh = nil
	}
}

// noteCommittedEpochLocked records that a committed snapshot carries epoch e,
// as checked under the store lock by the caller: the role-less floor rises to
// it (configEpochLocked). Caller holds h.mu (write).
func (h *HAState) noteCommittedEpochLocked(e int64) {
	if e > h.committedEpoch {
		h.committedEpoch = e
	}
}

// dropStagedGrant is abandonGrantLocked for a caller not holding h.mu.
func (h *HAState) dropStagedGrant() {
	h.mu.Lock()
	h.abandonGrantLocked()
	h.mu.Unlock()
}

// heldEpochLocked is the grant this process holds and the keepalive renews:
// the installed one, else a staged one (renewing it exposes nothing). Caller
// holds h.mu.
func (h *HAState) heldEpochLocked() int64 {
	if h.leaseEpoch != 0 {
		return h.leaseEpoch
	}
	return h.grantEpoch
}

// noteEpochRefusedLocked logs every refusal, records the refusal episode and
// builds the episode's first page, which the caller dispatches after
// releasing h.mu (nil for a refusal in an episode already paged). Caller
// holds h.mu (write).
func (h *HAState) noteEpochRefusedLocked(transition string, e int64, err error) *haDeferredPage {
	logger.Printf("HA: CRITICAL — %s refused: the config snapshot could not be committed with the new fencing epoch %d, "+
		"so the epoch is NOT advertised and this node takes no write authority on it: %q", transition, e, sanitizeLog(err.Error()))
	if h.epochRefused {
		return nil
	}
	h.epochRefused = true
	h.epochRefusedEpisode++
	episode := h.epochRefusedEpisode
	remedy := "reduce the oversized collection"
	if r := refGraphRejectRemedy(err); r != "" {
		remedy = r
	}
	return &haDeferredPage{
		event: "config_snapshot_rejected",
		payload: AlertPayload{
			Event:  "config_snapshot_rejected",
			Actor:  "culvert",
			Source: "ha",
			Detail: fmt.Sprintf("HA %s refused: the config snapshot could not be committed with fencing epoch %d (%v) — "+
				"the epoch is not advertised and this node has no write authority; %s", transition, e, err, remedy),
		},
		stillValid: func() bool { return h.epochRefusedEpisodeOpen(episode) },
	}
}

// haDeferredPage is an HA page built while h.mu is held — its episode
// recorded, its payload fixed — and dispatched only after the caller releases
// h.mu (CodeRabbit 4315714615 on #1645). fireAlert runs the alert store's
// Dispatch synchronously, under its dedup mutex and with a periodic O(n)
// expiry scan, so a page sent under h.mu could delay lease renewal and every
// HA status reader. TestChaos71_Wall_NoAlertDispatchUnderTheHALock pins it.
type haDeferredPage struct {
	event   string
	payload AlertPayload
	// stillValid is the startup queue's validity test (deferStartupAlertWhile):
	// a page queued before the webhooks load is delivered at the flush only
	// while its episode is still open. It takes h.mu itself, so it is
	// evaluated only off the lock.
	stillValid func() bool
}

// dispatch sends the page: queued before the webhooks load (a boot resume runs
// in initCluster), fired at once after the startup flush. Nil-safe. The caller
// must NOT hold h.mu.
func (p *haDeferredPage) dispatch() {
	if p == nil {
		return
	}
	if !startupAlertsFlushed() {
		deferStartupAlertWhile(p.event, p.payload, p.stillValid)
		return
	}
	fireAlert(p.event, p.payload)
}

// epochRefusedEpisodeOpen reports whether refusal episode ep is still the
// current, unresolved one — the validity test for a queued page.
func (h *HAState) epochRefusedEpisodeOpen(ep uint64) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.epochRefused && h.epochRefusedEpisode == ep
}
