package main

// ha_lease.go — ADR-0005 S2: the fencing lease wired into HA leadership.
//
// A nil provider (production reality until S5 wires flags/compose/GUI) leaves
// every ADR-0004 behavior byte-identical: manual failover, term++ promotion,
// role-based write authority. With a provider set (tests use halease.Fake):
//
//   - promotion (auto / manual / planned) is Acquire-gated — denied OR
//     transport error means NO promotion (leadership cannot be taken while
//     the fence's state is unknown);
//   - the term collapses into the etcd epoch on every grant (create_revision
//     is already strictly monotonic — Finding 6);
//   - the leader runs a keepalive loop: a LOST lease self-fences immediately;
//     a transport error self-fences once the last etcd-CONFIRMED validity
//     window (minus the write margin) is exhausted — etcd is the clock,
//     local time only measures elapsed-since-confirmation (Finding 3);
//   - WriteAllowed() is the write-authority primitive surfaced on /healthz
//     in S2; stamping every write sink is S3.
//
// Self-fence demotes in-process to a read-only standby and (S4) re-enters
// standby-resync against the S0-recorded ex-standby — see ha_failover.go
// for the S4 layer (fence-gated auto-promotion, freshness, hysteresis).

import (
	"context"
	"fmt"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/halease"
)

const (
	// haLeaseOpTimeout bounds each Acquire/Renew RPC.
	haLeaseOpTimeout = 5 * time.Second
	// haLeaseWriteMargin is subtracted from the confirmed validity window
	// before trusting write authority — headroom for in-flight writes
	// (Finding 3's maxWriteLatency).
	haLeaseWriteMargin = 1 * time.Second
	// haLeaseMinTick floors the keepalive interval (validFor/3) so tests
	// with very short TTLs cannot spin.
	haLeaseMinTick = 20 * time.Millisecond
	// haLeaseMaxTick caps the keepalive interval so an operator-configured
	// long TTL cannot make loss discovery (and self-fence) arbitrarily slow.
	haLeaseMaxTick = 2 * time.Second
)

// termFromEpoch converts a fencing epoch (an etcd revision — always > 0 on
// a grant) into the HA term. The clamp is defensive: epochs are never
// negative, and a zero term is visibly wrong on /healthz rather than a
// wrapped huge value.
func termFromEpoch(epoch int64) uint64 {
	if epoch < 0 {
		return 0
	}
	return uint64(epoch)
}

// SetLeaseProvider installs the fencing-lease backend and this node's
// candidate ID. Call before leadership operations (cluster wiring / tests);
// nil provider = legacy manual-failover mode.
func (h *HAState) SetLeaseProvider(p halease.Provider, candidateID string) {
	h.mu.Lock()
	h.lease = p
	h.leaseCandidateID = candidateID
	h.syncFenceEpochLocked()
	h.mu.Unlock()
}

// SetLeaseTTL records the backend's CONFIGURED lease TTL. It is not used to
// decide write authority — that stays keyed on the validity etcd itself
// confirms (Finding 3, the backend is the clock) — but the CHAOS-55 recovery
// loop needs it to bound how often it must look at the fence. See
// recoveryPollCeiling.
//
// Zero (nothing recorded, e.g. in tests) means "unknown", and the consumer
// falls back to the smallest TTL the startup path accepts. The conservative
// direction for an unknown TTL is to poll MORE often, never less.
func (h *HAState) SetLeaseTTL(d time.Duration) {
	h.mu.Lock()
	h.leaseTTL = d
	h.mu.Unlock()
}

// acquireLeaseForLeadership gates every path to leadership. Returns true in
// legacy mode (nil provider) or on a successful grant (recording the epoch +
// confirmed validity, and collapsing term=epoch happens at the caller under
// its own lock). Denied or transport-error returns false — the caller must
// not take leadership.
func (h *HAState) acquireLeaseForLeadership(reason string) bool {
	granted, _, _, _ := h.acquireLeaseAttempt(reason, false)
	return granted
}

// acquireLeaseAttempt is acquireLeaseForLeadership's implementation, additionally
// returning the backend's OWN view of a denial.
//
// CHAOS-55 (Codex review of PR #1223): the bool wrapper discards the Status that
// Provider.Acquire already computed inside its atomic transaction, so a caller
// that needed to know WHO held the lease had to issue a second Read — and a
// foreign holder whose lease expired between those two calls read back as free,
// erasing the one piece of evidence that says this node must not lead. The
// transaction's own answer is both cheaper and race-free, so callers that care
// about the holder take it from here. `granted && err == nil && st.Holder == ""`
// is the etcd provider's holder-vanished-mid-txn case: retryable, not free.
//
// ADR-0064 part D6c: every grant records the lineage this node holds as the
// history key's note, and prev is what that key held before the grant (zero
// on a denial, an error, legacy mode or a backend without the key).
//
// pending: the caller decides whether to arm from prev (a resume) or from
// nothing yet (a lease recovery), so the grant is first recorded as pending
// (ha_publish_gate_pending.go). The lineage is read ONCE and used for both
// the pending record and the note: an activation opened in between (an admin
// HA enable) must not leave the grant naming a lineage that is not pending
// (Codex P2 on #2262). A record that cannot be written is returned as the
// error, and nothing is acquired.
func (h *HAState) acquireLeaseAttempt(reason string, pending bool) (granted bool, st halease.Status, ev leaseGrantEvidence, err error) {
	h.mu.RLock()
	p, id := h.lease, h.leaseCandidateID
	h.mu.RUnlock()
	if p == nil {
		return true, halease.Status{}, leaseGrantEvidence{}, nil
	}
	l := leaseHistoryLineage()
	note := ""
	if !l.IsZero() {
		note = l.String()
	}
	ev.note = note
	if pending {
		g := livePublicationGate()
		// Whether this grant's own lineage was already pending, from an
		// earlier attempt that took a grant for it and decided nothing: read
		// before this attempt records it. A running leader's grant names the
		// lineage its previous grant named, so the record as it stands after
		// this attempt cannot tell the two apart.
		ev.wasPending = g.pendingHolds(note)
		if err := g.notePending(l); err != nil {
			logger.Printf("HA: fencing lease not acquired (%s) — %v", sanitizeLog(reason), err)
			return false, halease.Status{}, leaseGrantEvidence{}, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), haLeaseOpTimeout)
	defer cancel()
	if ha, ok := p.(halease.HistoryAcquirer); ok {
		granted, st, ev.prev, err = ha.AcquireNoting(ctx, id, note)
	} else {
		granted, st, err = p.Acquire(ctx, id)
	}
	if err != nil {
		logger.Printf("HA: fencing lease acquire failed (%s) — refusing leadership (fence state unknown): %v",
			sanitizeLog(reason), err)
		return false, halease.Status{}, leaseGrantEvidence{}, err
	}
	if !granted {
		logger.Printf("HA: fencing lease held by %q (epoch=%d) — refusing leadership (%s)",
			sanitizeLog(st.Holder), st.Epoch, sanitizeLog(reason))
		return false, st, leaseGrantEvidence{}, nil
	}
	if ev.prev.Unrecorded {
		logger.Printf("HA: the fencing backend refused the lease history key (%s) — granted without it; grant the etcd "+
			"role the lease key's prefix so a resume can tell whether another node led meanwhile", sanitizeLog(reason))
	}
	// The grant is STAGED, not installed: nothing advertises its epoch (the
	// heartbeat, issuance, /healthz) and it confers no write authority until
	// the caller's commitGrant has committed a snapshot stamped with it and
	// exposeGrantLocked installs it (Codex review of #1556: a fencing token is
	// exposed only once state stamped with it is distributable). The
	// keepalive may renew it meanwhile; renewing exposes nothing.
	h.mu.Lock()
	h.grantEpoch = st.Epoch
	h.leaseConfirmedAt = time.Now()
	h.leaseValidFor = st.ValidFor
	h.mu.Unlock()
	logger.Printf("HA: fencing lease acquired (epoch=%d, valid_for=%s) — %s", st.Epoch, st.ValidFor, sanitizeLog(reason))
	return true, st, ev, nil
}

// leaseHistoryLineage is the lineage a grant names: the one this node holds
// (zero when none; the note is then empty). Every path to leadership opens its
// lineage before it takes the lease (ADR-0064 part D3a), so a grant names the
// activation it is for. A seam for tests.
var leaseHistoryLineage = func() ancestry.Lineage { return globalConfigStore.heldLineage() }

// startLeaseKeepalive launches the renew loop (no-op in legacy mode or when
// already running). Call after taking leadership with a granted lease.
func (h *HAState) startLeaseKeepalive() {
	h.mu.Lock()
	// h.stopping: Stop() is joining — a fresh keepalive spawned now (e.g. a
	// tracked standby loop promoting mid-shutdown) would hold a channel the
	// in-flight stopLoops already missed, deadlocking the join.
	if h.lease == nil || h.heldEpochLocked() == 0 || h.leaseStopCh != nil || h.stopping || h.shutdown {
		h.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	h.leaseStopCh = stop
	validFor := h.leaseValidFor
	// wg.Add INSIDE the lock: atomic with the stopping check above (an Add
	// racing Stop()'s Wait at counter 0 is WaitGroup misuse — see Stop).
	h.wg.Add(1)
	h.mu.Unlock()

	tick := validFor / 3
	if tick < haLeaseMinTick {
		tick = haLeaseMinTick
	}
	if tick > haLeaseMaxTick {
		tick = haLeaseMaxTick
	}
	go func() {
		defer h.wg.Done() // Add is in the locked section above
		h.leaseKeepaliveLoop(stop, tick)
	}()
}

// stopLeaseKeepalive halts the renew loop (idempotent).
func (h *HAState) stopLeaseKeepalive() {
	h.mu.Lock()
	if h.leaseStopCh != nil {
		close(h.leaseStopCh)
		h.leaseStopCh = nil
	}
	h.mu.Unlock()
}

func (h *HAState) leaseKeepaliveLoop(stop chan struct{}, tick time.Duration) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if fenced := h.leaseRenewRound(); fenced {
				h.releaseKeepaliveHandle(stop)
				return
			}
		}
	}
}

// releaseKeepaliveHandle clears the keepalive handle when it is still the
// exiting loop's own: a loop that leaves never leaves its handle set, or no
// later startLeaseKeepalive could start one (Codex P1 4302217588 on #1645).
// Every path that ends a grant closes and clears the handle under h.mu, so
// this is normally a no-op; whoever closes a handle clears it in the same
// critical section, so a handle still set here is still open.
func (h *HAState) releaseKeepaliveHandle(stop chan struct{}) {
	h.mu.Lock()
	if h.leaseStopCh == stop {
		close(stop)
		h.leaseStopCh = nil
	}
	h.mu.Unlock()
}

// leaseRenewRound runs one keepalive round under a panic guard, returning true
// when this node self-fenced (the loop must exit).
//
// CHAOS-24 — this is the one place where panic containment is a SAFETY decision
// rather than an availability one, and getting it wrong manufactures the exact
// failure ADR-0005 exists to prevent:
//
//   - Do nothing (the pre-CHAOS-24 state): a panic here kills the process.
//     Ugly, but accidentally fail-closed — a dead node cannot dual-write.
//   - Recover and let the goroutine EXIT: catastrophic. This node keeps
//     role=leader and leaseEpoch!=0, so WriteAllowed() stays true, but nothing
//     renews the etcd lease. The lease expires, a standby legitimately acquires
//     it, and now TWO nodes believe they hold write authority — a split brain
//     invented by the very guard that was supposed to make things safer.
//   - Recover and retry blindly: also unsafe. If the panic is deterministic,
//     every round dies before reaching the validity-window check in
//     leaseRenewOnce, so the node holds write authority forever on the strength
//     of a confirmation that keeps getting older.
//
// So a panicking round is treated as exactly what it is: a round that did NOT
// confirm the lease — the same epistemic state as a transport failure, where
// "the truth is unknown". It is charged against the last CONFIRMED validity
// window and self-fences the moment that window closes. Containment therefore
// never extends this node's write authority by even one tick.
func (h *HAState) leaseRenewRound() (fenced bool) {
	if panicked := runGuarded("ha_lease_keepalive", func() {
		fenced = h.leaseRenewOnce()
	}); panicked {
		return h.fenceIfLeaseWindowElapsed(
			"fencing lease unconfirmed: keepalive round aborted by a recovered panic")
	}
	return fenced
}

// fenceIfLeaseWindowElapsed self-fences when the last etcd-CONFIRMED validity
// window has run out, mirroring the transport-failure branch of leaseRenewOnce
// (including the haLeaseWriteMargin safety margin). Returns true when the loop
// must exit — either because this node fenced, or because it no longer holds a
// lease to renew.
//
// time.Since over the monotonic clock keeps this immune to wall-clock jumps,
// same as the branch it mirrors: a clock rollback must not silently extend
// write authority.
func (h *HAState) fenceIfLeaseWindowElapsed(reason string) bool {
	h.mu.RLock()
	p, epoch, elapsed := h.lease, h.heldEpochLocked(), h.leaseWindowElapsedLocked()
	h.mu.RUnlock()
	if p == nil || epoch == 0 {
		return true // no write authority left to protect; stop looping
	}
	if elapsed {
		return h.endRenewedGrant(epoch, reason)
	}
	return false
}

// leaseWindowElapsedLocked reports whether the last etcd-CONFIRMED validity
// window, minus the write margin, has run out. Caller holds h.mu.
func (h *HAState) leaseWindowElapsedLocked() bool {
	return time.Since(h.leaseConfirmedAt) >= h.leaseValidFor-haLeaseWriteMargin
}

// haLeaseRenewWithheld reports whether this leader must STOP renewing its
// fencing lease, and why. Package-level seam over the CHAOS-71 listener health
// plane (cpGRPCLeaseRenewWithheld) so the decision has one owner.
var haLeaseRenewWithheld = cpGRPCLeaseRenewWithheld

// leaseRenewOnce performs one keepalive round. Returns true when this node
// self-fenced (the loop must exit).
//
// CHAOS-71 self-fence: the fence must not vouch for a DARK leader. A leader
// whose Control Plane gRPC listener has been unavailable past the listener
// plane's 30 s threshold (cpGRPCUnavailableAfter) cannot serve HASync to its
// standby or config to its Data Planes, yet a healthy keepalive would keep the
// lease — and with it the standby's promotion — locked to it indefinitely. So
// the round WITHHOLDS the renewal: the last confirmed window is charged exactly
// as a transport failure is (fenceIfLeaseWindowElapsed, same write margin), the
// node self-fences before the backend lease can lapse, and the standby then
// acquires a free lease through its ordinary fence-gated promotion. If the
// listener serves again while the confirmed window still covers us, the next
// round simply renews — nothing was given up that a rebind cannot restore.
// Withholding never EXTENDS authority: it can only end it sooner.
//
// Renew blocks (up to haLeaseOpTimeout), and a transition can install,
// abandon or replace the grant while it does: a keepalive started on a
// STAGED grant routinely sees it exposed mid-RPC. So the only thing taken
// from before the RPC is which grant was renewed (epoch); every decision on
// its outcome reads the grant state as it is NOW, under h.mu (Codex P1
// 4302217588 on #1645: a cached staged=true sent a confirmed loss of an
// INSTALLED grant to the staged-grant drop, leaving the epoch, the leader role
// and write authority in place with no keepalive left to end them).
func (h *HAState) leaseRenewOnce() (fenced bool) {
	h.mu.RLock()
	p, id, epoch := h.lease, h.leaseCandidateID, h.heldEpochLocked()
	h.mu.RUnlock()
	if p == nil || epoch == 0 {
		return false
	}
	if reason, withhold := haLeaseRenewWithheld(); withhold {
		return h.withholdLeaseRenewal(reason)
	}
	if h.leaseRenewWithheld.CompareAndSwap(true, false) {
		logger.Printf("HA: Control Plane gRPC listener is serving again — resuming fencing-lease renewal (epoch=%d)", epoch)
	}
	ctx, cancel := context.WithTimeout(context.Background(), haLeaseOpTimeout)
	ok, validNow, err := p.Renew(ctx, id, epoch)
	cancel()
	switch {
	case err == nil && ok:
		h.mu.Lock()
		// Only a grant still held is confirmed: a renewal of a grant dropped
		// meanwhile must not extend the window of whatever is held now.
		if h.heldEpochLocked() == epoch {
			h.leaseConfirmedAt = time.Now()
			h.leaseValidFor = validNow
		}
		h.mu.Unlock()
		return false
	case err == nil:
		// Confirmed loss: superseded or expired. Fence NOW.
		return h.endRenewedGrant(epoch, "fencing lease lost (superseded or expired)")
	default:
		// Transport failure: the truth is unknown. Keep retrying while the
		// last CONFIRMED window still covers us; fence the moment it ends.
		h.mu.RLock()
		elapsed := h.leaseWindowElapsedLocked()
		h.mu.RUnlock()
		if elapsed {
			return h.endRenewedGrant(epoch, fmt.Sprintf("fencing lease unconfirmed beyond validity window (%v)", err))
		}
		logger.Printf("HA: lease keepalive transport error (retrying inside confirmed window): %v", err)
		return false
	}
}

// endRenewedGrant ends the grant a keepalive round renewed (epoch), on the
// grant state as it is NOW, never on a copy taken before the round's blocking
// Renew: installed, the node self-fences (atomically with the re-check);
// still staged (never advertised, no role), the grant is dropped, which
// refuses the transition waiting to expose it; no longer held, there is
// nothing of it to end. Grants only move staged → installed → fenced, so a
// state read here cannot move back under the action taken on it. Returns
// true when the keepalive loop must exit.
func (h *HAState) endRenewedGrant(epoch int64, reason string) (exit bool) {
	h.mu.Lock()
	switch {
	case epoch != 0 && h.leaseEpoch == epoch:
		h.mu.Unlock()
		h.selfFenceGrant(epoch, reason) // re-checked under h.mu: another path may have fenced first
		return true
	case epoch != 0 && h.leaseEpoch == 0 && h.heldEpochLocked() == epoch:
		h.abandonGrantLocked() // closes and clears the keepalive handle
		h.mu.Unlock()
		logger.Printf("HA: the staged fencing-lease grant was lost before it was installed — %s", sanitizeLog(reason))
		return true
	default:
		// The renewed grant is gone already (dropped, or fenced by another
		// path); keep renewing only if something else is held.
		exit = h.heldEpochLocked() == 0
		h.mu.Unlock()
		return exit
	}
}

// withholdLeaseRenewal is the CHAOS-71 branch of leaseRenewOnce: skip the
// renewal and self-fence once the last CONFIRMED validity window (minus the
// write margin) has run out. Logs once per withholding episode.
func (h *HAState) withholdLeaseRenewal(reason string) (fenced bool) {
	if h.leaseRenewWithheld.CompareAndSwap(false, true) {
		logger.Printf("HA: WITHHOLDING fencing-lease renewal — %s; a leader no Data Plane or standby can reach "+
			"must not keep the fence, so this node will self-fence when its confirmed window ends unless the "+
			"listener serves again first", sanitizeLog(reason))
	}
	if h.fenceIfLeaseWindowElapsed("fencing lease deliberately not renewed: " + reason) {
		h.leaseRenewWithheld.Store(false)
		return true
	}
	return false
}

// selfFence demotes this leader in-process to a read-only standby (ADR-0005
// S2): role persisted, write authority gone (leaseEpoch=0), promote guard
// re-armed. S4 then re-enters standby-resync against the S0-recorded
// ex-standby (enterStandbyResync below); when target/material is missing
// the node stays passive pending operator action.
func (h *HAState) selfFence(reason string) {
	h.selfFenceWhen(func() bool { return true }, reason)
}

// selfFenceGrant is selfFence for one installed grant: it fences only while
// epoch is still the installed one, checked under h.mu atomically with the
// demotion.
func (h *HAState) selfFenceGrant(epoch int64, reason string) {
	h.selfFenceWhen(func() bool { return h.leaseEpoch == epoch }, reason)
}

// selfFenceWhen is selfFence's body; held is evaluated under h.mu (write).
func (h *HAState) selfFenceWhen(held func() bool, reason string) {
	h.mu.Lock()
	if h.role != "leader" || !held() {
		h.mu.Unlock()
		return
	}
	h.setTopologyLocked("standby", h.peerAddr, haTransitionSelfFence)
	h.since = time.Now()
	fencedEpoch := h.leaseEpoch // capture the epoch being fenced before it is zeroed
	h.setLeaseEpochLocked(0)
	// CLOSE the keepalive stop channel rather than just nil it: when the
	// loop's own renew round fenced, it exits by returning anyway — but a
	// fence driven from OUTSIDE the loop (tests exercising leaseRenewOnce,
	// any future caller) would otherwise leave the loop ticking forever with
	// no channel left for stopLeaseKeepalive to close (Stop() then joins a
	// goroutine that never exits).
	if h.leaseStopCh != nil {
		close(h.leaseStopCh)
		h.leaseStopCh = nil
	}
	h.lastSelfFence = time.Now() // re-promotion hysteresis input (ADR-0005 S4)
	// Persist INSIDE the lock: anyone observing the demotion (IsLeader/
	// Status take h.mu) is then guaranteed the config write has completed —
	// the small file write is worth the determinism (matches EnableAsLeader).
	// CHAOS-148: the error is reported, not dropped — a self-fence that never
	// reached the disk restarts as the LEADER it just gave up, beside whoever
	// took the lease it lost.
	reportHAConfigPersistFailure("the self-fence to standby", "standby", saveHAConfig(h.snapshotConfigLocked()))
	// M5: record the demotion in the failover ring INSIDE the lock too, before
	// the role flip above becomes observable. IsLeader/Status take h.mu, so an
	// observer cannot see role=="standby" until this Unlock returns — recording
	// here guarantees that whoever sees the demotion also sees WHY (the
	// leader->standby entry is already in the ring). Recording after the unlock
	// left a window where IsLeader()==false but the ring had no self-fence entry
	// yet. The ring's mutex is a leaf lock (no re-entry into h.mu), so holding
	// h.mu across record is safe. The epoch is the one being fenced out, captured
	// before the zero above.
	globalHAFailoverRing.Load().record("leader", "standby", "self-fence: "+reason, fencedEpoch, time.Now())
	h.mu.Unlock()
	h.promoted.Store(false) // a future (fence-gated) promotion is legitimate
	h.republishTopology()

	logger.Printf("HA: SELF-FENCED — demoted to read-only standby: %s", sanitizeLog(reason))
	go alerts.Fire("ha_self_fenced", alerts.Payload{
		Event:  "ha_self_fenced",
		Detail: "leader lost the fencing lease and demoted to read-only standby: " + reason,
		Source: "ha",
	})

	// ADR-0005 S4: resync from the S0-recorded ex-standby (the presumptive
	// new leader) so this node converges instead of serving frozen state.
	// Falls back to the passive S2 stance when target/material is missing.
	_ = h.enterStandbyResync("self-fence") // a failure is logged inside; a self-fenced node serves nothing either way
}

// WriteAllowed is the lease-layer write-authority primitive (ADR-0005 S2).
// Legacy mode (nil provider) always allows — role-based authority stays at
// the call sites. Lease mode allows only while a grant is held AND the last
// etcd-CONFIRMED validity window (minus the write margin) still covers now.
// S3 stamps this onto every write sink; S2 surfaces it on /healthz only.
func (h *HAState) WriteAllowed() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.lease == nil {
		return true
	}
	if h.leaseEpoch == 0 {
		return false
	}
	return time.Since(h.leaseConfirmedAt) < h.leaseValidFor-haLeaseWriteMargin
}

// probeLeaseBackend performs a read-only reachability check of the fencing-lease
// backend (M5 diagnose etcd). configured is false when no lease provider is armed
// (legacy manual-failover or standalone HA) — the caller reports that as a clean
// not-configured result, never an error. The Read is bounded by ctx and MUST NOT
// mutate lease state (Provider.Read contract). It deliberately does NOT touch the
// leaseEpoch/validity bookkeeping — this is an out-of-band diagnostic, not a
// keepalive.
func (h *HAState) probeLeaseBackend(ctx context.Context) (configured bool, st halease.Status, err error) {
	h.mu.RLock()
	p := h.lease
	h.mu.RUnlock()
	if p == nil {
		return false, halease.Status{}, nil
	}
	st, err = p.Read(ctx)
	return true, st, err
}

// leaseHealth reports the lease posture for /healthz: mode ("none" legacy /
// "lease"), current validity, and the fencing epoch (0 = not held).
func (h *HAState) leaseHealth() (mode string, valid bool, epoch int64) {
	h.mu.RLock()
	p := h.lease
	epoch = h.leaseEpoch
	h.mu.RUnlock()
	if p == nil {
		return "none", false, 0
	}
	return "lease", h.WriteAllowed(), epoch
}

// addLeaseHealth annotates an HA /healthz response with the fencing-lease
// posture (ADR-0005 S2: epoch + lease_valid). Legacy mode adds lease_mode
// "none" only, so monitors can tell the difference between "no fence
// configured" and "fence configured but not held".
func addLeaseHealth(resp map[string]any, h *HAState) {
	mode, valid, epoch := h.leaseHealth()
	resp["lease_mode"] = mode
	if mode != "none" {
		resp["lease_valid"] = valid
		resp["epoch"] = epoch
		// CHAOS-55: "read-only and working on it" is a different operator
		// decision from "read-only and stuck", and before this they looked
		// identical on every surface. lease_recovering itself already reached
		// /healthz and /metrics (culvert_ha_lease_recovering) at CHAOS-55 time,
		// but never the browser-facing HA panel an operator actually watches
		// during an incident — this is purely carrying it (plus the attempt/
		// success magnitude already exported as counters) onto the same JSON
		// surface the panel already polls, so the GUI can render it too.
		resp["lease_recovering"] = h.leaseRecoveryActive()
		resp["lease_reacquire_attempts"] = statHALeaseReacquireAttempts.Load()
		resp["lease_reacquired_total"] = statHALeaseReacquired.Load()
	}
}
