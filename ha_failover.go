package main

// ha_failover.go — ADR-0005 S4: lease-arbitrated automatic failover.
//
// In lease mode the standby's leader-unreachable path attempts a FENCE-GATED
// promotion (leaseAutoPromote) instead of the legacy flag-gated 15s trigger:
// Acquire is denied while the leader lives, so the split-brain that made
// auto-failover opt-in (ADR-0004) is structurally impossible and the
// --ha-auto-failover flag governs legacy mode only. Two additional gates
// protect the AUTOMATIC path (manual promotion bypasses both):
//
//   - freshness (Finding 8): refuse to auto-promote on state older than
//     haPromoteFreshnessWindow — prefer an availability gap over serving
//     long-stale config as the new source of truth;
//   - hysteresis (Finding 8): refuse to auto-repromote within
//     haRepromoteCooldown of a self-fence, so flapping links don't churn
//     leadership.
//
// A demoted leader (self-fence, or an unfenced resume) re-enters standby
// AND resyncs from its S0-recorded ex-standby (enterStandbyResync) when the
// cluster loader provided the material — its CP gRPC server keeps running
// (S3's role-gated issuance fences writes), so onPromote is a no-op.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
)

const (
	// haPromoteFreshnessWindow bounds how stale a standby's last successful
	// HASync may be for AUTOMATIC promotion. Manual promotion bypasses it.
	haPromoteFreshnessWindow = 10 * time.Minute
	// haRepromoteCooldown suppresses automatic re-promotion after a
	// self-fence so flapping connectivity cannot churn leadership.
	haRepromoteCooldown = 30 * time.Second
	// haResumeGhostWait bounds how long a restarting leader waits for its
	// OWN previous process's lease to expire before treating the denial as
	// real (ghost-lease window ≈ one TTL).
	haResumeGhostWait = 45 * time.Second
)

// haResyncContext is the material a demoted leader needs to re-enter
// standby mode (captured by the cluster loader at CP boot).
type haResyncContext struct {
	ctx                       context.Context
	grpcAddr                  string
	certFile, keyFile, caFile string
	set                       bool
}

// SetResyncMaterial records the connection material a later demotion needs
// to resync from the ex-standby (ADR-0005 S4). Called by the cluster loader
// at CP boot, before any leadership assertion.
func (h *HAState) SetResyncMaterial(ctx context.Context, grpcAddr, certFile, keyFile, caFile string) {
	h.mu.Lock()
	h.resync = haResyncContext{ctx: ctx, grpcAddr: grpcAddr, certFile: certFile, keyFile: keyFile, caFile: caFile, set: true}
	h.mu.Unlock()
}

// leaseConfigured reports whether a fencing-lease backend is installed.
func (h *HAState) leaseConfigured() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.lease != nil
}

// markSyncOK records a successful HASync apply (freshness-gate input).
func (h *HAState) markSyncOK() {
	h.mu.Lock()
	h.lastSyncOK = time.Now()
	h.mu.Unlock()
}

// leaseAutoPromote is the lease-mode leader-unreachable path (replaces the
// legacy 15s flag-gated trigger). Returns true when this node promoted (the
// standby loop exits). Every refusal keeps the standby looping read-only.
func (h *HAState) leaseAutoPromote() bool {
	h.mu.RLock()
	lastFence := h.lastSelfFence
	h.mu.RUnlock()

	// Hysteresis: a recent self-fence means our connectivity (or etcd's view
	// of us) is suspect — do not churn leadership.
	if !lastFence.IsZero() && time.Since(lastFence) < haRepromoteCooldown {
		logger.Printf("HA: auto-promotion suppressed — self-fenced %s ago (cooldown %s)",
			time.Since(lastFence).Round(time.Second), haRepromoteCooldown)
		return false
	}
	// CHAOS-71 (CodeRabbit review of #1556): never AUTO-promote a node whose
	// own Control Plane listener is dark. A self-fenced ex-leader still runs
	// its supervisor; promoting it while the listener is unavailable would
	// re-acquire the lease only for leaseRenewOnce to withhold it again — a
	// promote/fence flap that keeps the lease away from a healthy peer.
	// PromoteManually (break-glass) is unaffected.
	if reason, dark := haLeaseRenewWithheld(); dark {
		logger.Printf("HA: auto-promotion refused — %q (manual promotion available)", sanitizeLog(reason))
		return false
	}
	// Freshness (Finding 8): never auto-promote on long-stale (or never
	// synced) state. An operator can still PromoteManually — that is the
	// break-glass, and it logs the staleness instead. The predicate is SHARED
	// with the legacy path (legacyAutoPromote): see haSyncIneligibility.
	if h.refuseAutoPromoteUnsynced() {
		return false
	}

	// promote() is Acquire-gated (S2): while the leader still holds the
	// lease this is denied and we keep standing by — the fence, not a
	// timeout, arbitrates.
	h.promote("leader unreachable (lease-arbitrated auto-failover)")
	return h.IsLeader()
}

// haSyncIneligibility is the ONE synchronization-eligibility predicate for
// AUTOMATIC promotion. Lease-arbitrated failover (leaseAutoPromote) and legacy
// flag-gated failover (legacyAutoPromote) both decide through it, so the two
// paths give the same guarantee by construction rather than by two checks that
// happen to agree:
//
//	a standby is promoted automatically only if it has successfully APPLIED a
//	leader state bundle (lastSync non-zero) no longer than
//	haPromoteFreshnessWindow ago.
//
// lastSync is HAState.lastSyncOK, written ONLY by markSyncOK, which
// syncFromLeader calls after applyHABundle returned true — the bundle passed
// the puller-side epoch fence and its CA, cluster state and config snapshot
// were all applied. A bundle that was refused (an unenforceable ruleset under
// POL-005, a rejected IdP sync, an over-cap or stale-epoch snapshot, a CA that
// would not decrypt), failed in transport, or panicked in the apply path never
// reaches it. The value is in-memory only: a restarted standby is ineligible
// until its first post-restart sync.
//
// A standby that fails the predicate holds empty or old configuration; promoted,
// it would publish that as the authoritative config to every data plane — an
// empty blocklist, missing policy rules, an old default action. Refusing costs
// availability of the control plane (the data planes keep enforcing their last
// applied config), and manual promotion remains the break-glass.
//
// Pure: the caller supplies both instants.
func haSyncIneligibility(lastSync, now time.Time) (reason string, ineligible bool) {
	if lastSync.IsZero() {
		return "no successful state sync yet (manual promotion available)", true
	}
	if stale := now.Sub(lastSync); stale > haPromoteFreshnessWindow {
		return fmt.Sprintf("last state sync %s ago exceeds the %s freshness window "+
			"(promoting would serve stale config; use manual promotion to override)",
			stale.Round(time.Second), haPromoteFreshnessWindow), true
	}
	return "", false
}

// autoPromoteSyncRefusal evaluates haSyncIneligibility against this node's
// recorded last successful sync.
func (h *HAState) autoPromoteSyncRefusal() (reason string, refused bool) {
	h.mu.RLock()
	lastSync := h.lastSyncOK
	h.mu.RUnlock()
	return haSyncIneligibility(lastSync, time.Now())
}

// refuseAutoPromoteUnsynced reports whether an AUTOMATIC promotion must be
// refused on synchronization grounds, and logs the refusal. It is the single
// call both automatic paths make. The reason is built from this node's own
// clock and constants only — no peer- or operator-supplied value.
func (h *HAState) refuseAutoPromoteUnsynced() bool {
	reason, refused := h.autoPromoteSyncRefusal()
	if refused {
		logger.Printf("HA: auto-promotion refused — %s", reason)
	}
	return refused
}

// legacyAutoPromote is the legacy (no fencing lease) leader-unreachable path
// when --ha-auto-failover is on. It used to promote unconditionally: a standby
// that had never completed a sync — or whose every attempt had been refused —
// became leader on three failed rounds and published its empty state fleet-wide.
// It now applies the same synchronization eligibility as lease mode
// (haSyncIneligibility); an ineligible standby stays a read-only standby, keeps
// retrying the sync, and raises ha_manual_failover_required once per outage,
// because promoting it is now an operator decision.
//
// Returns whether promotion ACTUALLY happened, mirroring the lease path.
// promote() is not infallible: onPromote can return an error, or (CHAOS-25)
// panic and be contained — both reset the once-guard and leave this node a
// standby. Returning an unconditional true there told standbyLoop to exit,
// permanently ending BOTH replication and leader monitoring on a node that
// never became a leader — the silent-stall outcome the per-round guard exists
// to prevent, reached one level up. Returning IsLeader() keeps the loop ticking
// so the next round retries the promotion, exactly as lease mode already does.
func (s *standbyLoopState) legacyAutoPromote() bool {
	if s.h.refuseAutoPromoteUnsynced() {
		if !s.manualWarned {
			s.h.warnAutoFailoverRefused(s.leaderAddr)
			s.manualWarned = true
		}
		return false
	}
	s.h.promote("leader unreachable")
	return s.h.IsLeader()
}

// warnAutoFailoverRefused pages that the leader is unreachable and this standby
// will NOT take over on its own although automatic failover is enabled, because
// it holds no sufficiently fresh copy of the leader's state. It reuses the
// ha_manual_failover_required event: the operator action is the same one — decide
// whether to promote this node manually.
func (h *HAState) warnAutoFailoverRefused(leaderAddr string) {
	logger.Printf("HA: leader %q did not answer the last sync rounds and automatic failover was REFUSED — this standby has no fresh "+
		"copy of the leader's state, so promoting it would publish empty or stale configuration to every "+
		"data plane. Staying standby (read-only) and retrying the sync. Restore the leader, or promote this "+
		"node manually if the leader is permanently gone and you accept serving its state.",
		sanitizeLog(leaderAddr))
	go alerts.Fire("ha_manual_failover_required", alerts.Payload{
		Event: "ha_manual_failover_required",
		Host:  leaderAddr,
		Detail: "leader did not answer the last sync rounds; automatic failover refused because this standby has not synced the " +
			"leader's state recently enough; standby staying read-only pending manual action",
		Source: "ha",
	})
}

// autoPromoteBlockedLocked is the standby-side status line for the eligibility
// predicate: the reason an automatic promotion would be refused RIGHT NOW, or
// "" when it would not be (or when this node has no automatic path at all —
// legacy mode with auto-failover off). Evaluated live, so a standby that is not
// failover-ready says so before the leader is lost. Caller holds h.mu.
func (h *HAState) autoPromoteBlockedLocked() string {
	if h.lease == nil && !h.autoFailover {
		return ""
	}
	reason, _ := haSyncIneligibility(h.lastSyncOK, time.Now())
	return reason
}

// autoPromoteListenerBlocked is the standby-side status line for the OTHER
// standing refusal on the lease path: leaseAutoPromote never promotes a node
// whose own Control Plane gRPC listener is dark (CHAOS-71) — typically an
// ex-leader that self-fenced because that listener died. That refusal used to
// be only an "HA: auto-promotion refused" log line, so a synced standby read as
// failover-ready on the HA panel while it would in fact stay standby if the
// leader were lost. Display only: leaseAutoPromote still decides, from the same
// haLeaseRenewWithheld predicate. "" for a leader, legacy mode, or a listener
// that is serving or was never requested on this node.
func (h *HAState) autoPromoteListenerBlocked() string {
	h.mu.RLock()
	leaseStandby := h.role == "standby" && h.lease != nil
	h.mu.RUnlock()
	if !leaseStandby {
		return ""
	}
	// Outside h.mu: the listener health has its own lock.
	reason, dark := haLeaseRenewWithheld()
	if !dark {
		return ""
	}
	return reason + " — automatic failover to this standby is refused until the listener serves again " +
		"(see the cp_grpc_listener row on Diagnostics); manual promotion remains available"
}

// manualPromoteSyncWarning describes, for the operator performing a MANUAL
// promotion, the state this standby would be promoted on when it fails the
// automatic path's eligibility predicate; "" when it passes. Manual promotion is
// the break-glass and is never refused on these grounds (a cluster whose leader
// is permanently gone must stay recoverable) — the risk is stated, not blocked.
func (h *HAState) manualPromoteSyncWarning() string {
	h.mu.RLock()
	lastSync := h.lastSyncOK
	h.mu.RUnlock()
	now := time.Now()
	if _, ineligible := haSyncIneligibility(lastSync, now); !ineligible {
		return ""
	}
	if lastSync.IsZero() {
		if st := haStandbyBundleStatusNow(); st.Replay == "replayed" {
			return fmt.Sprintf("this standby has not completed a state sync from the leader since it restarted: it was "+
				"promoted on bundle v%d, the last bundle it applied before the restart, replayed from disk, and now "+
				"publishes that to every data plane. %s", st.ReplayVersion, manualPromoteSessionKeyWarning)
		}
		return "this standby never completed a state sync from the leader: it was promoted on its own local " +
			"configuration, which may be empty, and now publishes that to every data plane. " + manualPromoteSessionKeyWarning
	}
	return fmt.Sprintf("this standby's last successful state sync was %s (%s ago, beyond the %s freshness window): "+
		"it was promoted on that state and now publishes it to every data plane. %s",
		lastSync.UTC().Format(time.RFC3339), now.Sub(lastSync).Round(time.Second), haPromoteFreshnessWindow,
		manualPromoteSessionKeyWarning)
}

// manualPromoteSessionKeyWarning is the session-key half of the stale-sync
// warning (#2170 M1): a node that missed a rotation while it was down boots on
// its own persisted (or YAML, or random) key until its first sync, and a
// promotion now distributes that key to the fleet.
const manualPromoteSessionKeyWarning = "Its session signing key is the one it booted on (its own persisted " +
	"rotation, its config-file key or a random key) and may be a key the cluster rotated away from; " +
	"rotate the session secret from the admin GUI after this promotion"

// logManualPromoteSyncOverride records that a manual promotion is overriding
// the automatic path's synchronization eligibility. No-op for an eligible node.
func (h *HAState) logManualPromoteSyncOverride() {
	if w := h.manualPromoteSyncWarning(); w != "" {
		logger.Printf("HA: MANUAL promotion overrides the synchronization eligibility that gates automatic failover — %s", w)
	}
}

// manualPromoteOutcome builds the manual-promotion API response and audit
// detail, carrying the synchronization warning into both when there is one.
func manualPromoteOutcome(status HAStatus, syncWarning string) (resp map[string]any, auditDetail string) {
	resp = map[string]any{"ok": true, "role": status.Role, "term": status.Term}
	auditDetail = fmt.Sprintf("manual standby→leader promotion (term=%d)", status.Term)
	if syncWarning != "" {
		resp["warning"] = syncWarning
		auditDetail += "; WARNING: " + syncWarning
	}
	return resp, auditDetail
}

// enterStandbyResync re-enters standby mode against the S0-recorded
// ex-standby after a demotion (self-fence or unfenced resume). Returns
// errNoStandbyTarget when the failback target or the resync material is
// missing — the caller stays in the S2 passive stance — and
// errStandbyStopping when a stop is in progress. onPromote is a NO-OP: a demoted
// leader's CP gRPC server never stopped, and S3's role-gated issuance
// keeps writes fenced while it stands by.
func (h *HAState) enterStandbyResync(reason string) error {
	h.mu.RLock()
	target := h.standbyAddr
	token := h.token
	rc := h.resync
	autoFailover := h.autoFailover
	h.mu.RUnlock()
	return h.startAsStandbyChecked(target, token, autoFailover, rc, reason, nil)
}

// errNoStandbyTarget: there is no recorded peer address, or no resync
// material, to enter standby against.
var errNoStandbyTarget = errors.New("no recorded peer address or resync material to enter standby against")

// startAsStandbyChecked enters standby against target with token. precheck,
// when non-nil, runs under h.mu immediately before the role changes and can
// refuse the transition (the leadership commit rule); the peer's address and
// token are adopted in that same critical section, never before it.
func (h *HAState) startAsStandbyChecked(target, token string, autoFailover bool, rc haResyncContext, reason string, precheck func() error) error {
	if target == "" {
		logger.Printf("HA: no recorded standby address — cannot resync after %s (staying passive; ADR-0005 S0)", sanitizeLog(reason))
		return errNoStandbyTarget
	}
	if !rc.set {
		logger.Printf("HA: no resync material recorded — cannot resync after %s (staying passive)", sanitizeLog(reason))
		return errNoStandbyTarget
	}
	ctx := rc.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	logger.Printf("HA: re-entering standby against recorded ex-standby %s (%s)", sanitizeLog(target), sanitizeLog(reason))
	return h.startAsStandby(ctx, target, token,
		rc.grpcAddr, rc.certFile, rc.keyFile, rc.caFile, autoFailover,
		func() error { return nil }, // CP gRPC server already running
		nil, precheck)
}

// acquireLeaseForResume is acquireLeaseForLeadership plus RETRY handling for
// restarts (ADR-0005 S5). Two denials are not decisions and are retried, each
// under its own budget:
//
//   - our own GHOST lease: a leader that restarts WITHIN the lease TTL finds
//     the key still held by its previous process's lease — holder == our own
//     candidate ID with no keepaliver. Treating that as a real denial would
//     demote a healthy leader on every fast restart. Budget: haResumeGhostWait
//     (45 s) — the condition has a known, self-clearing expiry.
//   - an UNREACHABLE backend: we learned nothing, so there is nothing to obey.
//     Budget: haResumeUnreachableWait (5 s), much shorter because this call
//     sits on the BOOT path ahead of the proxy listener — see that constant.
//     CHAOS-55 — this branch used to return false on the FIRST transport error,
//     so the 45 s budget was spent only on the denial shape that is not a
//     fault, and the fault that actually happens got zero patience. A host
//     reboot starts culvert and etcd concurrently; a few seconds of
//     "connection refused" was enough to leave the node a read-only leader
//     with nothing left in the process that would ever retry (register HA-7).
//     Anything longer than the short budget is the background recovery loop's
//     job (ha_lease_recovery.go), which costs the boot nothing.
//
// A denial by ANY OTHER holder returns false immediately — that fence is real,
// and retrying it would be waiting for a live leader to die.
//
// sawForeignHolder is the second half of the CHAOS-55 finding and the reason
// this returns two values rather than one. It reports whether the fence
// AFFIRMATIVELY told us another node holds the lease, as opposed to us simply
// failing to take it. ResumeAsLeader used to demote to standby on any failed
// resume, so an unreachable backend — an absence of information — was acted on
// as if it were a fence decision. On a whole-site restart that is how a
// two-node cluster deadlocks: the ex-leader stands by against the ex-standby
// while the ex-standby stands by against it, neither ever syncs (a
// lease-configured puller rejects a bundle carrying no live holder), so the
// freshness gate refuses every auto-promotion and the cluster is permanently
// leaderless. Giving leadership up on an unknown is the same mistake as taking
// it on one, in the other direction.
//
// ev is what the lease history key held before a grant (ADR-0064 part D6c):
// the resume decides from it whether to arm the publication gate.
func (h *HAState) acquireLeaseForResume() (granted bool, sawForeignHolder bool, ev leaseGrantEvidence) {
	h.mu.RLock()
	p := h.lease
	h.mu.RUnlock()
	if p == nil {
		return true, false, leaseGrantEvidence{}
	}
	unreachableWait, retryBackoff := h.resumeUnreachableTiming()
	ghostDeadline := time.Now().Add(haResumeGhostWait)
	unreachableDeadline := time.Now().Add(unreachableWait)
	unreachable := 0
	for {
		if h.shuttingDown() {
			logger.Printf("HA: process shutdown began — abandoning the leadership-resume lease acquire")
			return false, false, leaseGrantEvidence{}
		}
		outcome, st, ev := h.resumeAcquireRound()
		switch outcome {
		case resumeGranted:
			return true, false, ev
		case resumeForeign:
			return false, true, leaseGrantEvidence{} // a live foreign holder — the fence has decided
		case resumeOwnGhost:
			if time.Now().After(ghostDeadline) {
				logger.Printf("HA: own ghost lease did not expire within %s — giving up the resume acquire", haResumeGhostWait)
				return false, false, leaseGrantEvidence{}
			}
			logger.Printf("HA: waiting out our own ghost lease from the previous process (valid_for=%s)", st.ValidFor)
			if !h.sleepUnlessShutdown(ghostRetryWait(st.ValidFor)) {
				return false, false, leaseGrantEvidence{} // shutdown: the loop head logs and the resume aborts
			}
		default: // resumeUnknown, resumeRaceRetryable
			if time.Now().After(unreachableDeadline) {
				logger.Printf("HA: fencing backend still unreachable after %s — taking the leader role "+
					"READ-ONLY and continuing to retry in the background so the data plane is not "+
					"held up by a control-plane fence (CHAOS-55)", unreachableWait)
				return false, false, leaseGrantEvidence{}
			}
			unreachable++
			if unreachable == 1 {
				logger.Printf("HA: fencing backend unreachable during leader resume — retrying for up to %s "+
					"before falling back to a read-only leader role", unreachableWait)
			}
			if !h.sleepUnlessShutdown(retryBackoff) {
				return false, false, leaseGrantEvidence{}
			}
		}
	}
}

// resumeUnreachableTiming is acquireLeaseForResume's unreachable-backend budget
// and retry cadence: the production constants unless a test shortened them on
// this instance (HAState.testResumeUnreachableWait).
func (h *HAState) resumeUnreachableTiming() (budget, retry time.Duration) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.testResumeUnreachableWait > 0 {
		return h.testResumeUnreachableWait, h.testResumeRetryBackoff
	}
	return haResumeUnreachableWait, haLeaseResumeRetryBackoff
}

// ghostRetryWait is how long to wait before re-testing our own ghost lease:
// its reported remaining validity plus a second, clamped into (1s, 5s].
func ghostRetryWait(validFor time.Duration) time.Duration {
	wait := validFor + time.Second
	if wait > 5*time.Second || wait <= time.Second {
		wait = 5 * time.Second
	}
	return wait
}
