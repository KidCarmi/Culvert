package main

// ha_fencing.go — ADR-0005 S3: the fencing epoch enforced at every write
// sink, and propagated to Data Planes.
//
// Write-sink audit (Finding 2 / Finding 7 closure):
//
//   FENCED (this file):
//     - Enroll / RenewCert — CA issuance with the shared cluster CA: the
//       zombie-leader capability that motivated F6. Gated on
//       haIssuanceAllowed.
//     - SyncRevocations — merges revocation state across the cluster; a
//       zombie accepting revocations silently diverges the cluster view.
//     - HASync (serving side) — the bundle is STAMPED with the leader's
//       epoch; the puller (standby) verifies it against its own backend
//       read before ImportFullState (Finding 7: the fence must sit on the
//       PULLER side of a pull protocol).
//     - ConfigSnapshot — stamped; DPs reject snapshots below their
//       last-seen epoch and ratchet forward otherwise.
//
//   NOT EPOCH-FENCED (telemetry aggregation, not authority):
//     - PushMetrics / SyncRateLimits / PushAuditEvents — DP→CP telemetry;
//       accepting these on a zombie would grant nothing. The PushMetrics
//       REPLY carries the epoch so DPs learn it on every heartbeat.
//     - GetConfig — reads are epoch-checked on the DP side (the snapshot
//       carries the stamp).
//   Separately from epoch fencing, with HA enabled EVERY ConfigService
//   method (these included) is leader-gated by role at the server
//   (gatedUnary / cpRPCPolicies in controlplane_server.go, CHAOS-71): a
//   standby or self-fenced node refuses with a retriable Unavailable so DPs
//   fail over, requeueing refused audit batches for the new leader.
//
// Epoch semantics: 0 = no fencing information (legacy mode / standalone) —
// checks pass. A positive epoch only ever ratchets forward.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
)

// setLeaseEpochLocked records the epoch of our current grant (0 = not held)
// and refreshes the lock-free mirror. Caller holds h.mu (write).
func (h *HAState) setLeaseEpochLocked(epoch int64) {
	h.leaseEpoch = epoch
	h.syncFenceEpochLocked()
}

// clearLeaseGrantLocked abandons the STAGED grant an acquisition took (took)
// when its caller is not installing it: a resume whose revalidation failed,
// or a resume claimed by shutdown or a live HA transition (Codex review of
// #1556, P1 4306890528). It folds #1556's clear into this branch's one
// abandonment, abandonGrantLocked: the staged epoch, any stamp an install was
// committing with it (reverted under the store lock) and the keepalive that
// renewed it. Because an acquisition only stages, the abandoned epoch was
// never advertised (CurrentEpoch, the heartbeat, issuance, write authority),
// and the caller needs no copy of it: nothing outside the grant owners reads
// a staged epoch (TestChaos71_Wall_FencingEpochIsAdvertisedOnlyAfterItsCommit).
//
// took keys the clear to the caller's own grant: while that grant is live
// every other Acquire is denied, so no other transition can have staged one.
// A no-op when the acquisition took none or in legacy mode. The lease itself
// is NOT released — ADR-0005 S1 gives the Provider no Release, so the grant
// runs out its TTL (the documented bounded stall). Caller holds h.mu (write),
// so the clear is atomic with the caller's decision.
func (h *HAState) clearLeaseGrantLocked(took bool) {
	if h.lease == nil || !took {
		return
	}
	h.abandonGrantLocked()
}

// clearLeaseGrant is clearLeaseGrantLocked for a decision taken without h.mu.
func (h *HAState) clearLeaseGrant(took bool) {
	h.mu.Lock()
	h.clearLeaseGrantLocked(took)
	h.mu.Unlock()
}

// syncFenceEpochLocked refreshes fenceEpoch, the epoch publishes stamp: the
// one an install is committing (stampEpoch), else configEpochLocked. Caller
// holds h.mu (write). The mirror derives from the role too, so a role change
// re-runs it (setTopologyLocked).
func (h *HAState) syncFenceEpochLocked() {
	switch {
	case h.lease == nil:
		h.fenceEpoch.Store(0)
	case h.stampEpoch != 0:
		h.fenceEpoch.Store(h.stampEpoch)
	default:
		h.fenceEpoch.Store(h.configEpochLocked())
	}
}

// configEpochLocked is the epoch this node's config carries outside an
// install. Under an HA role (leader, read-only leader, standby) it is the
// installed grant: a node that lost its lease stamps 0, ADR-0005 S3's zombie
// shape, which a Data Plane that has seen an epoch rejects. With NO HA role it
// never drops below committedEpoch, the highest epoch this node committed in a
// snapshot (the role-less floor, ADR-0005 implementation note): a node that
// committed E and then lost the grant before exposing it (a failed enable) is
// HA-off and still serving, and stamping 0 would freeze every Data Plane that
// fetched the E-stamped snapshot. Caller holds h.mu.
func (h *HAState) configEpochLocked() int64 {
	if h.role == "" {
		return max(h.leaseEpoch, h.committedEpoch)
	}
	return h.leaseEpoch
}

// PublishedFenceEpoch is the epoch a config publish stamps
// (ConfigStore.commitPublish), read without h.mu so it is safe while h.mu is
// held. It equals CurrentEpoch except while commitGrant commits a new
// grant's epoch: then it is already the new one, so that commit (and any
// concurrent publish) carries it before CurrentEpoch advertises it. And with
// no HA role it never drops below the role-less floor (configEpochLocked).
func (h *HAState) PublishedFenceEpoch() int64 { return h.fenceEpoch.Load() }

// CurrentEpoch reports this node's fencing epoch for stamping outbound
// bundles/snapshots/issuance (0 = legacy mode or lease not held).
func (h *HAState) CurrentEpoch() int64 {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.lease == nil {
		return 0
	}
	return h.leaseEpoch
}

// haIssuanceAllowed gates the CA-issuance / cluster-state write sinks
// (ADR-0005 S3, Finding 2). Standalone (HA off): allowed — there is no
// standby to race. HA on: the node must be the leader, and in lease mode
// its write authority must be live (WriteAllowed re-checks the confirmed
// validity window at call time — the commit-time re-check of Finding 3).
func haIssuanceAllowed() (ok bool, reason string) {
	// Unknown persisted intent is not "standalone" (ha_intent.go).
	if reason, gated := globalHA.intentGate(); gated {
		return false, reason
	}
	st := globalHA.Status()
	if !st.Enabled {
		return true, ""
	}
	if st.Role != "leader" {
		return false, "this node is not the HA leader"
	}
	if !globalHA.WriteAllowed() {
		return false, "fencing lease not held or unconfirmed (write authority off)"
	}
	return true, ""
}

// verifyBundleEpoch is the PULLER-side fence (Finding 7): before importing
// an HASync bundle, the standby reads the CURRENT epoch from its own lease
// backend and rejects any bundle stamped below it — a zombie leader serving
// stale state cannot be imported. Legacy mode (nil provider) skips the
// check. A backend read failure rejects the import (fail-closed: skipping
// one sync round is recoverable; importing a zombie's state is not).
func (h *HAState) verifyBundleEpoch(bundleEpoch int64) bool {
	h.mu.RLock()
	p := h.lease
	h.mu.RUnlock()
	if p == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), haLeaseOpTimeout)
	defer cancel()
	st, err := p.Read(ctx)
	if err != nil {
		logger.Printf("HA: bundle epoch verification unavailable (backend read failed) — rejecting this sync round: %v", err)
		return false
	}
	// No live holder ⇒ the serving leader has lost (or never held) the
	// fence, and there is no floor to compare against — an expired key
	// returns an empty Status, so a less-than-only check would accept ANY
	// positive stamp from a zombie whose lease just lapsed (Codex review,
	// PR #536). Reject until a holder exists; sync resumes within one lease
	// acquisition. Note the corollary: a lease-configured standby requires
	// a lease-holding leader (S5 wires both nodes together).
	if st.Holder == "" {
		logger.Printf("HA: REJECTED state bundle — no live lease holder (leader lost the fence?); refusing import until a holder exists")
		return false
	}
	if bundleEpoch < st.Epoch {
		logger.Printf("HA: REJECTED state bundle from a stale leader (bundle epoch %d < current epoch %d)", bundleEpoch, st.Epoch)
		return false
	}
	return true
}

// ── Data Plane side: last-seen epoch ratchet ─────────────────────────────────

// dpLastSeenEpoch is the highest fencing epoch this DP has observed from any
// CP (config snapshot, heartbeat reply, issuance response). Issuance or
// config stamped BELOW it comes from a fenced-out zombie and is rejected.
var dpLastSeenEpoch atomic.Int64

// dpEpochWouldReject reports whether dpObserveEpoch would REJECT this stamp
// right now, WITHOUT ratcheting or logging. It exists so a caller can ask the
// fencing question BEFORE paying to materialize the payload the epoch stamps
// (CHAOS-142): the GetConfig reply is up to maxClusterGRPCMsgSize, and
// json.Unmarshal into a ConfigSnapshot costs ~4x the wire bytes in live heap,
// so the authoritative check — which necessarily runs after the full decode,
// because it reads a field OF the decoded snapshot — cannot stop a fenced-out
// zombie CP from spending that heap on every poll.
//
// Safe as an early-out precisely because the ratchet is MONOTONIC: an epoch
// below it can never become acceptable later, so a rejection here is one the
// authoritative dpObserveEpoch would also have returned, and the caller skips
// only work whose result is already decided. The reverse is not true — this
// never ACCEPTS on behalf of dpObserveEpoch, which still runs in its original
// position and remains the only writer of the ratchet. A caller must therefore
// use this strictly as a short-circuit, never as a replacement.
//
// The rejection conditions are deliberately duplicated from dpObserveEpoch
// rather than shared, so the authoritative path keeps its CAS loop verbatim.
// dpEpochPredicateAgrees (ha_fencing_predicate_chaos142_test.go) is the
// differential oracle that pins the two in agreement over a (last, epoch)
// matrix, so the duplication cannot drift silently.
func dpEpochWouldReject(epoch int64) bool {
	last := dpLastSeenEpoch.Load()
	if epoch <= 0 {
		return last > 0
	}
	return epoch < last
}

// dpObserveEpoch ratchets the last-seen epoch and reports whether the
// observed value is acceptable. An epoch-less message (0) is accepted ONLY
// while the ratchet is unseeded (pure-legacy cluster): once a positive
// epoch has been seen, a 0 stamp is either a lease-configured CP that LOST
// its lease (CurrentEpoch returns 0 when unheld — the zombie shape) or an
// unfenced CP masquerading as legacy, and both are rejected (Codex review,
// PR #536).
//
// CHAOS-144: every return here also records the fence state for the data
// plane's own operator surface (dp_config_fence_health.go). Before that, a
// refusal left NO machine-readable mark anywhere on a DP — pollConfig had
// already marked the poll healthy on the transport success that delivered the
// refused payload, and configsnapshot_apply_health.go deliberately excludes
// the fence from the apply-rejected marker on the grounds that it is "already
// observable via the HA lease/fencing surface", which is a CP/HA-member
// surface a data plane is not on. The accept paths clear the fence so the
// signal is a live state and not a latch.
func dpObserveEpoch(source string, epoch int64) bool {
	if !dpRatchetEpoch(source, epoch) {
		return false
	}
	clearDPConfigFence()
	return true
}

// dpRatchetEpoch is dpObserveEpoch for a stamp that is only PART of a payload:
// the same verdict and the same refusal record, but an accepted stamp does not
// lower the fence (CHAOS-144). A delta carries several epochs, and a zombie
// control plane can offer a chain whose newest entry passes while its target
// does not. Lowering the fence on the first stamp restarted "fenced since" on
// every poll, so a node refusing every delta never aged past the grace window.
func dpRatchetEpoch(source string, epoch int64) bool {
	if epoch <= 0 {
		if last := dpLastSeenEpoch.Load(); last > 0 {
			logger.Printf("DataPlane: REJECTED %s carrying no fencing epoch after epoch %d was seen (unfenced or fenced-out control plane)", sanitizeLog(source), last)
			noteDPConfigFenceRefusal(dpFenceReasonNoEpoch)
			return false
		}
		// Unseeded ratchet, epoch-less message: a pure-legacy cluster, not a
		// fence.
		return true
	}
	for {
		last := dpLastSeenEpoch.Load()
		if epoch < last {
			logger.Printf("DataPlane: REJECTED %s from a stale control plane (epoch %d < last seen %d)", sanitizeLog(source), epoch, last)
			noteDPConfigFenceRefusal(dpFenceReasonStaleEpoch)
			return false
		}
		if epoch == last {
			return true
		}
		if dpLastSeenEpoch.CompareAndSwap(last, epoch) {
			// D4: persist the advanced ratchet so a DP restart cannot reopen the
			// epoch-0 window (a fenced-out zombie CP stamping epoch 0 would be
			// accepted by the unseeded branch above, then — because a 0 stamp never
			// seeds the ratchet — the DP would sticky-track the zombie's
			// self-consistent deltas indefinitely). Epoch advances are rare
			// (leadership changes only), so the write is off the hot path.
			persistDPLastSeenEpoch(epoch)
			return true
		}
	}
}

// dpLastSeenEpochFile persists the DP's last-seen fencing epoch (ADR-0005 D4).
const dpLastSeenEpochFile = "dp_last_seen_epoch.json"

type dpLastSeenEpochState struct {
	Epoch int64 `json:"epoch"`
}

func dpLastSeenEpochPath() string {
	return filepath.Join(dataDir, dpLastSeenEpochFile)
}

// persistDPLastSeenEpoch durably records the ratchet. Best-effort: a failed write
// only reopens the (rare) restart window, so it logs and continues.
func persistDPLastSeenEpoch(epoch int64) {
	if dataDir == "" {
		return // test/bare process with no data dir
	}
	data, err := json.Marshal(dpLastSeenEpochState{Epoch: epoch})
	if err == nil {
		err = atomicWriteFile(dpLastSeenEpochPath(), data, 0o600)
	}
	if err != nil {
		logger.Printf("DataPlane: persist last-seen epoch failed: %v", err)
	}
}

// loadDPLastSeenEpoch seeds the ratchet from disk before the first poll so a
// restart preserves the epoch floor (D4). Monotonic: it only ever raises the
// in-memory value. A missing/corrupt file is non-fatal (the ratchet stays at its
// current value — no worse than pre-D4).
func loadDPLastSeenEpoch() {
	if dataDir == "" {
		return
	}
	data, err := os.ReadFile(dpLastSeenEpochPath())
	if err != nil {
		return // absent on first run
	}
	var st dpLastSeenEpochState
	if err := json.Unmarshal(data, &st); err != nil {
		logger.Printf("DataPlane: last-seen epoch floor corrupt (%v) — starting unseeded", err)
		return
	}
	for st.Epoch > 0 {
		cur := dpLastSeenEpoch.Load()
		if st.Epoch <= cur {
			return
		}
		if dpLastSeenEpoch.CompareAndSwap(cur, st.Epoch) {
			logger.Printf("DataPlane: seeded last-seen fencing epoch %d from disk", st.Epoch)
			return
		}
	}
}

// dpHeartbeatReply is the PushMetrics response shape: the CP piggybacks its
// current epoch on every heartbeat so DPs track leadership changes even
// between config polls (ADR-0005 S3 — "the fencing token is only real once
// the recipient knows it").
type dpHeartbeatReply struct {
	OK    bool  `json:"ok"`
	Epoch int64 `json:"epoch,omitempty"`
}

// resetDPLastSeenEpochForTest clears the ratchet (test isolation).
func resetDPLastSeenEpochForTest() (restore func()) {
	old := dpLastSeenEpoch.Load()
	dpLastSeenEpoch.Store(0)
	return func() { dpLastSeenEpoch.Store(old) }
}
