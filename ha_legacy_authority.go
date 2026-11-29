package main

// ha_legacy_authority.go — ADR-0064 part C: in LEGACY mode (no fencing lease)
// a restarting leader revalidates its authority before it resumes.
//
// The persisted role says what this node WAS. While it was down its standby
// may have promoted; resuming on the file alone gives two leaders. There is no
// lease to ask, and a standby that has not promoted runs no Control Plane
// listener, so an unanswered dial is equally a healthy standby, a dead peer or
// a partition — peer reachability proves nothing in either direction. The
// evidence that does exist, and the only evidence used:
//
//  1. No standby has ever synced from this node (standby_addr is empty): no
//     other node holds this cluster's state, and CLU-004 forbids promoting such
//     a node automatically. Authority is established.
//  2. The peer POLLS this node: an authenticated HASync that says role=standby
//     (or carries no role: an older standby build, which has no other reason to
//     call it), received after this restart. Only a standby polls; a node that
//     promoted stops. It is the peer's own statement that it does not lead. The
//     resume completes inside that RPC and the same RPC is then answered, so
//     the proving poll is not a failed round for the standby.
//  3. The peer ANSWERS this node's HASync with a term above ours: it promoted.
//     This node joins it as standby (enterStandbyResync) — automatic,
//     idempotent, no operator act.
//  4. An operator asserts leadership (the promote endpoint), audited.
//
// Otherwise authority is NOT established and the node stays in the HA-gated
// state ha_intent.go already defines: no HA role, leader-gated RPCs and CA
// issuance refused, /healthz 503, distributed-configuration mutations refused
// (ha_write_gate.go); the proxy, the admin UI and diagnostics keep working.
// The attempt is retried by the existing loop and paged once per episode.
//
// Lease mode never reaches this file's decision: the lease is the authority.

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// errLegacyAuthorityNotEstablished gates a legacy leader resume that has no
// evidence of exclusive authority yet.
var errLegacyAuthorityNotEstablished = errors.New("exclusive HA leadership could not be established after the restart: " +
	"the standby has neither polled this node nor answered as leader (no fencing lease is configured)")

// haRoleRevalidating is the role a restarting legacy leader states in its
// probe, so the probe is never mistaken for a standby's poll (two restarting
// leaders probing each other must not each take the other for a standby).
const haRoleRevalidating = "leader-revalidating"

// legacyAuthorityState is the evidence gathered since this process started.
// Guarded by mu; leaf lock.
var legacyAuthority struct {
	mu             sync.Mutex
	standbyPollAt  time.Time // an authenticated standby poll arrived
	peerLeadsTerm  uint64    // the last decision found the peer leading, at this term
	peerLeads      bool
	operatorAssert bool // an operator asserted leadership
}

// haStandbyPollFreshness bounds how long a standby's poll counts as evidence
// that it has not promoted: a few sync intervals. A poll from before an
// earlier, abandoned attempt must not establish authority minutes later.
const haStandbyPollFreshness = 30 * time.Second

// haResumeAsync runs the resume a standby's poll triggered. Test seam.
var haResumeAsync = func(resume func()) { go resume() }

// resumeAttemptMu serializes resumeLeadershipAttempt: the retry loop, the
// standby poll that proves authority and an operator assertion all run it.
var resumeAttemptMu sync.Mutex

func resetLegacyAuthorityEvidence() {
	legacyAuthority.mu.Lock()
	legacyAuthority.standbyPollAt = time.Time{}
	legacyAuthority.operatorAssert = false
	legacyAuthority.mu.Unlock()
}

type legacyVerdict int

const (
	legacyProceed    legacyVerdict = iota // resume as leader
	legacyJoined                          // joined the peer as standby: decided, not leader
	legacyUndecided                       // gated; retry
	legacyNotStandby                      // peer leads but this node could not enter standby: gated
	legacyAsserted                        // resume as leader on an operator's assertion: a NEW scope (startAssertedScope)
)

// haProbePeerLeader asks the recorded standby address whether it leads, and at
// which term. answered is false when it did not answer as a leader (no
// listener, unreachable, refused, or not the leader). Test seam.
var haProbePeerLeader = func(cfg *haConfig) (term uint64, answered bool) {
	rc := globalHA.resyncMaterial()
	if !rc.set {
		return 0, false
	}
	client, err := NewDataPlaneClient("ha-revalidate", cfg.StandbyAddr, rc.certFile, rc.keyFile, rc.caFile)
	if err != nil {
		return 0, false
	}
	defer func() {
		client.mu.Lock()
		if client.conn != nil {
			_ = client.conn.Close()
		}
		client.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), dpTightCallDeadline)
	defer cancel()
	req, _ := json.Marshal(map[string]any{"token": cfg.Token, "role": haRoleRevalidating, "term": cfg.Term})
	raw, err := client.call(ctx, methodHASync, json.RawMessage(req))
	if err != nil {
		return 0, false
	}
	var reply struct {
		LeaderTerm uint64 `json:"leader_term"`
	}
	if json.Unmarshal(raw, &reply) != nil {
		return 0, false
	}
	return reply.LeaderTerm, true
}

func (h *HAState) resyncMaterial() haResyncContext {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.resync
}

// legacyRestartAuthority decides one resume attempt of a persisted LEADER.
func legacyRestartAuthority(cfg *haConfig) legacyVerdict {
	if globalHA.leaseConfigured() {
		return legacyProceed // the lease is the authority (ADR-0005)
	}
	legacyAuthority.mu.Lock()
	polled := !legacyAuthority.standbyPollAt.IsZero() && time.Since(legacyAuthority.standbyPollAt) <= haStandbyPollFreshness
	asserted := legacyAuthority.operatorAssert
	legacyAuthority.mu.Unlock()
	// The peer is asked first, whenever there is an address to ask: a peer
	// that answers as LEADER — of any term, including a never-synced standby
	// an operator promoted by hand — leads, and this node joins it. An
	// operator's assertion does not skip this: it says "the standby is gone",
	// and a peer that answers as leader is the proof that it is not. Asserting
	// over it would make two leaders.
	if cfg.StandbyAddr != "" {
		if term, answered := haProbePeerLeader(cfg); answered {
			legacyAuthority.mu.Lock()
			legacyAuthority.peerLeadsTerm, legacyAuthority.peerLeads = term, true
			legacyAuthority.mu.Unlock()
			return joinPromotedPeer(cfg, term)
		}
	}
	if asserted {
		logger.Printf("HA: an operator asserted leadership and the peer does not answer as leader — resuming as leader " +
			"without evidence from the standby, as a new leadership scope")
		return legacyAsserted
	}
	if polled {
		logger.Printf("HA: the standby polled this node after the restart — it has not promoted; resuming as leader")
		return legacyProceed // evidence 2
	}
	if cfg.StandbyAddr == "" && !cfg.StandbySynced {
		// Evidence 1: no standby was ever served a bundle by this node (the
		// record is written before the first bundle is answered), and none
		// ever advertised an address. Nothing else holds this cluster's state.
		return legacyProceed
	}
	haIntentStillUnknown(errLegacyAuthorityNotEstablished)
	return legacyUndecided
}

// joinPromotedPeer makes this node a standby of the peer that promoted while
// it was down (evidence 3).
func joinPromotedPeer(cfg *haConfig, peerTerm uint64) legacyVerdict {
	logger.Printf("HA: the peer answers as leader (its term %d, ours %d) — it leads; joining it as standby instead of "+
		"resuming leadership", peerTerm, cfg.Term)
	globalHA.adoptPersistedForStandby(cfg)
	if !globalHA.enterStandbyResync("peer leads a later term after this node's restart") {
		haIntentStillUnknown(fmt.Errorf("the HA peer leads term %d but this node has no resync material to join it as standby", peerTerm))
		return legacyNotStandby
	}
	globalHAFailoverRing.Load().record("leader", "standby", "restart: peer leads a later term", 0, time.Now())
	return legacyJoined
}

// adoptPersistedForStandby loads what enterStandbyResync reads from the
// persisted leader config.
func (h *HAState) adoptPersistedForStandby(cfg *haConfig) {
	h.mu.Lock()
	h.token = cfg.Token
	h.standbyAddr = cfg.StandbyAddr
	h.autoFailover = cfg.AutoFailover
	h.mu.Unlock()
}

// legacyRevalidationPending reports whether this node is a restarted legacy
// leader still waiting for evidence.
func (h *HAState) legacyRevalidationPending() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.intent.reason != "" && h.intent.legacy && h.role == ""
}

// markIntentLegacy tags the open intent episode as a legacy revalidation.
func (h *HAState) markIntentLegacy() {
	h.mu.Lock()
	if h.intent.reason != "" {
		h.intent.legacy = true
	}
	h.mu.Unlock()
}

// haStandbyPollRequest is the part of an HASync request the revalidation reads.
type haStandbyPollRequest struct {
	Token string `json:"token"`
	Role  string `json:"role"`
	Term  uint64 `json:"term"`
}

// noteStandbyPollWhileRevalidating is called for every inbound HASync BEFORE
// the leader gate. While this node is revalidating, an authenticated poll from
// a standby is the evidence that establishes authority. It is recorded, the
// resume is started in the BACKGROUND, and the poll is answered at once with
// the "starting" status — which the standby counts as an answered round. The
// resume can take longer than the standby's HASync deadline (a lease-less
// resume persists state and may wait on I/O); answering inside it would turn
// resume latency into failed rounds and, after three, a promotion against a
// leader that was about to lead. The standby's next poll finds a leader.
//
// A non-nil error is the answer to return for this poll.
func noteStandbyPollWhileRevalidating(raw json.RawMessage) error {
	if !globalHA.legacyRevalidationPending() {
		return nil
	}
	var req haStandbyPollRequest
	if json.Unmarshal(raw, &req) != nil || (req.Role != "" && req.Role != "standby") {
		return nil
	}
	cfg, err := loadHAConfig()
	if action, aerr := haPersistedAction(cfg, err); aerr != nil || action != "leader" || cfg.Token == "" ||
		subtle.ConstantTimeCompare([]byte(req.Token), []byte(cfg.Token)) != 1 {
		return nil
	}
	if req.Term > cfg.Term {
		return nil // a standby of a LATER term than ours is not our standby
	}
	legacyAuthority.mu.Lock()
	legacyAuthority.standbyPollAt = time.Now()
	legacyAuthority.mu.Unlock()
	haResumeAsync(func() { resumeLeadershipAttempt() })
	if globalHA.IsLeader() {
		return nil // the resume already completed: serve this very poll
	}
	return cpProvingPollStatus()
}

// cpLeaderProvingMarker rides on the "starting" answer to the poll that
// establishes a revalidating leader's authority. A standby that knows it
// counts the round as answered with NO time bound: the leader heard it and is
// resuming because of it, so the starting grace — which may already have run
// out during a long boot — must not let this very poll promote the standby.
// A standby build that does not know the marker still reads
// CULVERT_NODE_STARTING, as before.
const cpLeaderProvingMarker = "CULVERT_LEADER_PROVING"

func cpProvingPollStatus() error {
	return status.Errorf(codes.Unavailable, "%s; %s: this leader is resuming on the evidence of this poll",
		status.Convert(cpStartingStatus("HASync")).Message(), cpLeaderProvingMarker)
}

// isCPLeaderProvingStatus: a starting answer (its marker stays the message
// prefix, which is what an older standby matches) that also carries the
// proving marker. Both are written by cpProvingPollStatus from fixed text.
func isCPLeaderProvingStatus(err error) bool {
	return isCPStartingStatus(err) && strings.Contains(status.Convert(err).Message(), cpLeaderProvingMarker+":")
}

// assertLegacyLeadership is the operator break-glass for a revalidating node
// whose standby is gone for good. Reports whether the node now leads.
func assertLegacyLeadership() bool {
	if !globalHA.legacyRevalidationPending() {
		return false
	}
	legacyAuthority.mu.Lock()
	legacyAuthority.operatorAssert, legacyAuthority.peerLeads = true, false
	legacyAuthority.mu.Unlock()
	resumeLeadershipAttempt()
	return globalHA.IsLeader()
}

// legacyAssertionMetPeer reports whether the last authority decision found
// the peer answering as leader, and at which term (the assert endpoint names
// it when it refuses).
func legacyAssertionMetPeer() (term uint64, leads bool) {
	legacyAuthority.mu.Lock()
	defer legacyAuthority.mu.Unlock()
	return legacyAuthority.peerLeadsTerm, legacyAuthority.peerLeads
}

// startAssertedScope turns the persisted config into the one an operator's
// assertion resumes under: a NEW leadership scope. The assertion says the
// standby is gone for good, so the record of it goes too — standby_addr and
// standby_synced are cleared and the term is bumped (the record is scoped to
// token and term, so nothing of the old scope is merged back). The next
// restart then resumes at once on "no standby ever synced from this
// leadership", until a standby syncs again. Without this the operator would be
// needed on EVERY restart, for ever.
func startAssertedScope(cfg *haConfig) *haConfig {
	next := *cfg
	next.StandbyAddr, next.StandbySynced = "", false
	next.Term = cfg.Term + 1
	return &next
}

// haAuthorityStatus is the HA status surface's view of leadership authority:
// "" when there is nothing to say.
func haAuthorityStatus() (state, reason string) {
	if globalHA.legacyRevalidationPending() {
		r, _ := globalHA.intentGate()
		return "revalidating", r
	}
	return "", ""
}
