package main

// ha_legacy_authority.go — ADR-0064 part C: in LEGACY mode (no fencing lease)
// a restarting leader revalidates its authority before it resumes.
//
// The persisted role says what this node WAS. While it was down its standby
// may have promoted; resuming on the file alone gives two leaders. There is no
// lease to ask, and a standby that has not promoted runs no Control Plane
// listener, so an unanswered dial is equally a healthy standby, a dead peer or
// a partition — peer reachability proves nothing in either direction.
//
// FAIL CLOSED. Without a lease, nothing outside the two nodes can arbitrate,
// so this node never resumes leadership by itself on time-based evidence. It
// stays revalidating until one of these:
//
//  1. No standby has ever synced from this leadership (the durable
//     standby_synced record, and no standby address): no other node holds
//     this cluster's state, and CLU-004 forbids promoting such a node
//     automatically. Authority is established at once.
//  2. The peer POLLS this node EARLY in the revalidation: an authenticated
//     HASync that says role=standby (or carries no role: an older standby
//     build), inside haPollWindow of this revalidation's first proving answer.
//     Only a standby polls; a node that promoted stops. A later poll does not
//     count: the standby could promote before a decision on it took effect.
//  3. The peer ANSWERS this node's probe as leader (any term): it promoted.
//     This node joins it as standby (enterStandbyResync) — automatic,
//     idempotent, no operator act. A peer that answers from its Control
//     Plane listener WITHOUT a leader reply (starting, refusing, holding,
//     rejecting the token, or too slow on an established connection) is not
//     gone either: it is never taken for absent.
//  4. An operator asserts leadership (the promote endpoint), audited — only
//     while the peer truly does not answer.
//
// Otherwise authority is NOT established and the node stays in the HA-gated
// state ha_intent.go already defines: no HA role, leader-gated RPCs and CA
// issuance refused, /healthz 503, distributed-configuration mutations refused
// (ha_write_gate.go); the proxy, the admin UI and diagnostics keep working.
// The attempt is retried by the existing loop (which re-probes, so a peer
// that promotes is joined) and paged once per episode. Every commit of a
// decision goes through commitLeadershipDecision (ha_leadership_commit.go).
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
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/status"
)

// errLegacyAuthorityNotEstablished gates a legacy leader resume that has no
// evidence of exclusive authority yet.
var errLegacyAuthorityNotEstablished = errors.New("exclusive HA leadership could not be established after the restart: " +
	"the standby has neither polled this node nor answered as leader (no fencing lease is configured)")

// haRoleRevalidating is the role a restarting legacy leader states in its
// probe, so the probe is never mistaken for a standby's poll (two restarting
// leaders probing each other must not each take the other for a standby). A
// leader of this build answers it with its term alone (haRevalidationProbeReply).
const haRoleRevalidating = "leader-revalidating"

// legacyAuthorityState is the evidence gathered since this process started.
// Guarded by mu; leaf lock.
var legacyAuthority struct {
	mu             sync.Mutex
	standbyPollAt  time.Time    // an authenticated standby poll arrived INSIDE the poll window
	firstProvingAt time.Time    // this revalidation's first proving answer: the poll window opens here (persisted: ha_revalidation_window.go)
	windowOpener   time.Time    // the start of the process that opened the window
	pollBase       time.Time    // where the recorded poll's deadline is measured from
	pollNoFailover bool         // the recorded poll came from a standby that states auto_failover=false
	lastProbe      haPeerProbe  // what the last decision's probe of the peer found
	operatorAssert bool         // an operator asserted leadership: one-shot, consumed by the attempt that reads it
	assertProbe    haPeerProbe  // what the attempt that read the assertion found
	assertedScopes uint64       // asserted scopes persisted by this process (the assert endpoint reports whether ITS assertion took effect)
	proving        provingState // the resume a standby's poll started
}

// provingState tracks the resume that standby polls start while this node
// revalidates (noteStandbyPollWhileRevalidating).
type provingState struct {
	queued bool // an attempt is spawned and waits for resumeAttemptMu: further polls coalesce onto it
	failed bool // a poll-started attempt ended without a decision: later polls are no longer answered "proving"
}

// haStandbyPollFreshness bounds how long a standby's poll counts as evidence
// that it has not promoted: a few sync intervals. A poll from before an
// earlier, abandoned attempt must not establish authority minutes later.
const haStandbyPollFreshness = 30 * time.Second

// haPollWindow is how long after this revalidation's FIRST proving answer a
// standby's poll still counts as evidence (rule 2). Later polls do not count,
// are answered with the plain starting status and start nothing: only the
// peer leading (a join) or an operator's assertion can then end the
// revalidation.
//
// Derivation. The standby restarts its starting grace (haStartingGrace,
// 5 min) once, at the first proving answer it receives — which is not before
// this node sent it, so its promotion can come no earlier than
// firstProvingAt + haStartingGrace, plus the failed rounds it then counts
// (haStandbyMaxFail ticks, ~15 s). A poll-based decision must take effect
// before that. It may take effect until haPollCommitDeadline after the first
// proving answer: the window (2 min), plus the poll's freshness (30 s) the
// decision may lean on, plus 30 s for the resume's own steps (a config save,
// a snapshot publish). 2 min + 30 s + 30 s = 3 min leaves 2 min of margin
// inside the 5 min grace (more than the standby's own counting of three
// failed rounds), and the window is long enough for a healthy standby,
// polling every ~5 s, to poll many times.
const haPollWindow = 2 * time.Minute

// haPollCommitDeadline is the last moment, after the first proving answer, a
// poll-based decision may take effect (see haPollWindow).
const haPollCommitDeadline = haPollWindow + haStandbyPollFreshness + 30*time.Second

// haResumeAsync runs the resume a standby's poll triggered. Test seam.
var haResumeAsync = func(resume func()) { go resume() }

// resumeAttemptMu serializes resumeLeadershipAttempt: the retry loop, the
// standby poll that proves authority and an operator assertion all run it.
var resumeAttemptMu sync.Mutex

func resetLegacyAuthorityEvidence() {
	legacyAuthority.mu.Lock()
	legacyAuthority.standbyPollAt = time.Time{}
	legacyAuthority.firstProvingAt, legacyAuthority.windowOpener = time.Time{}, time.Time{}
	legacyAuthority.pollBase, legacyAuthority.pollNoFailover = time.Time{}, false
	legacyAuthority.operatorAssert = false
	legacyAuthority.proving.failed = false
	legacyAuthority.mu.Unlock()
}

type legacyVerdict int

const (
	legacyProceed    legacyVerdict = iota // resume as leader
	legacyJoined                          // joined the peer as standby: decided, not leader
	legacyUndecided                       // gated; retry
	legacyNotStandby                      // peer leads but this node could not enter standby: gated
	legacyAsserted                        // resume as leader on an operator's assertion: a NEW scope (startAssertedScope)
	legacyPeerAlive                       // an assertion met a peer that answers without leading: refused, gated
	legacyStale                           // a commit refused the decision (overtaken or past its deadline): not applied
	legacyStopping                        // the node is stopping: decided, nothing more to do
)

// haPeerProbe is what one probe of the peer found.
type haPeerProbe struct {
	addr  string // the address probed ("" when there was none)
	term  uint64 // the peer's term, when it leads
	leads bool   // it answered as leader
	// alive: it answered from its Control Plane listener without a leader
	// reply — starting, refusing, holding publication, rejecting the token —
	// or the call ran out of time or frame on an ESTABLISHED connection. A
	// standby that has not promoted runs no listener, so this is a peer that
	// is not gone, and nothing may treat it as absent.
	alive bool
	// foreignToken: the alive answer was PermissionDenied — the peer serves
	// but does not accept this cluster's HA token.
	foreignToken bool
	detail       string // what it answered, for the operator
}

// haProbePeerLeader asks addr whether it leads, and at which term. Test seam;
// production is probePeerLeader.
var haProbePeerLeader = probePeerLeader

// haProbeDeadline is the probe's own deadline: an older-build peer answers the
// probe with its whole state bundle, so the probe is given the time a standby
// gives that bundle — scaledConfigDeadline (15 s base plus the size at a
// starved-link floor, capped at 300 s) of THIS node's own published snapshot,
// the best size estimate a restarted node has (the data-plane size history
// that callDeadline scales from is empty on a restarted leader). A newer peer
// answers with its term alone, well inside it. A variable so a test can
// shorten it.
var haProbeDeadline = func() time.Duration {
	var size int64
	if globalConfigStore != nil {
		// The shared marshal cache: one marshal per published version, the
		// same bytes enrolled data planes are served — not a fresh marshal
		// of the whole snapshot per attempt.
		if raw, err := gcMarshalCache.serve(globalClusterCA.CACertFingerprint()); err == nil {
			size = int64(len(raw))
		}
	}
	return scaledConfigDeadline(size)
}

func probePeerLeader(cfg *haConfig, addr string) haPeerProbe {
	p := haPeerProbe{addr: addr}
	rc := globalHA.resyncMaterial()
	if !rc.set {
		p.detail = "no resync material to dial the peer"
		return p
	}
	client, err := NewDataPlaneClient("ha-revalidate", addr, rc.certFile, rc.keyFile, rc.caFile)
	if err != nil {
		p.detail = err.Error()
		return p
	}
	defer func() {
		client.mu.Lock()
		if client.conn != nil {
			_ = client.conn.Close()
		}
		client.mu.Unlock()
	}()
	// The probe's own deadline, not callDeadline's (see haProbeDeadline).
	ctx, cancel := context.WithTimeout(context.Background(), haProbeDeadline())
	defer cancel()
	req, _ := json.Marshal(map[string]any{"token": cfg.Token, "role": haRoleRevalidating, "term": cfg.Term})
	client.mu.Lock()
	conn := client.conn
	client.mu.Unlock()
	var raw json.RawMessage
	if err := conn.Invoke(ctx, methodHASync, json.RawMessage(req), &raw); err != nil {
		return classifyProbeError(p, err, conn.GetState() == connectivity.Ready)
	}
	var reply struct {
		LeaderTerm uint64 `json:"leader_term"`
	}
	if json.Unmarshal(raw, &reply) != nil {
		p.alive, p.detail = true, "the peer replied with an unreadable answer"
		return p
	}
	p.term, p.leads = reply.LeaderTerm, true
	return p
}

// classifyProbeError reads a failed probe. Anything the peer's Control Plane
// listener says that a standby reads as a live leader (haLeaderAnswerOf) is
// alive; so is a deadline or a frame limit hit on a connection that was
// established — the peer was answering, slowly or too much. Only a peer that
// does not answer at all is not alive.
func classifyProbeError(p haPeerProbe, err error, established bool) haPeerProbe {
	p.detail = status.Convert(err).Message()
	code := status.Code(err)
	switch {
	case haLeaderAnswerOf(err) != haNoAnswer:
		p.alive = true
		p.foreignToken = code == codes.PermissionDenied
	case established && (code == codes.DeadlineExceeded || code == codes.ResourceExhausted):
		p.alive = true
	}
	return p
}

func (h *HAState) resyncMaterial() haResyncContext {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.resync
}

// legacyProbeTarget is the address to ask: the recorded standby, or — after
// an operator's assertion started a new scope — the former standby, kept as a
// probe-only target. The former address never counts as "a standby synced":
// it only lets a wrong assertion heal (the peer that did promote is found
// leading, and joined, on a later attempt).
func legacyProbeTarget(cfg *haConfig) string {
	if cfg.StandbyAddr != "" {
		return cfg.StandbyAddr
	}
	return cfg.FormerStandbyAddr
}

// legacyRestartAuthority decides one resume attempt of a persisted LEADER, in
// an attempt of its own (tests; resumeLeadershipAttempt uses legacyDecide).
func legacyRestartAuthority(cfg *haConfig) legacyVerdict {
	return legacyDecide(beginLeadershipAttempt(), cfg)
}

// legacyDecide decides one resume attempt of a persisted LEADER and records
// on a the evidence the decision rests on; every commit of it goes through
// commitLeadershipDecision (ha_leadership_commit.go).
func legacyDecide(a *haLeadershipAttempt, cfg *haConfig) legacyVerdict {
	if globalHA.leaseConfigured() {
		return legacyProceed // the lease is the authority (ADR-0005)
	}
	// The peer is asked first, whenever there is an address to ask: a peer
	// that answers as LEADER — of any term, including a never-synced standby
	// an operator promoted by hand — leads, and this node joins it. An
	// operator's assertion does not skip this: it says "the standby is gone",
	// and a peer that answers is the proof that it is not.
	var probe haPeerProbe
	if addr := legacyProbeTarget(cfg); addr != "" {
		probe = haProbePeerLeader(cfg, addr)
	}
	probedAt := haDecisionNow()
	// The poll and the assertion are read AFTER the probe, which can take a
	// while: a poll is evidence only while it is fresh, and only inside the
	// poll window (haPollWindow).
	legacyAuthority.mu.Lock()
	legacyAuthority.lastProbe = probe
	pollAt, pollBase, noFailover := legacyAuthority.standbyPollAt, legacyAuthority.pollBase, legacyAuthority.pollNoFailover
	if pollBase.IsZero() {
		pollBase = pollAt // the window opens with the first recorded poll
	}
	polled := !pollAt.IsZero() && probedAt.Sub(pollAt) <= haStandbyPollFreshness
	asserted := legacyAuthority.operatorAssert
	if asserted {
		legacyAuthority.assertProbe = probe // what THIS assertion met (the endpoint reports it)
	}
	legacyAuthority.mu.Unlock()
	if probe.leads {
		return joinPromotedPeer(a, cfg, probe) // a step down: no deadline
	}
	if polled {
		// Evidence beats an assertion: with it the resume keeps the standby
		// on record, and no new scope is needed. It must take effect before
		// the standby could promote (haPollCommitDeadline) — unless the
		// standby stated that it has automatic failover off: it cannot
		// promote on its own, so its poll has no deadline.
		if !noFailover {
			a.deadline = pollBase.Add(haPollCommitDeadline)
		}
		logger.Printf("HA: the standby polled this node early in the revalidation — it has not promoted; resuming as leader")
		return legacyProceed // evidence 2
	}
	if asserted {
		a.deadline = probedAt.Add(haDecisionMaxAge)
		return legacyAssertionVerdict(probe)
	}
	if cfg.StandbyAddr == "" && !cfg.StandbySynced {
		// Evidence 1: no standby was ever served a bundle in this leadership
		// scope (the record is written before the first bundle is answered),
		// and none advertised an address. A FORMER standby (a probe-only
		// target) that still answers from its listener — starting, refusing,
		// holding, or rejecting this cluster's token — may lead: wait for it
		// to settle rather than resume beside it (the same rule as for an
		// assertion, legacyPeerNotGone).
		if probe.alive {
			haIntentStillUnknown(fmt.Errorf("%w; the former standby %s %s",
				errLegacyAuthorityNotEstablished, probe.addr, legacyPeerNotGone(probe)))
			return legacyUndecided
		}
		return legacyProceed
	}
	haIntentStillUnknown(errLegacyAuthorityNotEstablished)
	return legacyUndecided
}

// legacyPeerNotGone words why a peer that answered without leading is not
// gone, and the way out. ONE rule for every answer, the token rejection
// included: a control plane that rejects this cluster's HA token (it was
// re-enabled under another token, or runs with HA off) still serves data
// planes from that address, so resuming beside it is two control planes
// leading the same fleet. Whether it settles is outside this node's view;
// the exit does not depend on it: redeploy this node as a standby of the node
// that leads (safe). Taking HA off this node is safe ONLY once the peer no
// longer serves this fleet: a node without ha_config.json comes up as a
// plain, ungated control plane, and beside a peer that still serves the
// fleet that is two control planes in front of it.
func legacyPeerNotGone(probe haPeerProbe) string {
	what := "answers from its control-plane listener without leading (" + probe.detail + ")"
	if probe.foreignToken {
		what = "rejects this cluster's HA token (" + probe.detail + "): it serves under another HA token or with HA off"
	}
	return what + ", so it is not gone. Retry once it has settled. If it never will: redeploy this node as a standby " +
		"of the node that leads (--ha-join with its address and HA token) — the safe exit. Disable HA on this node " +
		"(stop it, remove ha_config.json next to its cluster DB, start it again) ONLY once that peer no longer serves " +
		"this fleet (repurposed or decommissioned): beside a peer that still does, it would be a second control plane " +
		"in front of the same data planes"
}

// legacyAssertionVerdict applies an operator's assertion, unless the peer
// answered: a peer that is starting, refusing, slow or under another token is
// not gone.
func legacyAssertionVerdict(probe haPeerProbe) legacyVerdict {
	if probe.alive {
		legacyAuthority.mu.Lock()
		legacyAuthority.operatorAssert = false // refused: the assertion is spent
		legacyAuthority.mu.Unlock()
		haIntentStillUnknown(fmt.Errorf("%w; an operator assertion was refused: the peer %s %s",
			errLegacyAuthorityNotEstablished, probe.addr, legacyPeerNotGone(probe)))
		return legacyPeerAlive
	}
	logger.Printf("HA: an operator asserted leadership and the peer does not answer — resuming as leader " +
		"without evidence from the standby, as a new leadership scope")
	return legacyAsserted
}

// joinPromotedPeer makes this node a standby of the peer that promoted while
// it was down (evidence 3). Adopting the peer and its token and entering
// standby are ONE commit, re-checked inside the transition's critical section
// (a fresh HA enable during the probe wins; the attempt finds the role claimed).
func joinPromotedPeer(a *haLeadershipAttempt, cfg *haConfig, probe haPeerProbe) legacyVerdict {
	logger.Printf("HA: the peer answers as leader (its term %d, ours %d) — it leads; joining it as standby instead of "+
		"resuming leadership", probe.term, cfg.Term)
	h := globalHA
	err := h.startAsStandbyChecked(probe.addr, cfg.Token, cfg.AutoFailover, h.resyncMaterial(),
		"peer leads after this node's restart", func() error {
			return commitLeadershipDecisionLocked(h, a, "restart: join the peer that leads", func() error {
				h.standbyAddr = probe.addr
				return nil
			})
		})
	switch {
	case err == nil:
	case errors.Is(err, errStandbyStopping):
		return legacyStopping
	case errors.Is(err, errLeadershipClaimed), errors.Is(err, errLeadershipDecisionStale):
		return legacyStale
	default:
		haIntentStillUnknown(fmt.Errorf("the HA peer leads term %d but this node has no resync material to join it as standby", probe.term))
		return legacyNotStandby
	}
	globalHAFailoverRing.Load().record("leader", "standby", "restart: peer leads a later term", 0, time.Now())
	return legacyJoined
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
	// AutoFailover is the standby's own statement of whether it promotes by
	// itself (additive; absent = it may — fail closed).
	AutoFailover *bool `json:"auto_failover"`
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
	if !recordWindowedPoll(cfg, req) {
		// Past the poll window: the poll is not evidence, starts nothing and
		// is answered with the plain starting status, which the standby
		// bounds with its grace — this node does not hold failover off.
		return cpStartingStatus("HASync")
	}
	proving := startProvingResume()
	if globalHA.IsLeader() {
		return nil // the resume already completed: serve this very poll
	}
	if !proving {
		// A resume this evidence started has already failed: the plain
		// starting answer, bounded by the standby's grace — a leader that
		// cannot resume must not hold failover off.
		return cpStartingStatus("HASync")
	}
	return cpProvingPollStatus()
}

// recordWindowedPoll records an authenticated standby poll as evidence if it
// arrived inside the poll window, opening (and persisting) the window on the
// first one — the first proving answer follows it at once. A standby that
// states auto_failover=false cannot promote by itself: its poll counts at any
// time. Reports whether the poll counts.
func recordWindowedPoll(cfg *haConfig, req haStandbyPollRequest) bool {
	now := haDecisionNow()
	legacyAuthority.mu.Lock()
	defer legacyAuthority.mu.Unlock()
	first, opener, ok := openRevalidationWindowLocked(cfg, now)
	if !ok {
		return false
	}
	base := haPollWindowBase(first, opener, req.Role == "")
	noFailover := req.AutoFailover != nil && !*req.AutoFailover
	if !noFailover && now.Sub(base) > haPollWindow {
		return false
	}
	legacyAuthority.standbyPollAt, legacyAuthority.pollBase, legacyAuthority.pollNoFailover = now, base, noFailover
	return true
}

// startProvingResume starts the resume a standby's poll established, unless
// one is already queued behind resumeAttemptMu (polls coalesce onto it, so a
// hung resume does not pile up one goroutine per poll). It reports whether
// the poll may be answered "proving": no attempt started this way has ended
// without a decision in this revalidation.
func startProvingResume() (proving bool) {
	legacyAuthority.mu.Lock()
	proving = !legacyAuthority.proving.failed
	spawn := !legacyAuthority.proving.queued
	legacyAuthority.proving.queued = true
	legacyAuthority.mu.Unlock()
	if !spawn {
		return proving
	}
	haResumeAsync(runProvingResume)
	legacyAuthority.mu.Lock()
	proving = !legacyAuthority.proving.failed
	legacyAuthority.mu.Unlock()
	return proving
}

// noteResumeAttemptStarted is called by every resume attempt once it holds
// resumeAttemptMu: whatever evidence a queued poll brought, this attempt
// reads it, so the next poll may queue one more.
func noteResumeAttemptStarted() {
	legacyAuthority.mu.Lock()
	legacyAuthority.proving.queued = false
	legacyAuthority.mu.Unlock()
}

// runProvingResume is the attempt a standby's poll started.
func runProvingResume() {
	if decided := resumeLeadershipAttempt(); !decided {
		legacyAuthority.mu.Lock()
		legacyAuthority.proving.failed = true
		legacyAuthority.mu.Unlock()
	}
}

// cpLeaderProvingMarker rides on the "starting" answer to a poll inside the
// poll window, while no resume a poll started has failed. After the window
// polls get the plain starting answer. A standby that knows it restarts
// its starting grace once, at the first such answer: a long boot must not have
// used the grace up, but a resume that keeps failing or hangs is still bounded.
// A standby build that does not know the marker reads CULVERT_NODE_STARTING.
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

// haRevalidationProbeReply is a leader's answer to a revalidating peer's
// probe: its term, and nothing of the state bundle. The prober is not a
// standby, so nothing about it is recorded either.
func haRevalidationProbeReply() (json.RawMessage, error) {
	return json.Marshal(map[string]any{"leader_term": globalHA.Status().Term, "revalidation_probe": true})
}

// legacyAssertionOutcome is what an operator's assertion did.
type legacyAssertionOutcome struct {
	leads    bool        // this node now leads
	asserted bool        // it leads under a scope an assertion started (not on a standby's poll)
	probe    haPeerProbe // what the peer answered
}

// haAfterAssertionAttemptHook, when non-nil, runs between the assertion's
// attempt and the read of its outcome. Test seam only.
var haAfterAssertionAttemptHook func()

// assertLegacyLeadership is the operator break-glass for a revalidating node
// whose standby is gone for good.
func assertLegacyLeadership() legacyAssertionOutcome {
	if !globalHA.legacyRevalidationPending() {
		return legacyAssertionOutcome{}
	}
	legacyAuthority.mu.Lock()
	legacyAuthority.operatorAssert, legacyAuthority.assertProbe = true, haPeerProbe{}
	before := legacyAuthority.assertedScopes
	legacyAuthority.mu.Unlock()
	resumeLeadershipAttempt()
	if hook := haAfterAssertionAttemptHook; hook != nil {
		hook()
	}
	return assertionOutcome(before)
}

// assertionOutcome consumes the assertion and reports what it did.
// legacyAuthority.mu is a leaf: it is never held while the HA role is read
// (HAState.mu). The evidence is copied under the mutex, the mutex is
// released, and only then is the role read.
func assertionOutcome(before uint64) legacyAssertionOutcome {
	legacyAuthority.mu.Lock()
	legacyAuthority.operatorAssert = false // one-shot, whatever the attempt did
	asserted := legacyAuthority.assertedScopes != before
	// The probe of the attempt that read THIS assertion, captured by that
	// attempt under the mutex — not whatever probe ran last.
	probe := legacyAuthority.assertProbe
	legacyAuthority.mu.Unlock()
	return legacyAssertionOutcome{leads: globalHA.IsLeader(), asserted: asserted, probe: probe}
}

// persistAssertedScope records the new scope an assertion starts, BEFORE the
// resume: the resume re-reads the file to confirm what it leads under, and an
// assertion that was made stays made if the attempt is interrupted. Saved
// under the generation the attempt started from: an HA transition that
// claimed this node while the peer was probed (an API fresh enable is
// accepted during revalidation) has persisted its own config, which this
// write must not replace. The assertion is consumed either way — a failed
// resume after the save does not bump the term again on the next attempt,
// which now resumes the saved scope by rule 1. A save refused because the
// decision passed its deadline (haDecisionMaxAge after the probe) LOSES the
// assertion: the node stays revalidating and the operator asserts again on a
// fresh probe (fail closed).
func persistAssertedScope(a *haLeadershipAttempt, cfg *haConfig) (*haConfig, bool) {
	next := startAssertedScope(cfg)
	err := commitLeadershipDecision(globalHA, a, haCommitPersist, "assertion: persist the new leadership scope", func() error {
		return writeHAConfigLocked(next)
	})
	legacyAuthority.mu.Lock()
	legacyAuthority.operatorAssert = false
	if err == nil {
		legacyAuthority.assertedScopes++
	}
	legacyAuthority.mu.Unlock()
	if err != nil {
		haIntentStillUnknown(fmt.Errorf("the asserted leadership could not be recorded: %w", err))
		return nil, false
	}
	return next, true
}

// haAssertedTermStep is how far an assertion moves the term. A legacy standby
// seeded from this leader's term T promotes to exactly T+1 (promote: term++),
// and it can promote only once while this node is down (any later transition
// of the pair needs this node). T+2 is therefore strictly distinct from every
// term the peer can have taken meanwhile, so two leaders after a wrong
// assertion never report the same term — the signal monitors use to detect a
// split brain — and a joining peer always finds a term it has not led.
const haAssertedTermStep = 2

// startAssertedScope turns the persisted config into the one an operator's
// assertion resumes under: a NEW leadership scope. The assertion says the
// standby is gone, so its record goes — standby_addr and standby_synced are
// cleared and the term moves by haAssertedTermStep (the record is scoped to
// token and term, so nothing of the old scope is merged back). The former
// address is kept as former_standby_addr, a PROBE-ONLY target: later restarts
// still ask it, so a peer that did promote is found leading and joined (a
// wrong assertion heals), but it never counts as a standby that synced. The
// next restart therefore resumes on rule 1 unless that peer answers, until a
// standby syncs again. Without this the operator would be needed on EVERY
// restart, for ever.
func startAssertedScope(cfg *haConfig) *haConfig {
	next := *cfg
	next.FormerStandbyAddr = legacyProbeTarget(cfg)
	next.StandbyAddr, next.StandbySynced = "", false
	next.Term = cfg.Term + haAssertedTermStep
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
