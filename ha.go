package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/halease"
	"github.com/KidCarmi/Culvert/internal/reqlog"
)

// ── Control Plane High Availability ─────────────────────────────────────────
//
// Active/Passive HA with built-in state replication. No shared filesystem
// required — the leader CP replicates all state (cluster.json, CA cert+key,
// config snapshot) to the standby CP over the existing mTLS gRPC channel.
//
// Flow:
//   1. Admin enables CP from GUI, clicks "Enable HA" → generates HA token
//   2. GUI shows a deploy command for the standby (includes --ha-join URL)
//   3. Admin runs command on Server B → standby syncs state, stands by
//   4. If the leader dies, failover depends on the mode:
//      - LEASE mode (ADR-0005; --ha-etcd-endpoints set): automatic failover is
//        always on and SAFE — the standby promotes only after ACQUIRING the
//        etcd fencing lease (denied while the leader lives), a partitioned
//        leader self-fences to read-only standby, and --ha-auto-failover is
//        ignored. See ha_lease.go (S2), ha_fencing.go (S3), ha_failover.go (S4).
//      - LEGACY mode (no lease): auto-failover is OPT-IN and OFF by default —
//        a 2-node cluster without a witness cannot promote safely on a
//        surviving-leader partition (ADR-0004 / RISK-001). Default (manual):
//        the standby stays read-only until an operator acts.
//   5. DPs automatically failover (--dp-cp-addr supports comma-separated addrs)
//
// Restart behaviour (ADR-0004): on restart a node honours its PERSISTED role —
// a standby re-enters standby (it never silently self-asserts as a second
// leader). A restarted LEADER in lease mode must RE-ACQUIRE the lease
// (acquireLeaseForResume waits out its own previous process's ghost lease, and
// — CHAOS-55 — retries a briefly unreachable backend). Denied BY A LIVE FOREIGN
// HOLDER plus a recorded standby address (ADR-0005 S0, learned via HASync) means
// the standby promoted meanwhile, so the node re-enters standby and resyncs
// from it (enterStandbyResync). An UNREACHABLE backend is NOT that answer: the
// node keeps the read-only leader role and a background loop
// (ha_lease_recovery.go) completes the resume when the fence becomes visible —
// demoting only on an affirmative read of a foreign holder. In legacy mode a
// restarted leader resumes leadership — it has no way to probe its peer — and
// under auto-failover it logs a split-brain-risk warning.
//
// Authentication: standby presents a shared HA token in every HASync RPC.
// The leader verifies it against the stored token.

// HAState tracks the HA status of this Control Plane instance.
type HAState struct {
	mu               sync.RWMutex
	role             string     // "leader", "standby", or "" (HA disabled)
	token            string     // shared HA token for authentication
	peerAddr         string     // address of the other CP
	standbySynced    bool       // leader-side: a standby has been served a bundle (persisted; ADR-0064)
	standbyAddrDirty bool       // the last standby_addr save failed: retry on the next HASync (never gates a bundle)
	standbySyncedMu  sync.Mutex // serializes the first durable write of standbySynced (recordStandbySynced)
	// promiseMu guards promise (ADR-0064 part C, ha_promise_standby.go). It
	// makes a grant and a promotion mutually exclusive; it is taken BEFORE mu
	// and never under it.
	promiseMu   sync.Mutex
	promise     standbyPromise
	promiseView atomic.Pointer[standbyPromiseView]
	// appliedTerm is the LeaderTerm of the last bundle applied in this
	// standby stint (0: none); reset by startAsStandby. The promise's scope.
	appliedTerm atomic.Uint64
	// transitionGen counts role transitions (setTopologyLocked). A writer of
	// ha_config.json that snapshots its state under h.mu and writes after
	// releasing it carries the generation it saw; saveConfigIfCurrent drops the
	// write when a transition happened in between, so a slow writer can never
	// put an earlier role's config back over a later one's.
	transitionGen atomic.Uint64
	standbyAddr   string // leader-side: the standby's advertised address, learned via HASync (ADR-0005 S0 — failback target)
	// formerStandbyAddr is the leader-side probe-only target an operator's
	// assertion keeps (ADR-0064 part C, startAssertedScope): asked on a
	// restart, never counted as a standby that synced. Cleared by any role
	// transition and when a standby address is recorded in the new scope.
	formerStandbyAddr string
	// standbyObservedIP is the source IP the recorded standby's syncs were
	// observed from (ADR-0064 part C): a multi-homed or NATed standby whose
	// source differs from its advertised IP literal is still recognised when
	// it grants a promise. Recorded with standbyAddr.
	standbyObservedIP string
	since             time.Time      // when current role was acquired
	autoFailover      bool           // standby self-promotes on leader loss (default OFF — see ADR-0004)
	term              uint64         // leadership epoch — bumped on each promotion (ADR-0004 Slice 1c)
	pc                promoteContext // params captured at StartAsStandby so a manual/planned promote can reuse them
	stopCh            chan struct{}
	wg                sync.WaitGroup // tracks the standby sync + lease keepalive goroutines (Stop joins them)
	stopping          bool           // latched by Stop before signaling: refuses new loop spawns so the join cannot chase freshly-created channels

	// plannedPromotion (leader side) signals the standby, via the next HASync
	// bundle, to perform a COORDINATED promotion — a planned handoff (e.g. a CP
	// rolling update) that must happen even when auto-failover is OFF. Distinct
	// from unplanned auto-failover. (ADR-0004 Slice 1e.)
	plannedPromotion atomic.Bool
	// promoted guards promote() so the expensive onPromote (gRPC server start)
	// runs at most once whether triggered by the sync loop, a manual API call,
	// or a planned handoff.
	promoted atomic.Bool

	// ── Fencing lease (ADR-0005 S2; nil provider = legacy manual mode) ──
	lease            halease.Provider
	leaseCandidateID string
	leaseEpoch       int64 // epoch of our current INSTALLED grant (advertised); 0 = not held
	// grantEpoch is a grant acquireLeaseAttempt took that is NOT yet
	// installed: leaseEpoch (and so CurrentEpoch, the heartbeat, issuance,
	// /healthz and write authority) moves to it only in exposeGrantLocked,
	// after commitGrant has committed a snapshot stamped with it (Codex review
	// of #1556, ha_epoch_commit.go). The keepalive renews it meanwhile.
	// 0 = none.
	grantEpoch int64
	// stampEpoch is the epoch commitGrant is committing: while it is
	// set the fence mirror (what publishes stamp) reads it, so every commit in
	// that window carries the new epoch before anything advertises it.
	stampEpoch int64
	// committedEpoch is the highest fencing epoch a snapshot this node
	// committed is known to carry, recorded only from a check against the
	// committed snapshot made under the store lock (noteCommittedEpochLocked).
	// It is the ROLE-LESS FLOOR (ADR-0005 implementation note, owner decision
	// on Codex P1 4302435329 of #1645): while no HA role is held, config
	// publishes never stamp below it, so Data Planes that ratcheted to it keep
	// accepting config. Under an HA role it is never read: S3's zombie-0 rule
	// stands (configEpochLocked). In memory only.
	committedEpoch int64
	// epochRefused latches the page for a refused epoch commit, once per
	// episode (cleared by the next successful install); epochRefusedEpisode
	// numbers episodes so a page queued before the webhooks load can test at
	// the flush that its episode is still open.
	epochRefused        bool
	epochRefusedEpisode uint64
	// shutdown is the PROCESS shutdown latch (BeginShutdown, set by the ha-stop
	// hook before Stop). Unlike stopping it is permanent: a resume still
	// waiting on the fencing backend when shutdown begins must never take a
	// role or start HA work afterwards (Codex review of #1556). shutdownCh is
	// closed with it so waits abort at once.
	shutdown   bool
	shutdownCh chan struct{}
	// intent is the "persisted HA intent unknown" gate (ha_intent.go): set
	// while the persisted HA config exists but cannot be read or decoded, so
	// this node cannot know whether it leads, stands by or runs without HA.
	// While set and no HA role is held, every HA-gated sink refuses — "could
	// not read" is never "HA disabled" (Codex review of #1556).
	intent haIntentGateState
	// fenceEpoch is the epoch every config publish STAMPS (lease == nil ? 0 :
	// stampEpoch while an install commits it, else configEpochLocked: the
	// installed grant, floored by committedEpoch with no HA role), for LOCK-FREE
	// readers: a config publish stamps it at commit without taking h.mu.
	// Written only by syncFenceEpochLocked, under h.mu, in the same critical
	// section as the fields it derives from
	// (TestChaos71_Wall_OnlyCommitPublishCommits).
	fenceEpoch atomic.Int64
	// topologyRepublish is the transition whose CP address republish is due
	// (setTopologyLocked records it under h.mu; republishTopology runs it
	// after h.mu is released). "" = none.
	topologyRepublish string
	leaseConfirmedAt  time.Time     // local time of the last backend-CONFIRMED grant/renew
	leaseValidFor     time.Duration // validity the backend confirmed at leaseConfirmedAt
	leaseStopCh       chan struct{} // keepalive loop stop; nil = not running
	// leaseRenewWithheld is true while the keepalive is deliberately NOT
	// renewing because this leader's Control Plane gRPC listener is dark
	// (CHAOS-71 self-fence, see leaseRenewOnce). Only drives the transition
	// log lines; the decision itself is re-evaluated every round.
	leaseRenewWithheld atomic.Bool
	// leaseRecoveryCh stops the CHAOS-55 re-acquire loop; nil = not running.
	// Armed only for role=leader with leaseEpoch==0 — a node that holds the
	// leader role but not the fence. See ha_lease_recovery.go.
	leaseRecoveryCh chan struct{}
	// leaseTTL is the backend's CONFIGURED lease TTL (0 = unknown). Never used
	// for write authority — that keys on etcd's own confirmed validity — only
	// to bound the recovery loop's poll interval (recoveryPollCeiling).
	leaseTTL time.Duration

	// ── Lease-arbitrated failover (ADR-0005 S4) ──
	resync        haResyncContext // material to re-enter standby after a demotion (cluster loader)
	lastSyncOK    time.Time       // last successful HASync apply (freshness-gate input)
	lastSelfFence time.Time       // last self-fence (re-promotion hysteresis)

	// syncFailCount mirrors standbyLoopState.failCount (standby side) so the
	// consecutive-failure streak toward haStandbyMaxFail is visible outside the
	// loop goroutine — previously an operator had no warning before a standby
	// silently hit the auto-failover/self-fence threshold (see setSyncFailCount).
	syncFailCount int

	// syncPanics counts standby sync ROUNDS contained by the CHAOS-25 guard.
	// A contained round deliberately does NOT advance syncFailCount (see
	// standbyLoop), so without its own counter a standby whose apply path
	// panics every tick would sit at sync_fail_count=0 forever and read as
	// healthy while replication is dead. syncPanicAlerted is the fire-once
	// latch, re-armed by the next successful sync.
	syncPanics       int
	syncPanicAlerted bool

	// syncRefused counts the standby sync rounds SINCE THE LAST SUCCESSFUL SYNC
	// (or since this node entered standby) in which the leader answered but
	// its bundle was not applied (refused or failed in the apply path). Rounds
	// the leader did not answer neither add to it nor reset it. Counted in
	// legacy mode only (noteRefusedRound); always 0 with a fencing lease, where
	// such a round is an ordinary failed round. Like a contained panic, the
	// round is this node's fault, not evidence that the leader is gone.
	// syncRefusedAlerted is its own fire-once latch, re-armed by the next
	// successful sync: sharing the panic latch would let a refusal swallow the
	// alert of a later panic, and the other way round.
	syncRefusedAlerted bool
	syncRefused        int

	// testResumeUnreachableWait / testResumeRetryBackoff shorten THIS
	// instance's resume-acquire budget for an unreachable fencing backend
	// (0 = the production haResumeUnreachableWait / haLeaseResumeRetryBackoff).
	// Only tests set them, and only tests whose subject is what happens after
	// the resume hands off to the recovery loop; the tests that pin the budget
	// itself never do (roadmap/CI-REDESIGN.md §19.1).
	testResumeUnreachableWait time.Duration
	testResumeRetryBackoff    time.Duration
}

// promoteContext holds the parameters StartAsStandby threads into the sync loop,
// captured so PromoteManually / a planned handoff can promote without them.
type promoteContext struct {
	grpcAddr, certFile, keyFile, caFile string
	onPromote                           func() error
	// undoPromote undoes what a SUCCESSFUL onPromote activated, when the
	// promote fails after it (undoPromoteActivation). nil: onPromote
	// activates nothing (a demoted leader's re-entry, whose Control Plane
	// never stopped).
	undoPromote func()
	set         bool
}

var globalHA = &HAState{}

// HAStatus returns a snapshot of the current HA state for API/UI consumption.
type HAStatus struct {
	Enabled       bool   `json:"enabled"`
	Role          string `json:"role"`                      // "leader", "standby", or ""
	Since         string `json:"since,omitempty"`           // RFC3339
	PeerAddr      string `json:"peer_addr,omitempty"`       // other CP address
	AutoFailover  bool   `json:"auto_failover"`             // standby self-promotes on leader loss (ADR-0004)
	Term          uint64 `json:"term"`                      // leadership epoch (ADR-0004 Slice 1c)
	StandbyAddr   string `json:"standby_addr,omitempty"`    // leader-side failback target (ADR-0005 S0)
	SyncFailCount int    `json:"sync_fail_count,omitempty"` // standby-side: consecutive HASync failures since last success
	LastSyncOK    string `json:"last_sync_ok,omitempty"`    // standby-side: RFC3339 of the last successful HASync apply
	SyncPanics    int    `json:"sync_panics,omitempty"`     // standby-side: sync rounds contained by the panic guard (CHAOS-25)
	// SyncRefused is the standby-side number of sync rounds since the last
	// successful sync in which the leader answered but its bundle was not
	// applied. Legacy mode only; always 0 with a fencing lease.
	SyncRefused int `json:"sync_refused,omitempty"`
	// PromiseRemainingS is the standby-side time left on its promise not to
	// promote (ADR-0064 part C); PromiseRefused its last refusal reason.
	PromiseRemainingS int    `json:"promise_remaining_s,omitempty"`
	PromiseRefused    string `json:"promise_refused,omitempty"`
	// AutoPromoteBlocked is the standby-side reason an AUTOMATIC promotion
	// would be refused right now on synchronization grounds (never synced, or
	// last sync beyond the freshness window); "" when it would not be, or when
	// the node has no automatic failover path. See haSyncIneligibility.
	AutoPromoteBlocked string `json:"auto_promote_blocked,omitempty"`
}

func (h *HAState) Status() HAStatus {
	h.mu.RLock()
	defer h.mu.RUnlock()
	s := HAStatus{
		Enabled:      h.role != "",
		Role:         h.role,
		PeerAddr:     h.peerAddr,
		AutoFailover: h.autoFailover,
		Term:         h.term,
		StandbyAddr:  h.standbyAddr,
	}
	if !h.since.IsZero() {
		s.Since = h.since.Format(time.RFC3339)
	}
	// Standby-only: on auto-promotion setFail(N) can run just before promote()
	// flips h.role to "leader" (nothing else resets syncFailCount), so gate
	// here rather than trust callers not to leak a stale failure streak onto
	// a freshly-promoted leader (e.g. via apiClusterStatus, which embeds this
	// struct verbatim).
	if h.role == "standby" {
		s.SyncFailCount = h.syncFailCount
		s.SyncPanics = h.syncPanics
		s.SyncRefused = h.syncRefused
		if v := h.promiseView.Load(); v != nil {
			s.PromiseRefused = v.refused
			if d := v.expiry.Sub(haPromiseNow()); !v.expiry.IsZero() && d > 0 {
				s.PromiseRemainingS = int(d.Round(time.Second) / time.Second)
			}
		}
		s.AutoPromoteBlocked = h.autoPromoteBlockedLocked()
		if !h.lastSyncOK.IsZero() {
			s.LastSyncOK = h.lastSyncOK.Format(time.RFC3339)
		}
	}
	return s
}

// setSyncFailCount records the standby sync loop's current consecutive-failure
// streak (see standbyLoopState.failCount) so it can be read back through
// Status()/apiClusterHA. Called from the standby loop goroutine on every
// success/failure transition; safe to call from any goroutine.
func (h *HAState) setSyncFailCount(n int) {
	h.mu.Lock()
	h.syncFailCount = n
	h.mu.Unlock()
}

// snapshotConfigLocked builds the persisted haConfig from the live state.
// Caller must hold h.mu. Centralises the field→config mapping so RecordStandbyAddr
// (and future callers) persist a canonical record.
func (h *HAState) snapshotConfigLocked() *haConfig {
	return &haConfig{
		Enabled:      h.role != "",
		Token:        h.token,
		PeerAddr:     h.peerAddr,
		Role:         h.role,
		AutoFailover: h.autoFailover,
		Term:         h.term,
		StandbyAddr:  h.standbyAddr,

		StandbySynced:     h.standbySynced,
		FormerStandbyAddr: h.formerStandbyAddr,
		StandbyObservedIP: h.standbyObservedIP,
	}
}

// RecordStandbyAddr (leader side) records the standby's advertised address,
// learned from the HASync request (ADR-0005 S0). This is the failback target:
// when this leader later loses the lease and demotes, it must resync FROM the
// standby — but the topology otherwise never tells the leader the standby's
// address (ADR-0004 asymmetry). Persisted (throttled to changes) so it survives
// a leader restart. No-op unless we are the leader and the address changed.
func (h *HAState) RecordStandbyAddr(addr string) { h.RecordStandbyAddrFrom(addr, "") }

// RecordStandbyAddrFrom is RecordStandbyAddr that also records the source IP
// the standby's sync was observed from (observedIP, "" when unknown).
func (h *HAState) RecordStandbyAddrFrom(addr, observedIP string) {
	if addr == "" {
		return
	}
	h.mu.Lock()
	sameIP := observedIP == "" || observedIP == h.standbyObservedIP
	if h.role != "leader" || (h.standbyAddr == addr && sameIP && !h.standbyAddrDirty) {
		h.mu.Unlock()
		return
	}
	changed := h.standbyAddr != addr
	if changed || observedIP != "" {
		h.standbyObservedIP = observedIP // scoped to this address: a new address drops the old observation
	}
	h.standbyAddr = addr
	h.formerStandbyAddr = "" // a standby of THIS scope is on record: the probe-only target is superseded
	cfg, gen := h.snapshotConfigLocked(), h.transitionGen.Load()
	h.mu.Unlock()
	err := h.saveConfigIfCurrent(cfg, gen)
	h.mu.Lock()
	h.standbyAddrDirty = err != nil // a failed save is retried on the next HASync
	h.mu.Unlock()
	if err != nil {
		logger.Printf("HA: recording the standby address FAILED (%v) — retrying on the next sync", err)
		return
	}
	if changed {
		logger.Printf("HA: recorded standby address %q (failback target, ADR-0005 S0)", sanitizeLog(addr))
	}
}

// recordStandbySynced makes durable, BEFORE a bundle is answered, that a
// standby has synced from this leader (ADR-0064 part C). A leader that later
// restarts must not conclude "no standby ever synced from me" because the
// record was lost: on a failed save the bundle is not served.
func (h *HAState) recordStandbySynced() error {
	// The check and the first save are ONE critical section: a second HASync
	// that overlaps the first save waits here and sees the record only once
	// it is on disk. No bundle leaves before that — a leader that crashed
	// after serving one would otherwise restart believing no standby ever
	// synced, and resume without revalidating.
	h.standbySyncedMu.Lock()
	defer h.standbySyncedMu.Unlock()
	h.mu.Lock()
	if h.role != "leader" || h.standbySynced {
		h.mu.Unlock()
		return nil
	}
	cfg, gen := h.snapshotConfigLocked(), h.transitionGen.Load()
	cfg.StandbySynced = true
	h.mu.Unlock()
	if err := haSaveStandbySynced(h, cfg, gen); err != nil {
		return err // not durable: memory still says so, and the next HASync tries again
	}
	h.mu.Lock()
	if h.transitionGen.Load() == gen {
		h.standbySynced = true // only now: it is on disk, for this leadership
	}
	h.mu.Unlock()
	return nil
}

// haSaveStandbySynced persists the standby-sync record. Test seam.
var haSaveStandbySynced = func(h *HAState, cfg *haConfig, gen uint64) error { return h.saveConfigIfCurrent(cfg, gen) }

// StandbyAddr returns the leader's recorded standby address (failback target),
// or "" if not yet learned.
func (h *HAState) StandbyAddr() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.standbyAddr
}

// advertiseAddr returns this node's own gRPC address (captured at StartAsStandby)
// so the standby can advertise it to the leader in each HASync request.
func (h *HAState) advertiseAddr() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.pc.grpcAddr
}

// autoFailoverEnabled reports whether this node may self-promote on leader loss.
// Default OFF: 2-node active/passive has no witness, so unattended auto-promotion
// is unsafe (split-brain). See ADR-0004 / RISK-001.
func (h *HAState) autoFailoverEnabled() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.autoFailover
}

// IsLeader returns true if this CP is the HA leader.
func (h *HAState) IsLeader() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.role == "leader"
}

// VerifyToken checks if the provided token matches the stored HA token.
func (h *HAState) VerifyToken(token string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.token != "" && subtle.ConstantTimeCompare([]byte(h.token), []byte(token)) == 1
}

// ── Leader Mode ─────────────────────────────────────────────────────────────

// EnableAsLeader marks this node as the HA leader and generates an HA token.
// autoFailover records whether the standby is permitted to self-promote on
// leader loss (default OFF — see ADR-0004); the leader stores the preference so
// the standby deploy command carries it. Returns the generated token for
// inclusion in the standby deploy command.
func (h *HAState) EnableAsLeader(peerAddr string, autoFailover bool) (string, error) {
	if h.Status().Role != "" {
		return "", errHARoleHeld // early, before any lease work; re-checked under h.mu below
	}
	// ADR-0064 part D: HA genesis is a new activation; its lineage is durable
	// before the epoch commit below (that lineage's first commit). Opened
	// before any lease work, so a refusal leaves nothing to undo; a lineage
	// whose enable then fails is empty and harmless.
	if err := ensureHAKeyring(); err != nil {
		return "", fmt.Errorf("HA enable refused: %w", err)
	}
	if err := globalConfigStore.activateLineage("HA enable", true); err != nil {
		return "", fmt.Errorf("HA enable refused: %w", err)
	}
	// ADR-0005 S2: even HA genesis must hold the fence when a lease backend
	// is configured — otherwise the first leader never acquires, never
	// keepalives, and has no write authority. No-op in legacy mode.
	//
	// CHAOS-146: with pending=true, like a resume and a recovery. Genesis's
	// grant replaces the history key it could have decided from, so a decision
	// lost after it (this enable failing, the process dying) must not leave the
	// next grant only this node's own entry (ADR-0064 part D6c's invariant).
	granted, _, ev, _ := h.acquireLeaseAttempt("ha enable", true)
	if !granted {
		return "", fmt.Errorf("fencing lease not acquired — cannot enable HA leadership (see logs)")
	}
	// CHAOS-146: and genesis decides from that grant's own evidence. "Genesis
	// starts unarmed" holds for a new deployment — a fresh backend has no
	// history, so this arms nothing there — but `EnableAsLeader`'s only
	// precondition is that THIS PROCESS holds no HA role, which a replacement
	// node with the former leader's data planes still enrolled also satisfies.
	// A refused write refuses the enable, as it refuses a promotion and a
	// resume; the staged grant is left unkept and expires after its TTL,
	// exactly as the commitGrant branch below leaves it.
	genesisArmed, err := h.armOnGenesis(ev)
	if err != nil {
		// The staged grant is abandoned in the same shape every other refusal
		// after an acquisition uses (CHAOS-71's wall): the epoch was never
		// advertised, and the lease itself runs out its TTL — ADR-0005 S1
		// gives the Provider no Release.
		h.clearLeaseGrant(true)
		return "", fmt.Errorf("HA enable refused: %w", err)
	}
	// The keepalive renews the staged grant while the new epoch is committed
	// into the snapshot, outside h.mu; only then is the epoch advertised and
	// the role taken. Refused, HA stays off (ha_epoch_commit.go). The new
	// address list is published afterwards, on its own, by the topology writer.
	h.startLeaseKeepalive()
	epoch, cerr := h.commitGrant(haTransitionEnable)
	if cerr != nil {
		return "", haInstallError("enable", cerr)
	}
	h.mu.Lock()
	if h.role != "" {
		// A role was taken since the check above (a join, a resume): a fresh
		// enable must never replace it — the role's own config and token
		// stand (ADR-0064 part C).
		h.clearLeaseGrantLocked(true)
		h.mu.Unlock()
		return "", errHARoleHeld
	}
	if page, err := h.exposeGrantLocked(haTransitionEnable, epoch); err != nil {
		h.mu.Unlock()
		page.dispatch() // off h.mu (haDeferredPage)
		return "", haInstallError("enable", err)
	}
	h.setTopologyLocked("leader", peerAddr, haTransitionEnable)
	h.since = time.Now()
	h.autoFailover = autoFailover
	if h.lease != nil {
		h.term = termFromEpoch(h.leaseEpoch) // term collapses into the fencing epoch (ADR-0005 Finding 6)
	} else {
		h.term = 1 // first leadership epoch (ADR-0004 Slice 1c)
	}
	h.token = generateHAToken()
	h.stopCh = make(chan struct{})
	token, term := h.token, h.term

	// Persist HA config so leader restarts know HA is enabled. CHAOS-148: the
	// error is reported, not dropped — an enable whose config never reached
	// the disk leaves a leader no restart can recognise as one.
	reportHAConfigPersistFailure("the HA enable", "leader", saveNewScopeHAConfig(&haConfig{
		Enabled:      true,
		Token:        h.token,
		PeerAddr:     peerAddr,
		Role:         "leader",
		AutoFailover: autoFailover,
		Term:         h.term,
	}))
	h.mu.Unlock()
	// ADR-0064 part D6b: genesis is not a promotion, so it starts unarmed —
	// reset only once this enable has claimed the role. An enable that fails
	// (its lease denied, a role taken meanwhile) must not disarm what a
	// concurrent resume armed (Codex P2, third round on #2262). Until the
	// reset the gate errs armed, the safe direction.
	//
	// CHAOS-146: unless this genesis armed from its own grant's evidence —
	// resetting then would undo the decision it just made durable.
	if !genesisArmed {
		livePublicationGate().resetForGenesis()
	}
	h.startLeaseKeepalive()
	h.republishTopology() // after the keepalive: renewal never waits on publication

	logPeerAddr := sanitizeLog(peerAddr)
	logger.Printf("HA: enabled as leader (peer=%q, auto_failover=%v, term=%d)", logPeerAddr, autoFailover, term)
	return token, nil
}

// errHARoleHeld: EnableAsLeader on a node that already holds an HA role.
var errHARoleHeld = errors.New("HA is already enabled on this node (it holds an HA role); disable HA first to enable it afresh")

// ResumeAsLeader restores leader state from a persisted haConfig on restart
// WITHOUT bumping the term — it is the same leadership epoch continuing, not a
// new promotion. Replaces the previous EnableAsLeader-then-patch-token dance in
// main.go so the persisted term/token survive a restart intact (ADR-0004).
func (h *HAState) ResumeAsLeader(cfg *haConfig) { h.resumeAsLeader(cfg, nil) }

// ResumeAsLeaderIfUnclaimed is ResumeAsLeader for a resume that can race a
// live HA transition — the boot path's delayed-bind callback, which may run
// after the admin HA API became usable (Codex review of #1556). The lease
// acquisition takes seconds and cannot hold a lock, so the resume is
// REVALIDATED after it: persistedStill re-reads the persisted config (it must
// still be the one being resumed), and then, atomically with every other HA
// transition — under h.mu, the lock setTopologyLocked writes under — the
// resume applies only if this process still holds NO HA role. An admin enable
// that landed meanwhile has set the role and persisted its own peer/token;
// the resume aborts instead of overwriting and re-persisting the older one.
// Reports whether the resume was applied.
func (h *HAState) ResumeAsLeaderIfUnclaimed(cfg *haConfig, persistedStill func() bool) bool {
	return h.resumeAsLeader(cfg, persistedStill)
}

// haResumeAfterAcquire, when non-nil, runs right after a resume's lease
// acquisition. Test seam only (nil in production): it lands a concurrent HA
// transition inside the acquisition window deterministically.
var haResumeAfterAcquire func()

// resumePersistedStill is a guarded resume's first post-acquisition check: the
// persisted config must still be the one being resumed (guard == nil: always).
func resumePersistedStill(guard func() bool) bool {
	if hook := haResumeAfterAcquire; hook != nil {
		hook()
	}
	if guard != nil && !guard() {
		logger.Printf("HA: the persisted HA config changed while the fencing lease was being acquired — not resuming leadership from the older copy")
		return false
	}
	return true
}

// resumeClaimedLocked is a resume's second check, under h.mu and so atomic with
// every HA transition and with BeginShutdown: shutdown wins for EVERY resume,
// and for a guarded resume an HA role set meanwhile wins too. A claimed resume
// abandons the staged grant it took (took) in the same critical
// section (clearLeaseGrantLocked), so no exit leaves a grant staged or its
// epoch stamped (Codex review of #1556). Caller holds h.mu (write).
func (h *HAState) resumeClaimedLocked(guard func() bool, took bool) bool {
	if h.shutdown {
		h.clearLeaseGrantLocked(took)
		logger.Printf("HA: process shutdown began during the leadership resume — not taking the leader role")
		return true
	}
	if guard == nil || h.role == "" {
		return false
	}
	h.clearLeaseGrantLocked(took)
	logger.Printf("HA: an HA transition claimed this node (role %q) during the resume's lease acquisition — not resuming leadership from the older persisted config", h.role)
	return true
}

// resumeAsLeader is the shared body; guard == nil is the unconditional resume.
func (h *HAState) resumeAsLeader(cfg *haConfig, guard func() bool) bool {
	// ADR-0005 S2: a restarting leader's old lease expired during the
	// restart, so it must re-acquire. Granted ⇒ normal leadership (epoch,
	// keepalive). Denied BY A LIVE FOREIGN HOLDER ⇒ S4: the peer promoted
	// while we were down, so if its address was recorded (S0) and the loader
	// provided resync material, re-enter STANDBY against it rather than
	// asserting a stale leader role.
	//
	// CHAOS-55 — the second condition is load-bearing and was NOT here before.
	// Demotion used to follow ANY failed resume, so an unreachable fencing
	// backend (an absence of information) was acted on as a fence decision:
	// on a whole-site restart the ex-leader stood by against the ex-standby
	// while the ex-standby stood by against it, nothing synced, and the
	// freshness gate then refused every auto-promotion — a permanently
	// leaderless cluster produced by a few seconds of etcd being slow to boot.
	// An unknown fence now keeps the read-only leader role and hands the
	// decision to the recovery loop, which demotes on an AFFIRMATIVE read of a
	// foreign holder (handleForeignFenceHolder) and otherwise completes the
	// interrupted resume.
	// The attempt this resume commits under (ha_leadership_commit.go): every
	// commit point below re-checks it atomically with its effect.
	a := resumeAttemptFor(guard, h.transitionGen.Load())
	leaseGranted, foreignHolder, ev := h.acquireLeaseForResume()
	took := leaseGranted // whether this resume staged a grant it must install or abandon
	// A grant taken by a resume that then aborts (revalidation failed,
	// shutdown, or a live HA transition) is left unkept and expires after its
	// TTL — the bounded stall ADR-0005 documents; the Provider deliberately has
	// no Release primitive. The grant is only STAGED here (nothing advertises
	// it), and every such exit abandons it (clearLeaseGrantLocked →
	// abandonGrantLocked, Codex review of #1556): an abandoned epoch is never
	// installed, stamped or renewed by a node that holds no role.
	if !resumePersistedStill(guard) {
		h.clearLeaseGrant(took)
		return false
	}
	if !leaseGranted && h.leaseConfigured() && foreignHolder {
		joined, claimed := h.resumeJoinForeignHolder(a, cfg, guard, took)
		if claimed {
			return false
		}
		if joined {
			return true
		}
	}
	// A grant is installed (its epoch advertised) only after a snapshot
	// stamped with it commits, outside h.mu. Refused, the resume takes the
	// ADR-0005 S2 stance for a resume without a usable fence: the role,
	// read-only (no write authority, issuance refused) — never a roleless
	// node, whose standalone sinks are ungated. The refusal is paged once.
	// A grant LOST meanwhile is not a refusal but an unknown fence: the
	// resume continues as an unfenced leader and recovery is armed
	// (resumeInstallOutcome).
	var epoch int64
	epochRefused := false
	if leaseGranted {
		var aborted bool
		var err error
		if epoch, aborted, err = h.commitResumeGrant(a, guard, took); aborted {
			return false
		}
		leaseGranted, epochRefused = resumeInstallOutcome(err)
	}
	if !h.armAndPersistResume(a, cfg, took, leaseGranted, ev) {
		return false
	}
	if hook := haAfterResumeSaveHook; hook != nil {
		hook()
	}
	var refusalPage *haDeferredPage // dispatched after the unlock (haDeferredPage)
	var leaseConfigured bool
	if err := commitLeadershipDecision(h, a, haCommitState, "resume: expose the leader role", func() error {
		if h.resumeClaimedLocked(guard, took) {
			return errLeadershipClaimed
		}
		if leaseGranted {
			var err error
			refusalPage, err = h.exposeGrantLocked(haTransitionResume, epoch)
			leaseGranted, epochRefused = resumeInstallOutcome(err)
		}
		h.setTopologyLocked("leader", cfg.PeerAddr, haTransitionResume)
		h.restoreResumedLeaderLocked(cfg, leaseGranted)
		leaseConfigured = h.lease != nil
		return nil
	}); err != nil {
		h.clearLeaseGrant(took) // a refused check left the staged grant: abandon it (idempotent)
		return false
	}
	haResumeExposed()
	refusalPage.dispatch()
	h.reportReadOnlyResume(epochRefused, leaseConfigured && !leaseGranted, foreignHolder)
	h.startLeaseKeepalive()
	h.republishTopology() // after the keepalive: renewal never waits on publication
	return true
}

// restoreResumedLeaderLocked restores what a resume leads under, right after
// it took the leader role. Caller holds h.mu (write) inside the resume's
// commit (commitLeadershipDecision).
func (h *HAState) restoreResumedLeaderLocked(cfg *haConfig, leaseGranted bool) {
	h.token, h.autoFailover, h.term = cfg.Token, cfg.AutoFailover, cfg.Term
	if h.lease != nil && leaseGranted {
		h.term = termFromEpoch(h.leaseEpoch) // term collapses into the fencing epoch (ADR-0005 Finding 6)
	}
	// Restore the failback target (ADR-0005 S0) and the durable ADR-0064 record.
	// formerStandbyAddr: the probe-only target of an asserted scope (part C).
	h.standbyAddr, h.standbySynced, h.formerStandbyAddr, h.since = cfg.StandbyAddr, cfg.StandbySynced, cfg.FormerStandbyAddr, time.Now()
	h.standbyObservedIP = cfg.StandbyObservedIP
	h.stopCh = make(chan struct{})
}

// resumeJoinForeignHolder is the lease-mode resume that found a live foreign
// fence holder: it adopts the persisted config and enters standby against the
// recorded standby address, in ONE commit (startAsStandbyChecked runs the
// re-check inside its critical section). claimed: the resume lost to a
// transition or shutdown and must stop; joined: it is now a standby.
func (h *HAState) resumeJoinForeignHolder(a *haLeadershipAttempt, cfg *haConfig, guard func() bool, took bool) (joined, claimed bool) {
	rc := h.resyncMaterial()
	err := h.startAsStandbyChecked(cfg.StandbyAddr, cfg.Token, cfg.AutoFailover, rc, "unfenced leader resume", func() error {
		return commitLeadershipDecisionLocked(h, a, "resume: join the foreign fence holder", func() error {
			if h.resumeClaimedLocked(guard, took) {
				return errLeadershipClaimed
			}
			return nil
		})
	})
	switch {
	case err == nil:
		return true, false
	case errors.Is(err, errLeadershipClaimed), errors.Is(err, errLeadershipDecisionStale), errors.Is(err, errStandbyStopping):
		return false, true
	}
	return false, false // no address or material: resume read-only instead
}

// commitResumeGrant is the resume's commit of its staged grant, outside h.mu:
// an early claim check (abandoning the grant if the resume lost), the
// keepalive on the staged grant, then the stamped commit. aborted: the resume
// must not proceed; err: commitGrant's failure, for resumeInstallOutcome.
func (h *HAState) commitResumeGrant(a *haLeadershipAttempt, guard func() bool, took bool) (epoch int64, aborted bool, err error) {
	if cerr := commitLeadershipDecision(h, a, haCommitState, "resume: commit the staged lease grant", func() error {
		if h.resumeClaimedLocked(guard, took) { // abandons the staged grant when it returns true
			return errLeadershipClaimed
		}
		return nil
	}); cerr != nil {
		h.clearLeaseGrant(took)
		return 0, true, nil
	}
	h.startLeaseKeepalive() // renews the staged grant; renewing exposes nothing
	e, err := h.commitGrant(haTransitionResume)
	if err != nil {
		return 0, false, err
	}
	return e, false, nil
}

// resumeInstallOutcome classifies a resume's install step by cause
// (grantLost): installed (nil); unfenced (the grant was lost, so the fence is
// unknown and recovery is armed); or refused (the snapshot could not carry the
// epoch: paged, read-only, no auto-retry, ADR-0005 S2).
func resumeInstallOutcome(err error) (granted, refused bool) {
	switch {
	case err == nil:
		return true, false
	case grantLost(err):
		return false, false
	default:
		return false, true
	}
}

// reportReadOnlyResume reports a resume that took the leader role WITHOUT write
// authority: epochRefused (the grant was taken but the snapshot could not
// carry its epoch — no auto-retry, ADR-0005 S2) or unfenced (no grant; the
// CHAOS-55 recovery loop is armed unless a live foreign holder decided it).
func (h *HAState) reportReadOnlyResume(epochRefused, unfenced, foreignHolder bool) {
	if epochRefused {
		// No auto-retry: ADR-0005 S2 resumes a refused fence read-only with no
		// retry, and the CHAOS-55 recovery loop is armed only for an UNKNOWN
		// fence. Recovering this case in-process is S4 follow-up work; until
		// then a restart after reducing the config resumes normally.
		logger.Printf("HA: CRITICAL — resumed leader role READ-ONLY: the config snapshot could not be committed with the new " +
			"fencing epoch, so the epoch is not advertised and write authority is OFF (ADR-0005 S2). Reduce the oversized " +
			"collection and restart this node to resume with write authority.")
	} else if unfenced {
		logger.Printf("HA: CRITICAL — resumed leader role WITHOUT the fencing lease; write authority is OFF (ADR-0005 S2). " +
			"Recovery runs in the background (CHAOS-55) — no operator action is required unless it keeps failing.")
		// The boot resume runs inside initCluster, before the webhooks load:
		// queued until then (pageUnfencedLeader, Codex review of #1556).
		h.pageUnfencedLeader("leader restarted but could not acquire the fencing lease; serving read-only (no write authority)")
		// CHAOS-55 / register row HA-7: without this the node stays a
		// permanently read-only leader — startLeaseKeepalive no-ops on a zero
		// epoch, so nothing in the process would ever call Acquire again.
		//
		// Armed ONLY for an UNKNOWN fence state. A resume denied by a live
		// foreign holder is an answer, not an interruption: that path keeps the
		// shipped S2 stance (read-only leader role + CRITICAL alert) and must
		// not spend RPCs waiting for a healthy peer to die.
		if !foreignHolder {
			h.startLeaseRecovery()
		}
	}
}

// ── Standby Mode ────────────────────────────────────────────────────────────

// StartAsStandby connects to the leader CP and begins state replication.
// When the leader becomes unreachable (3 consecutive failures), the standby
// promotes itself to leader by calling onPromote.
func (h *HAState) StartAsStandby(ctx context.Context, leaderAddr, token string,
	grpcAddr, certFile, keyFile, caFile string, autoFailover bool,
	onPromote func() error) {
	h.StartAsStandbyWithUndo(ctx, leaderAddr, token, grpcAddr, certFile, keyFile, caFile, autoFailover, onPromote, nil)
}

// StartAsStandbyWithUndo is StartAsStandby for an onPromote that activates
// something (the Control Plane): undoPromote reverses a successful onPromote
// when the promote then fails, so the node is left a clean, retryable standby
// (undoPromoteActivation).
func (h *HAState) StartAsStandbyWithUndo(ctx context.Context, leaderAddr, token string,
	grpcAddr, certFile, keyFile, caFile string, autoFailover bool,
	onPromote func() error, undoPromote func()) {
	_ = h.startAsStandby(ctx, leaderAddr, token, grpcAddr, certFile, keyFile, caFile, autoFailover, onPromote, undoPromote, nil)
}

// haBeforeStandbySaveHook, when non-nil, runs just before startAsStandby
// persists its config. Test seam only.
var haBeforeStandbySaveHook func()

// persistStandbyConfig saves the config a standby transition persists, under
// that transition's generation (saveConfigIfCurrent).
func (h *HAState) persistStandbyConfig(cfg *haConfig, gen uint64) {
	if hook := haBeforeStandbySaveHook; hook != nil {
		hook()
	}
	if err := h.saveConfigIfCurrent(cfg, gen); err != nil {
		logger.Printf("HA: the standby config was not saved: %v", err)
	}
}

// errStandbyStopping: a stop or shutdown is in progress; no role is entered.
var errStandbyStopping = errors.New("HA stop in progress")

// startAsStandby is StartAsStandbyWithUndo with an optional precheck run
// under h.mu immediately before the role changes: a non-nil error refuses
// the transition with no effect (the leadership commit rule,
// ha_leadership_commit.go: adopting a peer and entering standby is ONE
// commit).
func (h *HAState) startAsStandby(ctx context.Context, leaderAddr, token string,
	grpcAddr, certFile, keyFile, caFile string, autoFailover bool,
	onPromote func() error, undoPromote func(), precheck func() error) error {
	// The promise on disk is loaded first, before the promote context exists
	// and before the loop or the promote API can act (ADR-0064 part C, M4).
	h.loadPromiseAtStandbyStart(token)
	h.mu.Lock()
	if precheck != nil {
		if err := precheck(); err != nil {
			h.mu.Unlock()
			return err
		}
	}
	if h.stopping || h.shutdown {
		// Stop() is joining our goroutines — spawning a new sync loop here
		// would hand it a channel the in-flight stopLoops already missed.
		h.mu.Unlock()
		logger.Printf("HA: stop in progress — not (re-)entering standby against %s", sanitizeLog(leaderAddr))
		return errStandbyStopping
	}
	h.setTopologyLocked("standby", leaderAddr, haTransitionStandby)
	h.token = token
	h.since = time.Now()
	h.autoFailover = autoFailover
	h.syncFailCount = 0 // fresh loop — don't carry over a stale streak from a prior standby stint
	// Sync evidence belongs to ONE standby stint: it says "this node applied a
	// bundle from the leader it is standing by for". A node that re-enters
	// standby after a demotion (enterStandbyResync) stands by for a DIFFERENT
	// leader; carrying lastSyncOK over would keep it eligible for automatic
	// promotion (haSyncIneligibility) on state it synced from the previous
	// lineage, before it has applied anything from the new leader.
	h.lastSyncOK = time.Time{}
	h.syncRefused = 0
	h.standbySynced = false // a leader-side record: the standby config saved below does not carry it
	h.pc = promoteContext{grpcAddr: grpcAddr, certFile: certFile, keyFile: keyFile, caFile: caFile,
		onPromote: onPromote, undoPromote: undoPromote, set: true}
	h.promoted.Store(false)
	stopCh := make(chan struct{})
	h.stopCh = stopCh
	// wg.Add INSIDE the lock: atomic with the stopping check above. An Add
	// after Stop()'s Wait began (counter possibly 0) is documented WaitGroup
	// misuse — the latch is set under this same mutex before Wait starts, so
	// passing the check guarantees this Add happens-before it.
	h.wg.Add(1)
	gen := h.transitionGen.Load() // after this transition's own bump
	h.mu.Unlock()
	h.republishTopology()

	// Persist HA config so standby restarts know HA is enabled — under the
	// generation of THIS transition: one that overtook it (a stop, an enable)
	// has persisted its own config, which this write must not replace.
	h.persistStandbyConfig(&haConfig{Enabled: true, Token: token, PeerAddr: leaderAddr, Role: "standby", AutoFailover: autoFailover}, gen)

	logger.Printf("HA: starting as standby (leader=%q, auto_failover=%v)", sanitizeLog(leaderAddr), autoFailover)

	go func() {
		defer h.wg.Done() // Add is in the locked section above
		h.standbyLoop(ctx, stopCh, leaderAddr, token, certFile, keyFile, caFile)
	}()
	return nil
}

// haStandbyMaxFail is the number of consecutive HASync failures (≈ maxFail × 5s)
// that trips the leader-unreachable threshold.
const haStandbyMaxFail = 3

// standbyLoopState carries the standby sync loop's mutable state so the per-tick
// logic lives in small methods (keeps standbyLoop's cognitive complexity low).
type standbyLoopState struct {
	h                         *HAState
	ctx                       context.Context
	leaderAddr, token         string
	certFile, keyFile, caFile string
	client                    *DataPlaneClient
	failCount                 int
	manualWarned              bool // warn-once latch for the auto-failover-disabled path
	// leaderAnswered is set by the production sync path when the LAST round
	// proved the leader alive (haLeaderAnswer); an injected syncFn leaves it
	// haNoAnswer.
	leaderAnswered haLeaderAnswer
	// startingSince is when the current unbroken run of "the leader says it is
	// starting" answers began (zero: not in one). It bounds how long such
	// answers are taken as proof of life (haStartingGrace).
	startingSince time.Time

	// syncFn overrides the leader-sync call. nil ⇒ the production path
	// (h.syncFromLeader). It exists so the CHAOS-25 fault-injection tests can
	// make a round panic without standing up a gRPC leader; production never
	// sets it.
	syncFn func() bool
}

// sync performs one leader-sync attempt through the (optionally injected) seam.
func (s *standbyLoopState) sync() bool {
	if s.syncFn != nil {
		s.leaderAnswered = haNoAnswer
		return s.syncFn()
	}
	applied, answered := s.h.syncFromLeader(s.ctx, s.client, s.token)
	s.leaderAnswered = answered
	if applied {
		s.endStartingRun() // a sync ends any run of "starting" answers
	}
	return applied
}

// haStandbySyncComponent labels contained standby-sync panics in the crash
// plane (culvert_crash_records_total{component}).
const haStandbySyncComponent = "ha-standby-sync"

// haPromoteComponent labels contained panics raised by the caller-supplied
// onPromote hook (CP gRPC server startup).
const haPromoteComponent = "ha-promote"

// guardedTick runs ONE standby sync round under the CHAOS-25 panic guard and
// reports whether the loop should exit (this node promoted to leader).
//
// Per-ROUND, never per-goroutine — the CHAOS-24 contract (internal/obs/guard.go).
// A `defer recover()` at the top of standbyLoop would let the loop RETURN on a
// panic, and that is the worst outcome available here: the node keeps
// role="standby" and a live process, but it stops replicating AND stops watching
// the leader, so the failover detector is dead. The leader could then die with
// nothing left to notice — HA silently gone, every dashboard green.
//
// The fail-closed decision this guard encodes (the finding inside the finding):
//
//	a panicking round is NOT evidence that the leader is unreachable.
//
// The whole round is guarded, so a panic raised while fetching/applying the
// bundle unwinds BEFORE tick's setFail(failCount+1) — the promotion streak is
// left untouched by design, and this function additionally refuses to report
// `exit` on a panicking round. That ordering is load-bearing, not incidental:
// the bundle is leader-supplied content, so a deterministic apply-path panic
// repeats every 5s tick. Charging those rounds toward haStandbyMaxFail would
// auto-promote a standby whose ONLY problem is its own parser — and in legacy
// (unfenced) mode, with a perfectly healthy leader still serving, that is a
// remotely-triggerable SPLIT BRAIN. It would have made containment strictly
// worse than the crash it replaced: today the process dies and restarts into a
// crash-loop, which is loud, single-writer, and safe.
//
// A panic raised later — inside promote() itself, after a genuine sync failure
// already advanced the streak — keeps that (correct) increment and simply
// leaves the node a standby, retryable on the next tick.
//
// The cost of not counting is that a permanently panicking standby never
// escalates on its own, so the containment is reported instead: crash record +
// culvert_crash_records_total{component="ha-standby-sync"}, the sync_panics
// status field, and a fire-once ha_sync_panic alert (notePanicRound).
func (s *standbyLoopState) guardedTick() (exit bool) {
	if runGuarded(haStandbySyncComponent, func() { exit = s.tick() }) {
		s.h.notePanicRound(s.leaderAddr)
		return false
	}
	return exit
}

// notePanicRound records a CONTAINED standby-sync panic. Because the panicking
// round is deliberately kept out of the failure streak (see guardedTick), this
// counter + alert are the ONLY operator-facing signal that replication has
// stalled — without them the containment would trade a loud crash for a silent
// one, which is the failure class the guard exists to remove.
func (h *HAState) notePanicRound(leaderAddr string) {
	h.mu.Lock()
	h.syncPanics++
	n := h.syncPanics
	first := !h.syncPanicAlerted
	h.syncPanicAlerted = true
	h.mu.Unlock()

	logger.Printf("HA: standby sync round panicked and was CONTAINED (contained_rounds=%d, leader=%q) — "+
		"state replication from the leader is stalled. The failure streak is deliberately NOT advanced, "+
		"so this node will not auto-promote on its own fault (that would risk split brain against a "+
		"healthy leader). Manual promotion remains available if the leader is genuinely down.",
		n, sanitizeLog(leaderAddr))

	if first {
		go alerts.Fire("ha_sync_panic", alerts.Payload{
			Event:  "ha_sync_panic",
			Host:   leaderAddr,
			Detail: "standby HA sync round panicked and was contained; replication is stalled and automatic failover is suppressed for this node (manual promotion available)",
			Source: "ha",
		})
	}
}

// clearSyncPanicAlert re-arms the fire-once ha_sync_panic latch after a healthy
// round, so a LATER stall alerts again instead of being swallowed by the first
// occurrence. The cumulative syncPanics counter is never reset — it is the
// durable "this node has been here before" signal for the operator.
func (h *HAState) clearSyncPanicAlert() {
	h.mu.Lock()
	h.syncPanicAlerted = false
	h.syncRefusedAlerted = false
	h.syncRefused = 0
	h.mu.Unlock()
}

// noteRefusedRound records a standby sync round in which the leader ANSWERED
// but its bundle was not applied. It is notePanicRound's sibling and makes the
// same decision for the same reason: the round is not evidence that the leader
// is unreachable, so it must not move this node toward promotion — and because
// it does not, the stall is reported here instead (counter, log, and the same
// fire-once ha_sync_panic "standby sync fault" alert, re-armed by the next
// successful sync).
func (h *HAState) noteRefusedRound(leaderAddr string) {
	h.mu.Lock()
	h.syncRefused++
	n := h.syncRefused
	first := !h.syncRefusedAlerted
	h.syncRefusedAlerted = true
	h.mu.Unlock()

	logger.Printf("HA: the leader %q answered but its state bundle was NOT applied (rounds_since_last_sync=%d) — "+
		"state replication is stalled although the leader is reachable. This round does not count toward "+
		"the leader-unreachable threshold, so this node will not auto-promote against a live leader. See the "+
		"preceding line for the refusal; fix it on the leader (or upgrade this standby) to resume replication.",
		sanitizeLog(leaderAddr), n)

	if first {
		go alerts.Fire("ha_sync_panic", alerts.Payload{
			Event:  "ha_sync_panic",
			Host:   leaderAddr,
			Detail: "the leader answered but this standby did not apply its state bundle (refused or failed to apply); replication is stalled and automatic failover is suppressed for this node while the leader keeps answering",
			Source: "ha",
		})
	}
}

// countSyncFailure accounts for a sync round that did not apply and reports
// whether it counted toward the leader-unreachable threshold.
//
// Legacy mode (no fencing lease): a round the leader ANSWERED is not counted
// and RESETS the streak — the streak means "consecutive rounds without contact",
// and nothing else stops a promotion against a live leader there (unfenced
// split brain). Lease mode is deliberately unchanged and counts every failed
// round: a leader that answers but has lost the fence (verifyBundleEpoch) is
// exactly the leader a standby must be able to replace, and Acquire arbitrates.
func (s *standbyLoopState) countSyncFailure() bool {
	answer := s.leaderAnswered
	s.leaderAnswered = haNoAnswer
	// The starting run — and so its grace clock — ends only when the leader
	// REPLIES (or a sync applies: sync()). A round with no answer at all does
	// not end it: a leader hung in start-up that answers "starting" on some
	// rounds and times out on others is one run, and restarting the clock on
	// every timeout would let it block failover for ever — the case the grace
	// exists to bound.
	if answer == haAnsweredReply {
		s.endStartingRun()
	}
	if s.h.leaseConfigured() || answer == haNoAnswer || s.startingGraceOver(answer) {
		s.setFail(s.failCount + 1)
		return true
	}
	s.setFail(0)
	if answer == haAnsweredStarting {
		logger.Printf("HA: the leader %q answered that it is still STARTING — it is alive; this round does not "+
			"count toward the leader-unreachable threshold (for at most %s of such answers)",
			sanitizeLog(s.leaderAddr), haStartingGrace)
		return false
	}
	s.h.noteRefusedRound(s.leaderAddr)
	return false
}

// startingGraceOver reports whether a "starting" answer has outlasted the
// grace: the leader has been starting, without a break, for longer than
// haStartingGrace, and such answers count as failures again. It also starts
// the clock on the first one.
func (s *standbyLoopState) startingGraceOver(answer haLeaderAnswer) bool {
	// A HOLDING answer (CULVERT_PUBLISH_NOT_AUTHORIZED) shares the grace and
	// its clock (ADR-0064). A leader that keeps refusing to distribute must
	// not be proof of a live, authoritative leader for ever: a legacy standby
	// would then never fail over. Lease-mode standbys never reach here (every
	// failed round counts; Acquire decides).
	if answer != haAnsweredStarting && answer != haAnsweredHolding {
		return false
	}
	if s.startingSince.IsZero() {
		s.startingSince = haStartingNow()
	}
	return haStartingNow().Sub(s.startingSince) > haStartingGrace
}

// endStartingRun ends the current run of starting/holding answers.
func (s *standbyLoopState) endStartingRun() {
	s.startingSince = time.Time{}
}

// onSyncFailed is tick's tail for a round that did not apply: count it, and at
// the threshold take the leader-unreachable path.
func (s *standbyLoopState) onSyncFailed() bool {
	if !s.countSyncFailure() {
		return false
	}
	logger.Printf("HA: sync failed (%d/%d)", s.failCount, haStandbyMaxFail)
	return s.failCount >= haStandbyMaxFail && s.onMaxFail()
}

// standbyLoop receives ITS OWN stop channel from StartAsStandby rather than
// re-reading h.stopCh: promote() and Stop() close-then-nil the field, so a
// loop goroutine scheduled after such a close would capture nil and select
// on it forever — deadlocking the Stop() join. The passed channel is the one
// created for this loop instance; if it was already closed before the
// goroutine ran, the select fires immediately and the loop exits.
func (h *HAState) standbyLoop(ctx context.Context, stopCh chan struct{}, leaderAddr, token string,
	certFile, keyFile, caFile string) {
	// The sync RPCs can block (gRPC wait-for-ready against an unreachable
	// leader) far longer than a tick; the select below only observes stopCh
	// BETWEEN ticks. Tie a derived context to stopCh so stopLoops interrupts
	// in-flight work too — Stop() joins this goroutine and must not wait out
	// a dial. The watcher exits via the deferred cancel when the loop returns.
	loopCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-stopCh:
			cancel()
		case <-loopCtx.Done():
		}
	}()

	s := &standbyLoopState{
		h: h, ctx: loopCtx, leaderAddr: leaderAddr, token: token,
		certFile: certFile, keyFile: keyFile, caFile: caFile,
	}
	// Connect to leader using the same gRPC client infrastructure as DPs.
	if c, cerr := NewDataPlaneClient("ha-standby", leaderAddr, certFile, keyFile, caFile); cerr != nil {
		logger.Printf("HA: failed to connect to leader: %v — will retry", cerr)
	} else {
		s.client = c
	}

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	s.guardedSyncOnce() // try immediately

	for {
		select {
		case <-ctx.Done():
			return
		case <-stopCh:
			return
		case <-ticker.C:
			if s.guardedTick() {
				return
			}
		}
	}
}

// onMaxFail handles the leader-unreachable threshold. Returns true when the loop
// should EXIT (this node promoted to leader); false to keep the standby
// read-only and retrying.
//
// Lease mode (ADR-0005 S4): promotion is arbitrated by the FENCE, not the
// --ha-auto-failover flag — Acquire is denied while the leader lives, so the
// split-brain that made the flag opt-in cannot happen; freshness + hysteresis
// additionally gate the automatic path (see leaseAutoPromote).
//
// Legacy mode (ADR-0004): auto-failover only when opted in, and then only for
// a standby that passes the same synchronization eligibility as lease mode
// (legacyAutoPromote); otherwise warn once and stay read-only until an
// operator acts.
func (s *standbyLoopState) onMaxFail() bool {
	// ADR-0064 part C: a promise to a revalidating leader blocks promotion
	// and the manual-failover page; one that has just ended restarts the
	// failure count.
	if s.h.promiseRestrains(s) {
		return false
	}
	if s.h.leaseConfigured() {
		return s.h.leaseAutoPromote()
	}
	if s.h.autoFailoverEnabled() {
		return s.legacyAutoPromote()
	}
	if !s.manualWarned {
		s.h.warnManualFailoverRequired(s.leaderAddr)
		s.manualWarned = true
	}
	return false
}

// setFail updates the loop-local failure streak and mirrors it onto HAState
// so it's visible outside the loop goroutine (apiClusterHA / admin UI).
func (s *standbyLoopState) setFail(n int) {
	s.failCount = n
	s.h.setSyncFailCount(n)
}

// syncOnce performs a single sync attempt without reconnecting (the immediate
// try at loop start), updating failCount.
func (s *standbyLoopState) syncOnce() {
	if s.client == nil {
		s.setFail(s.failCount + 1)
		return
	}
	if s.sync() {
		s.setFail(0)
		s.manualWarned = false
		s.h.clearSyncPanicAlert()
	} else {
		s.countSyncFailure()
	}
}

// guardedSyncOnce is guardedTick's counterpart for the immediate try at loop
// start. The very first bundle a standby applies is the most likely to panic
// (it is the largest and the only one applied against a cold local state), and
// an unguarded panic there would kill the process during startup — a crash-loop
// that never reaches the retry the loop was built to provide.
func (s *standbyLoopState) guardedSyncOnce() {
	if runGuarded(haStandbySyncComponent, s.syncOnce) {
		s.h.notePanicRound(s.leaderAddr)
	}
}

// tick runs one loop iteration: reconnect if needed, then sync. Returns true
// when the loop should exit (this node was promoted to leader).
func (s *standbyLoopState) tick() bool {
	if s.client == nil {
		c, err := NewDataPlaneClient("ha-standby", s.leaderAddr, s.certFile, s.keyFile, s.caFile)
		if err != nil {
			s.setFail(s.failCount + 1)
			logger.Printf("HA: reconnect to leader failed (%d/%d): %v", s.failCount, haStandbyMaxFail, err)
			return s.failCount >= haStandbyMaxFail && s.onMaxFail()
		}
		s.client = c
	}
	if s.sync() {
		s.setFail(0)
		s.manualWarned = false // leader recovered — re-arm the warning
		s.h.clearSyncPanicAlert()
		return false
	}
	if s.ctx.Err() != nil {
		// The loop is being stopped (stopCh watcher cancelled the context) —
		// the aborted RPC is shutdown, NOT evidence of a dead leader. Counting
		// it could manufacture the third failure and trip onMaxFail into a
		// promotion (role flip + lease grab) on a node that is going away.
		return true
	}
	return s.onSyncFailed()
}

// warnManualFailoverRequired logs and alerts that the leader is unreachable
// while automatic failover is disabled, so this standby is intentionally
// staying read-only. The operator must promote it (admin UI) or restart it as
// leader. See ADR-0004 / RISK-001.
func (h *HAState) warnManualFailoverRequired(leaderAddr string) {
	logger.Printf("HA: leader %s unreachable and automatic failover is DISABLED — staying standby (read-only). "+
		"Manual failover required: promote via the admin UI or restart this node as leader (ADR-0004/RISK-001).",
		sanitizeLog(leaderAddr))
	go alerts.Fire("ha_manual_failover_required", alerts.Payload{
		Event:  "ha_manual_failover_required",
		Host:   leaderAddr,
		Detail: "leader unreachable; automatic failover disabled; standby staying read-only pending manual action",
		Source: "ha",
	})
}

// syncFromLeader calls HASync on the leader and applies the state bundle.
// applied reports a fully applied bundle. leaderAnswered says what the round
// proved about the leader (haLeaderAnswer): haAnsweredReply for a bundle that
// came back — even one that was then unparseable, rejected by the epoch check
// or refused in the apply path; haAnsweredStarting / haAnsweredHolding for the
// two refusals only a live leader sends (haLeaderAnswerOf); haNoAnswer for any
// other failure of the call.
func (h *HAState) syncFromLeader(ctx context.Context, client *DataPlaneClient, token string) (applied bool, leaderAnswered haLeaderAnswer) {
	// ADR-0005 S0: advertise this standby's own address so the leader can record
	// it as the failback target (the topology otherwise never tells the leader).
	// role/term (ADR-0064 part C): the poll is this node's own statement that it
	// is a standby, which a restarting legacy leader needs before it resumes.
	// promise / promise_refused (additive): this standby's answer to a
	// revalidating leader's promise request (ADR-0064 part C).
	reqBytes, _ := json.Marshal(h.haSyncPoll(token))
	raw, err := client.call(ctx, methodHASync, json.RawMessage(reqBytes))
	if err != nil {
		logger.Printf("HA: HASync RPC error: %v", err)
		h.considerPromiseRequest(err, token) // a revalidating leader asks for a promise
		// A leader that says it is STARTING answered (ADR-0065); so did one
		// that holds publication or rejects this node's token (ADR-0064): it
		// is alive, which is the opposite of evidence that it is gone.
		return false, haLeaderAnswerOf(err)
	}
	// Record the HA bundle size so the NEXT HASync poll's deadline scales with
	// it. An HA-only standby never runs fetchAndApply (the GetConfig path), so
	// without this its HASync deadline would stay at the 15s base and a large
	// bundle (2M-host config) over a slow WAN would time out every sync and
	// never mark the standby healthy (P1, Codex #841).
	dpLastFullSnapshotBytes.Store(int64(len(raw)))

	var bundle HAStateBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		logger.Printf("HA: parse state bundle error: %v", err)
		return false, haAnsweredReply
	}
	// ADR-0005 S3 (Finding 7): PULLER-side fence — verify the bundle's
	// epoch against our own lease backend BEFORE any import. A zombie
	// leader serving stale state must not reach ImportFullState.
	if !h.verifyBundleEpoch(bundle.Epoch) {
		return false, haAnsweredReply
	}
	// ADR-0064 part D7b: the leader decided on the statement durably; only
	// a bundle past the epoch fence is believed.
	globalConfigStore.notePreservedAck(bundle.PreservedAck)
	ok, skipped := h.applyBundleUnlessPromoting(&bundle, token)
	if skipped {
		return false, haAnsweredReply
	}
	if ok {
		h.markSyncOK() // ADR-0005 S4: freshness-gate input
		h.appliedTerm.Store(bundle.LeaderTerm)
		h.endPromiseEpisode() // the leader is serving: any promise episode is over
		// Seed the standby's epoch from the leader's term (ADR-0004 Slice 1c/1e,
		// Codex P2): without this a standby starts at term 0, so its first
		// promotion reports term 1 — identical to the original leader's term 1,
		// and the /healthz split-brain signal can't tell which side promoted
		// later. Carrying the leader term means a promotion yields leaderTerm+1,
		// strictly greater, so the post-promotion epoch is monotonic.
		h.seedTermFromLeader(bundle.LeaderTerm)
	}
	// Coordinated planned handoff (ADR-0004 Slice 1e): the leader sets
	// PromoteRequested in the bundle before a deliberate takedown (e.g. a CP
	// rolling update). Promote even when auto-failover is OFF — this is a
	// planned, leader-initiated handoff, not an unattended auto-failover. Only
	// after the state apply succeeded, so the new leader has the latest state.
	if ok && bundle.PromoteRequested && !h.IsLeader() {
		logger.Printf("HA: leader requested a planned promotion — performing coordinated handoff")
		h.promote("planned handoff requested by leader")
	}
	return ok, haAnsweredReply
}

// haSyncPoll is the standby's HASync request.
func (h *HAState) haSyncPoll(token string) map[string]any {
	poll := map[string]any{"token": token, "standby_addr": h.advertiseAddr(), "role": "standby", "term": h.Status().Term}
	grant, refused := h.promiseForPoll()
	if grant != nil {
		poll["promise"] = grant
	}
	if refused != "" {
		poll["promise_refused"] = refused // with a still-valid grant: why its renewal failed
	}
	if st := globalConfigStore.preservedStatement(); st != nil {
		poll["preserved"] = st // ADR-0064 part D7b: until the leader acknowledges it
	}
	return poll
}

// seedTermFromLeader raises this standby's epoch to the leader's term (never
// lowers it), so a later promotion produces a strictly-higher epoch than the
// leader's last-known term. Standby-only; a no-op once this node is leader.
func (h *HAState) seedTermFromLeader(leaderTerm uint64) {
	h.mu.Lock()
	if h.role != "leader" && leaderTerm > h.term {
		h.term = leaderTerm
	}
	h.mu.Unlock()
}

// applyHABundle applies a decoded HA state bundle on the standby, fail-closed
// and ordered for atomicity. Split out from syncFromLeader so the apply phase is
// testable without a live gRPC client.
//
// CA-3 PR5: the replicated CA is applied FIRST — it is the failure-prone step
// (decrypt + validate + persist) and has no plaintext fallback. Importing the
// cluster state and config snapshot only after the CA succeeds guarantees a CA
// failure does not leave unrelated replicated state partially applied.
func applyHABundle(bundle *HAStateBundle, token string) bool {
	// CHAOS-01 (HA-promotion follow-up): remember the leader's published config
	// version so a later promotion seeds this node's version floor above it.
	// applyConfigSnapshot below applies bundle.Config but does NOT advance the
	// local ConfigStore.version (that counter moves only when THIS node
	// publishes as CP), so without this the promoted CP would reseed only from
	// its own stale/absent floor + wall clock and could re-issue versions the
	// DPs already applied from the old leader. Recorded up front (the epoch
	// fence in syncFromLeader already ran) so a raised floor is guaranteed even
	// if a downstream apply step below fails — a higher floor never harms DPs.
	noteReplicatedLeaderVersion(bundle.Version)

	// ADR-0064 part D: before the first store mutation, a bundle from a
	// lineage this standby does not follow makes its ancestry record trust
	// nothing, durably; if that cannot be written, nothing is applied.
	leaderLineage, leaderRecord, stated := bundleAncestry(bundle)
	if err := globalConfigStore.beginStandbyResync(leaderLineage); err != nil {
		logger.Printf("HA: %v — bundle not applied", err)
		return false
	}

	if bundle.CACertPEM != "" {
		if err := applyReplicatedCA([]byte(bundle.CACertPEM), bundle.CAKeyEncrypted, token); err != nil {
			logger.Printf("HA: apply replicated CA failed (no state imported): %v", err)
			return false
		}
	}
	// ADR-0064 part D3c-2b: the leader's provenance keys join this standby's
	// ring, durably, with the CA and before any state is imported. A keyring
	// that cannot be merged never refuses the bundle (its policy and
	// revocations still apply); it keeps this node from leading instead.
	noteReplicatedKeyring(bundle.ProvenanceKeysEncrypted, token)

	// Apply cluster state (only after the CA has been validated + applied).
	if err := globalClusterStore.ImportFullState(bundle.ClusterState); err != nil {
		logger.Printf("HA: import cluster state error: %v", err)
		return false
	}

	// Apply config snapshot. FAIL CLOSED: applyConfigSnapshot silently applies
	// nothing on a rejected (over-cap / stale-epoch) config, so ignoring its
	// result would let the standby markSyncOK on stale/empty config and then,
	// once promoted, serve it fleet-wide. A rejected config aborts the resync so
	// freshness/sync-OK is not set on partial state.
	if err := applyConfigSnapshot(bundle.Config); err != nil {
		logger.Printf("HA: replicated config snapshot rejected — resync NOT marked healthy: %v", err)
		return false
	}
	// ADR-0066 RC3: the gated settings now hold the leader's values, off
	// included. Pending only: a promotion's handover save makes them this
	// node's claims; an admin save on the standby must not stamp them.
	noteHAAdoptedSettings()

	// Seed the local ConfigStore's snapshot from the replicated bundle so that, on
	// a later promotion, the FIRST published delta diffs against the version DPs
	// actually hold (bundle.Version) instead of a nil baseline. Without this the
	// promoted leader's first Update records an "add-everything" delta whose Base
	// pins to a live DP version; harmless (fp-verify → resync) but a spurious full
	// resync. Snapshot only — version/published are still managed by
	// armVersionPersistence at promotion.
	globalConfigStore.seedReplicatedSnapshot(bundle.Config)

	// Persist the leader's session key on the standby (#2170 F1/F2): a
	// promoted standby must restart on the cluster key, never on its own
	// stale rotation, its YAML key or a random one. A failed write is logged
	// and degrades storage health; it does not refuse the resync.
	adoptReplicatedSessionSecret(bundle.Config.SessionHMAC)

	// Apply the leader's session revocations (CHAOS-68). This runs AFTER the
	// bundle has been accepted, so it inherits the same trust decision as the
	// CA, the cluster state and the config — one boundary, not two.
	//
	// Merging is additive and fail-CLOSED by construction: it can only ever add
	// denials, never grant access, so a partial set is safe while an absent one
	// is not. A persist failure is therefore logged and counted rather than
	// aborting the resync — the revocations are already in memory and
	// enforcing, and failing the sync over durability would discard working
	// safety state to punish a full disk.
	if added := mergeAndPersistRevocations(bundle.Revocations, "HA"); added > 0 {
		logger.Printf("HA: merged %d session revocation(s) from the leader", added)
	}

	// Durability PR7: persist the applied config as one file a restart
	// replays (ha_standby_bundle.go). Last, so only a fully accepted bundle
	// is written; a failed write is reported and does not fail the sync.
	persistHAStandbyBundle(bundle)

	// ADR-0064 part D: only now, after every step, may the record follow the
	// leader (capped at the version just applied) — and only if the apply
	// reached its durability point. Otherwise it stays resyncing.
	globalConfigStore.completeStandbyResync(leaderLineage, leaderRecord, stated, bundle.Version)
	return true
}

// applyReplicatedCA decrypts the HA-token-wrapped cluster CA key and installs it
// on the standby, fail-closed and without partial mutation:
//
//  1. require + decrypt the encrypted key (no plaintext fallback);
//  2. validate the cert+key pair into a throwaway clusterCA — the live
//     globalClusterCA is NOT touched if the pair is bad;
//  3. persist at rest via the CA-3 write path (#319) — encrypted iff
//     CULVERT_CLUSTER_CA_ENCRYPT is set on THIS node (per-node KEK, no shared
//     at-rest KEK, no double-wrap of the in-transit blob);
//  4. only after persistence succeeds, mutate the live CA in memory.
//
// So a decrypt, validation, or persist failure leaves globalClusterCA unchanged.
// No key bytes are logged.
func applyReplicatedCA(certPEM []byte, caKeyEncrypted, token string) error {
	if caKeyEncrypted == "" {
		return fmt.Errorf("encrypted CA key missing from HA bundle (plaintext fallback removed)")
	}
	keyPEM, decErr := haDecryptKey(caKeyEncrypted, token)
	if decErr != nil {
		return fmt.Errorf("decrypt CA key: %w", decErr)
	}
	// (2) Validate the pair WITHOUT mutating the live CA.
	probe := &clusterCA{}
	if err := probe.loadFromPEM(certPEM, keyPEM); err != nil {
		return fmt.Errorf("validate replicated CA: %w", err)
	}
	// (3) Persist before mutating memory. Pass certPEM explicitly so the new
	// cert is written (the live CA still holds the old cert at this point).
	if err := globalClusterCA.persistReplicatedKey(certPEM, keyPEM); err != nil {
		return fmt.Errorf("persist replicated CA key: %w", err)
	}
	// (4) Memory mutation last. loadFromPEM re-validates; we already proved the
	// pair parses, so this is the lowest-risk step.
	if err := globalClusterCA.ImportCASilent(certPEM, keyPEM); err != nil {
		return fmt.Errorf("import CA: %w", err)
	}
	return nil
}

// promote switches this standby to leader mode using the promote context
// captured at StartAsStandby. reason labels the trigger (unplanned auto-failover,
// a manual operator promotion, or a coordinated planned handoff). It is
// idempotent: the `promoted` guard ensures the expensive onPromote (gRPC server
// start) runs at most once, so a manual/planned promote cannot race the sync
// loop's auto-promote. On an onPromote failure the guard is reset so a later
// attempt can retry.
//
// breakPromise (an operator's explicit, audited override; at most one value)
// promotes although this standby promised a revalidating leader not to
// (ADR-0064 part C). promote returns errPromisePending when a promise blocked
// it; the other callers ignore the result, as before.
func (h *HAState) promote(reason string, opts ...promoteOpts) error {
	if !h.promoted.CompareAndSwap(false, true) {
		return nil // already promoted (or another trigger won the race)
	}
	// ADR-0064 part C: right after the once-guard, under promiseMu — a grant
	// and a promotion are mutually exclusive, whichever comes first, for
	// every caller (automatic, manual, planned, lease).
	if err := h.promotePastPromise(reason, opts); err != nil {
		return err
	}
	pc := h.promoteContextSnapshot()
	if !pc.set || pc.onPromote == nil {
		h.promoted.Store(false)
		logger.Printf("HA: promote (%s) requested but no promote context available — ignoring", reason)
		return nil
	}
	lineage, ok := h.openPromotionLineage(reason)
	if !ok {
		return nil
	}
	defer h.endLineageUnlessLeader(lineage) // a promotion that does not complete ends the lineage it opened
	// ADR-0005 S2: every path to leadership goes through the fence. Denied
	// or transport-unknown ⇒ no promotion. A grant whose onPromote then
	// fails leaves an unkept lease that simply expires after its TTL
	// (bounded stall; the S1 Provider deliberately has no Release).
	if !h.acquireLeaseForLeadership(reason) {
		h.promoted.Store(false)
		logger.Printf("HA: promote (%s) blocked by the fencing lease — staying as standby", sanitizeLog(reason))
		return nil
	}

	// The new epoch is committed into the snapshot BEFORE onPromote starts
	// the Control Plane listener, and advertised only after the leader role
	// is ready (ha_epoch_commit.go). A refused commit therefore leaves a clean,
	// retryable standby: no listener, no claimed role (Codex review of #1556).
	// Until exposure the stamp mirror stays on the new epoch, so onPromote's
	// activation publishes carry it too.
	h.startLeaseKeepalive() // renews the staged grant; renewing exposes nothing
	epoch, err := h.commitGrant(haTransitionPromote)
	if err != nil {
		h.promoted.Store(false) // allow a later retry (we are provably not leader here)
		logger.Printf("HA: promote (%q): %q — staying as standby", sanitizeLog(reason), sanitizeLog(haInstallError("promote", err).Error()))
		return nil
	}

	logger.Printf("HA: promoting to leader (%s)", reason)
	// Durability PR8: the handover (the configuration adopted from the leader
	// becomes this node's own durable state) runs first, and both run under
	// haBundleApplyMu (handOverAndActivate, ha_promotion_handover.go).
	// CHAOS-25: onPromote starts the CP gRPC server — foreign, failure-prone
	// startup work reached from THREE callers (the standby loop, the planned
	// handoff, and the admin PromoteManually API). A panic in it is
	// operationally identical to the error it already handles: the node did not
	// become a leader. Treat it that way — reset the once-guard, stay standby,
	// stay retryable — rather than letting it kill an in-line gateway. The lease
	// grant taken just above is left unkept and simply expires after its TTL,
	// exactly as the error branch already documents; haIssuanceAllowed is
	// role-gated, so a standby holding an unrenewed grant issues nothing.
	if !h.handOverAndActivate(pc, reason) {
		return nil
	}

	h.mu.Lock()
	if page, err := h.exposeGrantLocked(haTransitionPromote, epoch); err != nil {
		h.mu.Unlock()
		page.dispatch() // off h.mu (haDeferredPage)
		// onPromote is transactional (Codex P1 4302926144 on #1645): the
		// activation it completed is undone BEFORE the once-guard is reset, so
		// a retry starts from a clean standby — no listener, no claimed
		// Control Plane role, no address-list ownership — instead of failing
		// "already running as control-plane" on every attempt. Reached when
		// the activation's first publish was rejected after the preflight
		// passed, or the grant was lost between the commit and here.
		undoPromoteActivation(pc, reason)
		h.promoted.Store(false)
		logger.Printf("HA: promote (%s): %v — staying as standby", sanitizeLog(reason), haInstallError("promote", err))
		return nil
	}
	h.setTopologyLocked("leader", h.peerAddr, haTransitionPromote)
	h.since, h.standbySynced = time.Now(), false // as persisted just below
	if h.lease != nil {
		h.term = termFromEpoch(h.leaseEpoch) // term collapses into the fencing epoch (ADR-0005 Finding 6)
	} else {
		h.term++ // new leadership epoch (ADR-0004 Slice 1c)
	}
	cfg := &haConfig{
		Enabled:      true,
		Token:        h.token,
		PeerAddr:     h.peerAddr,
		Role:         "leader",
		AutoFailover: h.autoFailover,
		Term:         h.term,
	}
	newTerm := h.term
	promoteEpoch := h.leaseEpoch // fencing epoch in effect (0 in legacy mode)
	h.mu.Unlock()
	statHAFailovers.Add(1) // CL-9 PR3: count standby→leader promotions only
	// M5: record the promotion in the failover ring. promote() is the single
	// path every promotion funnels through — auto-failover, planned handoff, and
	// PromoteManually all call it — so this one append covers them all.
	globalHAFailoverRing.Load().record("standby", "leader", reason, promoteEpoch, time.Now())

	// Update persisted config. CHAOS-148: the error is reported, not dropped —
	// a promotion that never reached the disk restarts as the STANDBY it no
	// longer is, leaving the pair with no leader.
	reportHAConfigPersistFailure("the promotion to leader", "leader", saveNewScopeHAConfig(cfg))

	// Becoming leader makes the standby sync loop pointless — stop it so a
	// manual/planned promotion (which runs outside the loop) doesn't leave it
	// spinning against the old leader. Idempotent with the auto-failover path,
	// which also exits the loop after promote returns. Signal-only (never
	// Stop()): auto-failover reaches here FROM the standby loop goroutine, and
	// joining would deadlock waiting on ourselves.
	h.stopLoops()
	h.startLeaseKeepalive() // after stopLoops(): it halts the keepalive too
	h.republishTopology()   // after the keepalive: renewal never waits on publication

	logger.Printf("HA: now serving as leader (promoted from standby, term=%d)", newTerm)
	return nil
}

// promoteContextSnapshot reads the promote context.
func (h *HAState) promoteContextSnapshot() promoteContext {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.pc
}

// openPromotionLineage opens the promotion's lineage (ADR-0064 part D):
// every promotion is a new lineage, durable before this node takes the lease
// or commits its epoch. A demoted leader's Control Plane is still running
// (its onPromote activates nothing), so the lineage cannot wait for the
// activation; on a standby with no Control Plane the activation continues
// this lineage (activateControlPlane). false: the lineage could not be written, and the
// promotion must not proceed (the once-guard is reset for a retry).
//
// It runs under haBundleApplyMu. The once-guard is already set, so an apply
// that has not passed its guard is skipped (applyBundleUnlessPromoting); one
// that has finishes first, leaving the record resyncing (which this lineage
// resets to trust only itself) or following its leader. Without it, a lineage
// opened mid-apply would make the apply skip its resyncing mark and then
// refuse to follow, so the new leader's record would claim the history the
// apply discarded.
func (h *HAState) openPromotionLineage(reason string) (ancestry.Lineage, bool) {
	if !h.promotionHasKeyring(reason) { // ADR-0064 part D3c-2a: the keyring first
		return ancestry.Lineage{}, false
	}
	haBundleApplyMu.Lock()
	src := globalConfigStore.promotionSource() // read before the lineage resets what the record follows
	l, err := globalConfigStore.openLineage("promotion", true)
	haBundleApplyMu.Unlock()
	if err == nil {
		// ADR-0064 part D6b: every promotion arms the gate, durably before the
		// lease and the epoch commit, so a refusal leaves a retryable standby.
		if err = livePublicationGate().arm(l, src, publishGateArmPromotion); err != nil {
			globalConfigStore.endLineageIf(l)
		}
	}
	if err != nil {
		h.promoted.Store(false)
		logger.Printf("HA: promote (%q): %q — staying as standby", sanitizeLog(reason), sanitizeLog(err.Error()))
		return ancestry.Lineage{}, false
	}
	return l, true
}

// promotionHasKeyring is ADR-0064 part D3c-2a's check before the lineage and
// the fencing lease (ensureHAKeyring); a refusal leaves a retryable standby.
func (h *HAState) promotionHasKeyring(reason string) bool {
	if err := ensureHAKeyring(); err != nil {
		h.promoted.Store(false)
		logger.Printf("HA: promote (%q): %q — staying as standby", sanitizeLog(reason), sanitizeLog(err.Error()))
		return false
	}
	return true
}

// endLineageUnlessLeader ends the lineage l a promotion opened when the
// promotion did not leave this node the leader. Only l: the once-guard is
// reset before this runs, so a retry may already hold a newer lineage.
func (h *HAState) endLineageUnlessLeader(l ancestry.Lineage) {
	if !h.IsLeader() {
		globalConfigStore.endLineageIf(l)
		livePublicationGate().undoArm(l) // and the gate it armed (ADR-0064 part D6b)
	}
}

// runOnPromote runs the promote context's onPromote, contained, and reports
// whether it succeeded. On a panic or an error the node stays a retryable
// standby: the once-guard is reset and the committed-but-unexposed grant is
// abandoned (its epoch is never advertised; the grant expires unkept).
func (h *HAState) runOnPromote(pc promoteContext) bool {
	var promoteErr error
	panicked := runGuarded(haPromoteComponent, func() {
		// The activation publish is the ONE publish made before the leader
		// role is taken (ADR-0005); haPromotionCommitting is true only here.
		haPromotionsInFlight.Add(1)
		defer haPromotionsInFlight.Add(-1)
		promoteErr = pc.onPromote()
	})
	if !panicked && promoteErr == nil {
		return true
	}
	h.dropStagedGrant()
	h.promoted.Store(false) // allow a later retry (we are provably not leader here)
	if panicked {
		logger.Printf("HA: promote panicked and was contained — staying as standby (retryable)")
	} else {
		logger.Printf("HA: promote failed: %v — staying as standby", promoteErr)
	}
	return false
}

// undoPromoteActivation runs a promote context's undo for an onPromote that
// succeeded before the promote failed, contained like onPromote itself. The
// caller must NOT hold h.mu: the undo stops the Control Plane listener, whose
// activation reads HA status.
func undoPromoteActivation(pc promoteContext, reason string) {
	if pc.undoPromote == nil {
		return
	}
	if runGuarded(haPromoteComponent, pc.undoPromote) {
		logger.Printf("HA: undoing the failed promote's (%s) Control Plane activation panicked and was contained", sanitizeLog(reason))
	}
}

// PromoteManually performs an explicit, operator- or orchestrator-triggered
// promotion of this standby to leader — the manual-failover path (ADR-0004
// Slice 1e). Unlike auto-failover it does NOT require --ha-auto-failover: an
// explicit promotion is a deliberate, coordinated action, not an unattended
// reaction to leader silence, so it carries no split-brain surprise. Returns an
// error if this node is not a promotable standby.
func (h *HAState) PromoteManually() error { return h.PromoteManuallyWith(false, nil) }

// promotePastPromise is promote()'s promise check, run right after its
// once-guard: a valid promise refuses the promotion (resetting the guard)
// unless opts break it, and an actual break is reported to onBroken at once,
// before — and whatever — the promotion does next.
func (h *HAState) promotePastPromise(reason string, opts []promoteOpts) error {
	var opt promoteOpts
	if len(opts) > 0 {
		opt = opts[0]
	}
	broken, err := h.promiseBlocksPromotion(opt.breakPromise)
	if err != nil {
		h.promoted.Store(false)
		logger.Printf("HA: promote (%s) refused: %v", sanitizeLog(reason), err)
		return err
	}
	if broken > 0 && opt.onBroken != nil {
		opt.onBroken(broken)
	}
	return nil
}

// promoteOpts are promote()'s optional inputs: breakPromise overrides a valid
// promise (the operator's explicit override); onBroken is told when a promise
// was actually broken, with the time it had left.
type promoteOpts struct {
	breakPromise bool
	onBroken     func(remaining time.Duration)
}

// promoteBreaksPromise reads the operator's explicit override of a standby's
// promise: POST /api/cluster/ha/promote {"break_promise": true} (API-only,
// ADR-0064 part C).
func promoteBreaksPromise(r *http.Request) bool {
	var body struct {
		BreakPromise bool `json:"break_promise"`
	}
	if r.Body == nil || r.ContentLength == 0 {
		return false
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body) //nolint:errcheck // an absent or malformed body means no override
	return body.BreakPromise
}

// PromoteManuallyWith is PromoteManually; breakPromise overrides a valid
// promise this standby gave a revalidating leader (otherwise it is refused
// with errPromisePending and the remaining time).
func (h *HAState) PromoteManuallyWith(breakPromise bool, onBroken func(remaining time.Duration)) error {
	h.mu.RLock()
	role := h.role
	ctxSet := h.pc.set
	h.mu.RUnlock()
	if role != "standby" {
		return fmt.Errorf("cannot promote: node role is %q, not standby", role)
	}
	if !ctxSet {
		return fmt.Errorf("cannot promote: no promote context (node was not started as a standby)")
	}
	h.logManualPromoteSyncOverride()
	if err := h.promote("manual promotion", promoteOpts{breakPromise: breakPromise, onBroken: onBroken}); err != nil {
		return err
	}
	if !h.IsLeader() {
		return fmt.Errorf("promotion did not complete (see logs)")
	}
	return nil
}

// stopLoops signals the sync loop, the lease keepalive loop and the CHAOS-55
// lease-recovery loop to exit WITHOUT waiting for them. Internal use only
// (promote runs on the standby loop's own goroutine); external callers want
// Stop.
func (h *HAState) stopLoops() {
	h.mu.Lock()
	if h.stopCh != nil {
		close(h.stopCh)
		h.stopCh = nil
	}
	h.mu.Unlock()
	h.stopLeaseKeepalive()
	h.stopLeaseRecovery()
}

// Stop terminates the sync loop and the lease keepalive loop and WAITS for
// them to finish. The join matters: a fencing keepalive round that lost the
// lease re-enters standby (enterStandbyResync → StartAsStandby) and persists
// the HA config on its own goroutine — returning before it finishes lets
// callers (shutdown, tests restoring globals) pull state out from under a
// write that is still in flight.
//
// The stopping latch is set BEFORE the signal: a keepalive goroutine already
// inside selfFence would otherwise re-enter standby AFTER stopLoops ran,
// creating a fresh stop channel nobody closes — turning the join into a
// shutdown deadlock. With the latch, StartAsStandby/startLeaseKeepalive
// refuse to spawn while Stop is in flight (the node is going away; a resync
// loop it would immediately have to kill is pure waste). Cleared after the
// join — Stop is not terminal, restart afterwards is legitimate.
func (h *HAState) Stop() {
	h.mu.Lock()
	h.stopping = true
	h.mu.Unlock()
	h.stopLoops()
	h.wg.Wait()
	h.mu.Lock()
	h.stopping = false
	h.mu.Unlock()
}

// BeginShutdown latches process shutdown for HA: from here on no resume takes
// a role, no keepalive, recovery or standby loop starts, and every resume wait
// returns at once. Called by the ha-stop hook BEFORE Stop. Idempotent.
func (h *HAState) BeginShutdown() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.shutdown {
		return
	}
	h.shutdown = true
	close(h.shutdownChLocked())
}

// shutdownChLocked returns the shutdown channel, creating it on first use (the
// zero HAState is valid). Caller holds h.mu (write).
func (h *HAState) shutdownChLocked() chan struct{} {
	if h.shutdownCh == nil {
		h.shutdownCh = make(chan struct{})
	}
	return h.shutdownCh
}

// shutdownSignal is the channel BeginShutdown closes.
func (h *HAState) shutdownSignal() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.shutdownChLocked()
}

// shuttingDown reports the shutdown latch.
func (h *HAState) shuttingDown() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.shutdown
}

// sleepUnlessShutdown waits d, or returns false as soon as shutdown begins.
func (h *HAState) sleepUnlessShutdown(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-h.shutdownSignal():
		return false
	case <-t.C:
		return true
	}
}

// ── HA Config Persistence ───────────────────────────────────────────────────

const haConfigFile = "ha_config.json"

type haConfig struct {
	Enabled      bool   `json:"enabled"`
	Token        string `json:"token"`
	PeerAddr     string `json:"peer_addr"`
	Role         string `json:"role"`                   // "leader" or "standby"
	AutoFailover bool   `json:"auto_failover"`          // standby self-promotes on leader loss (ADR-0004; default OFF)
	Term         uint64 `json:"term"`                   // leadership epoch (ADR-0004 Slice 1c)
	StandbyAddr  string `json:"standby_addr,omitempty"` // leader-side failback target (ADR-0005 S0)
	// StandbySynced is the leader-side durable record that a standby has been
	// served a state bundle (ADR-0064 part C): written BEFORE the first bundle
	// is answered, independent of standby_addr, so a standby build that
	// advertises no address counts too. Never cleared.
	StandbySynced bool `json:"standby_synced,omitempty"`
	// FormerStandbyAddr is the standby address an operator's assertion
	// cleared (ADR-0064 part C): a PROBE-ONLY target a later restart still
	// asks, so a peer that did promote is found leading and joined. It never
	// counts as a standby that synced. Additive; older builds ignore it.
	FormerStandbyAddr string `json:"former_standby_addr,omitempty"`
	// StandbyObservedIP is the source IP the recorded standby's syncs came
	// from (ADR-0064 part C): its promise is accepted from that IP as well as
	// from its advertised one. Recorded and cleared with standby_addr.
	// Additive; older builds ignore it.
	StandbyObservedIP string `json:"standby_observed_ip,omitempty"`
}

func haConfigPath() string {
	dir := filepath.Dir(clusterDBPathGlobal)
	return filepath.Join(dir, haConfigFile)
}

func saveHAConfig(cfg *haConfig) error {
	haConfigWriteMu.Lock()
	defer haConfigWriteMu.Unlock()
	return noteHAConfigWrite(writeHAConfigLocked(cfg))
}

// haConfigWriteErrors counts HA config persists that did NOT become durable.
// CHAOS-148: every sibling durability fault of this class reports its own
// (request log, audit log, session revocations, the standby bundle), and this
// one decides whether a restart may resume leadership — so a role transition
// that never reached the disk must not be the only one that stays quiet.
var haConfigWriteErrors atomic.Int64

// noteHAConfigWrite counts a failed persist and passes the error through.
// errHAConfigStale is NOT counted: a write dropped because the role moved on
// is a correct refusal, not a durability fault.
func noteHAConfigWrite(err error) error {
	if err != nil && !errors.Is(err, errHAConfigStale) {
		haConfigWriteErrors.Add(1)
	}
	return err
}

// haConfigWriteErrorCount reports failed HA config persists for the health and
// metrics surfaces.
func haConfigWriteErrorCount() int64 { return haConfigWriteErrors.Load() }

// resetHAConfigWriteErrorsForTest clears the counter. It is a PROCESS-GLOBAL
// that latches, so a test asserting on it registers this with t.Cleanup —
// global-test cleanup per the repository's conventions.
func resetHAConfigWriteErrorsForTest() { haConfigWriteErrors.Store(0) }

// reportHAConfigPersistFailure is what the three role transitions that used to
// spell `_ = saveHAConfig(...)` now do with the error. They cannot ABORT —
// each has already flipped the in-memory role by the time it persists — so the
// remedy is to say so loudly: the node is serving a role its disk does not
// record, and a restart will decide from the stale copy. CHAOS-148.
func reportHAConfigPersistFailure(transition, role string, err error) {
	if err == nil {
		return
	}
	logger.Printf("HA: %s persisted NO config (serving as %s in memory; a restart will decide from the "+
		"stale copy on disk, and leadership may be resumed or surrendered wrongly): %v",
		sanitizeLog(transition), sanitizeLog(role), err)
}

// haConfigWriteMu serializes EVERY writer of ha_config.json. It is a leaf
// lock: some writers hold HAState.mu when they take it, none takes HAState.mu
// under it.
var haConfigWriteMu sync.Mutex

// errHAConfigStale is saveConfigIfCurrent's refusal: the state the writer
// snapshotted belongs to a role this node has since left.
var errHAConfigStale = errors.New("the HA role changed while its config was being saved; the stale write was dropped")

// haResumeExposedHook, when non-nil, runs right after a resume has made the
// leader role visible. Test seam only.
var haResumeExposedHook func()

// persistResumeBeforeExposure writes the config the resume leads under BEFORE
// the leader role is exposed, and reports whether the resume may go on.
//
// Before, not after: written after exposure, this save raced the first HASync
// the exposed leader served — recordStandbySynced put standby_synced=true on
// disk and the resume's copy then took it away.
//
// Guarded by the transition generation captured when the resume began: an HA
// transition that claimed this node meanwhile (an admin enabling HA or joining
// it to another leader during the lease commit window) has persisted ITS
// config, and the resume's copy — the old token and peer — must not replace
// it, or the next restart would restore them. A stale or failed save aborts
// the resume and abandons its staged grant; the error is never ignored.
// armAndPersistResume is the resume's last durable step before exposure.
// ADR-0064 part D6c: a resume that holds its grant first arms the gate when
// the lease history says another node may have led since this one. Unwritten,
// the resume is refused like an unsaved config: the node stays gated and the
// attempt is retried. Then the resumed config is persisted.
func (h *HAState) armAndPersistResume(a *haLeadershipAttempt, cfg *haConfig, took, leaseGranted bool, ev leaseGrantEvidence) bool {
	if leaseGranted && !h.armOnLeaseResume(ev) {
		h.clearLeaseGrant(took)
		return false
	}
	return h.persistResumeBeforeExposure(a, cfg, took)
}

func (h *HAState) persistResumeBeforeExposure(a *haLeadershipAttempt, cfg *haConfig, took bool) bool {
	if hook := haBeforeResumeSaveHook; hook != nil {
		hook()
	}
	err := commitLeadershipDecision(h, a, haCommitPersist, "resume: persist the resumed config", func() error {
		return writeHAConfigLocked(cfg)
	})
	if err == nil {
		return true
	}
	if errors.Is(err, errLeadershipClaimed) || errors.Is(err, errLeadershipDecisionStale) {
		logger.Printf("HA: leadership resume abandoned — an HA transition claimed this node while it was resuming")
	} else {
		logger.Printf("HA: leadership resume abandoned — its HA config could not be saved: %v", err)
	}
	h.clearLeaseGrant(took)
	return false
}

// haAfterResumeSaveHook, when non-nil, runs between a resume's config save
// and its exposure. Test seam only.
var haAfterResumeSaveHook func()

// haBeforeResumeSaveHook, when non-nil, runs just before a resume persists its
// config. Test seam only.
var haBeforeResumeSaveHook func()

func haResumeExposed() {
	if hook := haResumeExposedHook; hook != nil {
		hook()
	}
}

// saveConfigIfCurrent writes cfg unless a role transition has happened since
// the caller snapshotted it at generation gen.
func (h *HAState) saveConfigIfCurrent(cfg *haConfig, gen uint64) error {
	haConfigWriteMu.Lock()
	defer haConfigWriteMu.Unlock()
	if h.transitionGen.Load() != gen {
		return errHAConfigStale
	}
	return noteHAConfigWrite(writeHAConfigLocked(cfg))
}

// keepStickyHAFacts returns cfg with the facts a stale copy must never take
// away. standby_synced is scoped to the leadership it was recorded under —
// the same HA token and term, as leader — and within that scope it is never
// cleared: a writer whose snapshot predates the record (a resume re-persisting
// what it loaded, a lease recovery) keeps it. A new term (a promotion), a new
// token (a fresh EnableAsLeader) or the standby role is another scope and
// inherits nothing.
func keepStickyHAFacts(cfg, onDisk *haConfig) *haConfig {
	if cfg.StandbySynced || onDisk == nil || !onDisk.StandbySynced || cfg.Role != "leader" || onDisk.Role != "leader" ||
		cfg.Token != onDisk.Token || cfg.Term != onDisk.Term {
		return cfg
	}
	kept := *cfg
	kept.StandbySynced = true
	return &kept
}

// errHAStickyUnverifiable is writeHAConfigLocked's refusal: the on-disk copy
// could not be read, so a write that would clear a sticky fact cannot prove
// there is no fact there to clear. CHAOS-148.
var errHAStickyUnverifiable = errors.New("the on-disk HA config could not be read, so a write that would clear standby_synced was refused rather than risk erasing it")

// clearsStickyHAFacts reports whether cfg could take a sticky fact AWAY from
// the copy already on disk. Only a leader-role write carrying standby_synced
// false can: a demotion writes another scope's role and inherits nothing, and
// a write that already carries the record cannot clear it. CHAOS-148.
func clearsStickyHAFacts(cfg *haConfig) bool {
	return cfg.Role == "leader" && !cfg.StandbySynced
}

// saveNewScopeHAConfig persists the config of a leadership scope this node has
// just STARTED (a fresh enable, a promotion): a new token or term, which
// inherits no standby_synced. There is nothing on disk it could wrongly clear,
// so an unreadable copy does not refuse it. Refusing would strand the node: it
// leads in memory, every restart finds the same unreadable file, and enabling
// HA again could never repair it.
func saveNewScopeHAConfig(cfg *haConfig) error {
	haConfigWriteMu.Lock()
	defer haConfigWriteMu.Unlock()
	return noteHAConfigWrite(writeHAConfigScopeLocked(cfg, true))
}

func writeHAConfigLocked(cfg *haConfig) error { return writeHAConfigScopeLocked(cfg, false) }

// writeHAConfigScopeLocked writes cfg; newScope says the caller has just
// started the leadership scope it describes. Caller holds haConfigWriteMu.
func writeHAConfigScopeLocked(cfg *haConfig, newScope bool) error {
	// CHAOS-148: a MISSING file is an answer — HA was never configured here,
	// so there is no sticky fact to keep and the write proceeds. Any other
	// read fault (EACCES, EIO, a torn or trailing-garbage body, EMFILE under
	// a connection storm) is NOT an answer: the bytes may still hold
	// standby_synced, and skipping keepStickyHAFacts would let a stale
	// same-scope writer erase the one record that licenses an unfenced
	// leadership resumption — leaving a WELL-FORMED file, so the loss would
	// be silent and permanent. The same distinction haPersistedAction draws
	// below, drawn by the writer of the same file.
	onDisk, readErr := loadHAConfig()
	switch {
	case readErr == nil:
		cfg = keepStickyHAFacts(cfg, onDisk)
	case !newScope && !errors.Is(readErr, fs.ErrNotExist) && clearsStickyHAFacts(cfg):
		return fmt.Errorf("%w: %w", errHAStickyUnverifiable, readErr)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	// CL-7: atomicWriteFile gives unique tmp + chmod + fsync(file) +
	// rename + best-effort fsync(parent dir) — replaces the previous
	// plain os.WriteFile which left a non-durable / potentially-
	// truncated file on crash.
	return atomicWriteFile(haConfigPath(), data, 0o600)
}

// haRestartAction decides what a node restarting on the normal CP path should
// do given its persisted HA config: "standby" (re-enter standby, do NOT assert
// leadership), "leader" (resume leadership — includes legacy configs with no
// role for back-compat), or "none" (HA disabled / unreadable config → plain CP).
// ADR-0004: a persisted standby must never silently come up as a second leader.
func haRestartAction(cfg *haConfig, loadErr error) string {
	if loadErr != nil || cfg == nil || !cfg.Enabled {
		return "none"
	}
	if cfg.Role == "standby" {
		return "standby"
	}
	return "leader"
}

// haPersistedAction is haRestartAction for every read that DECIDES from the
// persisted HA intent: it never mistakes "could not read" for "HA disabled".
// A missing file (HA never configured on this node) and a decoded config are
// answers; any other read error, or a decode error, is returned as an error
// and the caller must stay HA-gated (haIntentGate) until a read succeeds.
func haPersistedAction(cfg *haConfig, loadErr error) (string, error) {
	if loadErr != nil && !errors.Is(loadErr, fs.ErrNotExist) {
		return "", loadErr
	}
	return haRestartAction(cfg, loadErr), nil
}

func loadHAConfig() (*haConfig, error) {
	data, err := os.ReadFile(haConfigPath())
	if err != nil {
		return nil, err
	}
	var cfg haConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ── Token Generation ────────────────────────────────────────────────────────

// haTokenAuditRef names an HA join token in an audit entry without carrying
// any of it: the leading 16 hex chars of haTokenFingerprint, which prefix-match
// the token_sha256 of this cluster's persisted promise record. The audit log is
// readable at RoleViewer and exported, and the token is the sole HASync
// credential (SEC-HATOKEN-AUDIT-1), so even a prefix of the token is withheld.
func haTokenAuditRef(token string) string {
	return "token_sha256=" + haTokenFingerprint(token)[:16]
}

func generateHAToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ── Health Endpoint ─────────────────────────────────────────────────────────

// addRequestLogHealth annotates a healthy /healthz response when persistent
// request-log or audit-log writes are failing (e.g. disk full). Each field is
// added only when non-zero so existing health-probe consumers see an unchanged
// body in the normal case; the node stays "ok" — degraded logging must not
// pull it out of the load balancer.
func addRequestLogHealth(resp map[string]any) {
	if n := reqlog.WriteErrors(); n > 0 {
		resp["requestLogWriteErrors"] = n
	}
	// Audit-log loss is the compliance-critical half of the same fault: the
	// durable "who changed what" record is incomplete, and the in-memory ring
	// that the UI renders from is volatile and capped at 500 entries.
	if n := auditWriteErrors(); n > 0 {
		resp["auditLogWriteErrors"] = n
	}
	// CHAOS-61: the CLUSTER half of the same compliance record. A Data Plane
	// that cannot reach its Control Plane drops the oldest unsent audit events
	// once its bounded push queue fills, so the centralized log has a gap that
	// the local file does not. Reported separately because the remedy differs:
	// this one is fixed by restoring the CP link, not by freeing disk.
	if n := auditPendingDrops(); n > 0 {
		resp["auditClusterPushDrops"] = n
	}
	// AU-40: the standby is being replicated a SUBSET of this leader's
	// revocations, because the HA bundle would otherwise exceed the CP-DP
	// frame. Reported here for the same reason as the two above — every other
	// surface stays green, since HA sync is still working — and separately,
	// because the remedy is to shrink what shares the frame (the published
	// config, or the revocation backlog), not to fix storage or a link. It
	// means a promotion would admit sessions this leader currently rejects.
	//
	// AU-43: read from the CURRENT-state half, never the cumulative counter.
	// The sentence above is present tense, and the condition recovers on its
	// own as entries expire, so a counter-driven field would keep making that
	// claim for the life of the process after one transient trim. The
	// cumulative magnitude stays on culvert_ha_bundle_revocations_dropped_total.
	if n := haBundleRevocationsSubset.Load(); n > 0 {
		resp["haBundleRevocationsDropped"] = n
	}
	// CHAOS-81: the SIEM half of the same compliance record. A collector that
	// is unreachable, not draining, or slower than this node's event rate
	// loses audit and request events on the way OUT — they are in the local
	// JSONL but never reach the customer's SIEM, and are never replayed.
	// Reported separately because the remedy is the collector, not the disk
	// and not the CP link.
	if n := syslogDropCount(); n > 0 {
		resp["syslogDrops"] = n
	}
	// SEC-RBAC-ROLE-1: a roster record named a role this build does not
	// enroll and was clamped to viewer at load. Reported only when non-zero,
	// like the two above: it is an authorization-surface fact (someone's
	// effective role is NOT what the file says) and the remedy is to re-assign
	// the role, not to fix storage.
	// uiRosterRoleClamped is the pre-T-64 name (shipped since v1.0.252),
	// kept as a deprecated alias for one release window.
	if n := cfg.ActiveRosterRoleClamps(); n > 0 {
		resp["adminRosterRoleClamped"] = n
		resp["uiRosterRoleClamped"] = n
	}
	// Saturation of the async JSONL queue: no entry is lost, but request
	// goroutines are waiting on the disk again, so latency is affected.
	if n := reqlog.Backpressure(); n > 0 {
		resp["requestLogBackpressure"] = n
	}
	// Process-log write failures (console + process log file, e.g. the
	// POLICY_ALLOW/BLOCK/DROP line-per-request stream). Same fault class as
	// requestLogWriteErrors/auditLogWriteErrors above, previously visible only
	// via the culvert_logsink_write_errors_total Prometheus metric.
	if n := logSinkWriteErrors(); n > 0 {
		resp["processLogWriteErrors"] = n
	}
	// CHAOS-148: the HA half of the same durability fault, and the one with a
	// decision attached. Reported separately because the remedy differs from
	// every field above: the others lose a RECORD, this one loses the node's
	// own ROLE, so a restart decides leadership from a stale copy — resuming
	// beside a promoted standby, or standing by with no leader at all. The
	// node stays "ok" for the same reason as the others: it is serving
	// correctly right now, and the damage is only realised at the next start.
	if n := haConfigWriteErrorCount(); n > 0 {
		resp["haConfigWriteErrors"] = n
	}
}

// apiHealthz is an unauthenticated health-check endpoint for load balancers.
// Returns 200 if this CP is the leader (or if HA is disabled), 503 otherwise.
// Load balancers should route DP traffic only to the 200-returning CP.
func apiHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Unknown persisted HA intent is not standalone: 503, so a load balancer
	// does not route Data Planes to a node that refuses them (ha_intent.go).
	// The read error itself (it names a data-directory path) is in the log,
	// not on this endpoint.
	if _, gated := globalHA.intentGate(); gated {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		resp, _ := json.Marshal(map[string]any{
			"status": "ha_intent_unknown", "role": "", "leader": false, "write_authority": false,
			"detail":  "the persisted HA config could not be read; leader-gated requests are refused until it is",
			"version": version,
		})
		_, _ = w.Write(resp)
		return
	}
	status := globalHA.Status()
	// If HA is not enabled, this node is standalone — always healthy.
	if !status.Enabled {
		resp := map[string]any{"status": "ok", "role": "standalone", "leader": true, "write_authority": true, "version": version}
		addLifecycleHealth(resp)
		addRequestLogHealth(resp)
		addConfigDurabilityHealth(resp)
		jsonOK(w, resp)
		return
	}
	if status.Role == "leader" {
		// ADR-0004 Slice 1c: surface term + write_authority + auto_failover so an
		// external monitor scraping BOTH CPs can DETECT split-brain (two nodes
		// reporting role=leader, comparable by term). ADR-0005 S2: in lease mode
		// write_authority is gated on the fencing lease (WriteAllowed) and the
		// epoch + lease_valid fields are surfaced; legacy mode keeps the honest
		// role-based value (WriteAllowed is true with no provider).
		resp := map[string]any{
			"status": "ok", "role": "leader", "leader": true, "since": status.Since,
			"term": status.Term, "write_authority": globalHA.WriteAllowed(), "auto_failover": status.AutoFailover,
			"version": version,
		}
		addLeaseHealth(resp, globalHA)
		addLifecycleHealth(resp)
		addRequestLogHealth(resp)
		addConfigDurabilityHealth(resp)
		jsonOK(w, resp)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	standbyResp := map[string]any{
		"status": "standby", "role": "standby", "leader": false,
		"term": status.Term, "write_authority": false, "auto_failover": status.AutoFailover,
		"version": version,
	}
	addLeaseHealth(standbyResp, globalHA)
	addLifecycleHealth(standbyResp)
	addRequestLogHealth(standbyResp)
	addConfigDurabilityHealth(standbyResp)
	resp, _ := json.Marshal(standbyResp)
	_, _ = w.Write(resp)
}

// apiClusterHA handles GET (status) and POST (enable HA) for the admin UI.
func apiClusterHA(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		status := globalHA.Status()
		resp := map[string]any{
			"enabled":       status.Enabled,
			"role":          status.Role,
			"since":         status.Since,
			"peer_addr":     status.PeerAddr,
			"auto_failover": status.AutoFailover,
			"term":          status.Term,
		}
		// ADR-0005 S5: surface the fencing-lease posture (GUI parity for the
		// -ha-etcd-endpoints wiring; the endpoints themselves are startup
		// config — read-once, restart-scoped — so the panel shows STATUS).
		addLeaseHealth(resp, globalHA)
		addAuthorityStatus(resp)
		addConfigDurabilityStatus(resp)
		addHAStandbyBundleStatus(resp)
		addPublicationGateStatus(resp)
		// M5: recent role-transition history (promotions + self-fences), newest
		// first. Raw facts for the HA panel; empty when nothing has transitioned.
		resp["failover_events"] = globalHAFailoverRing.Load().list()
		// SEC-HATOKEN-1 — deploy_cmd embeds the live HA join token, so it is
		// ADMIN material even though the panel itself is viewer-readable.
		//
		// That token is the SOLE credential for the HASync RPC
		// (controlplane_server.go: VerifyToken is the only gate, and the CP
		// listener uses tls.VerifyClientCertIfGiven so no client certificate is
		// required). HASync answers with the exported cluster state, the full
		// published ConfigSnapshot, and the cluster CA PRIVATE KEY — wrapped
		// under PBKDF2 of that same token, i.e. under a secret the caller now
		// holds. With the cluster CA key an attacker can mint node certificates
		// the CP trusts and enroll as a data plane. The command string also
		// discloses the gRPC address and the CP TLS cert/key/CA paths.
		//
		// So a read-only viewer could escalate to cluster-trust compromise. The
		// field is suppressed per ROLE rather than by raising the route's
		// MinRole, which would drop the HA panel for operators and viewers
		// altogether (a GUI-parity regression). The POST path's own deploy_cmd
		// is already behind requireRole(RoleAdmin) and is unchanged.
		if status.Enabled && status.Role == "leader" && uiRole(r).HasRole(RoleAdmin) {
			resp["deploy_cmd"] = haDeployCommand()
		}
		if status.Enabled && status.Role == "standby" {
			// Previously invisible outside the "HA: sync failed (N/3)" log line —
			// an operator had no warning before a standby silently crossed
			// haStandbyMaxFail and self-fenced/failed-over (ADR-0004/RISK-001).
			resp["sync_fail_count"] = status.SyncFailCount
			resp["sync_max_fail"] = haStandbyMaxFail
			// "" = an automatic promotion would not be refused on sync grounds.
			resp["auto_promote_blocked"] = status.AutoPromoteBlocked
			// Lease mode: this node's own Control Plane listener is dark, so an
			// automatic promotion would be refused whatever the sync state.
			if blocked := globalHA.autoPromoteListenerBlocked(); blocked != "" {
				resp["auto_promote_listener_blocked"] = blocked
			}
			// Consecutive rounds whose bundle the leader served and this node
			// did not apply: replication is stalled although the leader is up.
			resp["sync_refused"] = status.SyncRefused
			// ADR-0064 part C: the promise this standby gave its revalidating
			// leader, and its last refusal.
			if status.PromiseRemainingS > 0 {
				resp["promise_remaining_s"] = status.PromiseRemainingS
			}
			if status.PromiseRefused != "" {
				resp["promise_refused"] = status.PromiseRefused
			}
			if status.LastSyncOK != "" {
				resp["last_sync_ok"] = status.LastSyncOK
			}
		}
		jsonOK(w, resp)

	case http.MethodPost:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		apiClusterHAEnable(w, r)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// apiClusterHAEnable enables HA mode at runtime from the admin GUI.
//
// Intentionally OUT of the config-version rollback surface — runtime
// lifecycle action (HA leader-election state is ephemeral; no durable
// config to version). Do NOT add saveConfigVersion here.
// See roadmap/CA-CLUSTER-ROLLBACK-CLASSIFICATION.md §2 (runtime/lifecycle).
func apiClusterHAEnable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LeaderAddr   string `json:"leader_addr"`   // this leader's externally reachable gRPC address
		AutoFailover bool   `json:"auto_failover"` // opt-in standby self-promotion (default OFF — ADR-0004)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if req.LeaderAddr == "" {
		http.Error(w, "leader_addr is required (e.g. \"cp1.internal:50051\")", http.StatusBadRequest)
		return
	}

	// Check that we're already running as CP.
	role := clusterRoleSnapshot().role
	if role != "control-plane" {
		http.Error(w, "must be running as Control Plane to enable HA", http.StatusConflict)
		return
	}

	// Check if HA is already enabled.
	if globalHA.Status().Enabled {
		http.Error(w, "HA is already enabled", http.StatusConflict)
		return
	}

	// Enable as leader and generate token. With a fencing-lease backend
	// configured this is Acquire-gated (ADR-0005 S2) and can fail.
	token, err := globalHA.EnableAsLeader(req.LeaderAddr, req.AutoFailover)
	if errors.Is(err, errHARoleHeld) {
		http.Error(w, err.Error(), http.StatusConflict) // a role was taken since the check above
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	deployCmd := haDeployCommand()
	jsonOK(w, map[string]any{
		"ok":            true,
		"role":          "leader",
		"leader_addr":   req.LeaderAddr,
		"auto_failover": req.AutoFailover,
		"deploy_cmd":    deployCmd,
	})

	auditAdd(AuditEntry{
		TS:     time.Now().UnixMilli(),
		Time:   time.Now().Format("2006-01-02 15:04:05"),
		Actor:  sessionAdmin(r),
		Action: "cluster.ha-enable",
		Object: req.LeaderAddr,
		Detail: fmt.Sprintf("HA enabled, token generated (%s), auto_failover=%v", haTokenAuditRef(token), req.AutoFailover),
	})
}

// ── Planned promotion (leader side) ─────────────────────────────────────────

// RequestPlannedPromotion (leader) arms the coordinated-handoff flag so the next
// HASync bundle instructs the standby to promote. Used before a deliberate
// leader takedown (e.g. a CP rolling update). Clear with ClearPlannedPromotion.
func (h *HAState) RequestPlannedPromotion() { h.plannedPromotion.Store(true) }

// ClearPlannedPromotion disarms the coordinated-handoff flag.
func (h *HAState) ClearPlannedPromotion() { h.plannedPromotion.Store(false) }

// apiClusterHAPromote handles POST /api/cluster/ha/promote — the explicit
// manual-failover action (ADR-0004 Slice 1e). It promotes THIS node (a standby)
// to leader. Auth: admin RBAC for the operator UI path. Unlike auto-failover it
// needs no --ha-auto-failover, because an explicit promotion is deliberate.
func apiClusterHAPromote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	if globalHA.legacyRevalidationPending() {
		apiAssertLegacyLeadership(w, r)
		return
	}
	// Read BEFORE promoting: once this node is leader the sync state it was
	// promoted on is no longer reported.
	syncWarning := globalHA.manualPromoteSyncWarning()
	// The break of a promise is audited when it HAPPENS, before the
	// promotion's own outcome is known (a later activation failure leaves
	// the promise broken all the same), and only when one was held.
	broke := false
	onBroken := func(remaining time.Duration) {
		broke = true
		auditAdd(AuditEntry{
			TS: time.Now().UnixMilli(), Time: time.Now().Format("2006-01-02 15:04:05"), Actor: sessionAdmin(r),
			Action: "cluster.ha-promise-break", Object: "self",
			Detail: "PROMISE BROKEN: operator override of this standby's promise to its revalidating leader (" +
				remaining.Round(time.Second).String() + " left); the promotion follows",
		})
	}
	if err := globalHA.PromoteManuallyWith(promoteBreaksPromise(r), onBroken); err != nil {
		// Inline-sanitize the engine error (CWE-117) before it reaches the log
		// via the response path; the message names only role/context, no input.
		http.Error(w, "promote failed: "+err.Error(), http.StatusConflict)
		return
	}
	resp, detail := manualPromoteOutcome(globalHA.Status(), syncWarning)
	if broke {
		detail = "PROMISE BROKEN (operator override of the standby's promise to its revalidating leader); " + detail
	}
	jsonOK(w, resp)

	auditAdd(AuditEntry{
		TS:     time.Now().UnixMilli(),
		Time:   time.Now().Format("2006-01-02 15:04:05"),
		Actor:  sessionAdmin(r),
		Action: "cluster.ha-promote",
		Object: "self",
		Detail: detail,
	})
}

// haDeployCommand generates the CLI command for deploying the standby CP.
// Includes enterprise TLS cert paths when the leader was started with them,
// so the admin knows exactly which cert files to stage on the standby server.
func haDeployCommand() string {
	view := clusterRoleSnapshot()
	grpcAddr, certFile, keyFile, caFile := view.grpcAddr, view.certFile, view.keyFile, view.caFile

	globalHA.mu.RLock()
	token := globalHA.token
	leaderAddr := globalHA.peerAddr
	autoFailover := globalHA.autoFailover
	globalHA.mu.RUnlock()

	// SEC-HA-TOKEN-ARGV-1: the token is handed over in CULVERT_HA_TOKEN, as a
	// variable assignment prefixing the command, NOT as --ha-token. This string
	// is meant to be copied into a shell on the standby, and a flag value ends
	// up in that process's argv, where any account in the PID namespace can
	// read it from /proc/<pid>/cmdline for as long as the node runs;
	// /proc/<pid>/environ is restricted to the process owner. The token is the
	// key-wrapping passphrase for the cluster CA private key in the HA state
	// bundle (CAKeyEncrypted), so that read is enough to join as a standby and
	// unwrap the key. The variable-assignment form puts it in the child's
	// environment only — the shell does not pass it as an argument.
	cmd := fmt.Sprintf("CULVERT_HA_TOKEN=%s ./culvert --cp-grpc-addr %s --ha-join %s",
		token, grpcAddr, leaderAddr)

	// Include enterprise TLS paths so standby uses the same cert setup.
	if certFile != "" {
		cmd += fmt.Sprintf(" \\\n  --cp-grpc-cert %s --cp-grpc-key %s", certFile, keyFile)
	}
	if caFile != "" {
		cmd += fmt.Sprintf(" \\\n  --cp-grpc-ca %s", caFile)
	}
	// Carry the auto-failover preference to the standby (default OFF — the
	// flag only appears when the operator explicitly enabled it). See ADR-0004.
	if autoFailover {
		cmd += " \\\n  --ha-auto-failover"
	}
	return cmd
}

// ── ImportCASilent ──────────────────────────────────────────────────────────

// ImportCASilent loads a CA cert+key without triggering rotation tracking or
// config version bumps. Used by HA standby to silently replicate leader state.
func (ca *clusterCA) ImportCASilent(certPEM, keyPEM []byte) error {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.loadFromPEM(certPEM, keyPEM)
}

// persistReplicatedKey writes the replicated cluster CA cert + key to disk on an
// HA standby. The cert is written plaintext; the key goes through the CA-3
// cluster-CA write path (writeClusterCAKey), so it is encrypted at rest iff
// CULVERT_CLUSTER_CA_ENCRYPT is enabled on THIS node — a per-node decision that
// does not require the leader's KEK. keyPEM is the decrypted plaintext key PEM;
// it is never logged. certPEM is passed explicitly (not read from ca.certPEM)
// so this can persist the new pair BEFORE the live CA is mutated in memory.
//
// No-op (not an error) when the CA has no persistence dir configured — some
// deployments run the cluster CA in-memory only.
func (ca *clusterCA) persistReplicatedKey(certPEM, keyPEM []byte) error {
	ca.mu.RLock()
	dir := ca.dir
	ca.mu.RUnlock()
	if dir == "" {
		return nil
	}
	certPath, err := safeCAPath(dir, "cluster-ca.crt")
	if err != nil {
		return err
	}
	keyPath, err := safeCAPath(dir, "cluster-ca.key")
	if err != nil {
		return err
	}
	if err := atomicWriteFile(certPath, certPEM, 0o600); err != nil {
		return fmt.Errorf("write cluster CA cert: %w", err)
	}
	// CA-3 (#319): encrypted at rest when enabled on this node, plaintext otherwise.
	return writeClusterCAKey(dir, keyPath, keyPEM)
}
