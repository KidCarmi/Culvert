package main

// ha_lease_recovery_chaos_test.go — CHAOS-55 reproduction gates.
//
// Every test in this file was verified FAILING against the pre-fix tree before
// the fix landed. They pin the recovery half of ADR-0005: a node that loses (or
// cannot take) the fencing lease must find its own way back once the backend
// returns, without an operator.

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/halease"
)

// outageProvider wraps a Provider with an operator-controlled "backend
// unreachable" switch: every RPC returns a transport error while it is armed.
// That is the etcd-is-down shape — distinct from a DENIAL, which the real
// backend reports as (false, status, nil).
type outageProvider struct {
	halease.Provider
	down atomic.Bool

	acquires atomic.Int64
	reads    atomic.Int64
}

var errBackendDown = errors.New("halease: connection refused (simulated etcd outage)")

func (o *outageProvider) Acquire(ctx context.Context, candidateID string) (bool, halease.Status, error) {
	o.acquires.Add(1)
	if o.down.Load() {
		return false, halease.Status{}, errBackendDown
	}
	return o.Provider.Acquire(ctx, candidateID)
}

func (o *outageProvider) Renew(ctx context.Context, holderID string, epoch int64) (bool, time.Duration, error) {
	if o.down.Load() {
		return false, 0, errBackendDown
	}
	return o.Provider.Renew(ctx, holderID, epoch)
}

func (o *outageProvider) Read(ctx context.Context) (halease.Status, error) {
	o.reads.Add(1)
	if o.down.Load() {
		return halease.Status{}, errBackendDown
	}
	return o.Provider.Read(ctx)
}

// resumingLeader builds the state a leader restart reconstitutes: HA enabled,
// persisted role=leader, a lease provider armed, nothing acquired yet.
func resumingLeader(t *testing.T, p halease.Provider, id string) (*HAState, *haConfig) {
	t.Helper()
	h := &HAState{}
	h.SetLeaseProvider(p, id)
	cfg := &haConfig{
		Enabled:  true,
		Token:    "ha-token",
		PeerAddr: "cp-peer:50051",
		Role:     "leader",
		Term:     11,
	}
	return h, cfg
}

// shortResumeBudget cuts h's unreachable-backend resume budget from 5 s (2 s
// retries) to 50 ms (10 ms retries) for a test whose subject is what happens
// AFTER the resume hands off — the recovery loop, its metrics, the fence
// decisions, Stop. The resume still takes the same path (several failed
// acquires, then the read-only leader role with recovery armed); it only stops
// retrying sooner. The tests that pin the budget itself keep the production
// values (TestChaos55_ResumeBudgetTestsKeepProductionTiming). At the
// production budget each such resume cost ≈6 s, ≈180 s of the root package's
// determinism double run (roadmap/CI-REDESIGN.md §19.1).
func shortResumeBudget(h *HAState) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.testResumeUnreachableWait = 50 * time.Millisecond
	h.testResumeRetryBackoff = 10 * time.Millisecond
}

// haWaitFor polls cond until it holds or the budget elapses.
func haWaitFor(budget time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(budget)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

// ── HA-7a: a transient backend outage during a leader restart ───────────────

// The registered HA-7 gate: resume denied (backend unreachable) → the backend
// comes back → write authority must return with NO operator action.
//
// Pre-fix: acquireLeaseForResume returns false on the FIRST transport error
// (never spending its 45 s budget on the one fault that actually happens at
// boot), ResumeAsLeader then asserts role=leader with leaseEpoch=0, and
// startLeaseKeepalive no-ops because the epoch is 0 — so nothing in the process
// ever calls Acquire again. WriteAllowed() stays false until an operator acts.
func TestChaos55_ResumeDuringBackendOutage_RegainsWriteAuthority(t *testing.T) {
	tempHADir(t)
	o := &outageProvider{Provider: halease.NewFake(4 * time.Second)}
	o.down.Store(true)

	h, cfg := resumingLeader(t, o, "cp-a")
	shortResumeBudget(h)
	h.ResumeAsLeader(cfg)
	defer h.Stop()

	if h.WriteAllowed() {
		t.Fatal("a leader that could not reach the fencing backend must have NO write authority")
	}
	if got := h.Status().Role; got != "leader" {
		t.Fatalf("role = %q, want leader (the persisted role is honoured)", got)
	}

	// etcd comes back. No operator, no restart.
	o.down.Store(false)

	// Wait for the SETTLED state, not just for write authority: the grant is
	// installed (making WriteAllowed true) a beat before completeLeaseRecovery
	// collapses the term into the epoch and the loop clears the recovering flag,
	// so a check landing between the two would read the pre-recovery term (11)
	// while the epoch already carries the grant — the Term assertion below would
	// then flake under load. That transient is harmless in production (authority
	// first, bookkeeping second is the safe direction), but asserting on a
	// mid-commit snapshot is not a real contract. The recovery loop drops its
	// channel handle only after the term is written, so !leaseRecoveryActive()
	// gates on the fully-settled state.
	if !haWaitFor(20*time.Second, func() bool {
		return h.WriteAllowed() && !h.leaseRecoveryActive()
	}) {
		t.Fatal("HA-7: write authority never returned after the fencing backend recovered — " +
			"the node is a permanently read-only leader until an operator intervenes")
	}
	if h.CurrentEpoch() == 0 {
		t.Error("recovered leader must carry a live fencing epoch")
	}
	if got := h.Status().Term; got != termFromEpoch(h.CurrentEpoch()) {
		t.Errorf("term = %d, want the fencing epoch %d (ADR-0005 Finding 6 collapse)", got, h.CurrentEpoch())
	}
	// Neither the resume nor the recovery loop issues a separate Read: the
	// atomic Acquire already reports the holder when it denies, so a follow-up
	// read would add a round trip AND a window in which a foreign holder could
	// expire and read back as free (Codex review, PR #1223). Pinning zero keeps
	// that redundant read from creeping back.
	if n := o.reads.Load(); n != 0 {
		t.Errorf("backend Reads = %d, want 0 — the fence's own atomic answer is the only thing consulted", n)
	}
}

// The recovery must be driven by the keepalive contract, not a one-shot: once
// re-acquired, the lease has to keep being renewed or the node self-fences one
// TTL later and we are back where we started.
func TestChaos55_RecoveredLeaderKeepsRenewing(t *testing.T) {
	tempHADir(t)
	o := &outageProvider{Provider: halease.NewFake(3 * time.Second)}
	o.down.Store(true)

	h, cfg := resumingLeader(t, o, "cp-a")
	shortResumeBudget(h)
	h.ResumeAsLeader(cfg)
	defer h.Stop()

	o.down.Store(false)
	if !haWaitFor(20*time.Second, h.WriteAllowed) {
		t.Fatal("write authority never returned")
	}
	// Hold well past a full TTL: a recovered leader that never started its
	// keepalive would lose authority again after one lease period.
	time.Sleep(4 * time.Second)
	if !h.WriteAllowed() {
		t.Fatal("recovered leader lost write authority — the keepalive loop was not started after re-acquisition")
	}
}

// ── The safety half: recovery must never override the fence ─────────────────

// While this node was unfenced, another node legitimately took the lease. With
// a recorded ex-standby it must re-enter standby against the new leader — the
// same disposition the shipped S4 path takes for a resume denied by a live
// holder.
func TestChaos55_ForeignHolderSeenDuringRecovery_EntersStandby(t *testing.T) {
	tempHADir(t)
	f := halease.NewFake(30 * time.Second)
	o := &outageProvider{Provider: f}
	o.down.Store(true)

	h, cfg := resumingLeader(t, o, "cp-a")
	shortResumeBudget(h)
	cfg.StandbyAddr = "cp-b:50051"
	h.SetResyncMaterial(context.Background(), "cp-a:50051", "", "", "")
	h.ResumeAsLeader(cfg)
	defer h.Stop()

	// The peer promoted while we were blind.
	if granted, _, _ := f.Acquire(context.Background(), "cp-b"); !granted {
		t.Fatal("seed: peer acquire")
	}
	o.down.Store(false)

	if !haWaitFor(20*time.Second, func() bool { return h.Status().Role == "standby" }) {
		t.Fatalf("node stayed %q while another node held the fence — an unfenced leader must stand down once it can see the fence again",
			h.Status().Role)
	}
	if h.WriteAllowed() {
		t.Error("a demoted node must have no write authority")
	}
	if h.CurrentEpoch() != 0 {
		t.Error("a demoted node must carry no fencing epoch")
	}
}

// The same observation with NO resync target keeps the shipped ADR-0005 S2
// stance — read-only leader role, CRITICAL alert — and LATCHES: once another
// node has demonstrably led, this node's state may be arbitrarily stale, so it
// must not silently take over when that holder later disappears. That decision
// belongs to the standby machinery's freshness gate, or to an operator.
func TestChaos55_ForeignHolderWithoutTarget_LatchesAndStopsRetrying(t *testing.T) {
	tempHADir(t)
	f := halease.NewFake(2 * time.Second)
	o := &outageProvider{Provider: f}
	o.down.Store(true)

	h, cfg := resumingLeader(t, o, "cp-a") // no StandbyAddr, no resync material
	shortResumeBudget(h)
	h.ResumeAsLeader(cfg)
	defer h.Stop()

	if granted, _, _ := f.Acquire(context.Background(), "cp-b"); !granted {
		t.Fatal("seed: peer acquire")
	}
	o.down.Store(false)

	// The loop must stop of its own accord once it sees the foreign holder.
	if !haWaitFor(20*time.Second, func() bool { return !h.leaseRecoveryActive() }) {
		t.Fatal("recovery loop kept running after observing a foreign fence holder")
	}
	if got := h.Status().Role; got != "leader" {
		t.Errorf("role = %q, want leader (the shipped S2 stance: role kept, no write authority)", got)
	}
	if h.WriteAllowed() {
		t.Fatal("must have no write authority while another node holds the fence")
	}

	// The foreign holder goes away entirely. A latched node must NOT take over.
	f.ExpireForTest()
	time.Sleep(2 * time.Second)
	if h.WriteAllowed() {
		t.Fatal("a node that observed another leader must not silently re-acquire when that leader vanishes — " +
			"its state may be arbitrarily stale, and that decision belongs to the freshness gate or an operator")
	}
}

// A denial by another holder on the resume itself is a REAL fence decision, not
// an unknown: it must not be retried into leadership.
func TestChaos55_RealDenialIsNotRetriedIntoLeadership(t *testing.T) {
	tempHADir(t)
	f := halease.NewFake(30 * time.Second)
	if granted, _, _ := f.Acquire(context.Background(), "cp-b"); !granted {
		t.Fatal("seed: peer acquire")
	}
	o := &outageProvider{Provider: f}

	h, cfg := resumingLeader(t, o, "cp-a")
	start := time.Now()
	h.ResumeAsLeader(cfg)
	defer h.Stop()

	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("a denial by a live foreign holder must return promptly, took %s", elapsed)
	}
	// Give any recovery loop a chance to misbehave.
	time.Sleep(500 * time.Millisecond)
	if h.WriteAllowed() {
		t.Fatal("node took write authority while another node demonstrably holds the fence")
	}
}

// ── The other half of the budget: the ghost-lease path still works ──────────

// A fast leader restart finds its OWN previous process's lease still live. That
// must still be waited out (the pre-existing S5 behaviour), not treated as a
// foreign holder.
func TestChaos55_OwnGhostLeaseStillWaitedOut(t *testing.T) {
	tempHADir(t)
	f := halease.NewFake(3 * time.Second)
	if granted, _, _ := f.Acquire(context.Background(), "cp-a"); !granted {
		t.Fatal("seed: our own previous process")
	}
	o := &outageProvider{Provider: f}

	h, cfg := resumingLeader(t, o, "cp-a")
	h.ResumeAsLeader(cfg)
	defer h.Stop()

	if !haWaitFor(20*time.Second, h.WriteAllowed) {
		t.Fatal("a restarting leader must wait out its own ghost lease and resume with write authority")
	}
	if h.Status().Role != "leader" {
		t.Errorf("role = %q, want leader", h.Status().Role)
	}
}

// ── Legacy mode is untouched ────────────────────────────────────────────────

func TestChaos55_LegacyModeUnchanged(t *testing.T) {
	tempHADir(t)
	h := &HAState{} // nil provider
	cfg := &haConfig{Enabled: true, Role: "leader", Term: 3, Token: "t"}
	h.ResumeAsLeader(cfg)
	defer h.Stop()

	if !h.WriteAllowed() {
		t.Error("legacy mode must always report write authority at the lease layer")
	}
	if got := h.Status().Term; got != 3 {
		t.Errorf("term = %d, want the persisted 3 (legacy resume never bumps)", got)
	}
	if h.leaseRecoveryActive() {
		t.Error("legacy mode must never arm a lease-recovery loop")
	}
}

// ── The resume budget itself ────────────────────────────────────────────────

// A backend that is a few seconds behind us at boot is the common case, and it
// must be absorbed by the resume acquire — no read-only window, no recovery
// loop, no alert. Pre-fix this returned false on the first transport error and
// the node came up unfenced.
func TestChaos55_ResumeAbsorbsAShortBackendOutage(t *testing.T) {
	tempHADir(t)
	o := &outageProvider{Provider: halease.NewFake(10 * time.Second)}
	o.down.Store(true)
	go func() {
		time.Sleep(3 * time.Second)
		o.down.Store(false)
	}()

	h, cfg := resumingLeader(t, o, "cp-a")
	h.ResumeAsLeader(cfg)
	defer h.Stop()

	if !h.WriteAllowed() {
		t.Fatal("the resume acquire must spend its haResumeGhostWait budget on a transport error — " +
			"a backend seconds behind us at boot must not produce an unfenced leader")
	}
	if h.leaseRecoveryActive() {
		t.Error("no background recovery should be needed when the resume acquire succeeded")
	}
	if o.acquires.Load() < 2 {
		t.Errorf("resume made %d acquire attempts, want ≥2 (the first was the one that failed)", o.acquires.Load())
	}
}

// ── Shutdown must never wait out a backoff ──────────────────────────────────

// CHAOS-54's rule, applied to this loop: Stop() closes the recovery channel and
// the sleep selects on it. A non-interruptible sleep would put up to
// haLeaseRecoveryMaxBackoff (30 s) between SIGTERM and process exit.
//
// Many trials, deliberately: where Stop lands inside a sleep is uniform, so a
// single trial passes a broken build most of the time.
func TestChaos55_StopIsPromptDuringRecoveryBackoff(t *testing.T) {
	tempHADir(t)
	for trial := 0; trial < 8; trial++ {
		o := &outageProvider{Provider: halease.NewFake(10 * time.Second)}
		o.down.Store(true)
		h, cfg := resumingLeader(t, o, "cp-a")
		shortResumeBudget(h)
		h.ResumeAsLeader(cfg)
		if !h.leaseRecoveryActive() {
			t.Fatal("recovery loop must be armed for an unfenced leader")
		}
		// Land inside a backoff sleep rather than inside an RPC.
		time.Sleep(time.Duration(20+trial*7) * time.Millisecond)
		start := time.Now()
		h.Stop()
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("trial %d: Stop took %s — the recovery backoff is not interruptible", trial, elapsed)
		}
		if h.leaseRecoveryActive() {
			t.Fatalf("trial %d: recovery loop still armed after Stop", trial)
		}
	}
}

// ── The loop's arming conditions ────────────────────────────────────────────

// A standby without the fence is the NORMAL steady state, not a fault. Arming
// recovery there would turn every standby into a candidate racing for
// leadership on every tick, bypassing the freshness and hysteresis gates that
// ha_failover.go exists to apply.
func TestChaos55_RecoveryNeverArmsForAStandby(t *testing.T) {
	tempHADir(t)
	f := halease.NewFake(10 * time.Second)
	h := leaseStandby(f, "cp-me")
	defer h.Stop()

	h.startLeaseRecovery()
	if h.leaseRecoveryActive() {
		t.Fatal("a standby must never arm the lease-recovery loop — promotion is the standby loop's decision, gated on freshness and hysteresis")
	}
}

// A leader that HOLDS the fence has nothing to recover; arming would spend RPCs
// forever on a healthy node.
func TestChaos55_RecoveryNeverArmsForAHealthyLeader(t *testing.T) {
	tempHADir(t)
	f := halease.NewFake(10 * time.Second)
	h := leaseStandby(f, "cp-me")
	if err := h.PromoteManually(); err != nil {
		t.Fatalf("PromoteManually: %v", err)
	}
	defer h.Stop()

	h.startLeaseRecovery()
	if h.leaseRecoveryActive() {
		t.Fatal("a leader holding the fence must never arm the recovery loop")
	}
}

// ── Observability: an unfenced leader must not look like a healthy one ──────

// Pre-fix, /metrics carried culvert_ha_role=1 and nothing else, so a node that
// could not issue a certificate, accept a revocation, or publish a config
// snapshot was byte-identical on the operator's paging surface to a fully
// healthy leader.
func TestChaos55_UnfencedLeaderIsVisibleOnMetrics(t *testing.T) {
	tempHADir(t)
	restore := swapGlobalHA(t)
	defer restore()
	resetHALeaseRecoveryStatsForTest()
	t.Cleanup(resetHALeaseRecoveryStatsForTest)
	// A Control Plane's activation publishes before its boot resume runs, so
	// the recovered epoch has a committed snapshot to carry it (CHAOS-71: an
	// epoch is installed only once a committed snapshot carries it). Without
	// this the test passed only when an earlier test had published into the
	// shared store, and failed when run alone.
	prevStore := globalConfigStore
	globalConfigStore = &ConfigStore{}
	t.Cleanup(func() { globalConfigStore = prevStore })
	if err := globalConfigStore.Update(ConfigSnapshot{}); err != nil {
		t.Fatalf("seed the committed snapshot: %v", err)
	}

	// No fence armed at all: every lease series must be ABSENT. `0` on a node
	// that never had a lease is indistinguishable from a fenced-out one, and
	// the documented paging rule is `== 0`.
	var plain strings.Builder
	writeHALeaseMetrics(&plain)
	if plain.Len() != 0 {
		t.Errorf("lease metrics emitted on a node with no fencing backend:\n%s", plain.String())
	}

	o := &outageProvider{Provider: halease.NewFake(10 * time.Second)}
	o.down.Store(true)
	globalHA.SetLeaseProvider(o, "cp-a")
	shortResumeBudget(globalHA)
	globalHA.ResumeAsLeader(&haConfig{Enabled: true, Role: "leader", Term: 5, Token: "t"})
	defer globalHA.Stop()

	var out strings.Builder
	writeHALeaseMetrics(&out)
	got := out.String()
	for _, want := range []string{
		"culvert_ha_unfenced 1",
		"culvert_ha_write_authority 0",
		"culvert_ha_lease_recovering 1",
		"culvert_ha_lease_epoch 0",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}

	o.down.Store(false)
	// Wait for the SETTLED state, not just for write authority: the grant is
	// installed (making WriteAllowed true) a beat before the loop exits and
	// clears the recovering flag, so a scrape landing between the two would see
	// write_authority=1 with recovering=1. That transient is harmless — no
	// alert rule keys on it, and unfenced is already 0 — but asserting on a
	// mid-commit snapshot is not a real contract.
	if !haWaitFor(20*time.Second, func() bool {
		return globalHA.WriteAllowed() && !globalHA.leaseRecoveryActive()
	}) {
		t.Fatalf("recovery did not settle: write_authority=%v recovering=%v",
			globalHA.WriteAllowed(), globalHA.leaseRecoveryActive())
	}
	var after strings.Builder
	writeHALeaseMetrics(&after)
	recovered := after.String()
	for _, want := range []string{
		"culvert_ha_unfenced 0",
		"culvert_ha_write_authority 1",
		"culvert_ha_lease_recovering 0",
		"culvert_ha_lease_reacquired_total 1",
	} {
		if !strings.Contains(recovered, want) {
			t.Errorf("missing %q after recovery in:\n%s", want, recovered)
		}
	}
}

// A standby has no write authority and that is HEALTHY — culvert_ha_unfenced
// must not fire on it, or the paging rule is useless.
func TestChaos55_StandbyIsNotReportedUnfenced(t *testing.T) {
	tempHADir(t)
	restore := swapGlobalHA(t)
	defer restore()

	f := halease.NewFake(10 * time.Second)
	if granted, _, _ := f.Acquire(context.Background(), "cp-other"); !granted {
		t.Fatal("seed acquire")
	}
	globalHA.SetLeaseProvider(f, "cp-me")
	globalHA.mu.Lock()
	globalHA.role = "standby"
	globalHA.mu.Unlock()
	defer globalHA.Stop()

	var out strings.Builder
	writeHALeaseMetrics(&out)
	if got := out.String(); !strings.Contains(got, "culvert_ha_unfenced 0") {
		t.Errorf("a standby must not be reported as an unfenced leader:\n%s", got)
	}
}

// ── The JSON surfaces ───────────────────────────────────────────────────────

func TestChaos55_LeaseHealthReportsRecovering(t *testing.T) {
	tempHADir(t)
	o := &outageProvider{Provider: halease.NewFake(10 * time.Second)}
	o.down.Store(true)
	h, cfg := resumingLeader(t, o, "cp-a")
	shortResumeBudget(h)
	h.ResumeAsLeader(cfg)
	defer h.Stop()

	resp := map[string]any{}
	addLeaseHealth(resp, h)
	if resp["lease_mode"] != "lease" {
		t.Errorf("lease_mode = %v, want lease", resp["lease_mode"])
	}
	if resp["lease_valid"] != false {
		t.Errorf("lease_valid = %v, want false", resp["lease_valid"])
	}
	if resp["lease_recovering"] != true {
		t.Errorf("lease_recovering = %v, want true — an operator must be able to tell "+
			"'read-only and working on it' from 'read-only and stuck'", resp["lease_recovering"])
	}
	// The GUI's recovery banner (loadHA in static/index.html) needs the attempt
	// count to say something more useful than "retrying" — both fields must be
	// present (int64, so they render even at zero) whenever a lease is armed.
	if _, ok := resp["lease_reacquire_attempts"].(int64); !ok {
		t.Errorf("lease_reacquire_attempts = %v (%T), want an int64", resp["lease_reacquire_attempts"], resp["lease_reacquire_attempts"])
	}
	if _, ok := resp["lease_reacquired_total"].(int64); !ok {
		t.Errorf("lease_reacquired_total = %v (%T), want an int64", resp["lease_reacquired_total"], resp["lease_reacquired_total"])
	}

	// Legacy mode carries neither field.
	legacy := map[string]any{}
	addLeaseHealth(legacy, &HAState{})
	if _, ok := legacy["lease_reacquire_attempts"]; ok {
		t.Error("legacy mode must not carry lease_reacquire_attempts")
	}
	if _, ok := legacy["lease_recovering"]; ok {
		t.Error("legacy mode must not carry lease_recovering")
	}
}

// ── Jitter ──────────────────────────────────────────────────────────────────

// Every CP in a fleet restarts together after a site-wide power event. A fixed
// backoff would have them all hit the recovering backend on the same tick.
func TestChaos55_RecoveryBackoffIsJittered(t *testing.T) {
	const base = time.Second
	seen := map[time.Duration]int{}
	lo := time.Duration(float64(base) * (1 - haLeaseRecoveryJitter))
	hi := time.Duration(float64(base) * (1 + haLeaseRecoveryJitter))
	for i := 0; i < 200; i++ {
		d := jitterDuration(base, haLeaseRecoveryJitter)
		if d < lo || d > hi {
			t.Fatalf("jittered %s outside [%s,%s]", d, lo, hi)
		}
		seen[d]++
	}
	if len(seen) < 100 {
		t.Errorf("only %d distinct backoffs in 200 draws — the jitter is not spreading the fleet", len(seen))
	}
	if got := jitterDuration(0, haLeaseRecoveryJitter); got != 0 {
		t.Errorf("jitterDuration(0) = %s, want 0", got)
	}
}

// ── Unknown fence state is not a fence decision ─────────────────────────────

// The whole-site-restart deadlock, reduced to one node. The ex-standby's
// address IS recorded and resync material IS available — everything the shipped
// S4 path needs to demote — but the reason the resume failed is that the
// fencing backend is unreachable, which tells us nothing about who leads.
//
// Pre-fix the node demoted anyway. In a real two-node cluster the peer does the
// same thing in mirror image: both stand by against each other, neither ever
// syncs (a lease-configured puller rejects a bundle carrying no live holder,
// ha_fencing.go), so lastSyncOK stays zero and leaseAutoPromote's freshness gate
// refuses every promotion — permanently leaderless, from a few seconds of etcd
// being slow to boot.
func TestChaos55_UnknownFenceStateDoesNotDemoteToStandby(t *testing.T) {
	tempHADir(t)
	o := &outageProvider{Provider: halease.NewFake(10 * time.Second)}
	o.down.Store(true)

	h, cfg := resumingLeader(t, o, "cp-a")
	shortResumeBudget(h)
	cfg.StandbyAddr = "cp-b:50051" // S0 target recorded — demotion is fully available
	h.SetResyncMaterial(context.Background(), "cp-a:50051", "", "", "")

	h.ResumeAsLeader(cfg)
	defer h.Stop()

	if got := h.Status().Role; got != "leader" {
		t.Fatalf("role = %q, want leader — an UNREACHABLE fence is an absence of information, "+
			"not a decision that another node leads", got)
	}
	if h.WriteAllowed() {
		t.Fatal("an unfenced leader must still have no write authority")
	}
	if !h.leaseRecoveryActive() {
		t.Fatal("recovery must be armed so the fence decides once it is visible again")
	}

	o.down.Store(false)
	if !haWaitFor(20*time.Second, h.WriteAllowed) {
		t.Fatal("write authority never returned after the backend recovered")
	}
	if got := h.Status().Role; got != "leader" {
		t.Errorf("role = %q, want leader after recovery", got)
	}
}

// The counterpart, and the shipped ADR-0005 S4 behaviour that must not
// regress: a resume denied by a LIVE FOREIGN HOLDER is an affirmative fence
// decision, so the node demotes and resyncs from the recorded ex-standby.
func TestChaos55_ForeignHolderOnResumeStillEntersStandby(t *testing.T) {
	tempHADir(t)
	f := halease.NewFake(30 * time.Second)
	if granted, _, _ := f.Acquire(context.Background(), "cp-b"); !granted {
		t.Fatal("seed: peer promoted while we were down")
	}

	h, cfg := resumingLeader(t, f, "cp-a")
	cfg.StandbyAddr = "cp-b:50051"
	h.SetResyncMaterial(context.Background(), "cp-a:50051", "", "", "")

	h.ResumeAsLeader(cfg)
	defer h.Stop()

	if got := h.Status().Role; got != "standby" {
		t.Fatalf("role = %q, want standby — the fence affirmatively reported another holder", got)
	}
	if h.leaseRecoveryActive() {
		t.Error("a demoted node must not arm the leader recovery loop")
	}
}

// ── The resume must not hold up the data plane ──────────────────────────────

// ResumeAsLeader runs inside initCluster, which main.go orders BEFORE the root
// CA, the policy engine, the proxy listener and the admin UI. Time spent
// blocking on an unreachable fencing backend is time the secure web gateway is
// not serving — and the fence governs control-plane writes, nothing on the data
// path. So the resume absorbs the short boot race and hands anything longer to
// the background loop.
//
// This is the counterweight to TestChaos55_ResumeAbsorbsAShortBackendOutage:
// together they pin both ends of the budget.
func TestChaos55_ResumeDoesNotBlockBootOnALongOutage(t *testing.T) {
	tempHADir(t)
	o := &outageProvider{Provider: halease.NewFake(10 * time.Second)}
	o.down.Store(true) // never recovers during this test

	h, cfg := resumingLeader(t, o, "cp-a")
	start := time.Now()
	h.ResumeAsLeader(cfg)
	elapsed := time.Since(start)
	defer h.Stop()

	// Budget + one retry cadence + RPC slack. Emphatically NOT haResumeGhostWait.
	bound := haResumeUnreachableWait + haLeaseResumeRetryBackoff + 3*time.Second
	if elapsed > bound {
		t.Fatalf("ResumeAsLeader blocked for %s (bound %s) — an etcd outage must not delay the proxy data plane's startup", elapsed, bound)
	}
	if elapsed >= haResumeGhostWait {
		t.Fatalf("the unreachable path spent the GHOST budget (%s); the two must stay separate", haResumeGhostWait)
	}
	if !h.leaseRecoveryActive() {
		t.Fatal("the boot must hand off to the background recovery loop, not give up")
	}
	if haResumeUnreachableWait >= haResumeGhostWait {
		t.Fatal("haResumeUnreachableWait must stay well below haResumeGhostWait — it sits on the boot path")
	}
}

// shortResumeBudget exists for tests whose subject comes AFTER the resume. If
// it reached the two tests that pin the budget itself, they would still pass
// while proving nothing about the 5 s a real boot waits, and if production code
// ever set the override a real boot would give up on etcd after 50 ms. So: an
// HAState nobody shortened uses the production constants, neither budget test
// touches the override, and no non-test file assigns it.
func TestChaos55_ResumeBudgetTestsKeepProductionTiming(t *testing.T) {
	if budget, retry := (&HAState{}).resumeUnreachableTiming(); budget != haResumeUnreachableWait || retry != haLeaseResumeRetryBackoff {
		t.Fatalf("an HAState nobody shortened resumes with %s/%s, want the production %s/%s",
			budget, retry, haResumeUnreachableWait, haLeaseResumeRetryBackoff)
	}

	f, err := parser.ParseFile(token.NewFileSet(), "ha_lease_recovery_chaos_test.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	pinned := map[string]bool{
		"TestChaos55_ResumeAbsorbsAShortBackendOutage":    false,
		"TestChaos55_ResumeDoesNotBlockBootOnALongOutage": false,
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if _, ok := pinned[fn.Name.Name]; !ok {
			continue
		}
		pinned[fn.Name.Name] = true
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && (id.Name == "shortResumeBudget" || strings.HasPrefix(id.Name, "testResume")) {
				t.Errorf("%s uses %s — the budget tests must measure the production budget", fn.Name.Name, id.Name)
			}
			return true
		})
	}
	for name, seen := range pinned {
		if !seen {
			t.Errorf("%s not found — this wall would check nothing", name)
		}
	}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		src, err := os.ReadFile(p) // #nosec G304 -- this package's own source files
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"testResumeUnreachableWait", "testResumeRetryBackoff"} {
			if strings.Contains(string(src), field+" =") || strings.Contains(string(src), field+"=") {
				t.Errorf("%s assigns %s — only tests may shorten the resume budget", p, field)
			}
		}
	}
}

// ── The invariant that makes the recovery loop safe ─────────────────────────

// The fence's own answer must be the ONLY thing that grants leadership, and a
// denial naming a foreign holder must never be downgraded into a retry.
//
// This replaces an earlier read-before-acquire gate. That gate pinned a
// MECHANISM (Read, then Acquire) which Codex review of PR #1223 showed was both
// redundant and racy: Provider.Acquire is a single transaction that already
// reports the holder when it denies, so the extra Read bought no information and
// opened a window in which a foreign holder could expire between the two calls
// and read back as free. The mechanism is gone; the invariant it was standing in
// for is pinned directly here.
func TestChaos55_ForeignHolderEvidenceSurvivesAnExpiringLease(t *testing.T) {
	tempHADir(t)
	f := halease.NewFake(3 * time.Second)
	if granted, _, _ := f.Acquire(context.Background(), "cp-b"); !granted {
		t.Fatal("seed: peer holds the fence")
	}
	// expireAfterAcquire models the race: the Acquire transaction sees cp-b, and
	// the lease lapses immediately afterwards. A follow-up Read would report
	// free and erase the evidence.
	p := &expireOnDenyProvider{Fake: f}

	h, cfg := resumingLeader(t, p, "cp-a")
	h.ResumeAsLeader(cfg)
	defer h.Stop()

	if h.WriteAllowed() {
		t.Fatal("a node whose acquire was denied by a live foreign holder must not hold write authority")
	}
	if !p.denied.Load() {
		t.Fatal("harness: the acquire was never denied by the seeded holder")
	}
	if h.leaseRecoveryActive() {
		t.Error("an affirmative foreign-holder denial must not arm the recovery loop — " +
			"that evidence says another node leads, and it must not be retried away")
	}
}

// expireOnDenyProvider expires the seeded lease the instant an Acquire is
// denied, so any code that re-reads to learn the holder sees "free" instead.
type expireOnDenyProvider struct {
	*halease.Fake
	denied atomic.Bool
}

func (e *expireOnDenyProvider) Acquire(ctx context.Context, id string) (bool, halease.Status, error) {
	granted, st, _, err := e.AcquireNoting(ctx, id, "")
	return granted, st, err
}

// AcquireNoting is the entry point acquireLeaseAttempt uses (ADR-0064 part D6c):
// it must expire too, or the embedded Fake's would bypass the wrapper.
func (e *expireOnDenyProvider) AcquireNoting(ctx context.Context, id, note string) (bool, halease.Status, halease.Previous, error) {
	granted, st, prev, err := e.Fake.AcquireNoting(ctx, id, note)
	if !granted && err == nil && st.Holder != "" {
		e.denied.Store(true)
		e.ExpireForTest() // the holder vanishes right after the transaction
	}
	return granted, st, prev, err
}

// ── The poll ceiling is a correctness bound, not a tuning knob ──────────────

// A holder's key survives for at least one full TTL after it stops renewing, so
// looking at least once per TTL makes a completed-and-vanished peer tenure
// impossible to miss between two SUCCESSFUL observations. If the backoff were
// allowed to grow past the TTL, a peer could acquire, take writes, crash and
// expire entirely inside one gap — and this node would then re-acquire as a
// stale leader and revert that peer's configuration (Codex review, PR #1223).
func TestChaos55_RecoveryPollCeilingStaysBelowTheLeaseTTL(t *testing.T) {
	tempHADir(t)
	for _, tc := range []struct {
		name string
		ttl  time.Duration
	}{
		{"default 10s", 10 * time.Second},
		{"floor 3s", 3 * time.Second},
		{"long 120s", 120 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &HAState{}
			h.SetLeaseProvider(halease.NewFake(tc.ttl), "cp-a")
			h.SetLeaseTTL(tc.ttl)
			got := h.recoveryPollCeiling()
			if got >= tc.ttl {
				t.Fatalf("poll ceiling %s >= lease TTL %s — a peer's whole tenure could pass unobserved", got, tc.ttl)
			}
			if got < haLeaseRecoveryMinBackoff {
				t.Errorf("poll ceiling %s below the %s floor", got, haLeaseRecoveryMinBackoff)
			}
			if got > haLeaseRecoveryMaxBackoff {
				t.Errorf("poll ceiling %s above the %s cap", got, haLeaseRecoveryMaxBackoff)
			}
		})
	}

	// An UNKNOWN TTL must fall back to the smallest the startup path accepts:
	// the safe direction for an unknown is to poll MORE often, never less.
	h := &HAState{}
	h.SetLeaseProvider(halease.NewFake(time.Second), "cp-a")
	unknown := h.recoveryPollCeiling()
	floor := time.Duration(haLeaseMinTTLSec) * time.Second
	if unknown >= floor {
		t.Fatalf("unknown-TTL ceiling %s must stay below the %s minimum accepted TTL", unknown, floor)
	}
}
