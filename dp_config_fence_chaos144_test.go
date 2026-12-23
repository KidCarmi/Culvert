package main

import (
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/audit"
)

// CHAOS-144 — a data plane stranded on a fenced-out (demoted) control plane.
//
// The defect these gates pin: the DP refused every snapshot its CP offered and
// reported ok on every surface it had, permanently. dpObserveEpoch logged each
// refusal and nothing else recorded it; pollConfig had already marked the poll
// healthy on the transport success that delivered the refused payload; and the
// fence is deliberately excluded from configSnapshotApplyFailing.
//
// The gates assert absolute values against the package globals, so each pins
// the state it reads and restores it on cleanup — -shuffle can place these
// anywhere, and other tests in this package drive dpLastSeenEpoch directly.

// withCHAOS144DPNode puts the process in the state a data plane is in while it
// is polling a control plane: DP mode, an active DP client, transport healthy,
// and the last CONTENT apply successful.
func withCHAOS144DPNode(t *testing.T) {
	t.Helper()
	withTempDataDir(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	t.Cleanup(resetDPConfigFenceForTest())

	origDP := audit.DPMode()
	origClient := activeDPClient.Load()
	origPollFailing := dpControlPlanePollFailing.Load()
	origApply := configSnapshotApplyFailing.Load()
	origState, _ := dpLastGoodConfigSnapshotState.Load().(dpLastGoodConfigSnapshotStatus)
	t.Cleanup(func() {
		audit.SetDPMode(origDP)
		activeDPClient.Store(origClient)
		dpControlPlanePollFailing.Store(origPollFailing)
		configSnapshotApplyFailing.Store(origApply)
		dpLastGoodConfigSnapshotState.Store(origState)
	})

	audit.SetDPMode(true)
	activeDPClient.Store(&DataPlaneClient{})
	dpLastGoodConfigSnapshotState.Store(dpLastGoodConfigSnapshotStatus{Loaded: true, SavedVersion: 7})
	markConfigSnapshotApplyOK()
	dpMarkCPPollHealthy()
}

// pollFencedCP is what one poll cycle against a demoted CP does: the RPC
// succeeds (so pollConfig marks the poll healthy) and the payload is then
// refused at the fence.
func pollFencedCP(t *testing.T, epoch int64) {
	t.Helper()
	dpMarkCPPollHealthy()
	if dpObserveEpoch("config snapshot", epoch) {
		t.Fatalf("epoch %d must be refused against a seeded ratchet", epoch)
	}
}

// TestCHAOS144_StrandedOnAFencedCPIsVisible is THE REPRODUCTION. Before the
// fix every DP row read ok through an unbounded run of refusals; the point of
// the round is that at least one surface now says otherwise.
func TestCHAOS144_StrandedOnAFencedCPIsVisible(t *testing.T) {
	withCHAOS144DPNode(t)
	if !dpObserveEpoch("config snapshot", 7) {
		t.Fatalf("epoch 7 should seed the ratchet")
	}

	// Pre-condition: a healthy node reports ok on all three DP rows, including
	// the new one. Without this the gate could pass on a row that is simply
	// always unhealthy.
	if got := checkDPConfigFence(); got.Status != diagOK {
		t.Fatalf("fence row on a healthy DP = %q (%s), want ok", got.Status, got.Message)
	}

	for i := 0; i < 5; i++ {
		pollFencedCP(t, 5)
	}

	// The neighbours still read ok, and that is CORRECT on their own terms —
	// asserted here so a future change that makes one of them cover this
	// state does not leave two rows claiming the same thing.
	if got := checkDPLastGoodConfigSnapshot(); got.Status != diagOK {
		t.Fatalf("dp_last_known_good_config = %q, want ok (the transport really is healthy)", got.Status)
	}
	if got := checkConfigSnapshotApply(); got.Status != diagOK {
		t.Fatalf("dp_config_snapshot_apply = %q, want ok (the fence is not a content rejection)", got.Status)
	}

	got := checkDPConfigFence()
	if got.Status != diagWarn {
		t.Fatalf("dp_config_fenced after 5 refusals = %q (%s), want warn", got.Status, got.Message)
	}
	if got.OperatorAction == "" {
		t.Fatalf("a fenced DP row carries no operator action")
	}
	if !strings.Contains(got.Message, dpFenceReasonStaleEpoch) {
		t.Fatalf("fence row message %q does not name the reason", got.Message)
	}
	fenced, _, refusals, reason := dpConfigFenceState()
	if !fenced || refusals != 5 || reason != dpFenceReasonStaleEpoch {
		t.Fatalf("fence state = (%v, %d, %q), want (true, 5, %q)", fenced, refusals, reason, dpFenceReasonStaleEpoch)
	}
}

// TestCHAOS144_SustainedFenceEscalatesToFail pins the recency half: a fence
// that has been up past the grace window is a stranded node, not a transient.
func TestCHAOS144_SustainedFenceEscalatesToFail(t *testing.T) {
	withCHAOS144DPNode(t)
	if !dpObserveEpoch("config snapshot", 9) {
		t.Fatalf("epoch 9 should seed the ratchet")
	}
	pollFencedCP(t, 4)
	if got := checkDPConfigFence(); got.Status != diagWarn {
		t.Fatalf("fresh fence = %q, want warn", got.Status)
	}
	// Backdate the transition stamp past the grace window. The stamp is
	// monotonic nanoseconds, so this is the only way to age it without
	// sleeping for the grace window.
	dpConfigFencedSince.Store(monoNanos() - int64(dpConfigFenceGrace) - int64(time.Second))
	got := checkDPConfigFence()
	if got.Status != diagFail {
		t.Fatalf("fence held past the grace window = %q (%s), want fail", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, dpConfigFenceGrace.String()) {
		t.Fatalf("escalated message %q does not say how long", got.Message)
	}
}

// TestCHAOS144_AClockStepCannotSuppressTheRow is the reason the stamp is
// monotonic. readyz_dp_health.go records the same bug for dpCPPollFailingSince:
// on the wall clock a backwards step put the stamp in the future, time.Since
// went negative, and the window held the row at its lower severity for however
// far the step went. monoNanos cannot move backwards, so an aged fence stays
// aged; this gate pins that the duration is never negative and the escalation
// survives.
func TestCHAOS144_AClockStepCannotSuppressTheRow(t *testing.T) {
	withCHAOS144DPNode(t)
	if !dpObserveEpoch("config snapshot", 12) {
		t.Fatalf("epoch 12 should seed the ratchet")
	}
	pollFencedCP(t, 3)
	dpConfigFencedSince.Store(monoNanos() - int64(dpConfigFenceGrace) - int64(time.Second))
	if got := checkDPConfigFence(); got.Status != diagFail {
		t.Fatalf("aged fence = %q, want fail", got.Status)
	}
	// A stamp in the FUTURE (what a wall-clock step used to produce) must
	// clamp to zero rather than reading as a negative age.
	dpConfigFencedSince.Store(monoNanos() + int64(time.Hour))
	fenced, since, _, _ := dpConfigFenceState()
	if !fenced {
		t.Fatalf("a future stamp must still read as fenced")
	}
	if since < 0 {
		t.Fatalf("fence age = %v, must never be negative", since)
	}
	if got := checkDPConfigFence(); got.Status != diagWarn {
		t.Fatalf("future-stamped fence = %q, want warn (fenced, not yet aged)", got.Status)
	}
}

// TestCHAOS144_MissingEpochAfterOneWasSeenIsFenced covers dpObserveEpoch's
// other refusal branch: a CP that lost its lease reports epoch 0, and a 0 stamp
// after a positive epoch has been seen is the zombie shape (PR #536).
func TestCHAOS144_MissingEpochAfterOneWasSeenIsFenced(t *testing.T) {
	withCHAOS144DPNode(t)
	if !dpObserveEpoch("config snapshot", 4) {
		t.Fatalf("epoch 4 should seed the ratchet")
	}
	if dpObserveEpoch("config snapshot", 0) {
		t.Fatalf("epoch 0 after epoch 4 must be refused")
	}
	fenced, _, refusals, reason := dpConfigFenceState()
	if !fenced || refusals != 1 || reason != dpFenceReasonNoEpoch {
		t.Fatalf("fence state = (%v, %d, %q), want (true, 1, %q)", fenced, refusals, reason, dpFenceReasonNoEpoch)
	}
	if got := checkDPConfigFence(); got.Status != diagWarn {
		t.Fatalf("no-epoch fence = %q, want warn", got.Status)
	}
}

// TestCHAOS144_TheFenceClearsWhenTheRealLeaderIsReached is the recovery path,
// and the reason the signal is a live state rather than a latch: once this
// node reaches the CP that actually holds the lease — which stamps a HIGHER
// epoch — the row must go green by itself, with no operator action and no
// restart.
func TestCHAOS144_TheFenceClearsWhenTheRealLeaderIsReached(t *testing.T) {
	withCHAOS144DPNode(t)
	if !dpObserveEpoch("config snapshot", 6) {
		t.Fatalf("epoch 6 should seed the ratchet")
	}
	pollFencedCP(t, 2)
	dpConfigFencedSince.Store(monoNanos() - int64(dpConfigFenceGrace) - int64(time.Second))
	if got := checkDPConfigFence(); got.Status != diagFail {
		t.Fatalf("sustained fence = %q, want fail", got.Status)
	}

	// The promoted leader's higher epoch.
	if !dpObserveEpoch("config snapshot", 8) {
		t.Fatalf("epoch 8 must be accepted")
	}
	fenced, since, refusals, _ := dpConfigFenceState()
	if fenced || since != 0 {
		t.Fatalf("fence after reaching the leader = (%v, %v), want (false, 0)", fenced, since)
	}
	if refusals != 1 {
		t.Fatalf("refusal count = %d, want 1 — the count is history and must NOT be cleared", refusals)
	}
	got := checkDPConfigFence()
	if got.Status != diagOK {
		t.Fatalf("row after recovery = %q (%s), want ok", got.Status, got.Message)
	}
	if got.OperatorAction != "" {
		t.Fatalf("a recovered row still asks for operator action: %q", got.OperatorAction)
	}
	// A re-stamp of the SAME epoch (the steady-state poll) also clears.
	noteDPConfigFenceRefusal(dpFenceReasonStaleEpoch)
	if !dpObserveEpoch("config snapshot", 8) {
		t.Fatalf("the same epoch must still be accepted")
	}
	if fenced, _, _, _ := dpConfigFenceState(); fenced {
		t.Fatalf("an accepted equal epoch must clear the fence")
	}
}

// TestCHAOS144_TheFenceStampIsATransitionNotTheLastRefusal pins that a
// sustained fence keeps its ORIGINAL start time. If every refusal re-stamped,
// a node refusing every 30s poll would never age past the grace window and the
// row could never escalate — the signal would be permanently stuck at warn,
// which is the failure the grace window exists to avoid.
func TestCHAOS144_TheFenceStampIsATransitionNotTheLastRefusal(t *testing.T) {
	withCHAOS144DPNode(t)
	if !dpObserveEpoch("config snapshot", 11) {
		t.Fatalf("epoch 11 should seed the ratchet")
	}
	pollFencedCP(t, 1)
	first := dpConfigFencedSince.Load()
	if first == 0 {
		t.Fatalf("the first refusal did not stamp the transition")
	}
	dpConfigFencedSince.Store(monoNanos() - int64(dpConfigFenceGrace) - int64(time.Second))
	aged := dpConfigFencedSince.Load()
	for i := 0; i < 3; i++ {
		pollFencedCP(t, 1)
	}
	if got := dpConfigFencedSince.Load(); got != aged {
		t.Fatalf("stamp moved on a later refusal (%d -> %d); it must mark the transition only", aged, got)
	}
	if got := checkDPConfigFence(); got.Status != diagFail {
		t.Fatalf("aged fence after further refusals = %q, want fail", got.Status)
	}
}

// TestCHAOS144_NonDPNodeIsUnaffected is the negative control for the role
// guard: a CP or standalone appliance has no control plane to be fenced by,
// and must not grow a row that can ever be anything but ok.
func TestCHAOS144_NonDPNodeIsUnaffected(t *testing.T) {
	withCHAOS144DPNode(t)
	audit.SetDPMode(false)
	noteDPConfigFenceRefusal(dpFenceReasonStaleEpoch)
	dpConfigFencedSince.Store(monoNanos() - int64(dpConfigFenceGrace) - int64(time.Hour))
	got := checkDPConfigFence()
	if got.Status != diagOK {
		t.Fatalf("fence row off a data plane = %q (%s), want ok", got.Status, got.Message)
	}
}

// TestCHAOS144_FenceMetricsPairStateWithMagnitude pins both metrics, because
// the counter alone is what every prior round recorded as insufficient: it
// cannot distinguish one refusal last week from a node refusing every poll now.
func TestCHAOS144_FenceMetricsPairStateWithMagnitude(t *testing.T) {
	withCHAOS144DPNode(t)
	if !dpObserveEpoch("config snapshot", 15) {
		t.Fatalf("epoch 15 should seed the ratchet")
	}

	var b strings.Builder
	clusterWritePrometheus(&b)
	if !strings.Contains(b.String(), "culvert_dp_config_fenced 0") {
		t.Fatalf("healthy node does not export culvert_dp_config_fenced 0:\n%s", b.String())
	}
	if !strings.Contains(b.String(), "culvert_dp_config_fence_refusals_total 0") {
		t.Fatalf("healthy node does not export a zero refusal counter")
	}

	pollFencedCP(t, 5)
	pollFencedCP(t, 5)
	b.Reset()
	clusterWritePrometheus(&b)
	if !strings.Contains(b.String(), "culvert_dp_config_fenced 1") {
		t.Fatalf("fenced node does not export culvert_dp_config_fenced 1")
	}
	if !strings.Contains(b.String(), "culvert_dp_config_fence_refusals_total 2") {
		t.Fatalf("fenced node does not export a refusal count of 2")
	}

	if !dpObserveEpoch("config snapshot", 16) {
		t.Fatalf("epoch 16 must be accepted")
	}
	b.Reset()
	clusterWritePrometheus(&b)
	if !strings.Contains(b.String(), "culvert_dp_config_fenced 0") {
		t.Fatalf("recovered node still exports culvert_dp_config_fenced 1")
	}
	if !strings.Contains(b.String(), "culvert_dp_config_fence_refusals_total 2") {
		t.Fatalf("the cumulative counter must survive recovery")
	}
}

// TestCHAOS144_APartlyAcceptedDeltaDoesNotRestartTheFence: a zombie control
// plane can serve a delta whose chain carries an accepted epoch while its
// target is stale. The payload is refused, so the node is still fenced and
// "fenced since" must keep running; restarting it on every poll would hold the
// row at warn forever.
func TestCHAOS144_APartlyAcceptedDeltaDoesNotRestartTheFence(t *testing.T) {
	withCHAOS144DPNode(t)
	bindFreshAdmissionOwners(t)
	if !dpObserveEpoch("config snapshot", 5) {
		t.Fatal("epoch 5 should seed the ratchet")
	}
	c := &DataPlaneClient{}
	c.lastVersion.Store(5)
	reply := getConfigDeltaReply{
		Mode: "delta", BaseVersion: 5, TargetVersion: 6,
		Deltas:    []blocklistDelta{{Version: 6, Base: 5, Epoch: 5}},
		Remainder: mustRemainder(t, ConfigSnapshot{Version: 6}),
	}
	poll := func() {
		t.Helper()
		if !c.applyDeltaReply(reply) || c.lastVersion.Load() != 5 {
			t.Fatalf("precondition: the zombie delta was not refused (lastVersion %d)", c.lastVersion.Load())
		}
	}
	poll()
	aged := monoNanos() - int64(dpConfigFenceGrace) - int64(time.Second)
	dpConfigFencedSince.Store(aged)
	poll()
	if got := dpConfigFencedSince.Load(); got != aged {
		t.Errorf("a refused delta restarted the fence stamp (%d -> %d)", aged, got)
	}
	if got := checkDPConfigFence(); got.Status != diagFail {
		t.Errorf("row after a sustained run of refused deltas = %q (%s), want fail", got.Status, got.Message)
	}
	// Control: a delta that passes whole lowers the fence.
	if !fenceDeltaTarget(deltaEpochs{highest: 6, target: 6}) {
		t.Fatal("a current delta must pass the fence")
	}
	if fenced, _, _, _ := dpConfigFenceState(); fenced {
		t.Error("a fully accepted delta left the fence up")
	}
}
