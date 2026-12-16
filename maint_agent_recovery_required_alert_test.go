package main

import (
	"strings"
	"testing"
	"time"
)

func recoveryRequiredDoc(rr *bool, ops ...agentInterruptedOp) agentStatusDoc {
	return agentStatusDoc{RecoveryRequired: rr, InterruptedOperations: ops}
}

// TestMaintAgentAlerts_RecoveryRequiredOncePerEpisode (ADR-0062 slice 1 owner
// decision: status and alerts show recovery_required): one page per episode;
// recovery_required false, or no longer reported (reconcile_on_startup off),
// ends it.
func TestMaintAgentAlerts_RecoveryRequiredOncePerEpisode(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	sub := rtSubscribedTo("maint_agent_recovery_required")
	now := time.Now().UTC()
	yes, no := true, false
	op := agentInterruptedOp{OpID: "01M8H2N15N3P3GN95EF1HHVDQB", Kind: "upgrades.apply", ReconcileOutcome: "recovery_required"}
	steps := []struct {
		rr   *bool
		want string
	}{
		{&no, ""},
		{&yes, "maint_agent_recovery_required"},
		{&yes, ""},
		{&no, ""},
		{&yes, "maint_agent_recovery_required"},
		{nil, ""},
		{&yes, "maint_agent_recovery_required"},
	}
	for i, s := range steps {
		got := w.evaluate(recoveryRequiredDoc(s.rr, op), now, sub)
		if pagedEvents(got) != s.want {
			t.Fatalf("step %d: paged %q, want %q", i, pagedEvents(got), s.want)
		}
		if s.want != "" && (!strings.Contains(got[0].Detail, op.OpID) || !strings.Contains(got[0].Detail, "upgrades.apply")) {
			t.Errorf("step %d: detail %q does not name the operation", i, got[0].Detail)
		}
	}
}

// The page is consumed only when it is delivered (SEC-BLFEED-STALE-LATCH-1),
// and subscribing only to this event is enough to make the poller read.
func TestMaintAgentAlerts_RecoveryRequiredNotConsumedWithoutASubscriber(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	yes := true
	now := time.Now().UTC()
	if got := w.evaluate(recoveryRequiredDoc(&yes), now, rtSubscribedTo()); len(got) != 0 {
		t.Fatalf("paged with no subscriber: %v", got)
	}
	if got := w.evaluate(recoveryRequiredDoc(&yes), now, rtSubscribedTo("maint_agent_recovery_required")); pagedEvents(got) != "maint_agent_recovery_required" {
		t.Fatalf("subscriber arriving mid-episode not paged: %v", got)
	}
	// Other events' subscriptions do not page this one.
	w2 := &maintAgentRuntimeWatch{}
	if got := w2.evaluate(recoveryRequiredDoc(&yes), now, rtSubscribedTo("maint_agent_runtime_unhealthy", "maint_agent_runtime_recovery")); len(got) != 0 {
		t.Fatalf("paged to another event's subscriber: %v", got)
	}
}

// The detail is bounded: at most a few operations are named, each agent
// string bounded.
func TestMaintAgentAlerts_RecoveryRequiredDetailBounded(t *testing.T) {
	yes := true
	long := strings.Repeat("k", 4*maintAgentFieldBound)
	var ops []agentInterruptedOp
	for i := 0; i < 10; i++ {
		ops = append(ops, agentInterruptedOp{OpID: long, Kind: long})
	}
	d := recoveryRequiredDetail(&agentStatusDoc{RecoveryRequired: &yes, InterruptedOperations: ops})
	if !strings.Contains(d, "10 unresolved") || !strings.Contains(d, "; ...") {
		t.Errorf("detail %q does not count all and elide the rest", d[:min(len(d), 120)])
	}
	if limit := 200 + maintAgentRecoveryRequiredOpsListed*(2*maintAgentFieldBound+40); len(d) > limit {
		t.Errorf("detail is %d bytes, want at most %d", len(d), limit)
	}
}
