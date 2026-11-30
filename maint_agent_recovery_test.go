package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const recOp = "01ARZ3NDEKTSV4RRFFQ69G5FAV"

func recoveryDoc(state string, recs ...agentRecoveryEntry) agentStatusDoc {
	return agentStatusDoc{Recovery: &agentRecovery{State: state, Mode: "converge", Count: len(recs), Records: recs}}
}

// ADR-0063 Phase 1: the agent's recovery summary reaches the admin API, with
// every agent string either in a closed set or a bounded identifier.
func TestAPIMaintAgentStatus_SurfacesRecovery(t *testing.T) {
	resetMaintAgentStatusCache(t)
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"agent_version":"v","compose_stack_up":true,"recovery":{"state":"recovery_required","mode":"converge","count":1,
			"observed_readiness":"not_ready","records":[{"op_id":"` + recOp + `","kind":"upgrades.apply","outcome":"recovery_required",
			"decision":"recovery_required","reason":"target_live_ungated","observed_readiness":"not_ready"}]}}`))
	}))
	defer agent.Close()
	t.Setenv(envMaintAgentURL, agent.URL)
	code, body := callAPIMaintAgentStatus(t)
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	rc, ok := body["recovery"].(map[string]any)
	if !ok {
		t.Fatalf("no recovery in %v", body)
	}
	if rc["state"] != "recovery_required" || rc["observed_readiness"] != "not_ready" || rc["count"] != float64(1) {
		t.Errorf("recovery = %v", rc)
	}
	recs, _ := rc["records"].([]any)
	if len(recs) != 1 {
		t.Fatalf("records = %v", rc["records"])
	}
	r := recs[0].(map[string]any)
	if r["op_id"] != recOp || r["reason"] != "target_live_ungated" || r["kind"] != "upgrades.apply" {
		t.Errorf("record = %v", r)
	}
}

func TestRecoveryPayload_ClosedSetsAndIdentifiers(t *testing.T) {
	doc := agentStatusDoc{Recovery: &agentRecovery{State: "on fire", Mode: "weird", Count: -3, ObservedReadiness: "sunny",
		Records: []agentRecoveryEntry{{OpID: "../../etc", Kind: "<script>", Outcome: "boom", Reason: "reason with spaces",
			Decision: strings.Repeat("a", 200), ObservedReadiness: "x"}}}}
	rc, ok := recoveryPayload(doc)
	if !ok {
		t.Fatal("not shaped")
	}
	if rc["state"] != "unknown" || rc["mode"] != "unknown" || rc["count"] != 0 || rc["observed_readiness"] != "unknown" {
		t.Errorf("summary = %v", rc)
	}
	r := rc["records"].([]map[string]any)[0]
	for k, want := range map[string]string{"op_id": "invalid", "kind": "unknown", "outcome": "unknown", "reason": "unknown",
		"decision": "unknown", "observed_readiness": "unknown"} {
		if r[k] != want {
			t.Errorf("%s = %v, want %s", k, r[k], want)
		}
	}
	many := make([]agentRecoveryEntry, maxAgentRecoveryEntries+4)
	for i := range many {
		many[i] = agentRecoveryEntry{OpID: recOp, Kind: "upgrades.apply"}
	}
	rc, _ = recoveryPayload(recoveryDoc("recovery_required", many...))
	if len(rc["records"].([]map[string]any)) != maxAgentRecoveryEntries || rc["truncated"] != true {
		t.Errorf("bound not applied: %d records", len(rc["records"].([]map[string]any)))
	}
}

// An agent that predates the summary but sends the converge-only top-level
// recovery_required is still shown; one that sends neither shows nothing.
func TestRecoveryPayload_LegacyAgent(t *testing.T) {
	if _, ok := recoveryPayload(agentStatusDoc{}); ok {
		t.Error("a payload invented for an agent that reports nothing")
	}
	yes := true
	rc, ok := recoveryPayload(agentStatusDoc{RecoveryRequired: &yes})
	if !ok || rc["state"] != "recovery_required" || rc["legacy_agent"] != true {
		t.Errorf("legacy = %v %v", rc, ok)
	}
}

// One page per (op, reason) while the agent reports recovery_required; a new
// record or a new reason pages; the episode ends only when it reports clear
// (an agent restart passes through pending and must not re-page), after which
// the same record pages again.
func TestMaintAgentRecoveryRequired_OncePerRecordPerEpisode(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	sub := rtSubscribedTo("maint_agent_recovery_required")
	now := time.Now().UTC()
	a := agentRecoveryEntry{OpID: recOp, Kind: "upgrades.apply", Outcome: "recovery_required", Reason: "target_live_ungated"}
	b := agentRecoveryEntry{OpID: "01ARZ3NDEKTSV4RRFFQ69G5FAW", Kind: "upgrades.apply", Outcome: "recovery_required", Reason: "reconcile_exhausted"}
	aOther := a
	aOther.Reason = "recorded_target_id_contradicts_docker"
	steps := []struct {
		doc  agentStatusDoc
		want int
	}{
		{recoveryDoc("clear"), 0},
		{recoveryDoc("recovery_required", a), 1},
		{recoveryDoc("recovery_required", a), 0},
		{recoveryDoc("recovery_required", a, b), 1},
		{recoveryDoc("recovery_required", aOther, b), 1},
		// an agent restart: pending while its reconcile runs, then the same
		// record again: not news
		{recoveryDoc("pending", a), 0},
		{recoveryDoc("recovery_required", a), 0},
		{recoveryDoc("unknown"), 0},
		{recoveryDoc("recovery_required", a), 0},
		// cleared, then back: a new episode pages again
		{recoveryDoc("clear"), 0},
		{recoveryDoc("recovery_required", a), 1},
	}
	for i, s := range steps {
		got := w.evaluate(s.doc, now, sub)
		if len(got) != s.want {
			t.Fatalf("step %d: %d pages (%v), want %d", i, len(got), got, s.want)
		}
		for _, p := range got {
			if p.Event != "maint_agent_recovery_required" || !strings.Contains(p.Detail, "operator must act") {
				t.Errorf("step %d: page %+v", i, p)
			}
		}
	}
}

// Consumed only when delivered: a record seen while nothing subscribes is
// paged once a subscriber exists.
func TestMaintAgentRecoveryRequired_NotConsumedWithoutASubscriber(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	a := agentRecoveryEntry{OpID: recOp, Kind: "upgrades.apply", Outcome: "recovery_required", Reason: "target_live_ungated"}
	now := time.Now().UTC()
	if got := w.evaluate(recoveryDoc("recovery_required", a), now, rtSubscribedTo()); len(got) != 0 {
		t.Fatalf("paged with no subscriber: %v", got)
	}
	if got := w.evaluate(recoveryDoc("recovery_required", a), now, rtSubscribedTo("maint_agent_recovery_required")); len(got) != 1 {
		t.Fatalf("not paged once subscribed: %v", got)
	}
}

// A legacy agent (top-level recovery_required only) pages once per episode.
func TestMaintAgentRecoveryRequired_LegacyAgentPagesOnce(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	sub := rtSubscribedTo("maint_agent_recovery_required")
	yes, no := true, false
	now := time.Now().UTC()
	for i, s := range []struct {
		v    *bool
		want int
	}{{&yes, 1}, {&yes, 0}, {&no, 0}, {&yes, 1}} {
		if got := w.evaluate(agentStatusDoc{RecoveryRequired: s.v}, now, sub); len(got) != s.want {
			t.Fatalf("step %d: %d pages, want %d", i, len(got), s.want)
		}
	}
}
