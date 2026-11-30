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

// ADR-0063 Phase 1 on top of the per-episode alert of KidCarmi/Culvert#2183:
// from an agent that sends its recovery summary, the episode is the summary's
// recovery_required (every reconcile mode, records a finished reconcile left
// undecided), and it ends only on clear. pending and unknown are no news: an
// agent restart passes through pending and must not re-page a standing
// episode.
func TestMaintAgentRecoveryRequired_FromTheSummary(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	sub := rtSubscribedTo("maint_agent_recovery_required")
	now := time.Now().UTC()
	a := agentRecoveryEntry{OpID: recOp, Kind: "upgrades.apply", Outcome: "reported"}
	off := func(state string, recs ...agentRecoveryEntry) agentStatusDoc {
		d := recoveryDoc(state, recs...)
		d.Recovery.Mode = "off" // no top-level recovery_required: off mode
		return d
	}
	for i, s := range []struct {
		doc  agentStatusDoc
		want int
	}{
		{off("clear"), 0},
		{off("recovery_required", a), 1}, // off mode pages too
		{off("recovery_required", a), 0},
		{off("pending", a), 0}, // an agent restart
		{off("recovery_required", a), 0},
		{off("unknown"), 0},
		{off("recovery_required", a), 0},
		{off("clear"), 0},
		{off("recovery_required", a), 1}, // a new episode
	} {
		if got := w.evaluate(s.doc, now, sub); len(got) != s.want {
			t.Fatalf("step %d: %d pages (%v), want %d", i, len(got), got, s.want)
		}
	}
}

// The summary wins over the legacy flag when both are sent: a converge agent
// whose reconcile finished without deciding a record reports
// recovery_required in its summary while the flag says false.
func TestMaintAgentRecoveryRequired_SummaryWinsOverTheLegacyFlag(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	no := false
	d := recoveryDoc("recovery_required", agentRecoveryEntry{OpID: recOp, Kind: "upgrades.apply"})
	d.RecoveryRequired = &no
	if got := w.evaluate(d, time.Now().UTC(), rtSubscribedTo("maint_agent_recovery_required")); len(got) != 1 {
		t.Fatalf("pages = %v, want one", got)
	}
}

// Consumed only when delivered (the rule of KidCarmi/Culvert#2183), here from
// the summary.
func TestMaintAgentRecoveryRequired_SummaryNotConsumedWithoutASubscriber(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	d := recoveryDoc("recovery_required", agentRecoveryEntry{OpID: recOp, Kind: "upgrades.apply"})
	if got := w.evaluate(d, time.Now().UTC(), rtSubscribedTo()); len(got) != 0 {
		t.Fatalf("paged with no subscriber: %v", got)
	}
	if got := w.evaluate(d, time.Now().UTC(), rtSubscribedTo("maint_agent_recovery_required")); len(got) != 1 {
		t.Fatalf("not paged once subscribed: %v", got)
	}
}
