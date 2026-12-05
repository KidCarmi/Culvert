package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func policyOverlayDoc(state, reason string) agentStatusDoc {
	if state == "" {
		return agentStatusDoc{Policy: &agentPolicy{}}
	}
	return agentStatusDoc{Policy: &agentPolicy{Overlay: &agentPolicyOverlay{State: state, Reason: reason, Revision: 2}}}
}

// TestMaintAgentAlerts_PolicyInvalidOncePerEpisode (§8.12, owner question Q2
// decided: an invalid overlay falls back to config.toml and alerts): one page
// per episode of overlay.state = invalid; any other state, or no overlay
// reported, ends it. The page carries the fixed reason code only.
func TestMaintAgentAlerts_PolicyInvalidOncePerEpisode(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	sub := rtSubscribedTo("maint_agent_policy_invalid")
	now := time.Now().UTC()
	for i, s := range []struct {
		state, reason, want string
	}{
		{"applied", "", ""},
		{"invalid", "unknown_key", "maint_agent_policy_invalid"},
		{"invalid", "unknown_key", ""},
		{"pending", "", ""},
		{"invalid", "malformed", "maint_agent_policy_invalid"},
		{"", "", ""},
		{"invalid", "<b>x</b>", "maint_agent_policy_invalid"},
	} {
		got := w.evaluate(policyOverlayDoc(s.state, s.reason), now, sub)
		if pagedEvents(got) != s.want {
			t.Fatalf("step %d: paged %q, want %q", i, pagedEvents(got), s.want)
		}
		if s.want != "" && strings.Contains(got[0].Detail, "<b>") {
			t.Errorf("step %d: agent text reached the page: %q", i, got[0].Detail)
		}
	}
	// Not consumed without a subscriber; subscribing to it alone makes the
	// poller read.
	w2 := &maintAgentRuntimeWatch{}
	if got := w2.evaluate(policyOverlayDoc("invalid", "malformed"), now, rtSubscribedTo()); len(got) != 0 {
		t.Fatalf("paged with no subscriber: %v", got)
	}
	if got := w2.evaluate(policyOverlayDoc("invalid", "malformed"), now, sub); pagedEvents(got) != "maint_agent_policy_invalid" {
		t.Fatalf("subscriber arriving mid-episode not paged: %v", got)
	}
	var hits atomic.Int64
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"agent_version":"v3","compose_stack_up":true}`))
	}))
	t.Cleanup(agent.Close)
	t.Setenv(envMaintAgentURL, agent.URL)
	prev := maintAgentRuntimeSubscribed
	t.Cleanup(func() { maintAgentRuntimeSubscribed = prev })
	maintAgentRuntimeSubscribed = rtSubscribedTo("maint_agent_policy_invalid")
	(&maintAgentRuntimeWatch{}).poll(t.Context())
	if hits.Load() != 1 {
		t.Fatalf("a subscription to maint_agent_policy_invalid alone did not make the poller read the agent (%d reads)", hits.Load())
	}
}

// TestMaintAgentPolicyAlerts_Subscribable (§8.12): both policy events have a
// checkbox in the Alerts panel (the CHAOS-113 wall checks every fired event;
// this names the two).
func TestMaintAgentPolicyAlerts_Subscribable(t *testing.T) {
	raw, err := os.ReadFile(staticIndexHTMLPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []string{"maint_agent_policy_changed", "maint_agent_policy_invalid"} {
		if !strings.Contains(string(raw), `class="wh-event" value="`+ev+`"`) {
			t.Errorf("%s has no Alerts-panel checkbox", ev)
		}
	}
}
