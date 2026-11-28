package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func rtSubscribedTo(events ...string) func(string) bool {
	return func(ev string) bool {
		for _, e := range events {
			if e == ev {
				return true
			}
		}
		return false
	}
}

func agentHealthDoc(state, reason string) agentStatusDoc {
	return agentStatusDoc{RuntimeHealth: &agentRuntimeHealth{State: state, Reason: reason, ImageID: "sha256:" + strings.Repeat("1", 64), IntervalSeconds: 60}}
}

func agentAttemptDoc(at time.Time, outcome, reason, image string) agentStatusDoc {
	return agentStatusDoc{RuntimeRecovery: &agentRuntimeRecovery{Policy: "restore_last_gated", Threshold: 3,
		Last: &agentRecoveryAttempt{At: at, Outcome: outcome, Reason: reason, ImageID: image, OpID: "01M8H2N15N3P3GN95EF1HHVDQB"}}}
}

func pagedEvents(ps []AlertPayload) string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Event)
	}
	return strings.Join(out, ",")
}

// One page per unhealthy episode: further unhealthy or stale samples are
// silent; gated (or ungated: another image) ends the episode; unknown is no
// evidence and leaves it standing.
func TestMaintAgentRuntimeAlerts_UnhealthyOncePerEpisode(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	sub := rtSubscribedTo("maint_agent_runtime_unhealthy")
	now := time.Now().UTC()
	steps := []struct {
		state, want string
	}{
		{"gated", ""},
		{"unhealthy", "maint_agent_runtime_unhealthy"},
		{"unhealthy", ""},
		{"stale", ""},
		{"unknown", ""},
		{"unhealthy", ""},
		{"gated", ""},
		{"stale", "maint_agent_runtime_unhealthy"},
		{"ungated", ""},
		{"unhealthy", "maint_agent_runtime_unhealthy"},
		{"made-up-state", ""}, // shown as unknown: no evidence
		{"unhealthy", ""},
	}
	for i, s := range steps {
		if got := pagedEvents(w.evaluate(agentHealthDoc(s.state, "not_ready"), now, sub)); got != s.want {
			t.Fatalf("step %d (%s): paged %q, want %q", i, s.state, got, s.want)
		}
	}
}

// A page is consumed only when it is delivered: an episode seen while nothing
// subscribes is paged once someone does (SEC-BLFEED-STALE-LATCH-1).
func TestMaintAgentRuntimeAlerts_NotConsumedWithoutASubscriber(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	now := time.Now().UTC()
	none := rtSubscribedTo()
	for i := 0; i < 3; i++ {
		if got := w.evaluate(agentHealthDoc("unhealthy", "not_ready"), now, none); len(got) != 0 {
			t.Fatalf("paged with no subscriber: %v", got)
		}
	}
	at := now.Add(-time.Minute)
	if got := w.evaluate(agentAttemptDoc(at, "recovered", "rollback_armed_tag_not_moved", "x"), now, none); len(got) != 0 {
		t.Fatalf("paged with no subscriber: %v", got)
	}
	all := rtSubscribedTo("maint_agent_runtime_unhealthy", "maint_agent_runtime_recovery")
	doc := agentHealthDoc("unhealthy", "not_ready")
	doc.RuntimeRecovery = agentAttemptDoc(at, "recovered", "rollback_armed_tag_not_moved", "x").RuntimeRecovery
	if got := pagedEvents(w.evaluate(doc, now, all)); got != "maint_agent_runtime_unhealthy,maint_agent_runtime_recovery" {
		t.Fatalf("after subscribing: %q", got)
	}
}

// Every recovered or failed attempt pages once; a refusal pages once per
// (reason, image), and again after any other outcome.
func TestMaintAgentRuntimeAlerts_RecoveryAttempts(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	sub := rtSubscribedTo("maint_agent_runtime_recovery")
	t0 := time.Now().UTC().Add(-30 * time.Minute)
	steps := []struct {
		after                  time.Duration
		outcome, reason, image string
		page                   bool
	}{
		{0, "refused", "no_provenance", "bad", true},
		{0, "refused", "no_provenance", "bad", false}, // the same attempt read again
		{3 * time.Minute, "refused", "no_provenance", "bad", false},
		{6 * time.Minute, "refused", "restore_incompatible", "bad", true},
		{9 * time.Minute, "refused", "restore_incompatible", "other", true},
		{12 * time.Minute, "recovered", "rollback_armed_tag_not_moved", "other", true},
		{12 * time.Minute, "recovered", "rollback_armed_tag_not_moved", "other", false},
		{15 * time.Minute, "refused", "restore_incompatible", "other", true}, // paged again after another outcome
		{18 * time.Minute, "failed", "prior_not_ready", "other", true},
		{21 * time.Minute, "partly", "x", "other", true}, // an unknown outcome is still an attempt
	}
	for i, s := range steps {
		got := w.evaluate(agentAttemptDoc(t0.Add(s.after), s.outcome, s.reason, s.image), t0.Add(s.after).Add(time.Minute), sub)
		if (len(got) == 1) != s.page {
			t.Fatalf("step %d (%s/%s %s): paged %v, want %v", i, s.outcome, s.reason, s.image, got, s.page)
		}
		if s.page && !strings.Contains(got[0].Detail, closedOrUnknown(agentRecoveryOutcomes, s.outcome)+" ("+s.reason+")") {
			t.Fatalf("step %d: detail %q", i, got[0].Detail)
		}
	}
}

// An attempt is paged on first sight when it is recent, so the process a
// recovery restarted still reports it; an old one is history; and a fresh
// process (a restart) pages a recent attempt once more.
func TestMaintAgentRuntimeAlerts_FirstSightWindow(t *testing.T) {
	sub := rtSubscribedTo("maint_agent_runtime_recovery")
	now := time.Now().UTC()
	recent := agentAttemptDoc(now.Add(-10*time.Minute), "recovered", "rollback_armed_tag_not_moved", "x")
	old := agentAttemptDoc(now.Add(-maintAgentRecoveryAlertWindow-time.Minute), "recovered", "rollback_armed_tag_not_moved", "x")
	if got := (&maintAgentRuntimeWatch{}).evaluate(old, now, sub); len(got) != 0 {
		t.Fatalf("an hour-old attempt paged: %v", got)
	}
	w := &maintAgentRuntimeWatch{}
	if got := w.evaluate(recent, now, sub); len(got) != 1 {
		t.Fatalf("a recent attempt on first sight: %v", got)
	}
	if got := w.evaluate(recent, now, sub); len(got) != 0 {
		t.Fatalf("paged twice in one process: %v", got)
	}
	if got := (&maintAgentRuntimeWatch{}).evaluate(recent, now, sub); len(got) != 1 {
		t.Fatalf("a restarted process did not page the recent attempt: %v", got)
	}
}

// Agent strings in a page are bounded.
func TestMaintAgentRuntimeAlerts_DetailBounded(t *testing.T) {
	w := &maintAgentRuntimeWatch{}
	now := time.Now().UTC()
	huge := strings.Repeat("y", 5000)
	got := w.evaluate(agentAttemptDoc(now, "failed", huge, huge), now, rtSubscribedTo("maint_agent_runtime_recovery"))
	if len(got) != 1 || len(got[0].Detail) > 4*maintAgentFieldBound+200 {
		t.Fatalf("detail %d bytes", len(got[0].Detail))
	}
	d := agentHealthDoc("unhealthy", huge)
	d.RuntimeHealth.ImageID = huge
	got = w.evaluate(d, now, rtSubscribedTo("maint_agent_runtime_unhealthy"))
	if len(got) != 1 || len(got[0].Detail) > 2*maintAgentFieldBound+100 {
		t.Fatalf("detail %d bytes", len(got[0].Detail))
	}
}

// The poll paces itself on the agent's own interval, never faster than a
// minute, and idles when the agent reports no runtime health.
func TestMaintAgentRuntimeAlerts_Interval(t *testing.T) {
	for _, c := range []struct {
		doc  agentStatusDoc
		want time.Duration
	}{
		{agentStatusDoc{}, maintAgentRuntimeIdlePoll},
		{agentStatusDoc{RuntimeHealth: &agentRuntimeHealth{IntervalSeconds: 10}}, maintAgentRuntimePollFloor},
		{agentStatusDoc{RuntimeHealth: &agentRuntimeHealth{IntervalSeconds: 300}}, 5 * time.Minute},
	} {
		if got := maintAgentRuntimeInterval(c.doc); got != c.want {
			t.Fatalf("interval(%+v) = %s, want %s", c.doc.RuntimeHealth, got, c.want)
		}
	}
}

// End to end through poll: with nothing subscribed the agent is not read at
// all; with a subscriber an unhealthy report is read and paged.
func TestMaintAgentRuntimeAlerts_PollReadsOnlyWhenSubscribed(t *testing.T) {
	var reads atomic.Int32
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reads.Add(1)
		_, _ = w.Write([]byte(`{"agent_version":"v1","runtime_health":{"state":"unhealthy","reason":"not_ready","interval_seconds":120}}`))
	}))
	t.Cleanup(agent.Close)
	t.Setenv(envMaintAgentURL, agent.URL)
	var fired []AlertPayload
	origFire, origSub := maintAgentRuntimeFire, maintAgentRuntimeSubscribed
	t.Cleanup(func() { maintAgentRuntimeFire, maintAgentRuntimeSubscribed = origFire, origSub })
	maintAgentRuntimeFire = func(_ string, p AlertPayload) { fired = append(fired, p) }

	maintAgentRuntimeSubscribed = rtSubscribedTo()
	w := &maintAgentRuntimeWatch{}
	if next := w.poll(context.Background()); next != maintAgentRuntimeIdlePoll || reads.Load() != 0 {
		t.Fatalf("unsubscribed poll: next %s, %d agent read(s)", next, reads.Load())
	}
	maintAgentRuntimeSubscribed = rtSubscribedTo("maint_agent_runtime_unhealthy")
	if next := w.poll(context.Background()); next != 2*time.Minute || reads.Load() != 1 {
		t.Fatalf("subscribed poll: next %s, %d agent read(s)", next, reads.Load())
	}
	if len(fired) != 1 || fired[0].Event != "maint_agent_runtime_unhealthy" || !strings.Contains(fired[0].Detail, "unhealthy (not_ready)") {
		t.Fatalf("fired %v", fired)
	}
}

// An attempt that finished while this process was watching is news however
// long the agent's interval spaces the reads (runtime_health_interval goes up
// to 24h): the hour-long window bounds only what predates the first read.
func TestMaintAgentRuntimeAlerts_LongIntervalKeepsLiveAttempts(t *testing.T) {
	sub := rtSubscribedTo("maint_agent_runtime_recovery")
	w := &maintAgentRuntimeWatch{}
	t0 := time.Now().UTC().Add(-6 * time.Hour)
	if got := w.evaluate(agentHealthDoc("gated", ""), t0, sub); len(got) != 0 {
		t.Fatalf("first read paged: %v", got)
	}
	// Finished ten minutes after that read, first seen two hours after it.
	at := t0.Add(10 * time.Minute)
	if got := w.evaluate(agentAttemptDoc(at, "failed", "prior_not_ready", "x"), t0.Add(2*time.Hour), sub); len(got) != 1 {
		t.Fatalf("an attempt made between two reads 2h apart was dropped: %v", got)
	}
	// History that predates the previous read stays history.
	w2 := &maintAgentRuntimeWatch{}
	_ = w2.evaluate(agentHealthDoc("gated", ""), t0, sub)
	old := t0.Add(-2 * time.Hour)
	if got := w2.evaluate(agentAttemptDoc(old, "failed", "prior_not_ready", "x"), t0.Add(2*time.Hour), sub); len(got) != 0 {
		t.Fatalf("an attempt from before the previous read paged: %v", got)
	}
}
