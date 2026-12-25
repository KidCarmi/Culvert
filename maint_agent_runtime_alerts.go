package main

// maint_agent_runtime_alerts.go — alerts on the maintenance agent's runtime
// health and runtime recovery (ADR-0062 slices 5 and 6), and on its
// startup-recovery verdict (recovery_required, ADR-0062 slice 1 owner
// decision: "status and alerts show recovery_required").
//
// The agent observes the running proxy (runtime_health) and, when its
// runtime_recovery is on, puts back the image an upgrade of its own replaced
// (runtime_recovery). Both are visible in GET /api/maintenance-agent, but
// nothing told an operator who was not looking. Three events ride the
// existing fireAlert seam (and a fourth, below):
//
//	maint_agent_runtime_unhealthy — the agent reports runtime_health unhealthy
//	                                or stale. A CONDITION: one page per
//	                                episode. The episode ends when the agent
//	                                reports the running image gated or
//	                                ungated (a different image since), or
//	                                stops reporting runtime health.
//	maint_agent_runtime_recovery  — a runtime recovery attempt finished. An
//	                                EVENT: every recovered or failed attempt
//	                                pages once; a refusal pages once per
//	                                (reason, image), because the agent
//	                                re-evaluates a steady refusal every
//	                                three samples.
//	maint_agent_recovery_required — the agent reports recovery_required: an
//	                                interrupted or failed upgrade, rollback or
//	                                restore it could not prove safe, which
//	                                needs an operator. A CONDITION: one page
//	                                per episode. From an agent that sends its
//	                                recovery summary (ADR-0068 Phase 1) the
//	                                episode covers every reconcile mode and
//	                                ends only on "clear"; from an older agent
//	                                it ends when recovery_required is false or
//	                                no longer reported. This is the main
//	                                application's channel only: the agent
//	                                also reports it without this process,
//	                                which runs in the proxy whose image may be
//	                                the one at fault.
//	                                A restart of this process pages a
//	                                standing episode once more (its latch is
//	                                in memory), the same accepted trade as the
//	                                attempt window below.
//	maint_agent_policy_invalid    — the agent reports its recovery-policy
//	                                overlay invalid: the start ignored it as a
//	                                whole and runs config.toml and the defaults
//	                                (owner question Q2, decided). A CONDITION:
//	                                one page per episode, which ends when the
//	                                agent reports any other overlay state or no
//	                                overlay. The page carries the fixed reason
//	                                code only, never file content.
//
// maint_agent_policy_changed (a write accepted) is fired by the console's own
// write handler (maint_agent_policy_write.go), not here: every remote write
// goes through it.
//
// Why a poller, and why only while someone subscribes. The main app reads the
// agent only when an admin opens the panel, and each GET /v1/status runs a
// `docker compose ps` on the host. The loop therefore polls ONLY while a
// webhook subscribes to one of these events (subscribing is the opt-in;
// there is no setting, so the GUI-parity rule does not apply), and at the
// agent's own sampling interval (never faster than a minute): polling faster
// than the agent samples cannot learn anything new.
//
// Why a page is consumed only when it is delivered. A latch that is set
// before anything subscribes spends the one page on nobody, and an operator
// who subscribes afterwards is never told (SEC-BLFEED-STALE-LATCH-1; see
// latchOncePerEpisodeOnDelivery). Here the latch and the attempt cursor
// advance only on a dispatched alert.
//
// The process being recovered is this one. The main app runs in the proxy
// container, so a successful recovery restarts it (on the image that was put
// back). An attempt is therefore paged on FIRST SIGHT by this process when it
// is at most maintAgentRecoveryAlertWindow old, not only when it happens while
// this process watches: a restart within that window pages the last attempt
// once more (the same accepted trade as release_alerts.go's restart re-fire),
// and a recovery that restarted this process is still reported by the next
// one. The window bounds only attempts this process could not have seen
// happen: one that finished after its previous read is news at any age,
// because the reads are as far apart as the agent's interval (up to 24h).
// A restored image that predates this file reports nothing.

import (
	"context"
	"fmt"
	"sync"
	"time"
)

const (
	// maintAgentRuntimePollFloor: never poll faster than the agent's smallest
	// runtime_health_interval.
	maintAgentRuntimePollFloor = time.Minute
	// maintAgentRuntimeIdlePoll: how often to look again while nothing
	// subscribes, the agent cannot be read, or it reports no runtime health.
	maintAgentRuntimeIdlePoll = 5 * time.Minute
	// maintAgentRecoveryAlertWindow: an attempt older than this that predates
	// the previous read is history (it is in the panel), not news. It bounds
	// only what this process could not have seen: an attempt that finished
	// after the previous read is news however far apart the reads are (the
	// agent's runtime_health_interval, which paces them, goes up to 24h).
	maintAgentRecoveryAlertWindow = time.Hour
	// maintAgentRecoveryReadSlack: an attempt stamped this close before the
	// previous read may not have been in that read's report yet.
	maintAgentRecoveryReadSlack = time.Minute
)

// maintAgentRuntimeFire is the dispatch seam (tests record). Dispatch is
// non-blocking either way.
var maintAgentRuntimeFire = func(event string, p AlertPayload) { go fireAlert(event, p) }

// maintAgentRuntimeSubscribed reports whether anything subscribes to event.
// The event names are literals at each call site (alerts_gui_parity_chaos_test
// reads them from there).
var maintAgentRuntimeSubscribed = func(event string) bool {
	switch event {
	case "maint_agent_runtime_unhealthy":
		return alertStore().HasSubscriber("maint_agent_runtime_unhealthy")
	case "maint_agent_runtime_recovery":
		return alertStore().HasSubscriber("maint_agent_runtime_recovery")
	case "maint_agent_recovery_required":
		return alertStore().HasSubscriber("maint_agent_recovery_required")
	case "maint_agent_policy_invalid":
		return alertStore().HasSubscriber("maint_agent_policy_invalid")
	}
	return false
}

// maintAgentRuntimeWatch is the poller's memory. It is process-local: a
// restart forgets it (see the package comment for what that costs).
type maintAgentRuntimeWatch struct {
	mu sync.Mutex
	// unhealthyLatched: this episode has been paged.
	unhealthyLatched bool
	// recoveryRequiredLatched: this recovery_required episode has been paged.
	recoveryRequiredLatched bool
	// policyInvalidLatched: this invalid-overlay episode has been paged.
	policyInvalidLatched bool
	// lastAttemptAt: the newest attempt already handled (paged, or folded into
	// an earlier page of the same refusal).
	lastAttemptAt time.Time
	// lastRefusal: reason|image of the refusal last paged ("" after any other
	// outcome).
	lastRefusal string
	// lastErr: the last poll error logged, so a steady failure logs once.
	lastErr string
	// lastReadAt: when the previous agent report was evaluated (zero before
	// the first): attempts after it are news whatever their age.
	lastReadAt time.Time
}

var maintAgentRuntime = &maintAgentRuntimeWatch{}

// startMaintAgentRuntimeAlerts runs the poller until ctx ends. Idle (one cheap
// subscription check per idle interval) unless a webhook subscribes.
func startMaintAgentRuntimeAlerts(ctx context.Context) {
	// The first look comes soon: a recovery restarts this process, and the
	// process it starts should report it promptly.
	next := maintAgentRuntimePollFloor
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
		next = maintAgentRuntimeIdlePoll
		runGuarded("maint_agent_runtime_alerts", func() { next = maintAgentRuntime.poll(ctx) })
	}
}

// poll reads the agent once (when anything subscribes) and returns how long to
// wait before the next read.
func (w *maintAgentRuntimeWatch) poll(ctx context.Context) time.Duration {
	if !maintAgentRuntimeSubscribed("maint_agent_runtime_unhealthy") && !maintAgentRuntimeSubscribed("maint_agent_runtime_recovery") &&
		!maintAgentRuntimeSubscribed("maint_agent_recovery_required") && !maintAgentRuntimeSubscribed("maint_agent_policy_invalid") {
		return maintAgentRuntimeIdlePoll
	}
	ep, ok := resolveLocalMaintAgentEndpoint()
	if !ok {
		return maintAgentRuntimeIdlePoll
	}
	fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	doc, err := fetchMaintAgentStatus(fctx, ep)
	w.noteErr(err)
	if err != nil {
		return maintAgentRuntimeIdlePoll
	}
	for _, p := range w.evaluate(doc, time.Now().UTC(), maintAgentRuntimeSubscribed) {
		maintAgentRuntimeFire(p.Event, p)
	}
	return maintAgentRuntimeInterval(doc)
}

// maintAgentRuntimeInterval is the agent's own sampling interval, floored.
func maintAgentRuntimeInterval(doc agentStatusDoc) time.Duration {
	if doc.RuntimeHealth == nil || doc.RuntimeHealth.IntervalSeconds <= 0 {
		return maintAgentRuntimeIdlePoll
	}
	d := time.Duration(doc.RuntimeHealth.IntervalSeconds) * time.Second
	if d < maintAgentRuntimePollFloor {
		return maintAgentRuntimePollFloor
	}
	return d
}

// noteErr logs a poll error when it differs from the last one logged, and the
// recovery from one, so a node without an agent logs once.
func (w *maintAgentRuntimeWatch) noteErr(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	w.mu.Lock()
	changed := msg != w.lastErr
	w.lastErr = msg
	w.mu.Unlock()
	switch {
	case changed && msg != "":
		logger.Printf("maintenance agent runtime alerts: cannot read the agent: %q", sanitizeLog(msg))
	case changed:
		logger.Printf("maintenance agent runtime alerts: reading the agent again")
	}
}

// evaluate decides the pages for one agent status read. Pure over (doc, now,
// subscribed) apart from the watch's own memory, so the rules are testable
// without a clock or a network.
func (w *maintAgentRuntimeWatch) evaluate(doc agentStatusDoc, now time.Time, subscribed func(string) bool) []AlertPayload {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []AlertPayload
	if p, ok := w.evalHealth(doc.RuntimeHealth, subscribed); ok {
		out = append(out, p)
	}
	if doc.RuntimeRecovery != nil {
		if p, ok := w.evalRecovery(doc.RuntimeRecovery.Last, now, subscribed); ok {
			out = append(out, p)
		}
	}
	if p, ok := w.evalRecoveryRequired(&doc, subscribed); ok {
		out = append(out, p)
	}
	if p, ok := w.evalPolicyInvalid(doc.Policy, subscribed); ok {
		out = append(out, p)
	}
	w.lastReadAt = now
	return out
}

// evalHealth is the unhealthy-episode rule. Caller holds w.mu.
func (w *maintAgentRuntimeWatch) evalHealth(rh *agentRuntimeHealth, subscribed func(string) bool) (AlertPayload, bool) {
	if rh == nil {
		w.unhealthyLatched = false // the observer is off: no episode to keep
		return AlertPayload{}, false
	}
	switch state := closedOrUnknown(agentRuntimeStates, rh.State); state {
	case "gated", "ungated":
		w.unhealthyLatched = false
	case "unhealthy", "stale":
		if w.unhealthyLatched || !subscribed("maint_agent_runtime_unhealthy") {
			return AlertPayload{}, false
		}
		w.unhealthyLatched = true
		detail := "maintenance agent: the running proxy image is " + state
		if rh.Reason != "" {
			detail += " (" + boundAgentField(rh.Reason) + ")"
		}
		if rh.ImageID != "" {
			detail += "; image " + boundAgentField(rh.ImageID)
		}
		return AlertPayload{Event: "maint_agent_runtime_unhealthy", Host: "maintenance-agent", Detail: detail, Source: "maint_agent"}, true
	}
	// unknown: no evidence either way; the episode stands as it is.
	return AlertPayload{}, false
}

// maintAgentRecoveryRequiredOpsListed bounds the operations a page names.
const maintAgentRecoveryRequiredOpsListed = 3

// evalRecoveryRequired is the recovery_required episode rule. Caller holds
// w.mu. The page is consumed only when it is delivered.
func (w *maintAgentRuntimeWatch) evalRecoveryRequired(doc *agentStatusDoc, subscribed func(string) bool) (AlertPayload, bool) {
	switch recoveryEpisode(doc) {
	case episodeOver:
		w.recoveryRequiredLatched = false // resolved, or no longer reported
		return AlertPayload{}, false
	case episodeUnchanged:
		return AlertPayload{}, false
	}
	if w.recoveryRequiredLatched || !subscribed("maint_agent_recovery_required") {
		return AlertPayload{}, false
	}
	w.recoveryRequiredLatched = true
	return AlertPayload{Event: "maint_agent_recovery_required", Host: "maintenance-agent", Detail: recoveryRequiredDetail(doc), Source: "maint_agent"}, true
}

// evalPolicyInvalid is the invalid-overlay episode rule. Caller holds w.mu.
// The page is consumed only when it is delivered.
func (w *maintAgentRuntimeWatch) evalPolicyInvalid(p *agentPolicy, subscribed func(string) bool) (AlertPayload, bool) {
	if p == nil || p.Overlay == nil || p.Overlay.State != "invalid" {
		w.policyInvalidLatched = false
		return AlertPayload{}, false
	}
	if w.policyInvalidLatched || !subscribed("maint_agent_policy_invalid") {
		return AlertPayload{}, false
	}
	w.policyInvalidLatched = true
	reason := closedOrUnknown(agentPolicyOverlayReasons, p.Overlay.Reason)
	return AlertPayload{Event: "maint_agent_policy_invalid", Host: "maintenance-agent", Source: "maint_agent",
		Detail: "maintenance agent: the recovery policy overlay is invalid (" + reason + ") and was ignored; " +
			"config.toml and the defaults are in effect. See Support, Maintenance agent."}, true
}

// The recovery_required episode as the agent reports it.
const (
	episodeOver      = iota // nothing to act on: the episode ends
	episodeUnchanged        // no news either way: the episode stands as it is
	episodeRequired         // an operator must act
)

// recoveryEpisode reads the agent's own recovery summary (ADR-0068 Phase 1,
// AGT-011) when it sends one: it covers every reconcile mode (under "off"
// every unresolved record is the operator's) and records the reconcile
// finished without deciding. Only "clear" ends the episode: "pending" (every
// agent start passes through it while its reconcile runs) and "unknown" are no
// news, so an agent restart does not re-page a standing episode. An agent that
// predates the summary is read from its converge-only top-level
// recovery_required, as before.
func recoveryEpisode(doc *agentStatusDoc) int {
	if doc.Recovery != nil {
		switch closedOrUnknown(agentRecoveryStates, doc.Recovery.State) {
		case "recovery_required":
			return episodeRequired
		case "clear":
			return episodeOver
		}
		return episodeUnchanged
	}
	if doc.RecoveryRequired == nil || !*doc.RecoveryRequired {
		return episodeOver
	}
	return episodeRequired
}

// recoveryRequiredDetail words a recovery_required page: how many operations
// need an operator and the first few by kind and op id. Agent strings are
// bounded; the panel (Support, Maintenance agent) carries the rest.
func recoveryRequiredDetail(doc *agentStatusDoc) string {
	ops := doc.InterruptedOperations
	d := fmt.Sprintf("maintenance agent: recovery required; %d unresolved maintenance operation(s) need an operator", len(ops))
	for i := range ops {
		if i == maintAgentRecoveryRequiredOpsListed {
			d += "; ..."
			break
		}
		d += "; " + boundAgentField(ops[i].Kind) + " " + boundAgentField(ops[i].OpID)
		if ops[i].ReconcileOutcome != "" {
			d += " (" + boundAgentField(ops[i].ReconcileOutcome) + ")"
		}
	}
	if rc := doc.Recovery; rc != nil && rc.ObservedReadiness != "" {
		d += "; the running proxy was observed " + closedOrUnknown(agentObserved, rc.ObservedReadiness)
	}
	return d + ". See Support, Maintenance agent; on the host, culvert-maint --recovery-status."
}

// evalRecovery is the per-attempt rule. Caller holds w.mu.
func (w *maintAgentRuntimeWatch) evalRecovery(l *agentRecoveryAttempt, now time.Time, subscribed func(string) bool) (AlertPayload, bool) {
	if l == nil || !l.At.After(w.lastAttemptAt) || w.isHistory(l.At, now) {
		return AlertPayload{}, false
	}
	outcome := closedOrUnknown(agentRecoveryOutcomes, l.Outcome)
	refusal := ""
	if outcome == "refused" {
		refusal = l.Reason + "|" + l.ImageID
		if refusal == w.lastRefusal {
			w.lastAttemptAt = l.At // the same refusal again: already told
			return AlertPayload{}, false
		}
	}
	if !subscribed("maint_agent_runtime_recovery") {
		return AlertPayload{}, false
	}
	w.lastAttemptAt, w.lastRefusal = l.At, refusal
	return AlertPayload{Event: "maint_agent_runtime_recovery", Host: "maintenance-agent", Detail: recoveryDetail(l, outcome), Source: "maint_agent"}, true
}

// isHistory: an attempt this process could not have seen happen (it predates
// the previous read, or there was none) and older than the window. Caller
// holds w.mu.
func (w *maintAgentRuntimeWatch) isHistory(at, now time.Time) bool {
	if now.Sub(at) <= maintAgentRecoveryAlertWindow {
		return false
	}
	return w.lastReadAt.IsZero() || !at.After(w.lastReadAt.Add(-maintAgentRecoveryReadSlack))
}

// recoveryDetail words one attempt. Agent strings are bounded.
func recoveryDetail(l *agentRecoveryAttempt, outcome string) string {
	d := fmt.Sprintf("maintenance agent runtime recovery %s (%s) at %s", outcome, boundAgentField(l.Reason), l.At.UTC().Format(time.RFC3339))
	if l.ImageID != "" {
		d += "; unhealthy image " + boundAgentField(l.ImageID)
	}
	if l.RestoreImageID != "" {
		d += "; restore image " + boundAgentField(l.RestoreImageID)
	}
	if l.OpID != "" {
		d += "; op " + boundAgentField(l.OpID)
	}
	return d
}
