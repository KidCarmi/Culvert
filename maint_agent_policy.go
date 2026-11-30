package main

// maint_agent_policy.go — relays the maintenance agent's recovery policy
// (GET /v1/status `policy`, cmd/culvert-maint/internal/server/status_policy.go)
// to GET /api/maintenance-agent and the Support panel (owner decision D3:
// customer-facing recovery visibility, read-only first).
//
// Before this, none of reconcile_on_startup, resume_interrupted_gate,
// runtime_health_interval or runtime_recovery could be read from any
// customer surface: an operator could not tell whether the agent will resume
// an interrupted health gate on its next start without root shell access and
// knowledge of a mode-dependent default (findings F1/F2/F4). The agent is the
// authority on every value; this file only decodes them as closed sets.
//
// Closed decoding. The agent socket is authenticated by the proxy's UID only,
// and a newer agent may report a value this build does not know. Each value
// is therefore matched against the set this build understands and anything
// else becomes "unknown" (as closedOrUnknown does for runtime_recovery), so
// neither a garbled nor a future value is passed through as if this build
// understood it. An agent that predates the block reports no `policy`, and
// the payload then carries none: an absent value is never fabricated from
// this build's idea of the agent's defaults.
//
// Read-only on purpose. The write path is designed, not built
// (docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md).

import (
	"regexp"
	"time"
)

// agentPolicy is the agent's `policy` block as decoded; see the agent's
// server.PolicyStatus.
type agentPolicy struct {
	ConfigDigest          string             `json:"config_digest"`
	AgentVersion          string             `json:"agent_version"`
	ReconcileOnStartup    agentPolicySetting `json:"reconcile_on_startup"`
	ResumeInterruptedGate agentPolicySetting `json:"resume_interrupted_gate"`
	RuntimeHealthInterval agentPolicySetting `json:"runtime_health_interval"`
	RuntimeRecovery       agentPolicySetting `json:"runtime_recovery"`
}

type agentPolicySetting struct {
	// Configured is nil when config.toml does not set the key.
	Configured *string `json:"configured,omitempty"`
	Effective  string  `json:"effective"`
	Source     string  `json:"source"`
	// Reason explains an effective value that differs from the configured
	// one because the agent could not start the worker. Closed set.
	Reason string `json:"reason,omitempty"`
}

// The closed sets this build understands, per key. runtime_health_interval
// is a duration, decoded by policyInterval.
var (
	agentPolicySources        = map[string]bool{"default": true, "config": true}
	agentPolicyReconcileModes = map[string]bool{"off": true, "converge": true}
	agentPolicyResumeValues   = map[string]bool{"true": true, "false": true}
	agentPolicyDigestRE       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// maintAgentPolicyIntervalLn bounds a duration string before it is parsed.
const maintAgentPolicyIntervalLn = 32

// policyInterval decodes a runtime_health_interval value: "off", or a
// non-negative Go duration, rendered canonically ("0" and "0s" are "off",
// "300s" is "5m0s"). Anything else is unknown.
func policyInterval(v string) string {
	if v == "off" {
		return v
	}
	if v == "" || len(v) > maintAgentPolicyIntervalLn {
		return "unknown"
	}
	d, err := time.ParseDuration(v)
	switch {
	case err != nil || d < 0:
		return "unknown"
	case d == 0:
		return "off"
	}
	return d.String()
}

// policySettingPayload shapes one key; decode maps a value onto its closed
// set.
func policySettingPayload(s agentPolicySetting, decode func(string) string) map[string]any {
	out := map[string]any{
		"effective": decode(s.Effective),
		"source":    closedOrUnknown(agentPolicySources, s.Source),
	}
	if s.Configured != nil {
		out["configured"] = decode(*s.Configured)
	}
	if s.Reason != "" {
		out["reason"] = closedOrUnknown(agentPolicyReasons, s.Reason)
	}
	return out
}

// agentPolicyReasons is the closed set of PolicySetting.reason values.
var agentPolicyReasons = map[string]bool{"runtime_health_store_unavailable": true}

// maintAgentPolicyPayload shapes the agent's policy block for the admin API.
func maintAgentPolicyPayload(p *agentPolicy) map[string]any {
	digest := p.ConfigDigest
	if !agentPolicyDigestRE.MatchString(digest) {
		digest = "unknown"
	}
	inSet := func(set map[string]bool) func(string) string {
		return func(v string) string { return closedOrUnknown(set, v) }
	}
	return map[string]any{
		"config_digest":           digest,
		"agent_version":           boundAgentField(p.AgentVersion),
		"reconcile_on_startup":    policySettingPayload(p.ReconcileOnStartup, inSet(agentPolicyReconcileModes)),
		"resume_interrupted_gate": policySettingPayload(p.ResumeInterruptedGate, inSet(agentPolicyResumeValues)),
		"runtime_health_interval": policySettingPayload(p.RuntimeHealthInterval, policyInterval),
		"runtime_recovery":        policySettingPayload(p.RuntimeRecovery, inSet(agentRecoveryPolicies)),
	}
}
