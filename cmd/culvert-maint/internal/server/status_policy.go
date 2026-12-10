package server

import (
	"strconv"
	"time"

	"culvert-maint/internal/config"
)

// PolicyStatus is GET /v1/status `policy`: the recovery policy this agent
// process runs with (owner decision D3, read-only visibility). It is a closed
// set on purpose. Only the four recovery policy keys an operator may
// legitimately decide are reported; host-trust keys (allow_peers, socket,
// state_dir, compose files, health URL and paths, interrupted_settle) are
// not, and never will be from this block.
//
// Every key is startup-only: the effective value is the one this process
// read at start and keeps until it exits, so a config.toml edited since is
// not reflected until the agent restarts. ConfigDigest identifies the file
// bytes the values came from, which is how an operator tells the two apart.
//
// Milestone 2 (docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md): the
// admin console may set the four keys remotely through PUT /v1/policy, into
// an overlay under state_dir that the next start applies below config.toml's
// explicit keys and policy_lock. Each setting then also reports Pending (the
// value the next start will run with, when it differs) and Source "overlay";
// Overlay and PolicyLock say what the remote layer is doing.
type PolicyStatus struct {
	// ConfigDigest is "sha256:<hex>" of the config.toml bytes this process
	// loaded at start. Empty when the Config was not loaded from a file.
	ConfigDigest string `json:"config_digest"`
	// AgentVersion is the build that interpreted the keys: a default (Source
	// "default") is this build's default, which an agent upgrade can change.
	AgentVersion          string        `json:"agent_version"`
	ReconcileOnStartup    PolicySetting `json:"reconcile_on_startup"`
	ResumeInterruptedGate PolicySetting `json:"resume_interrupted_gate"`
	RuntimeHealthInterval PolicySetting `json:"runtime_health_interval"`
	RuntimeRecovery       PolicySetting `json:"runtime_recovery"`
	// PolicyLock is config.toml's policy_lock: true pins all four keys and
	// refuses every remote write. Read-only on every surface.
	PolicyLock bool `json:"policy_lock"`
	// Overlay is the remote overlay's state. Absent from an agent that
	// predates the write path (and from a status built without the server's
	// policy state, as in tests of the status package alone).
	Overlay *PolicyOverlayStatus `json:"overlay,omitempty"`
}

// PolicyOverlayStatus reports <state_dir>/policy/overlay.json: State is none,
// pending (a revision written since this process started, applied at the next
// start), applied, invalid (ignored as a whole; Reason is a fixed code, never
// file content) or locked (policy_lock is set; the overlay is ignored).
type PolicyOverlayStatus struct {
	State     string     `json:"state"`
	Revision  uint64     `json:"revision"`
	WrittenAt *time.Time `json:"written_at,omitempty"`
	Reason    string     `json:"reason,omitempty"`
}

// PolicySetting reports one recovery policy key.
type PolicySetting struct {
	// Configured is the value config.toml sets. Absent when the key is not
	// set (or set to an empty string, which Load treats the same way).
	Configured string `json:"configured,omitempty"`
	// Effective is the value this process runs with.
	Effective string `json:"effective"`
	// Source is PolicySourceConfig when config.toml set the key (the host
	// pins it), PolicySourceOverlay when the remote overlay supplied the
	// effective value at start, and PolicySourceDefault when it is this
	// build's default.
	Source string `json:"source"`
	// Pending is the value the next start will run with, set only when a
	// remote write since this process started changes it. Same rendering as
	// Effective.
	Pending string `json:"pending,omitempty"`
	// Reason is set only when the effective value differs from what the
	// configuration asks for because this process could not start the worker
	// (PolicyReasonRuntimeHealthUnavailable). The effective value is then
	// what actually runs, never what was configured.
	Reason string `json:"reason,omitempty"`
}

// PolicyReasonRuntimeHealthUnavailable means runtime_health_interval (and with it
// runtime_recovery, whose trigger and evidence live in the same store) is
// configured on, but the runtime health store could not be opened at start,
// so neither worker runs in this process (openRuntimeHealth).
const PolicyReasonRuntimeHealthUnavailable = "runtime_health_store_unavailable"

// The closed set of PolicySetting.Source.
const (
	PolicySourceDefault = "default"
	PolicySourceConfig  = "config"
	PolicySourceOverlay = "overlay"
)

// PolicyIntervalOff is runtime_health_interval's effective value when the
// observer is off (an interval of zero).
const PolicyIntervalOff = "off"

// RenderPolicy renders cfg's recovery policy: what config.toml set, the
// effective values (config.Load's resolved fields, with the overlay applied
// at start) and where each came from. It decides no value and restates no
// default. Overlay and Pending are added by the server's policy state.
func RenderPolicy(cfg *config.Config) *PolicyStatus {
	pc := cfg.PolicyConfigured
	src := func(key, configured string) string {
		switch {
		case configured != "":
			return PolicySourceConfig
		case cfg.PolicyOverlay.Applied[key]:
			return PolicySourceOverlay
		}
		return PolicySourceDefault
	}
	set := func(key, configured, effective string) PolicySetting {
		return PolicySetting{Configured: configured, Effective: effective, Source: src(key, configured)}
	}
	return &PolicyStatus{
		ConfigDigest:          cfg.Digest,
		AgentVersion:          Version,
		ReconcileOnStartup:    set(config.KeyReconcileOnStartup, pc.ReconcileOnStartup, string(cfg.ReconcileOnStartup)),
		ResumeInterruptedGate: set(config.KeyResumeInterruptedGate, pc.ResumeInterruptedGate, strconv.FormatBool(cfg.ResumeInterruptedGate)),
		RuntimeHealthInterval: set(config.KeyRuntimeHealthInterval, pc.RuntimeHealthInterval, policyInterval(cfg)),
		RuntimeRecovery:       set(config.KeyRuntimeRecovery, pc.RuntimeRecovery, string(cfg.RuntimeRecovery)),
		PolicyLock:            cfg.PolicyLock,
	}
}

// policyInterval renders runtime_health_interval's effective value.
func policyInterval(cfg *config.Config) string {
	if cfg.RuntimeHealthInterval > 0 {
		return cfg.RuntimeHealthInterval.String()
	}
	return PolicyIntervalOff
}

// setting returns the rendered setting of key (nil for any other name).
func (p *PolicyStatus) setting(key string) *PolicySetting {
	switch key {
	case config.KeyReconcileOnStartup:
		return &p.ReconcileOnStartup
	case config.KeyResumeInterruptedGate:
		return &p.ResumeInterruptedGate
	case config.KeyRuntimeHealthInterval:
		return &p.RuntimeHealthInterval
	case config.KeyRuntimeRecovery:
		return &p.RuntimeRecovery
	}
	return nil
}
