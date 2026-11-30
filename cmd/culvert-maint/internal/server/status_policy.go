package server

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
}

// PolicySetting reports one recovery policy key.
type PolicySetting struct {
	// Configured is the value config.toml sets. Absent when the key is not
	// set (or set to an empty string, which Load treats the same way).
	Configured string `json:"configured,omitempty"`
	// Effective is the value this process runs with.
	Effective string `json:"effective"`
	// Source is PolicySourceConfig when config.toml set the key and
	// PolicySourceDefault when the effective value is this build's default.
	Source string `json:"source"`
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
)

// PolicyIntervalOff is runtime_health_interval's effective value when the
// observer is off (an interval of zero).
const PolicyIntervalOff = "off"
