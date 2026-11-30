package status

import (
	"strconv"

	"culvert-maint/internal/config"
	"culvert-maint/internal/server"
)

// addPolicy fills Status.Policy from the provider's Config: the very object
// the startup reconcile (server Options.Cfg), the runtime health observer and
// the runtime recovery read, so the effective values reported are the ones in
// force. Nothing here decides a value or restates a default: the effective
// values are config.Load's resolved fields, and the configured ones are what
// Load recorded the file saying.
func (p *Provider) addPolicy(st *server.Status) {
	st.Policy = policyStatus(p.cfg)
}

// policyStatus renders cfg's recovery policy.
func policyStatus(cfg *config.Config) *server.PolicyStatus {
	pc := cfg.PolicyConfigured
	interval := server.PolicyIntervalOff
	if cfg.RuntimeHealthInterval > 0 {
		interval = cfg.RuntimeHealthInterval.String()
	}
	return &server.PolicyStatus{
		ConfigDigest:          cfg.Digest,
		AgentVersion:          server.Version,
		ReconcileOnStartup:    policySetting(pc.ReconcileOnStartup, string(cfg.ReconcileOnStartup)),
		ResumeInterruptedGate: policySetting(pc.ResumeInterruptedGate, strconv.FormatBool(cfg.ResumeInterruptedGate)),
		RuntimeHealthInterval: policySetting(pc.RuntimeHealthInterval, interval),
		RuntimeRecovery:       policySetting(pc.RuntimeRecovery, string(cfg.RuntimeRecovery)),
	}
}

func policySetting(configured, effective string) server.PolicySetting {
	src := server.PolicySourceDefault
	if configured != "" {
		src = server.PolicySourceConfig
	}
	return server.PolicySetting{Configured: configured, Effective: effective, Source: src}
}
