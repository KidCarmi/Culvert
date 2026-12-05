package status

import (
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
	pol := policyStatus(p.cfg)
	// The resolved config says what was asked for; whether the runtime
	// workers actually run is decided at start by openRuntimeHealth, which
	// leaves them unwired when the health store cannot be opened. Report what
	// runs, with the reason, rather than the configuration's intent.
	if p.cfg.RuntimeHealthInterval > 0 && p.health == nil {
		pol.RuntimeHealthInterval.Effective = server.PolicyIntervalOff
		pol.RuntimeHealthInterval.Reason = server.PolicyReasonRuntimeHealthUnavailable
	}
	if p.cfg.RuntimeRecovery != config.RecoveryOff && p.recovery == nil {
		pol.RuntimeRecovery.Effective = string(config.RecoveryOff)
		pol.RuntimeRecovery.Reason = server.PolicyReasonRuntimeHealthUnavailable
	}
	st.Policy = pol
}

// policyStatus renders cfg's recovery policy (server.RenderPolicy).
func policyStatus(cfg *config.Config) *server.PolicyStatus {
	return server.RenderPolicy(cfg)
}
