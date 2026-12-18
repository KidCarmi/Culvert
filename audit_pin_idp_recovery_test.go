package main

// audit_pin_idp_recovery_test.go — pins hasDarkEnabledProfile's skip of nil
// and disabled profiles (idp_recovery.go). Its callers are the metadata
// watchdog's ticker round and chaos gates that read the process-global
// idpRegistry, so whether a disabled profile was present when it ran depended
// on wall-clock ticks and on what earlier tests left registered; the
// coverage-equivalence audit saw the branch flip. A private registry is used
// here, so no global is touched.

import "testing"

// TestAuditPin_DisabledProfilesAreNeverDark: a disabled (or nil) profile with
// no live provider is the operator's choice, not an outage, and must not make
// the watchdog re-arm recovery; an enabled one in the same state must.
func TestAuditPin_DisabledProfilesAreNeverDark(t *testing.T) {
	r := &IdPRegistry{
		profiles: []*IdPProfile{
			nil,
			{ID: "off", Type: IdPTypeOIDC, Enabled: false},
			{ID: "on", Type: IdPTypeOIDC, Enabled: true},
		},
		// "on" is live; "off" has no provider at all.
		live: map[string]IdentityProvider{"on": nil},
	}
	if r.hasDarkEnabledProfile() {
		t.Fatal("only a disabled profile lacks a provider — it must not read as a dark enabled profile")
	}

	delete(r.live, "on")
	if !r.hasDarkEnabledProfile() {
		t.Fatal("an enabled profile with no live provider must read as dark (the recovery loop owns it)")
	}
}
