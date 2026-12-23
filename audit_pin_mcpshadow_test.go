package main

// Equivalence-audit pin: mcpShadowComposition.Reason's `reason == ""` branch
// (mcp_shadow_startup.go) ran only when the first Reason() read of the
// process preceded every Shadow composition, or when a test read it right
// after resetShadowComposition cleared it, so whether it was covered depended
// on which test ran first in the shard.

import "testing"

// TestAuditPin_MCPShadowReasonDefaultsToNotRequested: a composition record
// that was never written reports the bounded "not_requested" classification,
// never an empty reason, both directly and on the admin status surface.
func TestAuditPin_MCPShadowReasonDefaultsToNotRequested(t *testing.T) {
	var fresh mcpShadowComposition
	if got := fresh.Reason(); got != "not_requested" {
		t.Fatalf("never-composed Reason() = %q, want not_requested", got)
	}
	fresh.setReason("composed")
	if got := fresh.Reason(); got != "composed" {
		t.Fatalf("Reason() after setReason = %q, want composed", got)
	}

	resetShadowComposition(t) // clears the global record; restored on cleanup
	st := mcpShadowStatus()
	if st["reason"] != "not_requested" || st["requested"] != false || st["evaluator_composed"] != false {
		t.Fatalf("status of a never-composed node = reason %v requested %v composed %v, want not_requested/false/false",
			st["reason"], st["requested"], st["evaluator_composed"])
	}
}
