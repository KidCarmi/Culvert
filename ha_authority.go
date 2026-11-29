package main

import "sync/atomic"

// ha_authority.go — leadership and publication authority, as SEPARATE
// questions (ADR-0064; node_lifecycle.go lists the consumers). Keep every
// consumer on these functions; do not re-derive an answer anywhere else.
//
//	haLeadershipHeld       the lease (lease mode) or the legacy restart
//	                       revalidation (ha_legacy_authority.go)
//	haPublishAuthorized    reserved for the publication safety gate (ADR-0064
//	                       part D, deferred): authorized today

// haLeadershipHeld reports whether this node holds HA leadership for
// leadership-dependent operations: the leader role, and in lease mode the
// fence. A standalone (HA off) control plane holds it trivially. It is one of
// the two predicates the node-lifecycle surface reads (ADR-0064); the other is
// haPublishAuthorized.
func haLeadershipHeld() bool {
	if _, gated := globalHA.intentGate(); gated {
		return false
	}
	st := globalHA.Status()
	if !st.Enabled {
		return true
	}
	return st.Role == "leader" && globalHA.WriteAllowed()
}

// haPublishAuthorized reports whether this node may distribute a
// configuration snapshot to data planes and standbys, with the reason when it
// may not. It is NOT implied by leadership: the publication safety gate
// (ADR-0064 part D) is to answer here. That gate is deferred, so today a
// ready, leader-gated node serves its committed snapshot — as before this
// file had real answers. Keep consumers on this predicate.
func haPublishAuthorized() (ok bool, reason string) { return true, "" }

// haPromotionsInFlight counts promotion ACTIVATIONS in progress: it is raised
// only around a promote context's onPromote (runOnPromote), never across the
// lease wait or the rest of promote(). The count is process-wide rather than a
// field read off one HAState because the publish it excuses is made by the
// activation, which does not know which HAState is promoting; a process has
// one HA state, and only a standby ever runs an activation.
var haPromotionsInFlight atomic.Int32

// haPromotionCommitting reports whether a promotion's activation is running.
// Its publish must commit before leadership is exposed (ADR-0005), so it is
// the one publish made without haLeadershipHeld.
func haPromotionCommitting() bool { return haPromotionsInFlight.Load() > 0 }
