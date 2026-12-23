package main

// policy_posture_publication.go — the order in which the two halves of the
// access posture are published (CHAOS-135).
//
// The access posture is TWO separately published values:
//
//   - the ordered rulebase, an immutable revision swapped under
//     policyStore.mu (policy.go ReplaceAll), and
//   - the default action for traffic no rule matches, a process-wide packed
//     atomic word (defaultPolicyActionState, proxy.go).
//
// The enforcement path reads them independently and under neither owner's
// lock — applyPolicyDecision for HTTP/CONNECT (proxy.go), defaultPolicyAllows
// for SOCKS5 (socks5_policy.go) — which is deliberate: that is why the hot
// path costs two atomic loads instead of a lock. The consequence is that any
// interval between the two publications is a window in which live traffic is
// judged by a MIX of the outgoing and incoming configurations.
//
// Two bulk apply paths move both halves at once — a config-version rollback
// (configversion.go applyConfigBackup) and a control-plane snapshot install
// on a data plane (controlplane_snapshot.go). Neither window is a few
// instructions wide, because the rulebase swap is immediately followed by its
// own durable write: marshal, temp file, fsync, rename, parent-directory
// fsync, and before any of that a wait on the store's saveMu behind whatever
// save is already in flight. Measured on a healthy container filesystem it is
// 1.5 ms at one rule and 7-10 ms at two thousand; on a loaded or slow volume
// fsync latency is the whole term and is unbounded.
//
// Before this seam the two paths had OPPOSITE orders and each was accidentally
// safe in exactly the direction the other was unsafe in: the rollback swapped
// rules first, so HARDENING (allow -> deny) spent the window still allowing
// everything the restored rules did not name; the snapshot published the
// default first, so RELAXING (deny -> allow) spent the window allowing
// everything the incoming rules were about to deny. Both are fail-open, both
// are invisible — a request admitted inside either is recorded as an ordinary
// default-allow with nothing naming the apply.
//
// The rule, applied at both sites through publishPostureDefaultAction:
// DENY-WARD LEADS, ALLOW-WARD FOLLOWS. The window's default action is then
// deny whenever EITHER endpoint's is, which is the strictest posture the two
// endpoints agree is possible, and the register's stated preference for
// failing closed when a transition cannot be made atomic.
//
// What this does NOT make atomic, stated plainly: a rule the INCOMING set
// denies and the outgoing set does not say anything about is still allowed
// for the width of the window when the transition is allow-ward, because no
// single ordering of two independent publications can deliver the
// intersection of two RULEBASES. Closing that needs one published view
// carrying both halves, which is a change to the hot path's ownership and not
// to these two call sites; it is recorded as residual risk in the CHAOS-135
// review.

// defaultActionPublicationDenies reports whether publishing raw as the
// default action enforces DENY. Exactly "allow" is allow; every other value
// is deny — "deny" itself, the legacy "block", an operator typo, and the
// empty string a pre-extension snapshot carries — because parseDefaultAction
// accepts only the two canonical words and everything else reaches
// enforcement through the fail-closed non-canonical path
// (default_action_noncanonical.go).
//
// The empty string is the one input whose meaning differs between the two
// callers, and it is safe for both under the same answer. A rollback enforces
// "" as deny, so it must lead. A snapshot treats "" as "keep the current
// action" and publishes nothing at all, so where its no-op runs cannot change
// what any request observes.
func defaultActionPublicationDenies(raw string) bool { return raw != "allow" }

// publishPostureDefaultAction publishes a default action and swaps the
// rulebase in the order that keeps the transition window fail-closed
// (CHAOS-135): a deny-ward publication leads the swap, an allow-ward
// publication follows it. publish and swapRules are each invoked exactly
// once, on the calling goroutine, in the chosen order.
//
// Callers pass the swap AND its durable write as swapRules. Keeping the write
// inside the closure is the point: it is the widest part of the window, and
// an allow-ward publication must not land until the rules it belongs with are
// both live and durable.
func publishPostureDefaultAction(raw string, publish func(string), swapRules func()) {
	if defaultActionPublicationDenies(raw) {
		publish(raw)
		swapRules()
		return
	}
	swapRules()
	publish(raw)
}
