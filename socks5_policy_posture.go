package main

// socks5_policy_posture.go — SWG-901: make the SOCKS5 policy posture VISIBLE.
// Nothing here changes how a SOCKS5 connection is handled.
//
// Stage 1 (#2033) disclosed the legacy posture; stage 3 (#2045) added shadow
// and enforce. Both legacy and shadow are now retired (socks5_policy.go), so
// SOCKS5 always enforces and the row states that posture:
//
// One surface, only on a node that configured the listener: a report-only
// `socks5_policy_enforcement` row on /api/diagnostics, always OK. The code is
// an operator contract, so it stays even though it can no longer warn.
// installSOCKS5PolicyMode also announces the posture at startup.
//
// Deliberately NOT a /readyz row: /readyz is unauthenticated on the proxy port,
// and announcing "policy is not enforced on this port" to every network client
// is a disclosure, not a health signal. Readiness (default and ?strict=1) is
// therefore unchanged.
//
// The configured marker is its own atomic, set only by
// noteSOCKS5PolicyListener, rather than socks5Listener.configured: dozens of
// listener tests set that record without clearing it, and keying a row on it
// would leak into every later test that asserts the aggregate diagnostics
// verdict.

import (
	"fmt"
	"sync/atomic"
)

// socks5PolicyEnforcementCode is the operator-contract code of the row below.
const socks5PolicyEnforcementCode = "socks5_policy_enforcement"

// socks5PolicyListenerPort holds the configured SOCKS5 port once initSOCKS5
// has configured the listener; 0 means no listener was configured on this
// node. It gates the diagnostics row and the policy metric families.
var socks5PolicyListenerPort atomic.Int64

// noteSOCKS5PolicyListener records that the listener is configured (port > 0).
// main calls it after installSOCKS5PolicyMode. With SOCKS5 disabled it does
// nothing at all, so the ordinary appliance's diagnostics report and metrics
// are unchanged.
func noteSOCKS5PolicyListener(port int) {
	if port <= 0 {
		return
	}
	socks5PolicyListenerPort.Store(int64(port))
}

// socks5AlwaysApplied is what SOCKS5 applies besides Stage-2 policy (socks5.go,
// socks5_auth.go): stated once so the rows cannot drift apart.
const socks5AlwaysApplied = "the IP filter, rate and connection limits, USER/PASS through the shared password-only " +
	"credential resolver (LDAP providers; never an admin-console account; OIDC/SAML refused), the blocklist, the " +
	"threat feed, plugins and the private-destination (SSRF) guard"

// checkSOCKS5PolicyEnforcement is the report-only `socks5_policy_enforcement`
// row. Contributes NO row when SOCKS5 is not configured, so a normal
// appliance's report and verdict are unchanged.
func checkSOCKS5PolicyEnforcement() []OperatorContractCheck {
	port := socks5PolicyListenerPort.Load()
	if port <= 0 {
		return nil
	}
	return []OperatorContractCheck{{
		Code:   socks5PolicyEnforcementCode,
		Status: diagOK,
		Message: fmt.Sprintf("SOCKS5 policy enforcement: enforce. The SOCKS5 listener on port %d is decided by the "+
			"Stage-2 policy evaluator and default action CONNECT uses; rules that require TLS inspection are refused "+
			"(inspection_unsupported). It also applies %s (contract SWG-901)", port, socks5AlwaysApplied),
		OperatorAction: "None. Report-only.",
	}}
}

// resetSOCKS5PolicyListenerForTest clears the configured marker. Test
// isolation only.
func resetSOCKS5PolicyListenerForTest() {
	socks5PolicyListenerPort.Store(0)
}
