package main

// socks5_policy_posture.go — SWG-901: make the SOCKS5 policy posture VISIBLE.
// Nothing here changes how a SOCKS5 connection is handled.
//
// Stage 1 (#2033) disclosed the legacy posture; stage 3 (#2045) added shadow
// and enforce. Enforce is now the default and legacy is retired (refused at
// load, socks5_policy.go), so the disclosure is derived from the INSTALLED
// mode at the time it is read:
//
//   - enforce: Stage-2 decides; rules that need TLS inspection are refused.
//   - shadow:  Stage-2 evaluated and recorded, never enforced (explicit preview).
//
// One surface, only on a node that configured the listener: a report-only
// `socks5_policy_enforcement` row on /api/diagnostics, OK in enforce and WARN
// in shadow. Both modes announce themselves at startup in
// installSOCKS5PolicyMode.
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
// main calls it AFTER installSOCKS5PolicyMode. With SOCKS5 disabled it does
// nothing at all, so the ordinary appliance's diagnostics report and metrics
// are unchanged.
func noteSOCKS5PolicyListener(port int) {
	if port <= 0 {
		return
	}
	socks5PolicyListenerPort.Store(int64(port))
}

// socks5AlwaysApplied is what every SOCKS5 mode applies (socks5.go,
// socks5_auth.go): stated once so the rows cannot drift apart.
const socks5AlwaysApplied = "the IP filter, rate and connection limits, USER/PASS through the shared password-only " +
	"credential resolver (LDAP providers; never an admin-console account; OIDC/SAML refused), the blocklist, the " +
	"threat feed, plugins and the private-destination (SSRF) guard"

// checkSOCKS5PolicyEnforcement is the report-only `socks5_policy_enforcement`
// row for the installed mode. Contributes NO row when SOCKS5 is not configured,
// so a normal appliance's report and verdict are unchanged.
func checkSOCKS5PolicyEnforcement() []OperatorContractCheck {
	port := socks5PolicyListenerPort.Load()
	if port <= 0 {
		return nil
	}
	row := OperatorContractCheck{Code: socks5PolicyEnforcementCode, Status: diagWarn}
	if loadSOCKS5PolicyMode() == socks5PolicyShadow {
		row.Message = fmt.Sprintf("SOCKS5 policy enforcement: shadow (evaluated, not enforced). The SOCKS5 listener on "+
			"port %d evaluates policy rules and the default action and records the verdict, but never refuses a "+
			"connection because of it. It applies %s (contract SWG-901)", port, socks5AlwaysApplied)
		row.OperatorAction = "Review culvert_socks5_policy_decisions_total{mode=\"shadow\"} and the SOCKS5 " +
			"POLICY_WOULD_BLOCK log lines, then remove proxy.socks5_policy_mode (enforce is the default) and restart. " +
			"Report-only: SOCKS5 traffic handling is unchanged."
		return []OperatorContractCheck{row}
	}
	row.Status = diagOK
	row.Message = fmt.Sprintf("SOCKS5 policy enforcement: enforce. The SOCKS5 listener on port %d is decided by the "+
		"Stage-2 policy evaluator and default action CONNECT uses; rules that require TLS inspection are refused "+
		"(inspection_unsupported). It also applies %s (contract SWG-901)", port, socks5AlwaysApplied)
	row.OperatorAction = "None. Report-only."
	return []OperatorContractCheck{row}
}

// resetSOCKS5PolicyListenerForTest clears the configured marker. Test
// isolation only.
func resetSOCKS5PolicyListenerForTest() {
	socks5PolicyListenerPort.Store(0)
}
