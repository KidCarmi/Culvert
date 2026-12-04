package main

// socks5_policy_posture.go — SWG-901: make the SOCKS5 policy posture VISIBLE.
// Nothing here changes how a SOCKS5 connection is handled.
//
// Stage 1 (#2033) disclosed the legacy posture. Stage 3 (#2045) added shadow and
// enforce modes and moved identity and the threat feed into every mode, so the
// disclosure is now derived from the INSTALLED mode (socks5_policy.go) at the
// time it is read, never from a sentence fixed at stage 1:
//
//   - legacy:  no Stage-2 evaluation (no rules, no default action, no
//     inspection). Admission, USER/PASS through the shared password-only
//     resolver (LDAP; never an admin-console account), blocklist, threat feed,
//     plugins and the SSRF guard apply.
//   - shadow:  Stage-2 evaluated and recorded, never enforced.
//   - enforce: Stage-2 decides; rules that need TLS inspection are refused.
//
// Two surfaces, both only on a node that configured the listener:
//
//   - one startup WARNING in legacy mode (logSOCKS5LegacyPolicyPosture); shadow
//     and enforce announce themselves in installSOCKS5PolicyMode, and
//   - a report-only `socks5_policy_enforcement` row on /api/diagnostics: WARN in
//     legacy and shadow, OK in enforce.
//
// Deliberately NOT a /readyz row: /readyz is unauthenticated on the proxy port,
// and announcing "policy is not enforced on this port" to every network client
// is a disclosure, not a health signal. Readiness (default and ?strict=1) is
// therefore unchanged.
//
// The configured marker is its own atomic, set only by
// logSOCKS5LegacyPolicyPosture, rather than socks5Listener.configured: dozens of
// listener tests set that record without clearing it, and keying a WARN row on
// it would leak into every later test that asserts the aggregate diagnostics
// verdict.

import (
	"fmt"
	"sync/atomic"
)

// socks5PolicyEnforcementCode is the operator-contract code of the row below.
const socks5PolicyEnforcementCode = "socks5_policy_enforcement"

// socks5LegacyPolicyPort holds the configured SOCKS5 port once initSOCKS5 has
// configured the listener; 0 means no listener was configured on this node.
var socks5LegacyPolicyPort atomic.Int64

// logSOCKS5LegacyPolicyPosture records that the listener is configured
// (port > 0) and, when the installed mode is legacy, emits one startup warning.
// main calls it AFTER installSOCKS5PolicyMode, so the mode it reads is the one
// the listener will serve with. With SOCKS5 disabled it does nothing at all, so
// the ordinary appliance's startup log and diagnostics report are unchanged.
func logSOCKS5LegacyPolicyPosture(port int) {
	if port <= 0 {
		return
	}
	socks5LegacyPolicyPort.Store(int64(port))
	if loadSOCKS5PolicyMode() != socks5PolicyLegacy {
		return
	}
	logger.Printf("WARNING: SOCKS5 listener on port %d runs in legacy mode: policy rules, the default action "+
		"and inspection are NOT enforced on SOCKS5 traffic (contract SWG-901); set proxy.socks5_policy_mode: enforce "+
		"to apply them. See README \"Limitations & Known Gaps\" and docs/operator/socks5-policy.md", port)
}

// socks5AlwaysApplied is what every SOCKS5 mode applies (socks5.go,
// socks5_auth.go): stated once so the three rows cannot drift apart.
const socks5AlwaysApplied = "the IP filter, rate and connection limits, USER/PASS through the shared password-only " +
	"credential resolver (LDAP providers; never an admin-console account; OIDC/SAML refused), the blocklist, the " +
	"threat feed, plugins and the private-destination (SSRF) guard"

// checkSOCKS5PolicyEnforcement is the report-only `socks5_policy_enforcement`
// row for the installed mode. Contributes NO row when SOCKS5 is not configured,
// so a normal appliance's report and verdict are unchanged.
func checkSOCKS5PolicyEnforcement() []OperatorContractCheck {
	port := socks5LegacyPolicyPort.Load()
	if port <= 0 {
		return nil
	}
	row := OperatorContractCheck{Code: socks5PolicyEnforcementCode, Status: diagWarn}
	switch loadSOCKS5PolicyMode() {
	case socks5PolicyEnforce:
		row.Status = diagOK
		row.Message = fmt.Sprintf("SOCKS5 policy enforcement: enforce. The SOCKS5 listener on port %d is decided by the "+
			"Stage-2 policy evaluator and default action CONNECT uses; rules that require TLS inspection are refused "+
			"(inspection_unsupported). It also applies %s (contract SWG-901)", port, socks5AlwaysApplied)
		row.OperatorAction = "None. Report-only."
	case socks5PolicyShadow:
		row.Message = fmt.Sprintf("SOCKS5 policy enforcement: shadow (evaluated, not enforced). The SOCKS5 listener on "+
			"port %d evaluates policy rules and the default action and records the verdict, but never refuses a "+
			"connection because of it. It applies %s (contract SWG-901)", port, socks5AlwaysApplied)
		row.OperatorAction = "Review culvert_socks5_policy_decisions_total{mode=\"shadow\"} and the SOCKS5 " +
			"POLICY_WOULD_BLOCK log lines, then set proxy.socks5_policy_mode: enforce and restart. Report-only: " +
			"SOCKS5 traffic handling is unchanged."
	default:
		row.Message = fmt.Sprintf("SOCKS5 policy enforcement: legacy (not enforced). The SOCKS5 listener on port %d "+
			"does not apply policy rules, the default action or SSL inspection, and attributes no rule to SOCKS5 "+
			"requests. It does apply %s (contract SWG-901)", port, socks5AlwaysApplied)
		row.OperatorAction = "Set proxy.socks5_policy_mode: enforce (or shadow first, to preview) and restart. If SOCKS5 " +
			"is not needed, remove -socks5-port / proxy.socks5_port. Report-only: SOCKS5 traffic handling is unchanged."
	}
	return []OperatorContractCheck{row}
}

// resetSOCKS5LegacyPolicyPostureForTest clears the configured marker. Test
// isolation only.
func resetSOCKS5LegacyPolicyPostureForTest() {
	socks5LegacyPolicyPort.Store(0)
}
