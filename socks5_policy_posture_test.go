package main

import (
	"strings"
	"testing"
)

// withSOCKS5PolicyListenerReset isolates the process-global configured marker
// on both edges, so a failing test cannot leak a row into a later test that
// asserts the aggregate diagnostics verdict.
func withSOCKS5PolicyListenerReset(t *testing.T) {
	t.Helper()
	resetSOCKS5PolicyListenerForTest()
	t.Cleanup(resetSOCKS5PolicyListenerForTest)
}

// TestSOCKS5PolicyPosture_SilentWhenDisabled pins that a node without the
// SOCKS5 listener logs nothing and contributes no diagnostics row and no
// SOCKS5 policy metric series, and that a configured listener logs no warning.
func TestSOCKS5PolicyPosture_SilentWhenDisabled(t *testing.T) {
	for _, port := range []int{0, -1} {
		withSOCKS5PolicyListenerReset(t)
		out := captureLogger(t, func() {
			installSOCKS5PolicyMode("", false)
			noteSOCKS5PolicyListener(port)
		})
		if out != "" {
			t.Fatalf("port %d: SOCKS5 disabled must log nothing, got %q", port, out)
		}
		if rows := checkSOCKS5PolicyEnforcement(); len(rows) != 0 {
			t.Fatalf("port %d: SOCKS5 disabled must contribute no diagnostics row, got %+v", port, rows)
		}
		var b strings.Builder
		writeSOCKS5PolicyMetrics(&b)
		if b.Len() != 0 {
			t.Fatalf("port %d: SOCKS5 disabled must emit no SOCKS5 policy series, got %q", port, b.String())
		}
	}

	withSOCKS5PolicyListenerReset(t)
	out := captureLogger(t, func() { noteSOCKS5PolicyListener(1080) })
	if strings.Contains(out, "WARNING") {
		t.Fatalf("a configured listener in enforce must not warn, got %q", out)
	}
	var b strings.Builder
	writeSOCKS5PolicyMetrics(&b)
	if !strings.Contains(b.String(), `culvert_socks5_policy_decisions_total{mode="enforce"`) {
		t.Fatalf("a configured listener must emit the enforce series, got %q", b.String())
	}
}

// TestSOCKS5PolicyPosture_DiagnosticsRow pins the report-only operator
// contract row: present only once the listener is configured, absent
// otherwise, OK, and unchanged by the below-admin
// rendering.
func TestSOCKS5PolicyPosture_DiagnosticsRow(t *testing.T) {
	resetDiagVerdictGlobals(t)
	withSOCKS5PolicyListenerReset(t)
	installSOCKS5PolicyMode("", true)

	if c := findDiagnosticCheck(buildOperatorContract(), socks5PolicyEnforcementCode); c != nil {
		t.Fatalf("SOCKS5 not configured: the report must carry no %s row, got %+v", socks5PolicyEnforcementCode, *c)
	}

	noteSOCKS5PolicyListener(1080)
	contract := buildOperatorContract()
	c := findDiagnosticCheck(contract, socks5PolicyEnforcementCode)
	if c == nil {
		t.Fatalf("SOCKS5 configured: %s row missing from the operator contract", socks5PolicyEnforcementCode)
	}
	if c.Status != diagOK {
		t.Fatalf("SOCKS5 always enforces: row must be OK, got %+v", *c)
	}
	if !strings.Contains(c.Message, "enforcement: enforce") || !strings.Contains(c.Message, "SWG-901") {
		t.Errorf("message must state the enforce posture and the contract, got %q", c.Message)
	}
	red := redactContractForRole(contract, false)
	if v := findDiagnosticCheck(red, socks5PolicyEnforcementCode); v == nil || v.Message != c.Message || v.Status != c.Status {
		t.Fatalf("below-admin rendering changed the row: %+v", v)
	}
}

// TestSOCKS5PolicyPosture_ReadinessUnchanged pins that the disclosure
// adds nothing to /ready: no row, and the default and strict verdicts are the
// same with and without the posture recorded. /readyz is unauthenticated, so
// it must not disclose listener posture to every network client.
func TestSOCKS5PolicyPosture_ReadinessUnchanged(t *testing.T) {
	withSOCKS5PolicyListenerReset(t)
	for _, target := range []string{"/ready", "/ready?strict=1"} {
		resetSOCKS5PolicyListenerForTest()
		beforeCode, beforeStatus, beforeChecks := readyChecks(t, target)

		noteSOCKS5PolicyListener(1080)
		afterCode, afterStatus, afterChecks := readyChecks(t, target)

		if afterCode != beforeCode || afterStatus != beforeStatus {
			t.Fatalf("%s: verdict changed: before %s/%d, after %s/%d", target, beforeStatus, beforeCode, afterStatus, afterCode)
		}
		if len(afterChecks) != len(beforeChecks) {
			t.Fatalf("%s: readiness rows changed: before %d, after %d", target, len(beforeChecks), len(afterChecks))
		}
		for name, c := range afterChecks {
			if b, ok := beforeChecks[name]; !ok || b.Status != c.Status || b.Detail != c.Detail {
				t.Fatalf("%s: readiness row %q changed by the SOCKS5 posture disclosure: %+v", target, name, c)
			}
		}
	}
}

// TestSOCKS5PolicyPosture_RowStatesEnforcedPosture pins the row's content: OK,
// the enforce posture, no startup WARNING, never the pre-#2045 identity path
// (an admin-console credential authenticating SOCKS5), and the threat feed.
// (It compared the shadow and enforce rows while shadow existed.)
func TestSOCKS5PolicyPosture_RowStatesEnforcedPosture(t *testing.T) {
	resetDiagVerdictGlobals(t)
	withSOCKS5PolicyListenerReset(t)
	out := captureLogger(t, func() { noteSOCKS5PolicyListener(1080) })
	if strings.Contains(out, "WARNING") {
		t.Errorf("no startup WARNING is expected, got %q", out)
	}
	c := findDiagnosticCheck(buildOperatorContract(), socks5PolicyEnforcementCode)
	if c == nil {
		t.Fatal("row missing")
	}
	if c.Status != diagOK || !strings.Contains(c.Message, "enforcement: enforce") {
		t.Errorf("row %s %q, want OK containing the enforce posture", c.Status, c.Message)
	}
	if strings.Contains(c.Message, "shadow") || strings.Contains(c.Message, "not enforced") {
		t.Errorf("row still describes a non-enforced posture: %q", c.Message)
	}
	if strings.Contains(c.Message, "local admin credential") || !strings.Contains(c.Message, "never an admin-console account") {
		t.Errorf("row misstates SOCKS5 identity: %q", c.Message)
	}
	if !strings.Contains(c.Message, "threat feed") {
		t.Errorf("row must state the threat feed applies: %q", c.Message)
	}
}
