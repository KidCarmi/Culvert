package main

import (
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/reqlog"
)

// ─────────────────────────────────────────────────────────────────────────────
// SWG-901 — the SOCKS5 shadow mode and proxy.socks5_policy_mode are retired
// (owner decision 2026-12-05): SOCKS5 always enforces the active access
// policy, and no configuration value can leave a listener-wide policy bypass.
//
// These tests were written FIRST and failed on the main that still had shadow:
// it accepted "shadow" at load and served a destination policy refuses.
// ─────────────────────────────────────────────────────────────────────────────

// TestSOCKS5PolicyMode_ShadowRetiredAtLoad: a config that still asks for the
// shadow preview stops startup, naming the key and the replacement action, so
// an operator who expected verdicts to be observed-only learns at load that
// they are enforced instead of discovering it from refused traffic.
func TestSOCKS5PolicyMode_ShadowRetiredAtLoad(t *testing.T) {
	_, err := loadConfigForTest(t, "proxy:\n  socks5_port: 1080\n  socks5_policy_mode: shadow\n")
	if err == nil {
		t.Fatal("socks5_policy_mode: shadow loaded; it is retired and must stop startup")
	}
	for _, want := range []string{socks5PolicyModeKey, `"shadow" was retired`, "Remove the key"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("load error %q does not contain %q", err, want)
		}
	}
}

// TestSOCKS5PolicyMode_EnforceValueIsInert: "enforce", the only behaviour, is
// still accepted so a config written from the earlier documentation keeps
// starting, but the setting has no effect and startup says to remove it.
func TestSOCKS5PolicyMode_EnforceValueIsInert(t *testing.T) {
	if _, err := loadConfigForTest(t, "proxy:\n  socks5_port: 1080\n  socks5_policy_mode: enforce\n"); err != nil {
		t.Fatalf("socks5_policy_mode: enforce must still load: %v", err)
	}
	sink := captureLoggerForTest(t)
	installSOCKS5PolicyMode("enforce", true)
	if logs := sink.String(); !strings.Contains(logs, socks5PolicyModeKey+" is retired") {
		t.Errorf("an explicit enforce must log that the key is retired; got %q", logs)
	}
}

// TestSOCKS5Policy_NoListenerWideBypass is the structural property: whatever
// value reaches the startup install — including one that slipped past
// validation — a destination the active policy refuses is refused over a real
// SOCKS5 handshake.
func TestSOCKS5Policy_NoListenerWideBypass(t *testing.T) {
	for _, raw := range []string{"", "enforce", "shadow", "legacy", "Shadow", "observe"} {
		t.Run("value="+raw, func(t *testing.T) {
			setupProxyTest(t)
			_ = captureLoggerForTest(t)
			installSOCKS5PolicyMode(raw, true)
			installPolicyForTest(t, []PolicyRule{{Priority: 1, Name: "no-bypass-block", DestFQDN: "localhost", Action: ActionBlockPage}}, "allow")
			t.Cleanup(reqlog.SwapRingForTest())
			allowLoopbackSOCKS5ForTest(t)
			port := startEchoServerForTest(t)
			ln := startSOCKS5Listener(t)
			got := socks5Try(t, ln.Addr().String(), socks5ATYPDomain, "localhost", port)
			assertEnforceReply(t, got, 0x02) // connection not allowed by ruleset
		})
	}
}
