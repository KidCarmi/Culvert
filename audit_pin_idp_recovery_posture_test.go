package main

// audit_pin_idp_recovery_posture_test.go — pins idp_recovery.go's
// post-recovery republish: when the recovery loop publishes a provider that
// was dark since boot, the activation establishes the proxy-auth posture
// (fail-closed) and, on a Control Plane, republishes the config snapshot so
// the fleet learns the posture. The only test that reached the republish,
// TestChaos87_OrdinaryRecoveryIsNotCountedAsSuperseded, did so only when no
// earlier test had left the process-global posture established (the ratchet
// has no way down), so -shuffle decided whether the branch ran and the
// coverage-equivalence audit saw it flip. chaos87Env now owns the ratchet;
// this pin additionally runs the recovery as a Control Plane and asserts the
// republish was attempted.

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestAuditPin_IdPRecoveryEstablishesPostureAndRepublishesOnCP: a recovery of
// a dark profile establishes the posture, attributed to the recovery and the
// profile, and the Control Plane republishes. The node is held before its
// publish phase, so the republish is refused with a logged warning instead of
// mutating the global config store: that warning is the observable trace of
// the republish attempt.
func TestAuditPin_IdPRecoveryEstablishesPostureAndRepublishesOnCP(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	idpRegistry.mu.Lock()
	idpRegistry.profiles = []*IdPProfile{chaos87Profile("corp", idp.URL())}
	idpRegistry.live = map[string]IdentityProvider{}
	idpRegistry.mu.Unlock()

	nlSetPhase(t, nodePhaseLoadingStores) // before the publish phase: no store mutation
	clusterRoleMu.Lock()
	prevRole := clusterRole.role
	clusterRole.role = "control-plane"
	clusterRoleMu.Unlock()
	t.Cleanup(func() {
		clusterRoleMu.Lock()
		clusterRole.role = prevRole
		clusterRoleMu.Unlock()
	})
	prevLevel := GetLogLevel()
	SetLogLevel(LevelWarn)
	t.Cleanup(func() { SetLogLevel(prevLevel) })
	logs := captureLoggerForTest(t)

	if cfg.proxyAuthPosture().Established() {
		t.Fatal("precondition: chaos87Env must hand the test a posture that is not established")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); runIdPRecoveryLoop(ctx) }()
	select {
	case <-done: // the loop returns once nothing is dark
	case <-time.After(15 * time.Second):
		cancel()
		<-done
		t.Fatal("a healthy recovery must publish and let the loop exit")
	}

	if got := idpRegistry.liveRemoteSource("corp"); got != idp.URL() {
		t.Fatalf("the recovered provider must be live, live source is %q", got)
	}
	st := cfg.proxyAuthPosture().Status()
	if !st.Established || !strings.Contains(st.By, "identity provider recovery") || !strings.Contains(st.By, `"corp"`) {
		t.Fatalf("posture after recovery = %+v, want established by the identity provider recovery of \"corp\"", st)
	}
	out := logs.String()
	for _, want := range []string{
		`IDP_RECOVERED idp="corp"`,
		"AuthPosture: could not republish the config snapshot with the established posture",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log after a posture-establishing recovery on a Control Plane = %q, want it to contain %q", out, want)
		}
	}
}
