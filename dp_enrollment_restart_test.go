package main

// dp_enrollment_restart_test.go — a Data Plane container that already
// enrolled must survive its own restart.
//
// Both DP deployment artifacts — the compose document the Control Plane
// generates for the bootstrap script (internal/bootstrap composeTmpl) and the
// `dp` service of docker-compose.ha.yml — bake ENROLL_URL into the container
// environment and pass it as `--enroll` on EVERY start, under
// `restart: unless-stopped`. The first start enrolls and saves
// dp_enrollment.json plus the node's certificate material. Every later start
// of the same container (host reboot, Docker daemon restart, a crash) runs
// the same --enroll again with the same single-use token and the same node ID
// (the container hostname). The Control Plane correctly refuses it — the node
// is registered with a live certificate and the token is spent — and
// runEnrollmentMode turned that refusal into log.Fatalf, so the node
// crash-looped forever instead of starting from the enrollment it had already
// saved. The same held for a restart while the Control Plane was unreachable.

import (
	"bytes"
	"os"
	"testing"
	"time"
)

// resetEnrollRateLimitForTest clears the CP's per-IP enrollment limiter (5 a
// minute per IP) before and after a test, so these loopback enrollments —
// every one from 127.0.0.1 — neither trip it nor leave it spent for the next
// test in the binary.
func resetEnrollRateLimitForTest(t *testing.T) {
	t.Helper()
	reset := func() {
		enrollRateLimit.mu.Lock()
		enrollRateLimit.attempts = make(map[string][]time.Time)
		enrollRateLimit.mu.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

func TestEnrollAtBoot_RestartWithSpentURLStartsFromSavedEnrollment(t *testing.T) {
	t.Chdir(t.TempDir()) // persistEnrollCerts writes next to the process CWD
	resetEnrollRateLimitForTest(t)
	cpAddr := startLoopbackEnrollCP(t)
	url := enrollURLForLoopbackCP(t, cpAddr)

	// First boot of the container: enrolls and saves the enrollment.
	first, err := enrollAtBoot(url)
	if err != nil || first == nil {
		t.Fatalf("first boot: enrollment with a fresh token failed: cfg=%v err=%v", first, err)
	}

	// Restart of the same container: same ENROLL_URL, same node ID.
	again, err := enrollAtBoot(url)
	if err != nil {
		t.Fatalf("restart of an enrolled DP with its original ENROLL_URL is fatal (crash loop): %v", err)
	}
	if again != nil {
		t.Fatalf("restart returned a fresh enrollment %+v; the spent token cannot have enrolled again", *again)
	}
	// With no fresh enrollment, startup takes the saved one (resolveDPWiring
	// priority 2), which must be exactly what the first boot persisted.
	dp := resolveDPWiring(clusterStartupConfig{}, again)
	if dp.addr != first.CPAddr || dp.nodeID != first.NodeID || dp.certFile != first.CertFile ||
		dp.keyFile != first.KeyFile || dp.caFile != first.CAFile {
		t.Fatalf("restart wiring %+v does not match the saved enrollment %+v", dp, *first)
	}
}

func TestEnrollAtBoot_FreshTokenStillReenrolls(t *testing.T) {
	t.Chdir(t.TempDir())
	resetEnrollRateLimitForTest(t)
	cpAddr := startLoopbackEnrollCP(t)
	if _, err := enrollAtBoot(enrollURLForLoopbackCP(t, cpAddr)); err != nil {
		t.Fatalf("first enrollment: %v", err)
	}
	saved, err := loadEnrollmentConfig()
	if err != nil {
		t.Fatal(err)
	}
	// The operator revokes the node and hands it a NEW token: that
	// re-enrollment must still happen, not be shadowed by the saved config.
	if err := globalClusterStore.RevokeNode(saved.NodeID, "admin", "test re-enrollment"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	oldCert, err := os.ReadFile(saved.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := enrollAtBoot(enrollURLForLoopbackCP(t, cpAddr))
	if err != nil || ec == nil {
		t.Fatalf("re-enrollment with a fresh token after revocation: cfg=%v err=%v", ec, err)
	}
	newCert, err := os.ReadFile(ec.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(newCert, oldCert) {
		t.Fatal("re-enrollment did not replace the node certificate")
	}
}

func TestEnrollAtBoot_FirstBootFailureStaysFatal(t *testing.T) {
	t.Chdir(t.TempDir()) // no saved enrollment here
	resetEnrollRateLimitForTest(t)
	cpAddr := startLoopbackEnrollCP(t)
	bogus := "culvert://enroll/" + cpAddr + "/not-a-real-token"
	if ec, err := enrollAtBoot(bogus); err == nil {
		t.Fatalf("a first boot with an invalid token must still fail startup, got cfg=%+v", ec)
	}
}

func TestEnrollAtBoot_IncompleteSavedEnrollmentStaysFatal(t *testing.T) {
	t.Chdir(t.TempDir())
	resetEnrollRateLimitForTest(t)
	cpAddr := startLoopbackEnrollCP(t)
	url := enrollURLForLoopbackCP(t, cpAddr)
	first, err := enrollAtBoot(url)
	if err != nil {
		t.Fatalf("first enrollment: %v", err)
	}
	// The saved config points at a key that is gone: nothing usable to fall
	// back to, so the refused re-enrollment must still stop startup.
	if err := os.Remove(first.KeyFile); err != nil {
		t.Fatal(err)
	}
	if ec, err := enrollAtBoot(url); err == nil {
		t.Fatalf("restart with an incomplete saved enrollment must stay fatal, got cfg=%v", ec)
	}
}
