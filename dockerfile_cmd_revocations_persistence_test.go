package main

// dockerfile_cmd_revocations_persistence_test.go — deployment-artifact
// contract: an admin logout on a container started with the image's own CMD
// stays in force across a restart when the session signing key is stable.
//
// docs/operator/session-revocation.md §3 states the coupling: a stable signing
// key lets a cookie outlive a restart, so the revocation list has to outlive it
// too, or "a revoked session comes back". docker-compose.yml and
// docker-compose.ha.yml opt in (TestShippedComposeWithSessionSecretPersistsRevocations).
// The image CMD did not, while two supported ways of getting a stable key need
// no change to the command at all: `-e CULVERT_SESSION_SECRET=...`, and
// rotating the key in the admin UI, which persists it to /data/.session_secret.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/session"
)

// TestDockerfileCMD_LogoutSurvivesRestartWithStableSessionKey starts the
// session slice the way the shipped image does when run with its own CMD
// (`docker run`, Kubernetes, any orchestrator that does not override the
// command) and a stable CULVERT_SESSION_SECRET, logs an admin out, restarts,
// and requires the logged-out cookie to stay refused.
//
// The image's /data volume is mapped to a temp dir; nothing else is changed.
func TestDockerfileCMD_LogoutSurvivesRestartWithStableSessionKey(t *testing.T) {
	argv := dockerfileRuntimeCMD(t)
	revFile := cmdFlagValue(argv, "revocations-file")
	if revFile != "" && !strings.HasPrefix(revFile, defaultDataDir+"/") {
		t.Fatalf("the image CMD's -revocations-file %q is not under the %s volume, so it is lost on container recreate", revFile, defaultDataDir)
	}
	hostPath := "" // what the CMD passes when it omits the flag
	if revFile != "" {
		hostPath = filepath.Join(t.TempDir(), strings.TrimPrefix(revFile, defaultDataDir+"/"))
	}

	withChaos68Revocations(t)
	resetSessionStartupGlobals(t)
	ensureSessionStartupTestLogger(t)
	origKey := session.SigningKey()
	t.Cleanup(func() { session.SetSigningKey(origKey) })
	// The same key on both boots: the deployment this contract is about.
	t.Setenv("CULVERT_SESSION_SECRET", strings.Repeat("3c", 32)) // test-only

	// boot is one process start: empty in-memory revocation state, then the
	// startup loader with exactly the flag value the CMD supplies.
	boot := func() {
		t.Cleanup(sessionRevoked.SwapForTest())
		session.SetRevocationsPath("")
		if err := loadSession(resolveSessionStartupConfig(&FileConfig{}, hostPath, 0)); err != nil {
			t.Fatalf("loadSession: %v", err)
		}
	}

	boot()
	value, _ := logoutTestSession(t, "image-cmd-logout")
	if _, err := decodeSession(value); err != nil {
		t.Fatalf("premise broken: a freshly minted session must decode, got %v", err)
	}
	req := logoutRequestWithCookie(uiSessionCookieName, value)
	req.Method = http.MethodPost
	apiAuthLogout(httptest.NewRecorder(), req)
	if _, err := decodeSession(value); err == nil {
		t.Fatal("premise broken: the logged-out cookie still decodes before any restart")
	}

	// Restart: a new process with the same CMD, the same /data and the same key.
	boot()
	if _, err := decodeSession(value); err == nil {
		t.Fatalf("after a restart the logged-out admin cookie is accepted again: the signing key is unchanged "+
			"and the revocation was only in memory (image CMD -revocations-file=%q; CMD=%q)", revFile, argv)
	}
}
