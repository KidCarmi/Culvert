package main

// dockerfile_cmd_idp_persistence_test.go — deployment-artifact contract: a
// proxy identity provider an admin enables on a container started with the
// image's own CMD is still there after a restart.
//
// Enabling a provider writes the durable proxy-authentication posture marker
// (proxy_auth_posture.go, ADR-0063) into the data directory BEFORE the profile
// is saved. The marker has a fixed name under /data; the profile is saved only
// where -idp-profiles-file points. docker-compose.yml and docker-compose.ha.yml
// pass that flag. The image CMD did not, so the marker survived a restart and
// the provider it was written for did not: the node came back "established, no
// usable provider" and refused every proxy request with 407 (SOCKS5: no
// acceptable method) until an admin configured the provider again, which the
// next restart undid again.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// TestDockerfileCMD_EnabledIdentityProviderSurvivesRestart boots the IdP
// registry the way the shipped image does when run with its own CMD (`docker
// run`, Kubernetes, any orchestrator that does not override the command),
// enables a provider through the admin API, restarts, and requires the node
// not to come back with proxy authentication established and nothing able to
// verify a credential.
//
// The image's /data volume is mapped to a temp dir; nothing else is changed.
func TestDockerfileCMD_EnabledIdentityProviderSurvivesRestart(t *testing.T) {
	argv := dockerfileRuntimeCMD(t)
	idpFile := cmdFlagValue(argv, "idp-profiles-file")
	if idpFile != "" && !strings.HasPrefix(idpFile, defaultDataDir+"/") {
		t.Fatalf("the image CMD's -idp-profiles-file %q is not under the %s volume, so it is lost on container recreate", idpFile, defaultDataDir)
	}

	// postureNode opens the marker where the binary keeps it: a fixed name in
	// the data directory, whatever the command line says.
	marker, _ := postureNode(t)
	hostPath := "" // what the CMD passes when it omits the flag
	if idpFile != "" {
		hostPath = filepath.Join(filepath.Dir(marker), strings.TrimPrefix(idpFile, defaultDataDir+"/"))
	}

	// First boot: the startup loader with exactly the flag value the CMD supplies.
	idpRegistry = &IdPRegistry{live: map[string]IdentityProvider{}}
	if err := idpRegistry.Load(hostPath); err != nil {
		t.Fatalf("registry load: %v", err)
	}
	completeProxyAuthPostureMigration()

	w := httptest.NewRecorder()
	apiIdPList(w, jsonReq(http.MethodPost, "/api/idp", enabledLDAPBody("Image CMD AD")))
	assertStatus(t, w, http.StatusOK)
	if !cfg.ProxyAuthEstablished() || !proxyAuthProviderUsable() {
		t.Fatalf("premise broken: enabling a provider must establish the posture with a usable provider (established=%v usable=%v)",
			cfg.ProxyAuthEstablished(), proxyAuthProviderUsable())
	}
	assertEstablishedOnDisk(t, marker, "identity provider activation")

	// Restart: a new process with the same CMD and the same /data.
	restartNode(t, marker, hostPath)
	if !cfg.ProxyAuthEstablished() {
		t.Fatal("premise broken: the posture marker is durable and must survive the restart")
	}
	if n := len(idpRegistry.All()); n != 1 || !proxyAuthProviderUsable() {
		t.Fatalf("after a restart proxy authentication is still required but the provider the admin enabled is gone "+
			"(%d profile(s), usable=%v): every proxy request is refused with 407 until it is configured again "+
			"(image CMD -idp-profiles-file=%q; CMD=%q)", n, proxyAuthProviderUsable(), idpFile, argv)
	}
}
