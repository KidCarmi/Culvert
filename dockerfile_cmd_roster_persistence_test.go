package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// dockerfileRuntimeCMD returns the argv of the LAST CMD instruction in the
// shipped Dockerfile (the runtime stage's), in its exec (JSON array) form.
func dockerfileRuntimeCMD(t *testing.T) []string {
	t.Helper()
	var last string
	for _, ins := range dockerInstructions(readDockerfile(t)) {
		if len(ins) > 4 && strings.EqualFold(ins[:4], "CMD ") {
			last = strings.TrimSpace(ins[4:])
		}
	}
	if last == "" {
		t.Fatal("the Dockerfile has no CMD instruction")
	}
	var argv []string
	if err := json.Unmarshal([]byte(last), &argv); err != nil {
		t.Fatalf("the Dockerfile CMD is not an exec-form JSON array: %v (%q)", err, last)
	}
	return argv
}

// cmdFlagValue returns the value the argv passes for -name/--name ("" when
// the flag is absent, which is the binary's own default for -ui-users-file).
func cmdFlagValue(argv []string, name string) string {
	for i, a := range argv {
		a = strings.TrimLeft(a, "-")
		if a == name && i+1 < len(argv) {
			return argv[i+1]
		}
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
	}
	return ""
}

// TestDockerfileCMD_SetupAdminSurvivesRestart boots the admin roster the way
// the shipped image does when run with its own CMD (`docker run`, Kubernetes,
// any orchestrator that does not override the command), completes the
// first-run setup wizard, restarts, and requires the unauthenticated bootstrap
// window to stay CLOSED.
//
// That window grants unauthenticated RoleAdmin (setup_bootstrap_window.go).
// With no -ui-users-file the wizard's admin lived only in memory, so every
// container restart reopened it: measured with the real binary and the CMD's
// flags, an unauthenticated GET /api/policy went 401 → 200 across a restart
// (management-surface finding environment-and-deployment F2).
//
// The image's /data volume is mapped to a temp dir; nothing else is changed.
func TestDockerfileCMD_SetupAdminSurvivesRestart(t *testing.T) {
	argv := dockerfileRuntimeCMD(t)
	usersFile := cmdFlagValue(argv, "ui-users-file")
	if usersFile != "" && !strings.HasPrefix(usersFile, defaultDataDir+"/") {
		t.Fatalf("the image CMD's -ui-users-file %q is not under the %s volume, so it is lost on container recreate", usersFile, defaultDataDir)
	}
	hostPath := "" // what the CMD passes when it omits the flag
	if usersFile != "" {
		hostPath = filepath.Join(t.TempDir(), strings.TrimPrefix(usersFile, defaultDataDir+"/"))
	}
	auth := resolveAuthStartupConfig(0, 0, "", "", hostPath)

	orig := cfg
	t.Cleanup(func() {
		cfg = orig
		resetDurableSetupAnchorForTest()
	})
	boot := func() {
		cfg = &Config{cache: authCacheStore{entries: map[string]*authCacheEntry{}}}
		resetDurableSetupAnchorForTest()
		loadAuth(auth)
	}

	// First boot: a fresh install, so the wizard must be reachable.
	boot()
	if !bootstrapWindowOpen() {
		t.Fatal("premise broken: a fresh install must start with the bootstrap window open")
	}
	resetSetupLockout()
	t.Cleanup(resetSetupLockout)
	w := httptest.NewRecorder()
	apiSetupComplete(w, jsonReq(http.MethodPost, "/api/setup/complete", map[string]any{
		"user": "admin", "pass": "Str0ng!Passw0rd#2026",
	}))
	if w.Code != http.StatusOK {
		t.Fatalf("setup/complete = %d, want 200 (body=%q)", w.Code, w.Body.String())
	}

	// Restart: a new process with the same CMD and the same /data.
	boot()
	if bootstrapWindowOpen() {
		t.Fatalf("after a restart the bootstrap window is open again: unauthenticated requests get RoleAdmin "+
			"(image CMD -ui-users-file=%q; CMD=%q)", usersFile, argv)
	}
	if role, ok := cfg.UIUserRole("admin"); !ok || role != RoleAdmin {
		t.Fatalf("the setup admin did not survive the restart: role=%q present=%v", role, ok)
	}
}
