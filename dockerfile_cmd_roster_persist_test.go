package main

// dockerfile_cmd_roster_persist_test.go: the image's default CMD must
// persist the admin roster.
//
// `-ui-users-file` is CLI-only (auth_startup_config.go: no FileConfig
// counterpart) and defaults to "" (main.go parseFlags). With it unset the
// roster lives in memory only, and setup_bootstrap_window.go's durable
// backstop has no file to consult: after ANY restart (redeploy, OOM, host
// reboot) cfg.IsConfigured() is false, durableSetupComplete() is false, and
// uiAuthMiddleware again grants unauthenticated RoleAdmin to every request
// while /api/setup/complete accepts a new admin from whoever arrives first.
//
// docker-compose.yml and docker-compose.ha.yml both pass
// `-ui-users-file /data/ui_users.json`. The Dockerfile's own CMD (what a bare
// `docker run -v culvert_data:/data culvert/proxy:pinned` runs, and the form
// the Dockerfile's comments document) did not, so the image's default
// deployment reopened the first-run wizard on every restart even though /data
// is a declared persistent VOLUME.
//
// The test feeds the Dockerfile's real CMD tokens through the real parseFlags,
// so it asserts what the binary resolves rather than a string match.

import (
	"flag"
	"os"
	"path"
	"strings"
	"testing"
)

// dockerfileVolumes returns the paths the Dockerfile declares as VOLUMEs.
func dockerfileVolumes(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "VOLUME") {
			continue
		}
		rest := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "VOLUME")), "[]")
		for _, f := range strings.Split(rest, ",") {
			if v := strings.Trim(strings.TrimSpace(f), `"`); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// resolveUIUsersFileFromArgv runs argv through the real parseFlags on a fresh
// flag set and returns the resolved -ui-users-file value.
func resolveUIUsersFileFromArgv(t *testing.T, argv []string) string {
	t.Helper()
	origArgs, origCommandLine := os.Args, flag.CommandLine
	t.Cleanup(func() {
		os.Args = origArgs
		flag.CommandLine = origCommandLine
	})
	flag.CommandLine = flag.NewFlagSet("culvert", flag.ContinueOnError)
	os.Args = append([]string{"culvert"}, argv...)
	s := &startupState{}
	parseFlags(s)
	return *s.uiUsersFile
}

func TestDockerfileCMD_PersistsAdminRosterOnTheDataVolume(t *testing.T) {
	_, cmd := dockerfileArgv(t)
	if len(cmd) == 0 {
		t.Fatal("Dockerfile declares no exec-form CMD; re-derive this gate before deleting it")
	}

	got := resolveUIUsersFileFromArgv(t, cmd)
	if got == "" {
		t.Fatalf("the image's default CMD resolves -ui-users-file to \"\": the admin roster is in-memory only, "+
			"so every container restart reopens the unauthenticated first-run setup window "+
			"(bootstrapWindowOpen). CMD = %q", cmd)
	}

	vols := dockerfileVolumes(t)
	onVolume := false
	for _, v := range vols {
		if strings.HasPrefix(path.Clean(got), path.Clean(v)+"/") {
			onVolume = true
		}
	}
	if !onVolume {
		t.Errorf("-ui-users-file %q is not under a declared VOLUME %q: the roster would not survive container replacement", got, vols)
	}

	// Same path as the shipped compose stack, so moving an existing
	// `docker run` deployment onto docker-compose.yml with the same /data
	// volume keeps its admin accounts.
	for _, s := range parseComposeFile(t, "docker-compose.yml") {
		if s.name != "proxy" {
			continue
		}
		argv, _ := s.tokens("command")
		if want := resolveUIUsersFileFromArgv(t, argv); want != got {
			t.Errorf("Dockerfile CMD -ui-users-file = %q, docker-compose.yml proxy uses %q", got, want)
		}
	}
}

// Negative control: the pre-fix CMD (no -ui-users-file) must be caught, so the
// gate cannot pass vacuously if parsing stops seeing the flag.
func TestDockerfileCMD_RosterGateRejectsPreFixCMD(t *testing.T) {
	preFix := []string{
		"-port", "8080", "-ui-port", "9090",
		"-ca-path", "/data/ca.bundle",
		"-policy", "/data/policy.json",
		"-logfile", "/data/proxy.log",
		"-audit-log", "/data/audit.jsonl",
		"-geoip-db", "/app/GeoLite2-Country.mmdb",
		"-yara-rules-dir", "/app/yara",
		"-threat-feed-db", "/data/threatfeeds.json",
	}
	if got := resolveUIUsersFileFromArgv(t, preFix); got != "" {
		t.Fatalf("pre-fix CMD resolved -ui-users-file to %q; expected \"\" (the gate's premise no longer holds)", got)
	}
}
