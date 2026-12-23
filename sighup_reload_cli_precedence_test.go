package main

// A SIGHUP reload keeps the documented precedence of start-up: a CLI flag
// overrides the matching config.yaml value (config.example.yaml header, README
// "Key CLI flags"). These tests drive the reload the way the process does, from
// the start-up flag state through installSignalHandlers' SIGHUP loop.

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// cliPrecedenceState is the start-up state of a process launched with a config
// file and no overriding flag. Tests set the flags they are about.
func cliPrecedenceState(t *testing.T, yaml string) *startupState {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	var blockFile, policyFile, ipMode string
	var rpm, rpmDeprecated int
	return &startupState{
		configPath: &path, blockFile: &blockFile, policyFile: &policyFile, ipMode: &ipMode,
		rateLimitRPM: &rpmDeprecated, rateLimitRPMCanonical: &rpm,
	}
}

// deliverSIGHUP runs the production reload once and returns after it finished.
// No process signal is raised: the value goes into the channel signal.Notify
// would fill. The channel holds one value and the loop ignores anything that
// is not SIGHUP, so the second SIGUSR1 can be sent only after the loop took the
// first one, that is after the reload returned.
func deliverSIGHUP(t *testing.T, s *startupState) {
	t.Helper()
	prevCtx := appLifecycleCtx
	ctx, cancel := context.WithCancel(context.Background())
	appLifecycleCtx = ctx
	quit, sighup := installSignalHandlers(s)
	defer func() {
		signal.Stop(quit)
		signal.Stop(sighup)
		cancel()
		appLifecycleCtx = prevCtx
	}()
	for _, sig := range []os.Signal{syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR1} {
		select {
		case sighup <- sig:
		case <-time.After(30 * time.Second):
			t.Fatal("the SIGHUP loop did not finish the reload")
		}
	}
}

func writePolicyFileForReload(t *testing.T, path, ruleName string) {
	t.Helper()
	body := fmt.Sprintf(`[{"priority":1,"name":%q,"destFqdn":"%s.example","action":"Drop"}]`, ruleName, ruleName)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Rebinding is the lasting half of the defect: every later admin edit was saved
// to the config.yaml path, and the next start loaded the flag's path without it.
func TestSIGHUPReload_CLIPolicyAndBlocklistPathsWin(t *testing.T) {
	rc6Fixture(t)
	snapshotPolicyStoreForTest(t)
	prevBL := bl
	bl = blocklist.New()
	t.Cleanup(func() { bl = prevBL })

	dir := t.TempDir()
	cliPolicy, yamlPolicy := filepath.Join(dir, "cli-policy.json"), filepath.Join(dir, "yaml-policy.json")
	cliList, yamlList := filepath.Join(dir, "cli-blocklist.txt"), filepath.Join(dir, "yaml-blocklist.txt")
	writePolicyFileForReload(t, cliPolicy, "cli-rule")
	writePolicyFileForReload(t, yamlPolicy, "yaml-rule")
	for path, host := range map[string]string{cliList: "cli-blocked.example\n", yamlList: "yaml-blocked.example\n"} {
		if err := os.WriteFile(path, []byte(host), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	s := cliPrecedenceState(t, fmt.Sprintf("proxy:\n  policy_file: %q\n  blocklist: %q\n", yamlPolicy, yamlList))
	*s.policyFile, *s.blockFile = cliPolicy, cliList
	if err := policyStore.Load(cliPolicy); err != nil { // as initPolicy
		t.Fatal(err)
	}
	if err := bl.Load(cliList); err != nil { // as initBlocklist
		t.Fatal(err)
	}
	// An on-disk edit of the effective files is still picked up by the reload.
	writePolicyFileForReload(t, cliPolicy, "cli-rule-edited")
	if err := os.WriteFile(cliList, []byte("cli-blocked.example\ncli-added.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	deliverSIGHUP(t, s)

	if rules := policyStore.List(); len(rules) != 1 || rules[0].Name != "cli-rule-edited" {
		t.Errorf("after the reload the policy is %+v, want the edited rule of the -policy file", rules)
	}
	if policyStore.path != cliPolicy {
		t.Errorf("the reload rebound the policy store to %q: admin edits are lost at the next start, which loads -policy %q", policyStore.path, cliPolicy)
	}
	if !bl.IsBlocked("cli-blocked.example") || !bl.IsBlocked("cli-added.example") || bl.IsBlocked("yaml-blocked.example") {
		t.Errorf("after the reload the blocklist is %v, want the hosts of the -blocklist file", bl.List())
	}
}

func TestSIGHUPReload_CLIRateLimitAndIPFilterModeWin(t *testing.T) {
	const yaml = "security:\n  rate_limit_rpm: 0\n  ip_filter_mode: block\n"
	for _, tc := range []struct {
		name  string
		flag  func(*startupState)
		yaml  string
		start int // the limit start-up resolves from the flag
	}{
		{"canonical flag", func(s *startupState) { *s.rateLimitRPMCanonical, s.rateLimitRPMCanonicalSet = 200, true }, yaml, 200},
		{"deprecated flag", func(s *startupState) { *s.rateLimitRPM, s.rateLimitRPMFlagSet = 200, true }, yaml, 200},
		// An explicit 0 is a set flag for these two (parseFlags, flag.Visit).
		{
			"explicit zero",
			func(s *startupState) { s.rateLimitRPMCanonicalSet = true },
			"security:\n  rate_limit: 90\n  ip_filter_mode: block\n", 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc6Fixture(t)
			s := cliPrecedenceState(t, tc.yaml)
			tc.flag(s)
			*s.ipMode = "allow"
			rl.Configure(tc.start, time.Minute) // as start-up
			ipf.SetMode("allow")

			deliverSIGHUP(t, s)

			if rl.Enabled() != (tc.start > 0) || (tc.start > 0 && rl.Limit() != tc.start) {
				t.Errorf("after the reload the rate limit is enabled=%t limit=%d, the command line sets %d", rl.Enabled(), rl.Limit(), tc.start)
			}
			if ipf.Mode() != "allow" {
				t.Errorf("after the reload the IP filter mode is %q, the command line sets \"allow\"", ipf.Mode())
			}
		})
	}
}

// Control: with no overriding flag the reload applies config.yaml as before.
func TestSIGHUPReload_YAMLAppliesWithoutCLIFlags(t *testing.T) {
	rc6Fixture(t)
	snapshotPolicyStoreForTest(t)
	policyPath := filepath.Join(t.TempDir(), "yaml-policy.json")
	writePolicyFileForReload(t, policyPath, "yaml-rule")
	s := cliPrecedenceState(t, fmt.Sprintf("proxy:\n  policy_file: %q\nsecurity:\n  rate_limit_rpm: 75\n  ip_filter_mode: block\n", policyPath))
	rl.Configure(200, time.Minute)
	ipf.SetMode("")

	deliverSIGHUP(t, s)

	if rules := policyStore.List(); len(rules) != 1 || rules[0].Name != "yaml-rule" {
		t.Errorf("the reload did not load policy_file: %+v", rules)
	}
	if rl.Limit() != 75 || ipf.Mode() != "block" {
		t.Errorf("the reload left rate limit %d / IP filter mode %q, config.yaml sets 75 / \"block\"", rl.Limit(), ipf.Mode())
	}
}
