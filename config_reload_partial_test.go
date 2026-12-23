package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func configFileReloadRowAfter(t *testing.T, fc *FileConfig) OperatorContractCheck {
	t.Helper()
	recordConfigFileReloadApplied(applyHotReload(fc))
	return checkConfigFileReload()
}

// A reload held back by an HA write hold parses fine and changes nothing it
// distributes, so the row must not call it applied.
func TestConfigFileReload_HeldReloadIsNotReportedApplied(t *testing.T) {
	resetConfigFileReloadStateForTest(t)
	snapshotConnAndRateLimitGlobals(t)
	snapshotUpstreamProxyAndPool(t)
	newRevalFixture(t, revalStandby)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: the node must be revalidating (write hold)")
	}
	rl.Configure(60, time.Minute)
	limit := 120
	fc := &FileConfig{}
	fc.Security.RateLimitRPM = &limit
	fc.Security.RateLimit = limit

	c := configFileReloadRowAfter(t, fc)
	if rl.Limit() != 60 {
		t.Fatalf("setup: the hold did not hold the rate limit (%d)", rl.Limit())
	}
	if c.Status != diagWarn || !strings.Contains(c.Message, "previous values: rate limit.") {
		t.Fatalf("held reload: got %+v; want a warning naming only the rate limit", c)
	}

	// A file that sets nothing distributed lost nothing to the hold.
	if c := configFileReloadRowAfter(t, &FileConfig{}); c.Status != diagOK {
		t.Fatalf("nothing was held back, yet the row warns: %+v", c)
	}

	// Control: without the hold the same file applies and the row clears.
	globalHA.Stop()
	globalHA = &HAState{}
	globalHA.clearIntentUnknown()
	if c := configFileReloadRowAfter(t, fc); rl.Limit() != limit || c.Status != diagOK {
		t.Fatalf("control: limit = %d, row = %+v; want %d and OK", rl.Limit(), c, limit)
	}
}

// A policy file that will not load keeps the old rules and the old default
// action; both are named, and the file's content is not.
func TestConfigFileReload_UnloadablePolicyFileIsNamed(t *testing.T) {
	resetConfigFileReloadStateForTest(t)
	snapshotPolicyStoreForTest(t)
	bad := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(bad, []byte(`[{"s3cr3t-rule`), 0o600); err != nil {
		t.Fatal(err)
	}
	origDefault := defaultPolicyAction()
	t.Cleanup(func() { setDefaultPolicyAction(origDefault) })
	setDefaultPolicyAction("allow")
	before := defaultPolicyAction()
	fc := &FileConfig{DefaultAction: "deny"}
	fc.Proxy.PolicyFile = bad
	c := configFileReloadRowAfter(t, fc)
	if got := defaultPolicyAction(); got != before {
		t.Fatalf("setup: the default action changed to %q", got)
	}
	if c.Status != diagWarn || !strings.Contains(c.Message, "previous values: policy rules, default action.") {
		t.Fatalf("got %+v; want both settings named", c)
	}
	if strings.Contains(c.Message+c.OperatorAction, "s3cr3t") || strings.Contains(c.Message, bad) {
		t.Fatalf("the row leaks the file: %+v", c)
	}
}

// Rules saved in the GUI win over the file, so the file's rules are named.
func TestConfigFileReload_AdminOwnedRewriteRulesAreNamed(t *testing.T) {
	resetConfigFileReloadStateForTest(t)
	rewriteOwnershipFixture(t)
	if err := installRewriteRulesDurable([]RewriteRule{{Host: "admin-owned.example",
		RespSet: map[string]string{"X-Test": "1"}}}); err != nil {
		t.Fatal(err)
	}
	c := configFileReloadRowAfter(t, yamlRewriteReload())
	if c.Status != diagWarn || !strings.Contains(c.Message, "rewrite rules") {
		t.Fatalf("got %+v; want a warning naming the rewrite rules", c)
	}
}

// Every distributed setting is named when set, and none when unset.
func TestDistributedReloadSettings(t *testing.T) {
	if got := distributedReloadSettings(&FileConfig{}); len(got) != 0 {
		t.Fatalf("empty file: %v", got)
	}
	zero := 0
	fc := &FileConfig{DefaultAction: "allow", Rewrite: make([]RewriteRule, 1)}
	fc.Proxy.Blocklist, fc.Proxy.PolicyFile = "b", "p"
	fc.Security.RateLimitRPM, fc.Security.IPFilterMode = &zero, "block"
	want := []string{"blocklist", "policy rules", "default action", "rate limit", "IP filter mode", "rewrite rules"}
	if got := distributedReloadSettings(fc); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
