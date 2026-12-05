package status

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"culvert-maint/internal/config"
	"culvert-maint/internal/runtimehealth"
	"culvert-maint/internal/server"
)

func loadPolicyConfig(t *testing.T, extra string) *config.Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	body := "compose_project_dir = \"/srv/culvert\"\nallow_peers = [\"culvert-cp\"]\n" + extra
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatalf("Load %q: %v", extra, err)
	}
	return cfg
}

// TestPolicyStatus_FromLoadedConfig: absent, explicit and off modes, the
// converge default of resume_interrupted_gate and its explicit false
// override. Each effective value is the field config.Load resolved; this
// test states only what an operator should read.
func TestPolicyStatus_FromLoadedConfig(t *testing.T) {
	set := func(c, e, s string) server.PolicySetting {
		return server.PolicySetting{Configured: c, Effective: e, Source: s}
	}
	for _, tc := range []struct {
		extra                      string
		reconcile, resume, iv, rec server.PolicySetting
	}{
		{"", set("", "converge", "default"), set("", "true", "default"), set("", "off", "default"), set("", "off", "default")},
		{"reconcile_on_startup = \"off\"", set("off", "off", "config"), set("", "false", "default"), set("", "off", "default"), set("", "off", "default")},
		{"reconcile_on_startup = \"converge\"", set("converge", "converge", "config"), set("", "true", "default"), set("", "off", "default"), set("", "off", "default")},
		{"resume_interrupted_gate = false", set("", "converge", "default"), set("false", "false", "config"), set("", "off", "default"), set("", "off", "default")},
		{"reconcile_on_startup = \"off\"\nresume_interrupted_gate = false", set("off", "off", "config"), set("false", "false", "config"), set("", "off", "default"), set("", "off", "default")},
		{"runtime_health_interval = \"0\"", set("", "converge", "default"), set("", "true", "default"), set("0", "off", "config"), set("", "off", "default")},
		{"runtime_health_interval = \"300s\"\nruntime_recovery = \"restore_last_gated\"", set("", "converge", "default"), set("", "true", "default"), set("300s", "5m0s", "config"), set("restore_last_gated", "restore_last_gated", "config")},
		{"runtime_health_interval = \"2m\"\nruntime_recovery = \"off\"", set("", "converge", "default"), set("", "true", "default"), set("2m", "2m0s", "config"), set("off", "off", "config")},
	} {
		cfg := loadPolicyConfig(t, tc.extra)
		got := policyStatus(cfg)
		if got.ReconcileOnStartup != tc.reconcile || got.ResumeInterruptedGate != tc.resume || got.RuntimeHealthInterval != tc.iv || got.RuntimeRecovery != tc.rec {
			t.Errorf("%q:\n got %+v\nwant reconcile %+v resume %+v interval %+v recovery %+v", tc.extra, got, tc.reconcile, tc.resume, tc.iv, tc.rec)
		}
		// The effective resume value is the field the startup reconcile reads
		// (server/startup_reconcile.go: s.opts.Cfg.ResumeInterruptedGate).
		if got.ResumeInterruptedGate.Effective != map[bool]string{true: "true", false: "false"}[cfg.ResumeInterruptedGate] {
			t.Errorf("%q: resume effective %q disagrees with cfg.ResumeInterruptedGate %v", tc.extra, got.ResumeInterruptedGate.Effective, cfg.ResumeInterruptedGate)
		}
		if got.ConfigDigest != cfg.Digest || !strings.HasPrefix(got.ConfigDigest, "sha256:") {
			t.Errorf("%q: config_digest %q, want the Load digest %q", tc.extra, got.ConfigDigest, cfg.Digest)
		}
		if got.AgentVersion != server.Version {
			t.Errorf("agent_version %q, want %q", got.AgentVersion, server.Version)
		}
	}
}

// TestSnapshot_PolicyIsTheLiveConfig: the provider reads the Config it was
// given (the same pointer main wires into the server), not a copy taken at
// construction, and the JSON block is the closed set: four keys, a digest, a
// version and the host's policy_lock (milestone 2), and no host-trust key.
// The overlay block is added by the server (PolicyState.Decorate), not here.
func TestSnapshot_PolicyIsTheLiveConfig(t *testing.T) {
	p := newProvider(t, fakeBin(t), config.PrivilegeSudoers)
	p.cfg.ReconcileOnStartup, p.cfg.ResumeInterruptedGate = config.ReconcileConverge, true
	st, err := p.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Policy == nil || st.Policy.ResumeInterruptedGate.Effective != "true" {
		t.Fatalf("policy = %+v, want resume effective true", st.Policy)
	}
	p.cfg.ResumeInterruptedGate = false
	if st, err = p.Snapshot(context.Background()); err != nil || st.Policy.ResumeInterruptedGate.Effective != "false" {
		t.Fatalf("after the Config changed: policy = %+v err=%v, want resume effective false (a copy, not the live Config)", st.Policy, err)
	}
	raw, err := json.Marshal(st.Policy)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	want := []string{"agent_version", "config_digest", "reconcile_on_startup", "resume_interrupted_gate", "runtime_health_interval", "runtime_recovery", "policy_lock"}
	if len(m) != len(want) {
		t.Errorf("policy keys = %d (%s), want exactly %v", len(m), raw, want)
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			t.Errorf("policy lacks %q", k)
		}
	}
	for _, forbidden := range []string{"allow_peers", "socket", "state_dir", "compose", "health_base_url", "health_path", "ready_path", "interrupted_settle"} {
		if strings.Contains(string(raw), forbidden) {
			t.Errorf("policy carries host-trust key %q: %s", forbidden, raw)
		}
	}
}

// TestPolicyStatus_ReportsWorkersThatDidNotStart (ASTRA on #2183): with
// runtime_health_interval and runtime_recovery configured on but the runtime
// health store not opened (openRuntimeHealth left the provider unwired), the
// policy block must report what runs (off, with the reason), never the
// configured intent. Wired, it reports the configured values and no reason.
func TestPolicyStatus_ReportsWorkersThatDidNotStart(t *testing.T) {
	cfg := loadPolicyConfig(t, "runtime_health_interval = \"1m\"\nruntime_recovery = \"restore_last_gated\"\n")
	var st server.Status
	(&Provider{cfg: cfg}).addPolicy(&st)
	hi, rr := st.Policy.RuntimeHealthInterval, st.Policy.RuntimeRecovery
	if hi.Effective != server.PolicyIntervalOff || hi.Reason != server.PolicyReasonRuntimeHealthUnavailable {
		t.Errorf("interval with no store: effective=%q reason=%q, want off/%s", hi.Effective, hi.Reason, server.PolicyReasonRuntimeHealthUnavailable)
	}
	if rr.Effective != string(config.RecoveryOff) || rr.Reason != server.PolicyReasonRuntimeHealthUnavailable {
		t.Errorf("recovery with no tracker: effective=%q reason=%q, want off/%s", rr.Effective, rr.Reason, server.PolicyReasonRuntimeHealthUnavailable)
	}
	if hi.Configured != "1m" || rr.Configured != "restore_last_gated" {
		t.Errorf("configured values must still be reported: %q %q", hi.Configured, rr.Configured)
	}

	var wired server.Status
	p := (&Provider{cfg: cfg}).WithRuntimeRecovery(server.NewRuntimeRecoveryTracker(), string(cfg.RuntimeRecovery))
	hs, err := runtimehealth.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p.WithRuntimeHealth(hs, cfg.RuntimeHealthInterval)
	p.addPolicy(&wired)
	if got := wired.Policy.RuntimeHealthInterval; got.Effective != "1m0s" || got.Reason != "" {
		t.Errorf("wired interval: %+v", got)
	}
	if got := wired.Policy.RuntimeRecovery; got.Effective != "restore_last_gated" || got.Reason != "" {
		t.Errorf("wired recovery: %+v", got)
	}
}
