package main

// policy_status_test.go — GET /v1/status `policy` (owner decision D3:
// customer-facing recovery-policy visibility, read-only) against the real
// agent binary and a real config file. The point is the data path: the
// effective resume_interrupted_gate the status reports must be the one the
// startup reconcile acted on, so each case also asserts what the reconcile
// did with an interrupted gate.

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strings"
	"testing"
)

type policySettingView struct {
	Configured *string `json:"configured"`
	Effective  string  `json:"effective"`
	Source     string  `json:"source"`
}

type policyView struct {
	Policy *struct {
		ConfigDigest          string            `json:"config_digest"`
		AgentVersion          string            `json:"agent_version"`
		ReconcileOnStartup    policySettingView `json:"reconcile_on_startup"`
		ResumeInterruptedGate policySettingView `json:"resume_interrupted_gate"`
		RuntimeHealthInterval policySettingView `json:"runtime_health_interval"`
		RuntimeRecovery       policySettingView `json:"runtime_recovery"`
	} `json:"policy"`
}

// wantSetting checks one key. configured "" means the key must be reported
// as absent from config.toml.
func wantSetting(t *testing.T, key string, got policySettingView, configured, effective, source string) {
	t.Helper()
	switch {
	case configured == "" && got.Configured != nil:
		t.Errorf("%s: configured = %q, want absent", key, *got.Configured)
	case configured != "" && (got.Configured == nil || *got.Configured != configured):
		t.Errorf("%s: configured = %v, want %q", key, got.Configured, configured)
	}
	if got.Effective != effective || got.Source != source {
		t.Errorf("%s: effective %q source %q, want %q / %q", key, got.Effective, got.Source, effective, source)
	}
}

func (r *crashRig) policy() policyView {
	r.t.Helper()
	var v policyView
	if code := r.get("/v1/status", &v); code != http.StatusOK || v.Policy == nil {
		r.t.Fatalf("GET /v1/status: HTTP %d, policy %v", code, v.Policy)
	}
	raw, err := os.ReadFile(r.cfgPath)
	if err != nil {
		r.t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if want := "sha256:" + hex.EncodeToString(sum[:]); v.Policy.ConfigDigest != want {
		r.t.Errorf("config_digest = %q, want %q (the bytes the agent loaded)", v.Policy.ConfigDigest, want)
	}
	if v.Policy.AgentVersion == "" {
		r.t.Error("policy.agent_version is empty")
	}
	return v
}

// TestPolicyStatus_ExplicitOff: the rig's own config sets
// reconcile_on_startup = "off" and nothing else of the policy.
func TestPolicyStatus_ExplicitOff(t *testing.T) {
	r := newCrashRig(t)
	r.start()
	p := r.policy().Policy
	wantSetting(t, "reconcile_on_startup", p.ReconcileOnStartup, "off", "off", "config")
	wantSetting(t, "resume_interrupted_gate", p.ResumeInterruptedGate, "", "false", "default")
	wantSetting(t, "runtime_health_interval", p.RuntimeHealthInterval, "", "off", "default")
	wantSetting(t, "runtime_recovery", p.RuntimeRecovery, "", "off", "default")
}

// TestPolicyStatus_ResumeIsWhatTheReconcileRan: an upgrade killed after `up`
// and before its gate. By default (no reconcile_on_startup, no
// resume_interrupted_gate) the status says resume is on by default, and the
// reconcile did resume the gate. With the explicit override false the status
// says so, and the reconcile reported the target instead.
func TestPolicyStatus_ResumeIsWhatTheReconcileRan(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		resumeOff             bool
		wantResume, wantCfg   string
		wantSource, wantRecon string
	}{
		{"default", false, "true", "", "default", "target_gate_not_begun"},
		{"explicit_false", true, "false", "false", "config", "target_live_ungated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCrashRig(t)
			r.start()
			opID := r.crashAt("up_after:1")
			raw, err := os.ReadFile(r.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			cfg := strings.Replace(string(raw), "reconcile_on_startup = \"off\"\n", "", 1)
			if strings.Contains(cfg, "reconcile_on_startup") {
				t.Fatal("the rig's config still names reconcile_on_startup: the test proves nothing")
			}
			if err := os.WriteFile(r.cfgPath, []byte(cfg), 0o600); err != nil { // #nosec G703 -- test-owned temp dir
				t.Fatal(err)
			}
			if tc.resumeOff {
				r.resumeOff()
			}
			r.clearCalls()
			r.start()
			v := r.waitReconcile()
			if len(v.Reconcile.Records) != 1 || v.Reconcile.Records[0].OpID != opID || v.Reconcile.Records[0].Reason != tc.wantRecon {
				t.Fatalf("reconcile records = %+v, want one for %s with reason %s", v.Reconcile.Records, opID, tc.wantRecon)
			}
			p := r.policy().Policy
			wantSetting(t, "reconcile_on_startup", p.ReconcileOnStartup, "", "converge", "default")
			wantSetting(t, "resume_interrupted_gate", p.ResumeInterruptedGate, tc.wantCfg, tc.wantResume, tc.wantSource)
		})
	}
}
