package main

// policy_overlay_test.go — the recovery-policy write path (owner decision D3,
// milestone 2) against the REAL agent binary: a write through PUT /v1/policy
// changes nothing in the running agent and is reported pending; the next start
// of the binary applies it, and the startup reconcile, the runtime health
// observer and the runtime recovery act on the new values
// (docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md §8.5, §8.6).

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type overlayPolicyView struct {
	Policy *struct {
		PolicyLock bool `json:"policy_lock"`
		Overlay    *struct {
			State    string `json:"state"`
			Revision uint64 `json:"revision"`
			Reason   string `json:"reason"`
		} `json:"overlay"`
		ReconcileOnStartup    overlaySettingView `json:"reconcile_on_startup"`
		ResumeInterruptedGate overlaySettingView `json:"resume_interrupted_gate"`
		RuntimeHealthInterval overlaySettingView `json:"runtime_health_interval"`
		RuntimeRecovery       overlaySettingView `json:"runtime_recovery"`
	} `json:"policy"`
	RuntimeHealth *struct {
		IntervalSeconds int64 `json:"interval_seconds"`
	} `json:"runtime_health"`
	RuntimeRecovery *struct {
		Policy string `json:"policy"`
	} `json:"runtime_recovery"`
}

type overlaySettingView struct {
	Effective string `json:"effective"`
	Source    string `json:"source"`
	Pending   string `json:"pending"`
}

func (r *crashRig) overlayPolicy() overlayPolicyView {
	r.t.Helper()
	var v overlayPolicyView
	if code := r.get("/v1/status", &v); code != http.StatusOK || v.Policy == nil {
		r.t.Fatalf("GET /v1/status: HTTP %d, policy %v", code, v.Policy)
	}
	return v
}

// putPolicy sends PUT /v1/policy over the real socket.
func (r *crashRig) putPolicy(body string) (status int, out map[string]any) {
	r.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, "http://agent/v1/policy", bytes.NewReader([]byte(body)))
	if err != nil {
		r.t.Fatal(err)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		r.t.Fatalf("PUT /v1/policy: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// dropConfigKey removes a `key = ...` line from the rig's config.toml.
func (r *crashRig) dropConfigKey(key string) {
	r.t.Helper()
	raw, err := os.ReadFile(r.cfgPath)
	if err != nil {
		r.t.Fatal(err)
	}
	var keep []string
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, key+" ") {
			keep = append(keep, line)
		}
	}
	if err := os.WriteFile(r.cfgPath, []byte(strings.Join(keep, "\n")), 0o600); err != nil { // #nosec G703 -- test-owned temp dir
		r.t.Fatal(err)
	}
}

func (r *crashRig) agentAudits(kind string) int {
	r.t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.state, "audit.jsonl")) // #nosec G304 -- test-owned temp dir
	if err != nil {
		r.t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(raw), "\n") {
		var e struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal([]byte(line), &e) == nil && e.Kind == kind {
			n++
		}
	}
	return n
}

// TestPolicyOverlay_ReconcileActsOnTheNextStart (§8.5): an upgrade killed
// after `up` and before its gate. With resume_interrupted_gate on by default
// the reconcile would resume the gate (TestPolicyStatus_ResumeIsWhatTheReconcileRan,
// "default"). The console writes resume_interrupted_gate = false before the
// crash: the running agent is unchanged and reports it pending; the next
// start of the binary applies it, and the reconcile reports the target
// instead of resuming it, exactly as the config.toml override does.
func TestPolicyOverlay_ReconcileActsOnTheNextStart(t *testing.T) {
	r := newCrashRig(t)
	r.dropConfigKey("reconcile_on_startup") // default converge, not pinned
	r.start()
	code, resp := r.putPolicy(`{"expected_revision":0,"set":{"resume_interrupted_gate":"false"},"request_id":"01JDQ7Z5ZK8Q3W4E5R6T7Y8V01","claimed_actor":{"user":"alice","source":"culvert-admin"}}`)
	if code != http.StatusOK {
		t.Fatalf("PUT /v1/policy: HTTP %d %v; agent output:\n%s", code, resp, r.logs.String())
	}
	p := r.overlayPolicy().Policy
	if p.ResumeInterruptedGate.Effective != "true" || p.ResumeInterruptedGate.Pending != "false" || p.Overlay == nil || p.Overlay.State != "pending" {
		t.Fatalf("before the restart: resume %+v overlay %+v, want effective true pending false", p.ResumeInterruptedGate, p.Overlay)
	}
	opID := r.crashAt("up_after:1")
	r.clearCalls()
	r.start()
	v := r.waitReconcile()
	if len(v.Reconcile.Records) != 1 || v.Reconcile.Records[0].OpID != opID || v.Reconcile.Records[0].Reason != "target_live_ungated" {
		t.Fatalf("reconcile records = %+v, want one for %s reported target_live_ungated (resume off from the overlay)", v.Reconcile.Records, opID)
	}
	p = r.overlayPolicy().Policy
	if p.ResumeInterruptedGate.Effective != "false" || p.ResumeInterruptedGate.Source != "overlay" || p.ResumeInterruptedGate.Pending != "" {
		t.Errorf("after the restart: resume %+v, want effective false from the overlay", p.ResumeInterruptedGate)
	}
	if p.Overlay == nil || p.Overlay.State != "applied" || p.Overlay.Revision != 1 {
		t.Errorf("overlay = %+v, want applied revision 1", p.Overlay)
	}
	if n := r.agentAudits("policy.applied"); n != 1 {
		t.Errorf("%d policy.applied entries, want 1", n)
	}
	// A further start with the same overlay does not audit it again.
	r.kill()
	r.start()
	if n := r.agentAudits("policy.applied"); n != 1 {
		t.Errorf("after another start: %d policy.applied entries, want 1", n)
	}
}

// TestPolicyOverlay_ObserverAndRecoveryActOnTheNextStart (§8.5): the observer
// and the recovery are wired at start from the merged values.
func TestPolicyOverlay_ObserverAndRecoveryActOnTheNextStart(t *testing.T) {
	r := newCrashRig(t)
	r.start()
	code, resp := r.putPolicy(`{"expected_revision":0,"set":{"runtime_health_interval":"1m","runtime_recovery":"restore_last_gated"},"request_id":"01JDQ7Z5ZK8Q3W4E5R6T7Y8V02"}`)
	if code != http.StatusOK {
		t.Fatalf("PUT /v1/policy: HTTP %d %v", code, resp)
	}
	if v := r.overlayPolicy(); v.RuntimeHealth != nil || v.RuntimeRecovery != nil {
		t.Fatalf("the running agent started a worker on a pending value: %+v %+v", v.RuntimeHealth, v.RuntimeRecovery)
	}
	r.kill()
	r.start()
	v := r.overlayPolicy()
	if v.RuntimeHealth == nil || v.RuntimeHealth.IntervalSeconds != 60 {
		t.Errorf("observer not running every 60s after the restart: %+v", v.RuntimeHealth)
	}
	if v.RuntimeRecovery == nil || v.RuntimeRecovery.Policy != "restore_last_gated" {
		t.Errorf("recovery not running after the restart: %+v", v.RuntimeRecovery)
	}
	if s := v.Policy.RuntimeHealthInterval; s.Effective != "1m0s" || s.Source != "overlay" {
		t.Errorf("interval = %+v", s)
	}
}

// TestPolicyOverlay_InvalidAtStart (§8.6, owner question Q2 decided): an
// overlay that does not decode is ignored as a whole. The agent serves, with
// config.toml's values, reports the overlay invalid with a fixed reason, and
// audits that once however often it restarts.
func TestPolicyOverlay_InvalidAtStart(t *testing.T) {
	r := newCrashRig(t)
	if err := os.MkdirAll(filepath.Join(r.state, "policy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.state, "policy", "overlay.json"), []byte(`{"schema":1,"revision":2,"keys":{"allow_peers":"0"},"request_id":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.start()
	p := r.overlayPolicy().Policy
	if p.Overlay == nil || p.Overlay.State != "invalid" || p.Overlay.Reason != "unknown_key" {
		t.Fatalf("overlay = %+v, want invalid unknown_key", p.Overlay)
	}
	if p.ReconcileOnStartup.Effective != "off" || p.ReconcileOnStartup.Source != "config" {
		t.Errorf("reconcile = %+v, want config.toml's off", p.ReconcileOnStartup)
	}
	r.kill() // reaps the process, so its output is complete and quiescent
	if strings.Contains(r.logs.String(), "allow_peers") {
		t.Errorf("the agent logged overlay content:\n%s", r.logs.String())
	}
	r.start()
	if n := r.agentAudits("policy.overlay_invalid"); n != 1 {
		t.Errorf("%d policy.overlay_invalid entries after two starts, want 1", n)
	}
}
