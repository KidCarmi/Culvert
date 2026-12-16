package main

import (
	"os"
	"strings"
	"testing"
)

const agentPolicyDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// TestAPIMaintAgentStatus_RelaysPolicy (owner decision D3): the agent's
// recovery policy reaches the viewer-role admin API key by key, with the
// configured value present only where config.toml sets the key.
func TestAPIMaintAgentStatus_RelaysPolicy(t *testing.T) {
	serveAgentStatus(t, `{"agent_version":"v2","privilege_mode":"sudoers","compose_stack_up":true,
		"policy":{"config_digest":"`+agentPolicyDigest+`","agent_version":"v2",
		"reconcile_on_startup":{"effective":"converge","source":"default"},
		"resume_interrupted_gate":{"configured":"false","effective":"false","source":"config"},
		"runtime_health_interval":{"configured":"300s","effective":"5m0s","source":"config"},
		"runtime_recovery":{"configured":"restore_last_gated","effective":"restore_last_gated","source":"config"}}}`)
	_, body := callAPIMaintAgentStatus(t)
	pol, ok := body["policy"].(map[string]any)
	if !ok {
		t.Fatalf("policy missing (body %v)", body)
	}
	if pol["config_digest"] != agentPolicyDigest || pol["agent_version"] != "v2" {
		t.Errorf("digest/version = %v / %v", pol["config_digest"], pol["agent_version"])
	}
	want := map[string][3]any{ // configured (nil = absent), effective, source
		"reconcile_on_startup":    {nil, "converge", "default"},
		"resume_interrupted_gate": {"false", "false", "config"},
		"runtime_health_interval": {"5m0s", "5m0s", "config"},
		"runtime_recovery":        {"restore_last_gated", "restore_last_gated", "config"},
	}
	for key, w := range want {
		s, _ := pol[key].(map[string]any)
		cfg, has := s["configured"]
		if (w[0] == nil) == has || (has && cfg != w[0]) || s["effective"] != w[1] || s["source"] != w[2] {
			t.Errorf("%s = %v, want configured %v effective %v source %v", key, s, w[0], w[1], w[2])
		}
	}
	if len(pol) != 6 {
		t.Errorf("policy carries %d keys, want exactly 6: %v", len(pol), pol)
	}
}

// TestAPIMaintAgentStatus_PolicyUnknownValuesAreClosed: a value this build
// does not know (a newer agent's mode, or garbage over a socket only the proxy
// UID authenticates) is reported as unknown, never passed through; a key the
// block lacks is unknown, not this build's default.
func TestAPIMaintAgentStatus_PolicyUnknownValuesAreClosed(t *testing.T) {
	long := strings.Repeat("v", 3*maintAgentFieldBound)
	serveAgentStatus(t, `{"agent_version":"v3","privilege_mode":"sudoers","compose_stack_up":true,
		"policy":{"config_digest":"md5:abc","agent_version":"`+long+`",
		"reconcile_on_startup":{"configured":"adopt_anything","effective":"adopt_anything","source":"remote"},
		"resume_interrupted_gate":{"configured":"yes","effective":"<img src=x onerror=alert(1)>","source":"config"},
		"runtime_health_interval":{"configured":"-5m","effective":"every tuesday","source":"default"},
		"runtime_recovery":{"effective":"restore_anything","source":"default"}}}`)
	_, body := callAPIMaintAgentStatus(t)
	pol, _ := body["policy"].(map[string]any)
	if pol["config_digest"] != "unknown" {
		t.Errorf("config_digest = %v, want unknown", pol["config_digest"])
	}
	if v, _ := pol["agent_version"].(string); len(v) > maintAgentFieldBound {
		t.Errorf("agent_version not bounded: %d bytes", len(v))
	}
	for _, key := range []string{"reconcile_on_startup", "resume_interrupted_gate", "runtime_health_interval", "runtime_recovery"} {
		s, _ := pol[key].(map[string]any)
		if s["effective"] != "unknown" {
			t.Errorf("%s effective = %v, want unknown", key, s["effective"])
		}
		if c, has := s["configured"]; has && c != "unknown" {
			t.Errorf("%s configured = %v, want unknown", key, c)
		}
	}
	if s, _ := pol["reconcile_on_startup"].(map[string]any); s["source"] != "unknown" {
		t.Errorf("an unknown source passed through: %v", s["source"])
	}

	// A block missing keys: those keys are unknown, not defaulted.
	serveAgentStatus(t, `{"agent_version":"v3","privilege_mode":"sudoers","compose_stack_up":true,
		"policy":{"config_digest":"`+agentPolicyDigest+`","agent_version":"v3"}}`)
	_, body = callAPIMaintAgentStatus(t)
	pol, _ = body["policy"].(map[string]any)
	for _, key := range []string{"reconcile_on_startup", "resume_interrupted_gate", "runtime_health_interval", "runtime_recovery"} {
		s, _ := pol[key].(map[string]any)
		if s["effective"] != "unknown" || s["source"] != "unknown" {
			t.Errorf("%s = %v, want effective and source unknown", key, s)
		}
		if _, has := s["configured"]; has {
			t.Errorf("%s configured fabricated: %v", key, s)
		}
	}
}

// TestAPIMaintAgentStatus_OldAgentHasNoPolicy: an agent that predates the
// block yields no policy key at all. The GUI then says the agent does not
// report it; nothing is inferred from this build's idea of the defaults.
func TestAPIMaintAgentStatus_OldAgentHasNoPolicy(t *testing.T) {
	serveAgentStatus(t, `{"agent_version":"v1","privilege_mode":"sudoers","compose_stack_up":true}`)
	_, body := callAPIMaintAgentStatus(t)
	if p, ok := body["policy"]; ok {
		t.Fatalf("policy fabricated for an agent that does not report it: %v", p)
	}
}

func TestPolicyInterval_Closed(t *testing.T) {
	for in, want := range map[string]string{
		"off": "off", "0": "off", "0s": "off", "5m": "5m0s", "300s": "5m0s", "24h": "24h0m0s",
		"": "unknown", "-1m": "unknown", "5 minutes": "unknown", "OFF": "unknown",
		strings.Repeat("1", 40) + "s": "unknown",
	} {
		if got := policyInterval(in); got != want {
			t.Errorf("policyInterval(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestMaintAgentPolicyGUI_RendersReadOnlyWithTextContent pins the Support
// panel's policy table: rendered from data.policy by DOM construction and
// textContent only (agent-supplied strings never reach innerHTML), every one
// of the four keys labelled, no control to change them, no host-trust key,
// and an explicit "does not report" for an older agent.
func TestMaintAgentPolicyGUI_RendersReadOnlyWithTextContent(t *testing.T) {
	raw, err := os.ReadFile(staticIndexHTMLPath())
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	status := jsFunctionBody(t, s, "function renderMaintAgentStatus(data)")
	if !strings.Contains(status, "el.appendChild(renderMaintAgentPolicy(data.policy, data));") {
		t.Error("renderMaintAgentStatus does not render the policy block")
	}
	fn := jsFunctionBody(t, s, "function renderMaintAgentPolicy(policy, data)")
	for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "<input", "<button", "data-click", "api("} {
		if strings.Contains(fn, banned) {
			t.Errorf("renderMaintAgentPolicy contains %q: it must be read-only and textContent-only", banned)
		}
	}
	for _, want := range []string{"textContent", "does not report its recovery policy", "config_digest", "takes effect when the agent next starts"} {
		if !strings.Contains(fn, want) {
			t.Errorf("renderMaintAgentPolicy lacks %q", want)
		}
	}
	keys := jsBlock(t, s, "const MAINT_AGENT_POLICY_KEYS = [", "];")
	for _, k := range []string{"'reconcile_on_startup'", "'resume_interrupted_gate'", "'runtime_health_interval'", "'runtime_recovery'"} {
		if !strings.Contains(keys, k) {
			t.Errorf("MAINT_AGENT_POLICY_KEYS lacks %s", k)
		}
	}
	for _, forbidden := range []string{"allow_peers", "socket", "state_dir", "compose_", "health_base_url", "health_path", "ready_path", "interrupted_settle"} {
		if strings.Contains(keys+fn, forbidden) {
			t.Errorf("the policy view names host-trust key %q", forbidden)
		}
	}
}

func jsBlock(t *testing.T, s, start, end string) string {
	t.Helper()
	i := strings.Index(s, start)
	if i < 0 {
		t.Fatalf("%q not found in index.html", start)
	}
	j := strings.Index(s[i:], end)
	if j < 0 {
		t.Fatalf("%q is not terminated", start)
	}
	return s[i : i+j]
}

// TestAPIMaintAgentStatus_PolicyReasonIsClosed (ASTRA on #2183): the agent's
// reason for a worker that did not start is relayed from a closed set; any
// other value is unknown, and no reason is fabricated when absent.
func TestAPIMaintAgentStatus_PolicyReasonIsClosed(t *testing.T) {
	serveAgentStatus(t, `{"agent_version":"v3","privilege_mode":"sudoers","compose_stack_up":true,
		"policy":{"config_digest":"`+agentPolicyDigest+`","agent_version":"v3",
		"reconcile_on_startup":{"effective":"converge","source":"default"},
		"resume_interrupted_gate":{"effective":"true","source":"default"},
		"runtime_health_interval":{"configured":"1m","effective":"off","source":"config","reason":"runtime_health_store_unavailable"},
		"runtime_recovery":{"configured":"restore_last_gated","effective":"off","source":"config","reason":"<b>x</b>"}}}`)
	_, body := callAPIMaintAgentStatus(t)
	pol, _ := body["policy"].(map[string]any)
	hi, _ := pol["runtime_health_interval"].(map[string]any)
	if hi["reason"] != "runtime_health_store_unavailable" || hi["effective"] != "off" {
		t.Errorf("interval = %v, want effective off with the closed reason", hi)
	}
	if rr, _ := pol["runtime_recovery"].(map[string]any); rr["reason"] != "unknown" {
		t.Errorf("an unknown reason passed through: %v", rr["reason"])
	}
	if rs, _ := pol["reconcile_on_startup"].(map[string]any); rs["reason"] != nil {
		t.Errorf("reason fabricated: %v", rs)
	}
}
