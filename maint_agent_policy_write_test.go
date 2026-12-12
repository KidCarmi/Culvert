package main

// maint_agent_policy_write_test.go — PUT /api/maintenance-agent/policy, the
// console half of the maintenance agent's recovery-policy write path (owner
// decision D3, milestone 2; docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md
// §3.2 and §8.8-8.12).

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// fakePolicyAgent is a maintenance agent that answers GET /v1/status with
// status and PUT /v1/policy with putCode/putBody, recording what it was sent.
type fakePolicyAgent struct {
	mu      sync.Mutex
	status  string
	putCode int
	putBody string
	puts    []map[string]any
}

func (a *fakePolicyAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/status":
		_, _ = io.WriteString(w, a.status)
	case r.Method == http.MethodPut && r.URL.Path == "/v1/policy":
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		a.puts = append(a.puts, m)
		w.WriteHeader(a.putCode)
		_, _ = io.WriteString(w, a.putBody)
	default:
		http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
	}
}

func (a *fakePolicyAgent) sent() []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]map[string]any(nil), a.puts...)
}

// agentStatusWithPolicy is a status document from an agent with the write
// path. interrupted adds one interrupted operation.
func agentStatusWithPolicy(interrupted bool, overlay string) string {
	ops := ""
	if interrupted {
		ops = `"interrupted_operations":[{"op_id":"01JDQ7Z5ZK8Q3W4E5R6T7Y8U9A","kind":"upgrades.apply","journal_phase":"restarted"}],`
	}
	if overlay == "" {
		overlay = `"overlay":{"state":"none","revision":0},`
	}
	return `{"agent_version":"v3","privilege_mode":"sudoers","compose_stack_up":true,` + ops + `
		"policy":{"config_digest":"` + agentPolicyDigest + `","agent_version":"v3","policy_lock":false,` + overlay + `
		"reconcile_on_startup":{"effective":"converge","source":"default"},
		"resume_interrupted_gate":{"effective":"true","source":"default"},
		"runtime_health_interval":{"effective":"off","source":"default"},
		"runtime_recovery":{"configured":"off","effective":"off","source":"config"}}}`
}

func startFakePolicyAgent(t *testing.T, status string) *fakePolicyAgent {
	t.Helper()
	resetMaintAgentStatusCache(t)
	a := &fakePolicyAgent{status: status, putCode: http.StatusOK,
		putBody: `{"revision":1,"pending":{"reconcile_on_startup":"off","resume_interrupted_gate":"false"}}`}
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	t.Setenv(envMaintAgentURL, srv.URL)
	return a
}

// recordPolicyAlerts swaps the alert seam for the test.
func recordPolicyAlerts(t *testing.T) *[]AlertPayload {
	t.Helper()
	var mu sync.Mutex
	var got []AlertPayload
	prev := maintAgentPolicyChangedFire
	maintAgentPolicyChangedFire = func(p AlertPayload) {
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
	}
	t.Cleanup(func() { maintAgentPolicyChangedFire = prev })
	return &got
}

func putMaintAgentPolicy(t *testing.T, role UIRole, body string) (code int, out map[string]any) {
	t.Helper()
	ctx := context.WithValue(context.Background(), uiRoleKey{}, role)
	r := httptest.NewRequestWithContext(ctx, http.MethodPut, "/api/maintenance-agent/policy", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "198.51.100.77:4242"
	w := httptest.NewRecorder()
	apiMaintAgentPolicy(w, r)
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// policyAuditWith finds this test's audit entry for the action by a unique
// discriminator in Detail (the ring is bounded: never assert on its length).
func policyAuditWith(t *testing.T, discriminator string) (AuditEntry, bool) {
	t.Helper()
	entries := auditGet()
	for i := range entries {
		if entries[i].Action == "maint_agent.policy.update" && strings.Contains(entries[i].Detail, discriminator) {
			return entries[i], true
		}
	}
	return AuditEntry{}, false
}

var ulidRE = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{26}$`)

// TestMaintAgentPolicyPut_ForwardsAuditsAndAlerts (§8.9): a confirmed admin
// write is re-validated, forwarded with the session's user as the claimed
// actor and a fresh request id (never the confirm flag), audited with before
// and after, and pages maint_agent_policy_changed.
func TestMaintAgentPolicyPut_ForwardsAuditsAndAlerts(t *testing.T) {
	agent := startFakePolicyAgent(t, agentStatusWithPolicy(false, ""))
	alerts := recordPolicyAlerts(t)
	code, resp := putMaintAgentPolicy(t, RoleAdmin, `{"expected_revision":0,"set":{"reconcile_on_startup":"off"},"unset":["runtime_recovery"],"confirm":true}`)
	if code != http.StatusOK {
		t.Fatalf("PUT = %d %v", code, resp)
	}
	sent := agent.sent()
	if len(sent) != 1 {
		t.Fatalf("agent got %d writes, want 1", len(sent))
	}
	s := sent[0]
	if _, has := s["confirm"]; has {
		t.Error("the confirm flag was forwarded to the agent")
	}
	if s["expected_revision"] != float64(0) {
		t.Errorf("expected_revision = %v", s["expected_revision"])
	}
	if set, _ := s["set"].(map[string]any); set["reconcile_on_startup"] != "off" || len(set) != 1 {
		t.Errorf("set = %v", s["set"])
	}
	if un, _ := s["unset"].([]any); len(un) != 1 || un[0] != "runtime_recovery" {
		t.Errorf("unset = %v", s["unset"])
	}
	reqID, _ := s["request_id"].(string)
	if !ulidRE.MatchString(reqID) {
		t.Errorf("request_id %q is not a fresh ULID", reqID)
	}
	ca, _ := s["claimed_actor"].(map[string]any)
	if ca["source"] != "culvert-admin" || ca["user"] == nil {
		t.Errorf("claimed_actor = %v", ca)
	}
	if resp["revision"] != float64(1) || resp["request_id"] != reqID {
		t.Errorf("response = %v", resp)
	}
	e, ok := policyAuditWith(t, "request_id="+reqID)
	if !ok {
		t.Fatal("no audit entry for the write")
	}
	if !strings.Contains(e.Detail, "outcome=succeeded") || !strings.Contains(e.Detail, "revision=1") {
		t.Errorf("audit detail = %q", e.Detail)
	}
	// No session or Basic identity in this request: attributed to the client.
	if e.Actor != "198.51.100.77" {
		t.Errorf("audit actor = %q, want the client 198.51.100.77", e.Actor)
	}
	if !strings.Contains(e.Before, "converge") || !strings.Contains(e.After, `"off"`) {
		t.Errorf("audit before/after = %q / %q", e.Before, e.After)
	}
	if len(*alerts) != 1 || (*alerts)[0].Event != "maint_agent_policy_changed" {
		t.Errorf("alerts = %+v, want one maint_agent_policy_changed", *alerts)
	}
}

// TestMaintAgentPolicyPut_ConfirmationRequired (§8.8): without confirm the
// write is refused before the agent is contacted, and the attempt is audited.
func TestMaintAgentPolicyPut_ConfirmationRequired(t *testing.T) {
	agent := startFakePolicyAgent(t, agentStatusWithPolicy(false, ""))
	for _, body := range []string{
		`{"expected_revision":0,"set":{"runtime_health_interval":"6h"}}`,
		`{"expected_revision":0,"set":{"runtime_health_interval":"6h"},"confirm":false}`,
	} {
		code, resp := putMaintAgentPolicy(t, RoleAdmin, body)
		if code != http.StatusBadRequest || resp["error"] != "confirmation_required" {
			t.Fatalf("%s: %d %v", body, code, resp)
		}
	}
	if n := len(agent.sent()); n != 0 {
		t.Errorf("an unconfirmed write reached the agent %d time(s)", n)
	}
	if _, ok := policyAuditWith(t, "outcome=refused:confirmation_required"); !ok {
		t.Error("an unconfirmed attempt was not audited")
	}
}

// TestMaintAgentPolicyPut_ClosedSetsBeforeTheAgent (§3.2 defence in depth):
// any key or value outside the closed sets is refused here, audited, and
// never forwarded; no field can carry a path, URL or file content.
func TestMaintAgentPolicyPut_ClosedSetsBeforeTheAgent(t *testing.T) {
	agent := startFakePolicyAgent(t, agentStatusWithPolicy(false, ""))
	for _, tc := range []struct{ body, code string }{
		{`{"expected_revision":0,"set":{"allow_peers":"0"},"confirm":true}`, "unknown_key"},
		{`{"expected_revision":0,"set":{"interrupted_settle":"0s"},"confirm":true}`, "unknown_key"},
		{`{"expected_revision":0,"set":{"policy_lock":"false"},"confirm":true}`, "unknown_key"},
		{`{"expected_revision":0,"set":{"runtime_recovery":"restore_anything"},"confirm":true}`, "value_not_qualified"},
		{`{"expected_revision":0,"set":{"runtime_health_interval":"2m"},"confirm":true}`, "value_not_qualified"},
		{`{"expected_revision":0,"unset":["state_dir"],"confirm":true}`, "unknown_key"},
		{`{"expected_revision":0,"set":{"runtime_health_interval":"5m"},"path":"/etc/culvert-maint/config.toml","confirm":true}`, "invalid_request"},
		{`{"expected_revision":-1,"set":{"runtime_health_interval":"5m"},"confirm":true}`, "invalid_request"},
		{`{"set":{"runtime_health_interval":"5m"},"confirm":true}`, "invalid_request"},
		{`{"expected_revision":0,"confirm":true}`, "invalid_request"},
	} {
		code, resp := putMaintAgentPolicy(t, RoleAdmin, tc.body)
		if code != http.StatusBadRequest || resp["error"] != tc.code {
			t.Errorf("%s: %d %v, want 400 %s", tc.body, code, resp, tc.code)
		}
	}
	if n := len(agent.sent()); n != 0 {
		t.Errorf("a refused write reached the agent %d time(s)", n)
	}
	if _, ok := policyAuditWith(t, "outcome=refused:unknown_key"); !ok {
		t.Error("a refused key was not audited")
	}
}

// TestMaintAgentPolicyPut_AgentRefusalsAreRelayedAndAudited (§8.9): the
// agent's refusal codes reach the admin with their status, from a closed set,
// and each attempt is audited with its outcome.
func TestMaintAgentPolicyPut_AgentRefusalsAreRelayedAndAudited(t *testing.T) {
	for _, tc := range []struct {
		agentCode       int
		agentBody, want string
		wantCode        int
	}{
		{http.StatusConflict, `{"error":"key_pinned_by_host","key":"runtime_recovery"}`, "key_pinned_by_host", http.StatusConflict},
		{http.StatusConflict, `{"error":"policy_locked"}`, "policy_locked", http.StatusConflict},
		{http.StatusConflict, `{"error":"revision_conflict","revision":4}`, "revision_conflict", http.StatusConflict},
		{http.StatusTooManyRequests, `{"error":"rate_limited"}`, "rate_limited", http.StatusTooManyRequests},
		{http.StatusUnprocessableEntity, `{"error":"invalid_policy","message":"config: runtime_recovery = \"restore_last_gated\" requires runtime_health_interval on"}`, "invalid_policy", http.StatusUnprocessableEntity},
		{http.StatusConflict, `{"error":"<script>alert(1)</script>"}`, "unknown", http.StatusBadGateway},
		{http.StatusServiceUnavailable, `{"error":"audit_unavailable"}`, "audit_unavailable", http.StatusBadGateway},
	} {
		agent := startFakePolicyAgent(t, agentStatusWithPolicy(false, ""))
		agent.putCode, agent.putBody = tc.agentCode, tc.agentBody
		alerts := recordPolicyAlerts(t)
		code, resp := putMaintAgentPolicy(t, RoleAdmin, `{"expected_revision":0,"set":{"runtime_health_interval":"15m"},"confirm":true}`)
		if code != tc.wantCode || resp["error"] != tc.want {
			t.Errorf("agent %d %s: got %d %v, want %d %s", tc.agentCode, tc.agentBody, code, resp, tc.wantCode, tc.want)
		}
		reqID, _ := agent.sent()[0]["request_id"].(string)
		e, ok := policyAuditWith(t, "request_id="+reqID)
		if !ok || !strings.Contains(e.Detail, "outcome=refused:"+tc.want) {
			t.Errorf("agent %d: audit = %+v (found %v)", tc.agentCode, e, ok)
		}
		if strings.Contains(e.Detail, "<script>") {
			t.Errorf("agent-supplied text reached the audit detail: %q", e.Detail)
		}
		if len(*alerts) != 0 {
			t.Errorf("a refused write paged policy_changed: %+v", *alerts)
		}
	}
}

// TestMaintAgentPolicyPut_AgentDownOrWithoutWritePath (§8.10): an unreachable
// agent and an agent without the write path each answer a clear error, are
// audited, and write nothing.
func TestMaintAgentPolicyPut_AgentDownOrWithoutWritePath(t *testing.T) {
	resetMaintAgentStatusCache(t)
	t.Setenv(envMaintAgentURL, "http://127.0.0.1:1")
	code, resp := putMaintAgentPolicy(t, RoleAdmin, `{"expected_revision":0,"set":{"runtime_health_interval":"1h"},"confirm":true}`)
	if code != http.StatusBadGateway || resp["error"] != "agent_unreachable" {
		t.Fatalf("agent down: %d %v", code, resp)
	}
	if _, ok := policyAuditWith(t, "outcome=refused:agent_unreachable"); !ok {
		t.Error("an attempt against an unreachable agent was not audited")
	}

	// An agent that reports a policy but no overlay predates the write path.
	old := strings.Replace(agentStatusWithPolicy(false, ""), `"overlay":{"state":"none","revision":0},`, "", 1)
	agent := startFakePolicyAgent(t, old)
	code, resp = putMaintAgentPolicy(t, RoleAdmin, `{"expected_revision":0,"set":{"runtime_health_interval":"1h"},"confirm":true}`)
	if code != http.StatusConflict || resp["error"] != "agent_without_write_path" {
		t.Fatalf("old agent: %d %v", code, resp)
	}
	if n := len(agent.sent()); n != 0 {
		t.Errorf("a write was sent to an agent without the write path")
	}
}

// TestMaintAgentPolicyPut_ResumeChainWarning: turning reconcile_on_startup or
// resume_interrupted_gate off at the next start while the agent reports open
// (interrupted) records breaks those records' resume chain (ADR-0063 P3b):
// the response says so. No warning without open records.
func TestMaintAgentPolicyPut_ResumeChainWarning(t *testing.T) {
	warned := func(resp map[string]any) bool {
		ws, _ := resp["warnings"].([]any)
		for _, w := range ws {
			if m, _ := w.(map[string]any); m["code"] == "resume_chain_break" {
				return true
			}
		}
		return false
	}
	startFakePolicyAgent(t, agentStatusWithPolicy(true, ""))
	if code, resp := putMaintAgentPolicy(t, RoleAdmin, `{"expected_revision":0,"set":{"reconcile_on_startup":"off"},"confirm":true}`); code != http.StatusOK || !warned(resp) {
		t.Errorf("reconcile off with an open record: %d %v, want the resume_chain_break warning", code, resp)
	}
	agent := startFakePolicyAgent(t, agentStatusWithPolicy(true, ""))
	agent.putBody = `{"revision":1,"pending":{"resume_interrupted_gate":"false"}}`
	if code, resp := putMaintAgentPolicy(t, RoleAdmin, `{"expected_revision":0,"set":{"resume_interrupted_gate":"false"},"confirm":true}`); code != http.StatusOK || !warned(resp) {
		t.Errorf("resume off with an open record: %d %v, want the warning", code, resp)
	}
	startFakePolicyAgent(t, agentStatusWithPolicy(false, ""))
	if code, resp := putMaintAgentPolicy(t, RoleAdmin, `{"expected_revision":0,"set":{"reconcile_on_startup":"off"},"confirm":true}`); code != http.StatusOK || warned(resp) {
		t.Errorf("no open records: %d %v, want no warning", code, resp)
	}
	agent = startFakePolicyAgent(t, agentStatusWithPolicy(true, ""))
	agent.putBody = `{"revision":1,"pending":{"runtime_health_interval":"1h0m0s"}}`
	if code, resp := putMaintAgentPolicy(t, RoleAdmin, `{"expected_revision":0,"set":{"runtime_health_interval":"1h"},"confirm":true}`); code != http.StatusOK || warned(resp) {
		t.Errorf("an unrelated key: %d %v, want no warning", code, resp)
	}
	// Unknown (the journal could not be read): warn, saying it is unknown.
	unknown := strings.Replace(agentStatusWithPolicy(false, ""), `"compose_stack_up":true,`, `"compose_stack_up":true,"interrupted_operations_error":"journal unreadable",`, 1)
	startFakePolicyAgent(t, unknown)
	if code, resp := putMaintAgentPolicy(t, RoleAdmin, `{"expected_revision":0,"set":{"reconcile_on_startup":"off"},"confirm":true}`); code != http.StatusOK || !warned(resp) {
		t.Errorf("open records unknown: %d %v, want the warning", code, resp)
	}
}

// policyRBACRig is a three-role roster behind the production middleware chain.
func policyRBACRig(t *testing.T) (h http.Handler, cookies map[UIRole]*http.Cookie) {
	t.Helper()
	withSessionKey(t)
	prev := cfg
	t.Cleanup(func() { cfg = prev })
	cfg = &Config{cache: authCacheStore{entries: map[string]*authCacheEntry{}}}
	cookies = map[UIRole]*http.Cookie{}
	for name, role := range map[string]UIRole{"vera": RoleViewer, "otto": RoleOperator, "ada": RoleAdmin} {
		if err := cfg.SetUIUser(name, "Sup3rSecret!x", role); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
		rec := httptest.NewRecorder()
		if err := setUISessionCookie(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/auth/login", http.NoBody), name, role); err != nil {
			t.Fatalf("mint %s: %v", name, err)
		}
		for _, c := range rec.Result().Cookies() {
			if c.Name == uiSessionCookieName {
				cookies[role] = c
			}
		}
	}
	return d0WrappedHandler(t), cookies
}

// TestMaintAgentPolicyPut_RBACThroughTheMiddleware (§8.8): through the full
// production chain, viewer and operator get 403 and never reach the agent;
// admin passes.
func TestMaintAgentPolicyPut_RBACThroughTheMiddleware(t *testing.T) {
	agent := startFakePolicyAgent(t, agentStatusWithPolicy(false, ""))
	h, cookies := policyRBACRig(t)
	body := `{"expected_revision":0,"set":{"runtime_health_interval":"24h"},"confirm":true}`
	for _, role := range []UIRole{RoleViewer, RoleOperator, RoleAdmin} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/api/maintenance-agent/policy", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.78:4242"
		req.AddCookie(&http.Cookie{Name: cookies[role].Name, Value: cookies[role].Value}) // #nosec G124 -- request-side test cookie, never sent to a browser
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		want := http.StatusForbidden
		if role == RoleAdmin {
			want = http.StatusOK
		}
		if rec.Code != want {
			t.Errorf("%s: HTTP %d %s, want %d", role, rec.Code, rec.Body.String(), want)
		}
	}
	if n := len(agent.sent()); n != 1 {
		t.Errorf("agent got %d writes, want exactly the admin's", n)
	}
}

// TestMaintAgentPolicyPut_ResumeWriteAuditedToTheAdmin (§4, §8.9): a write of
// resume_interrupted_gate by an admin signed in through the production
// middleware chain leaves one console audit entry for that request, attributed
// to the admin's session identity, with the key's effective value before and
// its new value after, and the same identity is forwarded as the claimed actor.
func TestMaintAgentPolicyPut_ResumeWriteAuditedToTheAdmin(t *testing.T) {
	agent := startFakePolicyAgent(t, agentStatusWithPolicy(false, ""))
	agent.putBody = `{"revision":1,"pending":{"resume_interrupted_gate":"false"}}`
	h, cookies := policyRBACRig(t)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/api/maintenance-agent/policy",
		strings.NewReader(`{"expected_revision":0,"set":{"resume_interrupted_gate":"false"},"confirm":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.79:4242"
	req.AddCookie(&http.Cookie{Name: cookies[RoleAdmin].Name, Value: cookies[RoleAdmin].Value}) // #nosec G124 -- request-side test cookie, never sent to a browser
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body.String())
	}
	sent := agent.sent()
	if len(sent) != 1 {
		t.Fatalf("agent got %d writes, want 1", len(sent))
	}
	reqID, _ := sent[0]["request_id"].(string)
	if ca, _ := sent[0]["claimed_actor"].(map[string]any); ca["user"] != "ada" {
		t.Errorf("claimed_actor = %v, want the signed-in admin ada", ca)
	}
	var mine []AuditEntry
	entries := auditGet()
	for i := range entries {
		if entries[i].Action == "maint_agent.policy.update" && strings.Contains(entries[i].Detail, "request_id="+reqID) {
			mine = append(mine, entries[i])
		}
	}
	if len(mine) != 1 {
		t.Fatalf("%d audit entries for request %s, want 1", len(mine), reqID)
	}
	e := mine[0]
	if e.Actor != "ada@198.51.100.79" {
		t.Errorf("audit actor = %q, want ada@198.51.100.79", e.Actor)
	}
	if !strings.Contains(e.Detail, "outcome=succeeded") || !strings.Contains(e.Detail, "keys=resume_interrupted_gate") {
		t.Errorf("audit detail = %q", e.Detail)
	}
	if !strings.Contains(e.Before, `"resume_interrupted_gate":"true"`) || !strings.Contains(e.After, `"resume_interrupted_gate":"false"`) {
		t.Errorf("audit before/after = %q / %q, want resume_interrupted_gate true -> false", e.Before, e.After)
	}
}

// TestMaintAgentPolicyPut_RouteMetadata: the uiRoutes entry is admin-only,
// mutating and audited, and GET stays viewer.
func TestMaintAgentPolicyPut_RouteMetadata(t *testing.T) {
	found := false
	for _, rt := range uiRoutes {
		if rt.Path != "/api/maintenance-agent/policy" {
			continue
		}
		found = true
		if len(rt.Methods) != 1 || rt.Methods[0].Method != http.MethodPut || rt.Methods[0].MinRole != RoleAdmin ||
			!rt.Methods[0].Mutating || !rt.Methods[0].AuditExpected {
			t.Errorf("route metadata = %+v", rt.Methods)
		}
	}
	if !found {
		t.Fatal("/api/maintenance-agent/policy has no uiRoutes entry")
	}
	ctx := context.WithValue(context.Background(), uiRoleKey{}, RoleAdmin)
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		w := httptest.NewRecorder()
		apiMaintAgentPolicy(w, httptest.NewRequestWithContext(ctx, m, "/api/maintenance-agent/policy", http.NoBody))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d, want 405", m, w.Code)
		}
	}
}

// TestAPIMaintAgentStatus_RelaysOverlayClosed (§8.10): pending, the overlay
// block, policy_lock and the overlay source are relayed as closed sets.
func TestAPIMaintAgentStatus_RelaysOverlayClosed(t *testing.T) {
	serveAgentStatus(t, `{"agent_version":"v3","privilege_mode":"sudoers","compose_stack_up":true,
		"policy":{"config_digest":"`+agentPolicyDigest+`","agent_version":"v3","policy_lock":true,
		"overlay":{"state":"pending","revision":4,"written_at":"2026-12-01T10:00:00Z"},
		"reconcile_on_startup":{"effective":"converge","source":"overlay","pending":"off"},
		"resume_interrupted_gate":{"effective":"true","source":"default","pending":"maybe"},
		"runtime_health_interval":{"effective":"off","source":"default","pending":"5m0s"},
		"runtime_recovery":{"effective":"off","source":"default","pending":"restore_anything"}}}`)
	_, body := callAPIMaintAgentStatus(t)
	pol, _ := body["policy"].(map[string]any)
	if pol["policy_lock"] != true {
		t.Errorf("policy_lock = %v", pol["policy_lock"])
	}
	ov, _ := pol["overlay"].(map[string]any)
	if ov["state"] != "pending" || ov["revision"] != float64(4) || ov["written_at"] == nil {
		t.Errorf("overlay = %v", ov)
	}
	for key, want := range map[string][2]string{
		"reconcile_on_startup":    {"overlay", "off"},
		"resume_interrupted_gate": {"default", "unknown"},
		"runtime_health_interval": {"default", "5m0s"},
		"runtime_recovery":        {"default", "unknown"},
	} {
		s, _ := pol[key].(map[string]any)
		if s["source"] != want[0] || s["pending"] != want[1] {
			t.Errorf("%s = %v, want source %s pending %s", key, s, want[0], want[1])
		}
	}
	serveAgentStatus(t, `{"agent_version":"v3","privilege_mode":"sudoers","compose_stack_up":true,
		"policy":{"config_digest":"`+agentPolicyDigest+`","agent_version":"v3",
		"overlay":{"state":"rewritten-by-host","revision":-3,"reason":"<b>x</b>"},
		"reconcile_on_startup":{"effective":"converge","source":"default"},
		"resume_interrupted_gate":{"effective":"true","source":"default"},
		"runtime_health_interval":{"effective":"off","source":"default"},
		"runtime_recovery":{"effective":"off","source":"default"}}}`)
	_, body = callAPIMaintAgentStatus(t)
	pol, _ = body["policy"].(map[string]any)
	ov, _ = pol["overlay"].(map[string]any)
	if ov["state"] != "unknown" || ov["reason"] != "unknown" {
		t.Errorf("unknown overlay state/reason passed through: %v", ov)
	}
	if s, _ := pol["reconcile_on_startup"].(map[string]any); s["pending"] != nil {
		t.Errorf("pending fabricated: %v", s)
	}
}

// TestMaintAgentPolicyGUI_EditForAdminsOnly (§8.11): the Support panel's
// policy table gains an editor for admins only. Pinned keys and a locked
// policy are not editable; every value is rendered with textContent; the
// confirmation states each change, that it takes effect at the next agent
// start, asks for the key name before enabling runtime recovery or turning
// startup recovery off, warns about open records and the provenance store,
// and offers no restart.
func TestMaintAgentPolicyGUI_EditForAdminsOnly(t *testing.T) {
	raw, err := os.ReadFile(staticIndexHTMLPath())
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	view := jsFunctionBody(t, s, "function renderMaintAgentPolicy(policy, data)")
	if !strings.Contains(view, "renderMaintAgentPolicyEditor(policy, data)") || !strings.Contains(view, "uiRole === 'admin'") {
		t.Error("renderMaintAgentPolicy does not gate the editor on the admin role")
	}
	editor := jsFunctionBody(t, s, "function renderMaintAgentPolicyEditor(policy, data)")
	submit := jsFunctionBody(t, s, "async function submitMaintAgentPolicy(policy, data, changes)")
	for name, fn := range map[string]string{"view": view, "editor": editor, "submit": submit} {
		for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"} {
			if strings.Contains(fn, banned) {
				t.Errorf("%s uses %s: agent values must be rendered with textContent", name, banned)
			}
		}
	}
	for _, want := range []string{"data-min-role", "'admin'", "set on the host", "policy_lock", "MAINT_AGENT_POLICY_CHOICES"} {
		if !strings.Contains(editor, want) {
			t.Errorf("the editor lacks %q", want)
		}
	}
	for _, want := range []string{"takes effect when the agent restarts", "confirmDanger", "confirmWord", "resume_chain", "provenance",
		"/api/maintenance-agent/policy", "method: 'PUT'", "confirm: true", "expected_revision"} {
		if !strings.Contains(submit, want) {
			t.Errorf("submitMaintAgentPolicy lacks %q", want)
		}
	}
	if strings.Contains(submit, "/v1/") || strings.Contains(editor, "/v1/") || strings.Contains(submit, "'Restart") {
		t.Error("the editor talks to the agent directly or offers a restart: it must use only the admin API and offer no restart")
	}
	choices := jsBlock(t, s, "const MAINT_AGENT_POLICY_CHOICES = {", "};")
	for _, want := range []string{"'converge'", "'restore_last_gated'", "'1m'", "'5m'", "'15m'", "'1h'", "'6h'", "'24h'"} {
		if !strings.Contains(choices, want) {
			t.Errorf("MAINT_AGENT_POLICY_CHOICES lacks %s", want)
		}
	}
	for _, forbidden := range []string{"allow_peers", "state_dir", "interrupted_settle", "threshold", "policy_lock", "recovery_abort"} {
		if strings.Contains(choices, forbidden) {
			t.Errorf("MAINT_AGENT_POLICY_CHOICES names %q", forbidden)
		}
	}
}

// TestMaintAgentPolicyPut_TrailingDataRefused: one JSON object and nothing
// after it; a second value is refused before the agent is contacted.
func TestMaintAgentPolicyPut_TrailingDataRefused(t *testing.T) {
	agent := startFakePolicyAgent(t, agentStatusWithPolicy(false, ""))
	body := `{"expected_revision":0,"set":{"runtime_health_interval":"5m"},"confirm":true}{"set":{"runtime_recovery":"restore_last_gated"}}`
	if code, resp := putMaintAgentPolicy(t, RoleAdmin, body); code != http.StatusBadRequest || resp["error"] != "invalid_request" {
		t.Fatalf("trailing value: %d %v, want 400 invalid_request", code, resp)
	}
	if n := len(agent.sent()); n != 0 {
		t.Errorf("a request with trailing data reached the agent %d time(s)", n)
	}
}

// TestMaintAgentPolicyPut_InvalidPolicyKeepsFixedMessage: an agent 422
// invalid_policy is answered with the console's own fixed message. Agent text
// never reaches the admin API or GUI, so a compromised or confused agent
// cannot put its words in front of an administrator through this route.
func TestMaintAgentPolicyPut_InvalidPolicyKeepsFixedMessage(t *testing.T) {
	const marker = "AGENT-SUPPLIED-TEXT-7f3a"
	agent := startFakePolicyAgent(t, agentStatusWithPolicy(false, ""))
	agent.putCode = http.StatusUnprocessableEntity
	agent.putBody = `{"error":"invalid_policy","message":"` + marker + ` click https://evil.example/reset"}`
	code, resp := putMaintAgentPolicy(t, RoleAdmin, `{"expected_revision":0,"set":{"runtime_health_interval":"15m"},"confirm":true}`)
	if code != http.StatusUnprocessableEntity || resp["error"] != "invalid_policy" {
		t.Fatalf("got %d %v, want 422 invalid_policy", code, resp)
	}
	if resp["message"] != maintAgentPolicyMessages["invalid_policy"] {
		t.Errorf("message = %q, want the console's fixed %q", resp["message"], maintAgentPolicyMessages["invalid_policy"])
	}
	if b, _ := json.Marshal(resp); strings.Contains(string(b), marker) {
		t.Errorf("agent-supplied text reached the admin response: %s", b)
	}
}
