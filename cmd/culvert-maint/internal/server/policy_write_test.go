package server

// policy_write_test.go — PUT /v1/policy, the agent half of the recovery-policy
// write path (owner decision D3, milestone 2;
// docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md §3.1 and §8.3-8.5).
// Driven over the real Unix socket with the real peer check, the real audit
// log and the real overlay file.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"culvert-maint/internal/audit"
	"culvert-maint/internal/auth"
	"culvert-maint/internal/config"
	"culvert-maint/internal/ops"
)

// renderingStatus answers GET /v1/status with the policy block rendered from
// the live Config, as the production provider does.
type renderingStatus struct{ cfg *config.Config }

func (p *renderingStatus) Snapshot(context.Context) (Status, error) {
	return Status{Policy: RenderPolicy(p.cfg)}, nil
}

type policyRig struct {
	t         *testing.T
	sock      string
	state     string
	auditPath string
	cfg       *config.Config
	srv       *Server
	al        *audit.Logger
	client    *http.Client
	clockMu   sync.Mutex
	clock     time.Time
	stop      func()
}

const testRequestID = "01JDQ7Z5ZK8Q3W4E5R6T7Y8V9A"

// newPolicyRig starts an agent server whose Config is loaded from a real
// config.toml (extra is appended) with the overlay applied, as main does.
// allowUID "" allows this process.
func newPolicyRig(t *testing.T, extra, allowUID string) *policyRig {
	t.Helper()
	tmp := t.TempDir()
	if allowUID == "" {
		allowUID = strconv.Itoa(os.Geteuid())
	}
	r := &policyRig{t: t, sock: filepath.Join(tmp, "a.sock"), state: filepath.Join(tmp, "state"), clock: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	r.auditPath = filepath.Join(r.state, "audit.jsonl")
	body := fmt.Sprintf("compose_project_dir = %q\nsocket_path = %q\nstate_dir = %q\nallow_peers = [%q]\n%s\n", tmp, r.sock, r.state, allowUID, extra)
	cfgPath := filepath.Join(tmp, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	r.start(cfgPath)
	return r
}

func (r *policyRig) start(cfgPath string) {
	t := r.t
	t.Helper()
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg = loaded.ApplyPolicyOverlay()
	if r.al, err = audit.New(r.auditPath); err != nil {
		t.Fatal(err)
	}
	pol, err := auth.NewPolicy(r.cfg.AllowPeers)
	if err != nil {
		t.Fatal(err)
	}
	r.srv, err = New(Options{Cfg: r.cfg, Auth: pol, Audit: r.al, Ops: ops.NewManager(nil), Status: &renderingStatus{cfg: r.cfg},
		StateDir: r.cfg.StateDir, AuditPath: r.auditPath})
	if err != nil {
		t.Fatal(err)
	}
	r.srv.policy.now = func() time.Time {
		r.clockMu.Lock()
		defer r.clockMu.Unlock()
		return r.clock
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = r.srv.Serve(ctx) }()
	waitForServer(t, r.sock)
	r.client = udsClient(r.sock)
	r.stop = func() {
		cancel()
		_ = r.srv.Close()
		_ = r.al.Close()
	}
	t.Cleanup(r.stop)
}

func (r *policyRig) advance(d time.Duration) {
	r.clockMu.Lock()
	r.clock = r.clock.Add(d)
	r.clockMu.Unlock()
}

func (r *policyRig) do(method, path, body string) (status int, out map[string]any) {
	r.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, "http://agent"+path, strings.NewReader(body))
	if err != nil {
		r.t.Fatal(err)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		r.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// put sends a policy write. set is a JSON object body fragment.
func (r *policyRig) put(expected int, set, unset, requestID string) (status int, out map[string]any) {
	r.t.Helper()
	if set == "" {
		set = "{}"
	}
	if unset == "" {
		unset = "[]"
	}
	return r.do(http.MethodPut, "/v1/policy", fmt.Sprintf(`{"expected_revision":%d,"set":%s,"unset":%s,"request_id":%q,"claimed_actor":{"user":"alice","source":"culvert-admin"}}`,
		expected, set, unset, requestID))
}

func (r *policyRig) policy() *PolicyStatus {
	r.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://agent/v1/status", http.NoBody)
	if err != nil {
		r.t.Fatal(err)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var st Status
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil || st.Policy == nil {
		r.t.Fatalf("status: %v / %+v", err, st.Policy)
	}
	return st.Policy
}

func (r *policyRig) overlayBytes() []byte {
	b, err := os.ReadFile(config.OverlayPath(r.state)) // #nosec G304 -- test-owned temp dir
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		r.t.Fatal(err)
	}
	return b
}

func (r *policyRig) audits(kind string) []audit.Event {
	r.t.Helper()
	evs, err := audit.Recent(r.auditPath, 1000)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []audit.Event
	for i := range evs {
		if evs[i].Kind == kind {
			out = append(out, evs[i])
		}
	}
	return out
}

// newID returns a distinct valid ULID per call within a test.
func newID(n int) string { return fmt.Sprintf("01JDQ7Z5ZK8Q3W4E5R6T7Y8V%02d", n) }

// TestPolicyPut_WritesOverlayAndChangesNothingNow (§8.5, first half): a write
// lands in the overlay file, the running agent's effective values do not
// change, and status reports the new values as pending.
func TestPolicyPut_WritesOverlayAndChangesNothingNow(t *testing.T) {
	r := newPolicyRig(t, "", "")
	code, resp := r.put(0, `{"runtime_health_interval":"5m","runtime_recovery":"restore_last_gated"}`, "", testRequestID)
	if code != http.StatusOK {
		t.Fatalf("PUT = %d %v", code, resp)
	}
	if resp["revision"] != float64(1) {
		t.Errorf("revision = %v, want 1", resp["revision"])
	}
	fi, err := os.Stat(config.OverlayPath(r.state))
	if err != nil {
		t.Fatalf("no overlay written: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("overlay mode %o, want 0600", fi.Mode().Perm())
	}
	ov, reason := config.DecodeOverlay(r.overlayBytes())
	if ov == nil || ov.Revision != 1 || ov.Keys[config.KeyRuntimeHealthInterval] != "5m" || ov.Keys[config.KeyRuntimeRecovery] != "restore_last_gated" || len(ov.Keys) != 2 || ov.RequestID != testRequestID {
		t.Fatalf("overlay = %+v (%q)", ov, reason)
	}
	// The running agent is unchanged.
	if r.cfg.RuntimeHealthInterval != 0 || r.cfg.RuntimeRecovery != config.RecoveryOff {
		t.Errorf("the running config changed: %v %v", r.cfg.RuntimeHealthInterval, r.cfg.RuntimeRecovery)
	}
	p := r.policy()
	if p.RuntimeHealthInterval.Effective != PolicyIntervalOff || p.RuntimeHealthInterval.Pending != "5m0s" {
		t.Errorf("interval = %+v, want effective off pending 5m0s", p.RuntimeHealthInterval)
	}
	if p.RuntimeRecovery.Effective != "off" || p.RuntimeRecovery.Pending != "restore_last_gated" {
		t.Errorf("recovery = %+v", p.RuntimeRecovery)
	}
	if p.ReconcileOnStartup.Pending != "" || p.ResumeInterruptedGate.Pending != "" {
		t.Errorf("pending fabricated for an untouched key: %+v %+v", p.ReconcileOnStartup, p.ResumeInterruptedGate)
	}
	if p.Overlay == nil || p.Overlay.State != config.OverlayStatePending || p.Overlay.Revision != 1 {
		t.Errorf("overlay = %+v, want pending revision 1", p.Overlay)
	}
	if p.PolicyLock {
		t.Error("policy_lock reported without config.toml setting it")
	}
	// Audited by the agent with the verified peer and the unverified claim.
	started := r.audits("policy.update")
	if len(started) != 2 || started[0].Outcome != audit.OutcomeStarted || started[1].Outcome != audit.OutcomeSucceeded {
		t.Fatalf("policy.update audit = %+v, want started then succeeded", started)
	}
	e := started[0]
	if !strings.HasPrefix(e.Actor, "uid="+strconv.Itoa(os.Geteuid())) || e.OpID != testRequestID {
		t.Errorf("audit actor %q op %q", e.Actor, e.OpID)
	}
	ca, _ := e.Params["claimed_actor"].(map[string]any)
	if ca["user"] != "alice" || e.Params["claimed_actor_verified"] != false {
		t.Errorf("claimed actor not recorded as unverified: %v", e.Params)
	}
	if e.Params["revision"] != float64(1) || e.Params["config_digest"] != r.cfg.Digest {
		t.Errorf("audit params = %v", e.Params)
	}
}

// TestPolicyPut_Refusals (§8.3): every refusal answers its own code and
// writes nothing, neither the overlay nor an agent audit entry.
func TestPolicyPut_Refusals(t *testing.T) {
	type tc struct {
		name, extra, body string
		code              int
		errCode           string
	}
	put := func(set, unset string, exp int) string {
		return fmt.Sprintf(`{"expected_revision":%d,"set":%s,"unset":%s,"request_id":%q}`, exp, set, unset, testRequestID)
	}
	cases := []tc{
		{"pinned key", "runtime_recovery = \"off\"", put(`{"runtime_recovery":"off"}`, `[]`, 0), http.StatusConflict, "key_pinned_by_host"},
		{"lock", "policy_lock = true", put(`{"runtime_health_interval":"5m"}`, `[]`, 0), http.StatusConflict, "policy_locked"},
		{"lock refuses even an unset", "policy_lock = true", put(`{}`, `["runtime_recovery"]`, 0), http.StatusConflict, "policy_locked"},
		{"revision conflict", "", put(`{"runtime_health_interval":"5m"}`, `[]`, 7), http.StatusConflict, "revision_conflict"},
		{"unknown field", "", `{"expected_revision":0,"set":{},"unset":[],"request_id":"` + testRequestID + `","path":"/etc/culvert-maint/config.toml"}`, http.StatusBadRequest, "invalid_request"},
		{"url field", "", `{"expected_revision":0,"set":{},"unset":[],"request_id":"` + testRequestID + `","url":"http://x"}`, http.StatusBadRequest, "invalid_request"},
		{"no change", "", put(`{}`, `[]`, 0), http.StatusBadRequest, "invalid_request"},
		{"missing expected_revision", "", `{"set":{"runtime_health_interval":"5m"},"request_id":"` + testRequestID + `"}`, http.StatusBadRequest, "invalid_request"},
		{"missing request_id", "", `{"expected_revision":0,"set":{"runtime_health_interval":"5m"}}`, http.StatusBadRequest, "invalid_request"},
		{"request_id not a ULID", "", `{"expected_revision":0,"set":{"runtime_health_interval":"5m"},"request_id":"../../x"}`, http.StatusBadRequest, "invalid_request"},
		{"set and unset the same key", "", put(`{"runtime_health_interval":"5m"}`, `["runtime_health_interval"]`, 0), http.StatusBadRequest, "invalid_request"},
		{"unqualified recovery", "", put(`{"runtime_recovery":"restore_anything"}`, `[]`, 0), http.StatusBadRequest, "value_not_qualified"},
		{"interval outside the menu", "", put(`{"runtime_health_interval":"2m"}`, `[]`, 0), http.StatusBadRequest, "value_not_qualified"},
		{"unset an unknown key", "", put(`{}`, `["allow_peers"]`, 0), http.StatusBadRequest, "unknown_key"},
		{"resume true with off", "", put(`{"reconcile_on_startup":"off","resume_interrupted_gate":"true"}`, `[]`, 0), http.StatusUnprocessableEntity, "invalid_policy"},
		{"recovery without the observer", "", put(`{"runtime_recovery":"restore_last_gated"}`, `[]`, 0), http.StatusUnprocessableEntity, "invalid_policy"},
		{"oversize body", "", `{"expected_revision":0,"set":{"runtime_health_interval":"5m"},"request_id":"` + testRequestID + `","claimed_actor":{"user":"` + strings.Repeat("a", 5000) + `"}}`, http.StatusRequestEntityTooLarge, "body_too_large"},
		{"control characters in the claimed actor", "", `{"expected_revision":0,"set":{"runtime_health_interval":"5m"},"request_id":"` + testRequestID + `","claimed_actor":{"user":"a\nb"}}`, http.StatusBadRequest, "invalid_request"},
	}
	// A body naming any other config.toml key, a host-trust key or an
	// internal safety constant.
	for _, key := range []string{"allow_peers", "privilege_mode", "socket_path", "state_dir", "compose_project_dir", "compose_file",
		"compose_override_file", "proxy_repo", "image_allowlist", "allowed_backup_dir", "health_base_url", "health_path", "ready_path",
		"interrupted_settle", "operation_timeout", "stage_timeout", "log_retention_days", "policy_lock", "recovery_abort",
		"recovery_threshold", "attempt_cap"} {
		cases = append(cases, tc{"names " + key, "", put(`{"`+key+`":"x"}`, `[]`, 0), http.StatusBadRequest, "unknown_key"})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newPolicyRig(t, c.extra, "")
			code, resp := r.do(http.MethodPut, "/v1/policy", c.body)
			if code != c.code || resp["error"] != c.errCode {
				t.Fatalf("%s: HTTP %d %v, want %d %s", c.name, code, resp, c.code, c.errCode)
			}
			if b := r.overlayBytes(); b != nil {
				t.Errorf("a refused write left an overlay: %s", b)
			}
			if a := r.audits("policy.update"); len(a) != 0 {
				t.Errorf("a refused write was audited as an update: %+v", a)
			}
		})
	}
}

// TestPolicyPut_RefusesEachKeysOwnInvalidValues (§8.3): a value outside
// reconcile_on_startup's or resume_interrupted_gate's own closed set, alone in
// the request (not only the cross-key "resume true with off" case), is refused
// with its code and writes nothing: no overlay and no agent audit entry. That
// includes values config.toml accepts but the write surface does not (an
// empty value, a differently cased one) and a non-string JSON value.
func TestPolicyPut_RefusesEachKeysOwnInvalidValues(t *testing.T) {
	for _, c := range []struct {
		name, set string
		code      int
		errCode   string
	}{
		{"reconcile unknown mode", `{"reconcile_on_startup":"adopt"}`, http.StatusBadRequest, "value_not_qualified"},
		{"reconcile empty", `{"reconcile_on_startup":""}`, http.StatusBadRequest, "value_not_qualified"},
		{"reconcile other case", `{"reconcile_on_startup":"Converge"}`, http.StatusBadRequest, "value_not_qualified"},
		{"reconcile as a number", `{"reconcile_on_startup":1}`, http.StatusBadRequest, "invalid_request"},
		{"resume as yes", `{"resume_interrupted_gate":"yes"}`, http.StatusBadRequest, "value_not_qualified"},
		{"resume empty", `{"resume_interrupted_gate":""}`, http.StatusBadRequest, "value_not_qualified"},
		{"resume other case", `{"resume_interrupted_gate":"True"}`, http.StatusBadRequest, "value_not_qualified"},
		{"resume as a JSON boolean", `{"resume_interrupted_gate":false}`, http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newPolicyRig(t, "", "")
			code, resp := r.put(0, c.set, "", testRequestID)
			if code != c.code || resp["error"] != c.errCode {
				t.Fatalf("set %s: HTTP %d %v, want %d %s", c.set, code, resp, c.code, c.errCode)
			}
			if c.errCode == "value_not_qualified" {
				if k, _ := resp["key"].(string); !strings.Contains(c.set, `"`+k+`"`) || k == "" {
					t.Errorf("refusal names key %q, want the key of %s", k, c.set)
				}
			}
			if b := r.overlayBytes(); b != nil {
				t.Errorf("a refused write left an overlay: %s", b)
			}
			if a := r.audits("policy.update"); len(a) != 0 {
				t.Errorf("a refused write was audited as an update: %+v", a)
			}
		})
	}
}

// TestPolicyPut_AuditsAResumeWrite (§4): a write of resume_interrupted_gate
// is audited by the agent before the overlay is written: policy.update
// started then succeeded, for this request, attributed to the verified peer
// uid, carrying the key's before and after values and the console's claimed
// actor marked unverified.
func TestPolicyPut_AuditsAResumeWrite(t *testing.T) {
	r := newPolicyRig(t, "", "")
	if code, resp := r.put(0, `{"resume_interrupted_gate":"true"}`, "", newID(1)); code != http.StatusOK {
		t.Fatalf("first write: %d %v", code, resp)
	}
	r.advance(time.Minute)
	if code, resp := r.put(1, `{"resume_interrupted_gate":"false"}`, "", newID(2)); code != http.StatusOK {
		t.Fatalf("second write: %d %v", code, resp)
	}
	var mine []audit.Event
	for _, e := range r.audits("policy.update") {
		if e.OpID == newID(2) {
			mine = append(mine, e)
		}
	}
	if len(mine) != 2 || mine[0].Outcome != audit.OutcomeStarted || mine[1].Outcome != audit.OutcomeSucceeded {
		t.Fatalf("policy.update entries for the resume write = %+v, want started then succeeded", mine)
	}
	for _, e := range mine {
		if !strings.HasPrefix(e.Actor, "uid="+strconv.Itoa(os.Geteuid())) {
			t.Errorf("actor %q, want the verified peer uid", e.Actor)
		}
		before, _ := e.Params["before"].(map[string]any)
		after, _ := e.Params["after"].(map[string]any)
		if before[config.KeyResumeInterruptedGate] != "true" || after[config.KeyResumeInterruptedGate] != "false" {
			t.Errorf("audit before/after = %v / %v, want resume_interrupted_gate true -> false", before, after)
		}
		ca, _ := e.Params["claimed_actor"].(map[string]any)
		if ca["user"] != "alice" || e.Params["claimed_actor_verified"] != false || e.Params["revision"] != float64(2) {
			t.Errorf("audit params = %v", e.Params)
		}
	}
	ov, _ := config.DecodeOverlay(r.overlayBytes())
	if ov == nil || ov.Keys[config.KeyResumeInterruptedGate] != "false" || ov.RequestID != newID(2) {
		t.Fatalf("overlay = %+v, want the audited write", ov)
	}
}

// TestPolicyPut_ValidatorMessageNamesKeysOnly: a 422 carries the validator's
// own message, which names keys and enum values only.
func TestPolicyPut_ValidatorMessageNamesKeysOnly(t *testing.T) {
	r := newPolicyRig(t, "", "")
	code, resp := r.put(0, `{"runtime_recovery":"restore_last_gated"}`, "", testRequestID)
	msg, _ := resp["message"].(string)
	if code != http.StatusUnprocessableEntity || !strings.Contains(msg, "runtime_health_interval") {
		t.Fatalf("HTTP %d %v", code, resp)
	}
}

// TestPolicyPut_RateLimited: one write per 10 s.
func TestPolicyPut_RateLimited(t *testing.T) {
	r := newPolicyRig(t, "", "")
	if code, resp := r.put(0, `{"runtime_health_interval":"5m"}`, "", newID(1)); code != http.StatusOK {
		t.Fatalf("first write: %d %v", code, resp)
	}
	r.advance(9 * time.Second)
	code, resp := r.put(1, `{"runtime_health_interval":"1h"}`, "", newID(2))
	if code != http.StatusTooManyRequests || resp["error"] != "rate_limited" {
		t.Fatalf("second write inside 10s: %d %v", code, resp)
	}
	r.advance(time.Second)
	if code, resp := r.put(1, `{"runtime_health_interval":"1h"}`, "", newID(3)); code != http.StatusOK || resp["revision"] != float64(2) {
		t.Fatalf("write after 10s: %d %v", code, resp)
	}
}

// TestPolicyPut_RevisionFenceAndUnset: the revision is a fence, and unset
// returns a key to config.toml / the default.
func TestPolicyPut_RevisionFenceAndUnset(t *testing.T) {
	r := newPolicyRig(t, "", "")
	if code, resp := r.put(0, `{"runtime_health_interval":"5m","reconcile_on_startup":"off"}`, "", newID(1)); code != http.StatusOK {
		t.Fatalf("%d %v", code, resp)
	}
	r.advance(time.Minute)
	if code, resp := r.put(0, `{"runtime_health_interval":"1h"}`, "", newID(2)); code != http.StatusConflict || resp["revision"] != float64(1) {
		t.Fatalf("stale revision: %d %v", code, resp)
	}
	code, resp := r.put(1, "", `["reconcile_on_startup"]`, newID(3))
	if code != http.StatusOK || resp["revision"] != float64(2) {
		t.Fatalf("unset: %d %v", code, resp)
	}
	ov, _ := config.DecodeOverlay(r.overlayBytes())
	if ov == nil || len(ov.Keys) != 1 || ov.Keys[config.KeyRuntimeHealthInterval] != "5m" {
		t.Fatalf("overlay after unset = %+v", ov)
	}
}

// TestPolicyPut_IdempotentOnRequestID: a retry with the same request_id is
// answered from the write it already made (even inside the rate window) and
// is not audited or written twice.
func TestPolicyPut_IdempotentOnRequestID(t *testing.T) {
	r := newPolicyRig(t, "", "")
	if code, resp := r.put(0, `{"runtime_health_interval":"5m"}`, "", testRequestID); code != http.StatusOK {
		t.Fatalf("%d %v", code, resp)
	}
	before := r.overlayBytes()
	code, resp := r.put(0, `{"runtime_health_interval":"5m"}`, "", testRequestID)
	if code != http.StatusOK || resp["revision"] != float64(1) || resp["deduped"] != true {
		t.Fatalf("retry: %d %v", code, resp)
	}
	if !bytes.Equal(before, r.overlayBytes()) {
		t.Error("a retry rewrote the overlay")
	}
	if n := len(r.audits("policy.update")); n != 2 {
		t.Errorf("%d policy.update entries, want 2 (one write)", n)
	}
}

// TestPolicyPut_NonAllowlistedPeerIsRefused (§8.3): the same peer gate as
// every agent endpoint.
func TestPolicyPut_NonAllowlistedPeerIsRefused(t *testing.T) {
	other := "65534"
	if strconv.Itoa(os.Geteuid()) == other {
		other = "65533"
	}
	r := newPolicyRig(t, "", other)
	code, _ := r.put(0, `{"runtime_health_interval":"5m"}`, "", testRequestID)
	if code != http.StatusForbidden {
		t.Fatalf("non-allowlisted peer: HTTP %d, want 403", code)
	}
	if r.overlayBytes() != nil {
		t.Error("a refused peer wrote the overlay")
	}
}

// TestPolicyPut_AuditFailureWritesNothing (§8.4): the agent audit entry comes
// before the overlay; when it cannot be appended, nothing is written.
func TestPolicyPut_AuditFailureWritesNothing(t *testing.T) {
	r := newPolicyRig(t, "", "")
	_ = r.al.Close()
	code, resp := r.put(0, `{"runtime_health_interval":"5m"}`, "", testRequestID)
	if code != http.StatusServiceUnavailable || resp["error"] != "audit_unavailable" {
		t.Fatalf("HTTP %d %v, want 503 audit_unavailable", code, resp)
	}
	if b := r.overlayBytes(); b != nil {
		t.Fatalf("overlay written without its audit entry: %s", b)
	}
}

// TestPolicyPut_KillBetweenAuditAndRename (§8.4): the process dying after its
// audit entry and before the rename leaves the previous overlay, whole, and
// the next start reads it.
func TestPolicyPut_KillBetweenAuditAndRename(t *testing.T) {
	r := newPolicyRig(t, "", "")
	if code, resp := r.put(0, `{"runtime_health_interval":"5m"}`, "", newID(1)); code != http.StatusOK {
		t.Fatalf("%d %v", code, resp)
	}
	before := r.overlayBytes()
	r.advance(time.Minute)
	r.srv.policy.beforeRename = func() { panic(http.ErrAbortHandler) } // the kill
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, "http://agent/v1/policy",
		strings.NewReader(`{"expected_revision":1,"set":{"runtime_health_interval":"1h"},"request_id":"`+newID(2)+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := r.client.Do(req); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("the killed write answered 200")
		}
	}
	if !bytes.Equal(before, r.overlayBytes()) {
		t.Fatalf("overlay changed by a write killed before its rename:\n%s\nwas\n%s", r.overlayBytes(), before)
	}
	var startedFor2 bool
	for _, e := range r.audits("policy.update") {
		if e.OpID == newID(2) && e.Outcome == audit.OutcomeStarted {
			startedFor2 = true
		}
	}
	if !startedFor2 {
		t.Error("the audit entry was not written before the rename")
	}
	// What a restart reads: the old overlay, valid.
	next := r.cfg.ApplyPolicyOverlay()
	if next.PolicyOverlay.State != config.OverlayStateApplied || next.PolicyOverlay.Revision != 1 || next.RuntimeHealthInterval != 5*time.Minute {
		t.Errorf("after the kill the next start reads %+v / %v", next.PolicyOverlay, next.RuntimeHealthInterval)
	}
}

// TestPolicyPut_RequestBytesNeverWritten (§2.1, §8.7): the overlay is the
// agent's own serialisation of the validated values, never the request's
// bytes.
func TestPolicyPut_RequestBytesNeverWritten(t *testing.T) {
	r := newPolicyRig(t, "", "")
	body := `{ "expected_revision" : 0 ,"set":{"runtime_health_interval" : "5m"},"unset":[],"request_id":"` + testRequestID +
		`","claimed_actor":{"user":"MARKER-alice","source":"culvert-admin"}}`
	if code, resp := r.do(http.MethodPut, "/v1/policy", body); code != http.StatusOK {
		t.Fatalf("%d %v", code, resp)
	}
	got := r.overlayBytes()
	if bytes.Contains(got, []byte("MARKER")) || bytes.Contains(got, []byte(` : `)) || bytes.Contains(got, []byte("expected_revision")) {
		t.Fatalf("request bytes reached the overlay: %s", got)
	}
	ov, _ := config.DecodeOverlay(got)
	want, err := config.EncodeOverlay(ov)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("overlay is not the agent's canonical encoding:\n%s\nwant\n%s", got, want)
	}
}

// TestPolicyPut_NewerSchemaOverlay (§6): an overlay a newer agent wrote is
// reported invalid and this agent refuses to replace it.
func TestPolicyPut_NewerSchemaOverlay(t *testing.T) {
	r := newPolicyRig(t, "", "")
	r.stop()
	newer := `{"schema":2,"revision":9,"keys":{},"written_at":"2026-12-01T10:00:00Z","request_id":"` + testRequestID + `"}`
	if err := os.MkdirAll(filepath.Join(r.state, "policy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.OverlayPath(r.state), []byte(newer), 0o600); err != nil {
		t.Fatal(err)
	}
	r.start(filepath.Join(filepath.Dir(r.sock), "config.toml"))
	p := r.policy()
	if p.Overlay == nil || p.Overlay.State != config.OverlayStateInvalid || p.Overlay.Reason != config.OverlayReasonSchemaNewer {
		t.Fatalf("overlay = %+v", p.Overlay)
	}
	code, resp := r.put(0, `{"runtime_health_interval":"5m"}`, "", newID(4))
	if code != http.StatusConflict || resp["error"] != "overlay_newer_schema" {
		t.Fatalf("HTTP %d %v", code, resp)
	}
	if got := string(r.overlayBytes()); got != newer {
		t.Fatalf("the newer overlay was rewritten: %s", got)
	}
}

// TestPolicyPut_FirstWritePersistsPolicyDirEntry: the first write creates
// <state_dir>/policy; its entry lives in state_dir, so state_dir is fsynced
// too (as journal.New does for reconcile/). Without it a crash after the 200
// can lose the whole directory, and with it the acknowledged overlay.
func TestPolicyPut_FirstWritePersistsPolicyDirEntry(t *testing.T) {
	r := newPolicyRig(t, "", "")
	var synced []string
	r.srv.policy.onDirSync = func(dir string) error { synced = append(synced, dir); return nil }
	if code, resp := r.put(0, `{"runtime_health_interval":"5m"}`, "", testRequestID); code != http.StatusOK {
		t.Fatalf("%d %v", code, resp)
	}
	policyDir := filepath.Dir(config.OverlayPath(r.state))
	for _, want := range []string{policyDir, filepath.Dir(policyDir)} {
		if !slices.Contains(synced, want) {
			t.Errorf("first write did not fsync %s (synced %v)", want, synced)
		}
	}
}

// TestPolicyPut_InvalidOverlayRepairUsesAdvertisedRevision: an overlay the
// merged validation rejects at start (here: the host pins
// reconcile_on_startup off under a resume_interrupted_gate=true overlay) is
// advertised with its revision, and a repair fenced on that advertised
// revision is accepted and continues the sequence. The GUI always fences on
// the status revision, so a mismatch would make the overlay unrepairable.
func TestPolicyPut_InvalidOverlayRepairUsesAdvertisedRevision(t *testing.T) {
	r := newPolicyRig(t, "", "")
	if code, resp := r.put(0, `{"resume_interrupted_gate":"true"}`, "", newID(1)); code != http.StatusOK {
		t.Fatalf("%d %v", code, resp)
	}
	r.stop()
	cfgPath := filepath.Join(filepath.Dir(r.sock), "config.toml")
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("reconcile_on_startup = \"off\"\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	r.start(cfgPath)
	p := r.policy()
	if p.Overlay == nil || p.Overlay.State != config.OverlayStateInvalid || p.Overlay.Revision != 1 {
		t.Fatalf("overlay = %+v, want invalid at revision 1", p.Overlay)
	}
	r.advance(time.Minute)
	code, resp := r.put(1, `{"runtime_health_interval":"5m"}`, "", newID(2)) // the advertised revision, asserted above
	if code != http.StatusOK {
		t.Fatalf("repair fenced on the advertised revision: HTTP %d %v", code, resp)
	}
	if rev, _ := resp["revision"].(float64); rev != 2 {
		t.Errorf("repair revision = %v, want 2 (revisions never repeat)", resp["revision"])
	}
}

// TestPolicyPut_DirSyncFailureAfterRenameAdvancesFence: once the rename has
// replaced the overlay, the file on disk is the new revision even when the
// directory fsync that follows fails. The write is still reported as failed
// (its durability is unconfirmed), but the advertised revision and the fence
// must follow the file: a write fenced on the old revision is a stale write
// and must not overwrite the overlay (and reuse its revision), and a write
// fenced on the new one is accepted. A retry of the same request is not
// answered 200 until the directory fsync has succeeded.
func TestPolicyPut_DirSyncFailureAfterRenameAdvancesFence(t *testing.T) {
	r := newPolicyRig(t, "", "")
	if code, resp := r.put(0, `{"runtime_health_interval":"5m"}`, "", newID(1)); code != http.StatusOK {
		t.Fatalf("%d %v", code, resp)
	}
	r.advance(time.Minute)
	policyDir := filepath.Dir(config.OverlayPath(r.state))
	failSync := true
	r.srv.policy.onDirSync = func(dir string) error {
		if failSync && dir == policyDir { // the fsync after the rename
			return errors.New("injected EIO")
		}
		return nil
	}
	code, resp := r.put(1, `{"runtime_health_interval":"1h"}`, "", newID(2))
	if code != http.StatusInternalServerError || resp["error"] != "overlay_write_failed" || resp["revision"] != float64(2) {
		t.Fatalf("dir fsync failure after the rename: HTTP %d %v, want 500 overlay_write_failed at revision 2", code, resp)
	}
	onDisk, reason := config.DecodeOverlay(r.overlayBytes())
	if onDisk == nil || onDisk.Revision != 2 || onDisk.Keys[config.KeyRuntimeHealthInterval] != "1h" {
		t.Fatalf("overlay on disk = %+v (%s), want the renamed revision 2", onDisk, reason)
	}
	p := r.policy()
	if p.Overlay == nil || p.Overlay.Revision != 2 || p.Overlay.State != config.OverlayStatePending {
		t.Fatalf("status overlay = %+v, want pending at revision 2 (the file on disk)", p.Overlay)
	}
	if s := p.setting(config.KeyRuntimeHealthInterval); s == nil || s.Pending != "1h0m0s" {
		t.Fatalf("status pending runtime_health_interval = %+v, want 1h0m0s", s)
	}
	var failedFor2 bool
	for _, e := range r.audits("policy.update") {
		if e.OpID == newID(2) && e.Outcome == audit.OutcomeFailed && e.FailureReason == "overlay_dir_sync_failed" {
			failedFor2 = true
		}
	}
	if !failedFor2 {
		t.Error("the unconfirmed write was not audited as failed with overlay_dir_sync_failed")
	}

	// A retry of the same request while the fsync still fails is not a 200.
	if code, resp := r.put(1, `{"runtime_health_interval":"1h"}`, "", newID(2)); code != http.StatusInternalServerError || resp["revision"] != float64(2) {
		t.Fatalf("retry while the fsync fails: HTTP %d %v, want 500 at revision 2", code, resp)
	}
	failSync = false
	r.advance(time.Minute)

	// A write fenced on the stale revision is refused and writes nothing.
	written := r.overlayBytes()
	code, resp = r.put(1, `{"runtime_health_interval":"15m"}`, "", newID(3))
	if code != http.StatusConflict || resp["error"] != "revision_conflict" || resp["revision"] != float64(2) {
		t.Fatalf("stale-revision write after the unconfirmed rename: HTTP %d %v, want 409 revision_conflict at 2", code, resp)
	}
	if !bytes.Equal(written, r.overlayBytes()) {
		t.Fatalf("a stale-revision write overwrote the overlay:\n%s\nwas\n%s", r.overlayBytes(), written)
	}

	// The retry of the same request, once the fsync succeeds, is the 200.
	if code, resp := r.put(1, `{"runtime_health_interval":"1h"}`, "", newID(2)); code != http.StatusOK || resp["revision"] != float64(2) || resp["deduped"] != true {
		t.Fatalf("retry after the fsync recovered: HTTP %d %v, want 200 deduped at revision 2", code, resp)
	}

	// A write fenced on the new revision continues the sequence.
	if code, resp := r.put(2, `{"runtime_health_interval":"15m"}`, "", newID(4)); code != http.StatusOK || resp["revision"] != float64(3) {
		t.Fatalf("write fenced on the new revision: HTTP %d %v, want 200 at revision 3", code, resp)
	}
}
