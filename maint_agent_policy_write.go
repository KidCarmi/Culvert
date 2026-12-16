package main

// maint_agent_policy_write.go — PUT /api/maintenance-agent/policy, the console
// half of the maintenance agent's recovery-policy write path (owner decision
// D3, milestone 2; docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md §3.2).
//
// An admin changes one or more of the four recovery policy keys
// (reconcile_on_startup, resume_interrupted_gate, runtime_health_interval,
// runtime_recovery) to a qualified value. The console re-validates the closed
// sets (defence in depth: the agent validates again and is the authority),
// requires an explicit confirmation, forwards the change to the CP-local
// agent's PUT /v1/policy with a fresh request id and the session's user as a
// CLAIMED actor, and audits every attempt, refusals included. The agent
// writes the overlay its next start applies; nothing changes in the running
// agent, and the console never restarts it (owner question Q5, decided).
//
// No configuration version. The overlay is agent host state in the agent's
// state_dir, not Culvert configuration: a config-version rollback cannot and
// must not rewrite another process's file. Do NOT add saveConfigVersion
// here; the recorded exclusion is config_surfaces.go
// maint_agent_recovery_policy and the regression is
// maint_agent_policy_no_versioning_test.go.
//
// Nothing here takes a path, URL, file content, command or free key/value:
// the request body is a closed object, and every agent-supplied string that
// reaches the admin or the audit trail is a fixed code from a closed set.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/oklog/ulid/v2"
)

const (
	// maintAgentPolicyBodyMax bounds the admin's request body (the agent's
	// own cap is the same 4 KiB).
	maintAgentPolicyBodyMax = 4096
	// maintAgentPolicyReadBound bounds the agent's answer.
	maintAgentPolicyReadBound = 64 << 10
	// maintAgentPolicyClaimedUserMax is the agent's bound on the claimed user.
	maintAgentPolicyClaimedUserMax = 128
	// maintAgentPolicyAuditAction is the audit ring action of every attempt.
	maintAgentPolicyAuditAction = "maint_agent.policy.update"
)

// maintAgentPolicyQualified is the console's copy of the agent's qualified
// values (cmd/culvert-maint/internal/config/overlay.go qualifiedPolicyValues).
// Narrower than what config.toml accepts: runtime_recovery off or
// restore_last_gated, and runtime_health_interval the preset menu (owner
// question Q4, decided). interrupted_settle, policy_lock, recovery_abort,
// host-trust keys and internal safety constants are not keys here.
var maintAgentPolicyQualified = map[string]map[string]bool{
	"reconcile_on_startup":    {"off": true, "converge": true},
	"resume_interrupted_gate": {"true": true, "false": true},
	"runtime_health_interval": {"off": true, "1m": true, "5m": true, "15m": true, "1h": true, "6h": true, "24h": true},
	"runtime_recovery":        {"off": true, "restore_last_gated": true},
}

// maintAgentPolicyRefusals maps each agent refusal code this build knows to
// the status the admin sees. Any other code is "unknown" (502): agent text is
// never relayed as if this build understood it. An agent-side failure to
// audit or write is the agent's failure, so it is a 502 here.
var maintAgentPolicyRefusals = map[string]int{
	"key_pinned_by_host":   http.StatusConflict,
	"policy_locked":        http.StatusConflict,
	"revision_conflict":    http.StatusConflict,
	"overlay_newer_schema": http.StatusConflict,
	"rate_limited":         http.StatusTooManyRequests,
	"invalid_policy":       http.StatusUnprocessableEntity,
	"invalid_request":      http.StatusBadRequest,
	"unknown_key":          http.StatusBadRequest,
	"value_not_qualified":  http.StatusBadRequest,
	"body_too_large":       http.StatusRequestEntityTooLarge,
	"audit_unavailable":    http.StatusBadGateway,
	"overlay_write_failed": http.StatusBadGateway,
}

// maintAgentPolicyChangedFire is the alert seam (tests record).
var maintAgentPolicyChangedFire = func(p AlertPayload) { go fireAlert("maint_agent_policy_changed", p) }

type maintAgentPolicyWriteRequest struct {
	ExpectedRevision *int64            `json:"expected_revision"`
	Set              map[string]string `json:"set"`
	Unset            []string          `json:"unset"`
	Confirm          bool              `json:"confirm"`
}

type maintAgentPolicyAgentRequest struct {
	ExpectedRevision int64                    `json:"expected_revision"`
	Set              map[string]string        `json:"set"`
	Unset            []string                 `json:"unset"`
	RequestID        string                   `json:"request_id"`
	ClaimedActor     maintAgentPolicyClaimant `json:"claimed_actor"`
}

type maintAgentPolicyClaimant struct {
	User   string `json:"user"`
	Source string `json:"source"`
}

type maintAgentPolicyAgentAnswer struct {
	Error    string            `json:"error"`
	Key      string            `json:"key"`
	Revision *int64            `json:"revision"`
	Message  string            `json:"message"`
	Deduped  bool              `json:"deduped"`
	Pending  map[string]string `json:"pending"`
}

// policyWriteAttempt carries one attempt through its steps so each step can
// audit its own outcome.
type policyWriteAttempt struct {
	w         http.ResponseWriter
	r         *http.Request
	req       maintAgentPolicyWriteRequest
	requestID string
	before    map[string]any
}

// apiMaintAgentPolicy is PUT /api/maintenance-agent/policy (admin).
func apiMaintAgentPolicy(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a := &policyWriteAttempt{w: w, r: r}
	if code := a.decode(); code != "" {
		a.refuse(http.StatusBadRequest, code, nil)
		return
	}
	ep, ok := resolveLocalMaintAgentEndpoint()
	if !ok {
		a.refuse(http.StatusServiceUnavailable, "agent_not_configured", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	doc, err := fetchMaintAgentStatus(ctx, ep)
	if err != nil {
		a.refuse(http.StatusBadGateway, "agent_unreachable", nil)
		return
	}
	if doc.Policy == nil || doc.Policy.Overlay == nil {
		a.refuse(http.StatusConflict, "agent_without_write_path", nil)
		return
	}
	a.before = policyAuditBefore(doc.Policy)
	a.forward(ctx, ep, &doc)
}

// decode reads the closed request and returns a refusal code, or "".
func (a *policyWriteAttempt) decode() string {
	// One strict decoder (as decodeJSON) over a bounded body, then nothing
	// may follow the object.
	dec := json.NewDecoder(http.MaxBytesReader(a.w, a.r.Body, maintAgentPolicyBodyMax))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a.req); err != nil {
		return "invalid_request"
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "invalid_request"
	}
	req := &a.req
	if req.ExpectedRevision == nil || *req.ExpectedRevision < 0 || len(req.Set)+len(req.Unset) == 0 {
		return "invalid_request"
	}
	for k, v := range req.Set {
		vals, known := maintAgentPolicyQualified[k]
		if !known {
			return "unknown_key"
		}
		if !vals[v] {
			return "value_not_qualified"
		}
	}
	seen := map[string]bool{}
	for _, k := range req.Unset {
		if _, known := maintAgentPolicyQualified[k]; !known {
			return "unknown_key"
		}
		if _, alsoSet := req.Set[k]; alsoSet || seen[k] {
			return "invalid_request"
		}
		seen[k] = true
	}
	if !req.Confirm {
		return "confirmation_required"
	}
	return ""
}

// forward sends the validated change to the agent and answers the admin.
func (a *policyWriteAttempt) forward(ctx context.Context, ep AgentEndpoint, doc *agentStatusDoc) {
	a.requestID = ulid.MustNew(ulid.Now(), rand.Reader).String()
	set := a.req.Set
	if set == nil {
		set = map[string]string{}
	}
	unset := a.req.Unset
	if unset == nil {
		unset = []string{}
	}
	body, err := json.Marshal(maintAgentPolicyAgentRequest{
		ExpectedRevision: *a.req.ExpectedRevision, Set: set, Unset: unset, RequestID: a.requestID,
		ClaimedActor: maintAgentPolicyClaimant{User: boundClaimedUser(sessionAdmin(a.r)), Source: "culvert-admin"},
	})
	if err != nil {
		a.refuse(http.StatusInternalServerError, "internal_error", nil)
		return
	}
	status, data, err := callMaintAgent(ctx, ep, http.MethodPut, "/v1/policy", body, maintAgentPolicyReadBound)
	if err != nil {
		a.refuse(http.StatusBadGateway, "agent_unreachable", nil)
		return
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		a.refuse(http.StatusConflict, "agent_without_write_path", nil)
		return
	}
	var ans maintAgentPolicyAgentAnswer
	if json.Unmarshal(data, &ans) != nil {
		a.refuse(http.StatusBadGateway, "unknown", nil)
		return
	}
	if status != http.StatusOK {
		a.relayRefusal(status, &ans)
		return
	}
	a.succeed(doc, &ans)
}

// relayRefusal maps an agent refusal onto the closed set and audits it.
func (a *policyWriteAttempt) relayRefusal(agentStatus int, ans *maintAgentPolicyAgentAnswer) {
	code := ans.Error
	status, known := maintAgentPolicyRefusals[code]
	if !known || agentStatus < 400 {
		code, status = "unknown", http.StatusBadGateway
	}
	extra := map[string]any{}
	if _, isKey := maintAgentPolicyQualified[ans.Key]; isKey {
		extra["key"] = ans.Key
	}
	if code == "revision_conflict" && ans.Revision != nil && *ans.Revision >= 0 {
		extra["revision"] = *ans.Revision
	}
	// ans.Message is never relayed: the admin API and GUI answer only the
	// console's fixed message for the code, so agent text cannot reach an
	// administrator through this route (closed message set, §8.9).
	a.refuse(status, code, extra)
}

// succeed answers 200, audits, pages and drops the cached status.
func (a *policyWriteAttempt) succeed(doc *agentStatusDoc, ans *maintAgentPolicyAgentAnswer) {
	var revision int64
	if ans.Revision != nil && *ans.Revision >= 0 {
		revision = *ans.Revision
	}
	pending := closedPolicyPending(ans.Pending)
	auditEventDiff(a.r, maintAgentPolicyAuditAction, "maintenance-agent",
		a.detail("succeeded")+" revision="+itoa64(revision), a.before,
		map[string]any{"set": a.req.Set, "unset": a.req.Unset, "pending": pending, "revision": revision})
	maintAgentPolicyChangedFire(AlertPayload{
		Event: "maint_agent_policy_changed", Host: "maintenance-agent", Source: "maint_agent",
		Detail: "maintenance agent recovery policy changed (" + strings.Join(a.keys(), ", ") + ") by " +
			boundClaimedUser(sessionAdmin(a.r)) + ", revision " + itoa64(revision) +
			"; it takes effect when the agent restarts. See Support, Maintenance agent.",
	})
	invalidateMaintAgentStatusCache()
	writeJSONStatus(a.w, http.StatusOK, map[string]any{
		"revision":     revision,
		"request_id":   a.requestID,
		"deduped":      ans.Deduped,
		"pending":      pending,
		"effective_at": "next_agent_start",
		"warnings":     policyWriteWarnings(doc, a.req.Set, a.keys(), pending),
	})
}

// refuse answers a refusal and audits the attempt with its fixed code.
func (a *policyWriteAttempt) refuse(status int, code string, extra map[string]any) {
	auditEventDiff(a.r, maintAgentPolicyAuditAction, "maintenance-agent", a.detail("refused:"+code), a.before, nil)
	body := map[string]any{"error": code, "message": maintAgentPolicyMessages[code]}
	for k, v := range extra {
		body[k] = v
	}
	writeJSONStatus(a.w, status, body)
}

// detail is the audit detail: fixed codes, closed key names and the request
// id the console minted. Never agent text.
func (a *policyWriteAttempt) detail(outcome string) string {
	d := "outcome=" + outcome
	if keys := a.keys(); len(keys) > 0 {
		d += " keys=" + strings.Join(keys, ",")
	}
	if a.requestID != "" {
		d += " request_id=" + a.requestID
	}
	return d
}

// keys lists the touched keys that are in the closed set, sorted.
func (a *policyWriteAttempt) keys() []string {
	var out []string
	for k := range a.req.Set {
		if _, ok := maintAgentPolicyQualified[k]; ok {
			out = append(out, k)
		}
	}
	for _, k := range a.req.Unset {
		if _, ok := maintAgentPolicyQualified[k]; ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// maintAgentPolicyMessages are the fixed messages shown with each code.
var maintAgentPolicyMessages = map[string]string{
	"invalid_request":          "the request is not a valid recovery-policy change",
	"unknown_key":              "only reconcile_on_startup, resume_interrupted_gate, runtime_health_interval and runtime_recovery can be changed",
	"value_not_qualified":      "that value is not offered for this key",
	"confirmation_required":    "confirm the change: it takes effect when the agent restarts",
	"agent_not_configured":     "the maintenance agent is not configured",
	"agent_unreachable":        "the maintenance agent could not be reached; nothing was changed",
	"agent_without_write_path": "this maintenance agent cannot change its recovery policy remotely; upgrade it or edit config.toml on the host",
	"key_pinned_by_host":       "this key is set in the agent's config.toml on the host and cannot be changed here",
	"policy_locked":            "the host has locked the recovery policy (policy_lock in config.toml)",
	"revision_conflict":        "the policy changed since it was read; reload and try again",
	"overlay_newer_schema":     "a newer agent wrote the policy overlay; this agent will not change it",
	"rate_limited":             "one change per 10 seconds; try again shortly",
	"invalid_policy":           "the agent rejected this combination of settings: a setting requires another one (for example runtime_recovery needs runtime_health_interval on)",
	"body_too_large":           "the request is too large",
	"audit_unavailable":        "the agent could not audit the change, so it wrote nothing",
	"overlay_write_failed":     "the agent could not write the change",
	"unknown":                  "the agent refused the change with a reason this console does not know",
	"internal_error":           "internal error",
}

// policyAuditBefore is the running policy as the audit's before snapshot:
// effective values and the overlay revision, closed-decoded.
func policyAuditBefore(p *agentPolicy) map[string]any {
	pl := maintAgentPolicyPayload(p)
	out := map[string]any{}
	for _, k := range []string{"reconcile_on_startup", "resume_interrupted_gate", "runtime_health_interval", "runtime_recovery"} {
		if s, ok := pl[k].(map[string]any); ok {
			out[k] = s["effective"]
		}
	}
	if ov, ok := pl["overlay"].(map[string]any); ok {
		out["overlay_revision"] = ov["revision"]
	}
	return out
}

// closedPolicyPending decodes the agent's pending map through the same
// closed sets as the status relay.
func closedPolicyPending(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		switch k {
		case "reconcile_on_startup":
			out[k] = closedOrUnknown(agentPolicyReconcileModes, v)
		case "resume_interrupted_gate":
			out[k] = closedOrUnknown(agentPolicyResumeValues, v)
		case "runtime_health_interval":
			out[k] = policyInterval(v)
		case "runtime_recovery":
			out[k] = closedOrUnknown(agentRecoveryPolicies, v)
		}
	}
	return out
}

// policyWriteWarnings states the consequences the admin should know.
//
// resume_chain_break (ADR-0063 P3b): one start with reconcile_on_startup not
// converge, or resume_interrupted_gate off, permanently ends the resume chain
// of every open (interrupted) record. Raised when this change touches either
// key, its next-start value is off, and the agent reports open records, or
// cannot read its journal (then the warning says it is unknown).
//
// provenance_off (ADR-0063 P3a): runtime_health_interval off turns the health
// store off, so the next start records no image provenance for a later
// runtime recovery.
func policyWriteWarnings(doc *agentStatusDoc, set map[string]string, touched []string, pending map[string]string) []map[string]any {
	out := []map[string]any{}
	// The next-start value: a key set (and accepted, so not pinned) takes the
	// set value; otherwise the agent's pending value, else the running one.
	next := func(key, effective string) string {
		if v, ok := set[key]; ok {
			return v
		}
		if v, ok := pending[key]; ok {
			return v
		}
		return effective
	}
	breaks := false
	for _, k := range touched {
		switch k {
		case "reconcile_on_startup":
			breaks = breaks || next(k, closedOrUnknown(agentPolicyReconcileModes, doc.Policy.ReconcileOnStartup.Effective)) == "off"
		case "resume_interrupted_gate":
			breaks = breaks || next(k, closedOrUnknown(agentPolicyResumeValues, doc.Policy.ResumeInterruptedGate.Effective)) == "false"
		case "runtime_health_interval":
			if next(k, policyInterval(doc.Policy.RuntimeHealthInterval.Effective)) == "off" {
				out = append(out, map[string]any{"code": "provenance_off", "message": "with runtime_health_interval off the agent keeps no health store, so the next start records no image provenance for runtime recovery"})
			}
		}
	}
	switch {
	case !breaks:
	case len(doc.InterruptedOperations) > 0:
		out = append(out, map[string]any{"code": "resume_chain_break", "open_records": len(doc.InterruptedOperations),
			"message": "the agent has interrupted operations; starting with startup recovery or the gate resume off permanently ends their resume chain"})
	case doc.InterruptedOperationsError != "":
		out = append(out, map[string]any{"code": "resume_chain_break", "open_records": "unknown",
			"message": "the agent could not read its journal, so whether interrupted operations exist is unknown; if any do, starting with startup recovery or the gate resume off permanently ends their resume chain"})
	}
	return out
}

// invalidateMaintAgentStatusCache drops the cached status so the panel shows
// the pending values at once.
func invalidateMaintAgentStatusCache() {
	maintAgentStatusCache.mu.Lock()
	maintAgentStatusCache.payload = nil
	maintAgentStatusCache.mu.Unlock()
}

// boundClaimedUser makes the session's user fit the agent's claimed-actor
// bound: printable runes only, at most 128 bytes.
func boundClaimedUser(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsPrint(r) {
			continue
		}
		if b.Len()+len(string(r)) > maintAgentPolicyClaimedUserMax {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }
