package server

// policy_write.go — PUT /v1/policy: the agent half of the recovery-policy
// write path (owner decision D3, milestone 2;
// docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md §3.1).
//
// It writes one fixed file, <state_dir>/policy/overlay.json, holding at most
// the four recovery policy keys with their qualified values; the next agent
// start applies it below config.toml (overlay.go). Nothing in the running
// process changes. The request names keys and closed-set values only: no
// path, URL, file content, command or free key/value is representable, and
// the file is the agent's own serialisation of the validated values.
//
// Order: decode → idempotent retry → rate limit → lock/pin → revision fence →
// merge and the one validate → agent audit (fails ⇒ 503, nothing written) →
// atomic write. The agent's audit entry carries the verified peer UID; the
// human actor the console claims is recorded as unverified.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"
	"unicode"

	"culvert-maint/internal/audit"
	"culvert-maint/internal/auth"
	"culvert-maint/internal/config"
)

// Agent audit kinds of the policy write path.
const (
	AuditKindPolicyUpdate         = "policy.update"
	AuditKindPolicyApplied        = "policy.applied"
	AuditKindPolicyOverlayInvalid = "policy.overlay_invalid"
)

// Bounds of the claimed actor the console sends.
const (
	claimedUserMax   = 128
	claimedSourceMax = 64
)

type policyWriteRequest struct {
	ExpectedRevision *uint64           `json:"expected_revision"`
	Set              map[string]string `json:"set"`
	Unset            []string          `json:"unset"`
	RequestID        string            `json:"request_id"`
	ClaimedActor     *claimedActor     `json:"claimed_actor"`
}

type claimedActor struct {
	User   string `json:"user"`
	Source string `json:"source"`
}

// policyRefusal is one refusal: HTTP status, closed error code, and extra
// fields (a key name, a revision, the validator's message).
type policyRefusal struct {
	status int
	body   map[string]any
}

func refuse(status int, code string, kv ...any) *policyRefusal {
	b := map[string]any{"error": code}
	for i := 0; i+1 < len(kv); i += 2 {
		if k, ok := kv[i].(string); ok {
			b[k] = kv[i+1]
		}
	}
	return &policyRefusal{status: status, body: b}
}

// handlePolicyPut is PUT /v1/policy.
func (s *Server) handlePolicyPut(w http.ResponseWriter, r *http.Request, peer auth.PeerInfo) {
	req, ref := decodePolicyWrite(w, r)
	if ref != nil {
		writeJSON(w, ref.status, ref.body)
		return
	}
	resp, ref := s.policy.apply(req, peer, s.opts.Audit)
	if ref != nil {
		if ref.status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", strconv.Itoa(int(policyWriteInterval.Seconds())))
		}
		writeJSON(w, ref.status, ref.body)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// decodePolicyWrite reads at most config.OverlayMaxBytes and decodes them
// strictly: one JSON object, no unknown field, every key one of the four,
// every value qualified, a ULID request id, a bounded printable claimed actor.
func decodePolicyWrite(w http.ResponseWriter, r *http.Request) (*policyWriteRequest, *policyRefusal) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, config.OverlayMaxBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, refuse(http.StatusRequestEntityTooLarge, "body_too_large")
		}
		return nil, refuse(http.StatusBadRequest, "invalid_request")
	}
	var req policyWriteRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nil, refuse(http.StatusBadRequest, "invalid_request")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, refuse(http.StatusBadRequest, "invalid_request")
	}
	if ref := checkPolicyWriteShape(&req); ref != nil {
		return nil, ref
	}
	return &req, nil
}

// checkPolicyWriteShape validates everything that does not depend on state.
func checkPolicyWriteShape(req *policyWriteRequest) *policyRefusal {
	if req.ExpectedRevision == nil || !validOpID(req.RequestID) || !validClaimedActor(req.ClaimedActor) {
		return refuse(http.StatusBadRequest, "invalid_request")
	}
	if len(req.Set) == 0 && len(req.Unset) == 0 {
		return refuse(http.StatusBadRequest, "invalid_request")
	}
	for k, v := range req.Set {
		if !config.IsPolicyKey(k) {
			return refuse(http.StatusBadRequest, "unknown_key")
		}
		if !config.QualifiedPolicyValue(k, v) {
			return refuse(http.StatusBadRequest, "value_not_qualified", "key", k)
		}
	}
	seen := map[string]bool{}
	for _, k := range req.Unset {
		if !config.IsPolicyKey(k) {
			return refuse(http.StatusBadRequest, "unknown_key")
		}
		if _, alsoSet := req.Set[k]; alsoSet || seen[k] {
			return refuse(http.StatusBadRequest, "invalid_request")
		}
		seen[k] = true
	}
	return nil
}

func validClaimedActor(c *claimedActor) bool {
	if c == nil {
		return true
	}
	return boundedPrintable(c.User, claimedUserMax) && boundedPrintable(c.Source, claimedSourceMax)
}

func boundedPrintable(s string, maxLen int) bool {
	if len(s) > maxLen {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// apply runs the stateful part of a write under the policy mutex.
func (p *PolicyState) apply(req *policyWriteRequest, peer auth.PeerInfo, al *audit.Logger) (map[string]any, *policyRefusal) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current != nil && p.current.RequestID == req.RequestID {
		// The write that produced the file. It is answered 200 only once its
		// directory fsync has succeeded.
		if err := p.resync(); err != nil {
			log.Printf("culvert-maint: policy write (revision %d) is on disk but still not durable: %q", p.revision(), err.Error())
			return nil, refuse(http.StatusInternalServerError, "overlay_write_failed", "revision", p.revision())
		}
		return p.response(true), nil
	}
	if ref := p.admit(req); ref != nil {
		return nil, ref
	}
	before := config.PolicyValues{}
	if p.current != nil {
		before = p.current.Keys.Clone()
	}
	after := before.Clone()
	for _, k := range req.Unset {
		delete(after, k)
	}
	for k, v := range req.Set {
		after[k] = v
	}
	if _, err := p.cfg.ResolvePolicy(after); err != nil {
		return nil, refuse(http.StatusUnprocessableEntity, "invalid_policy", "message", err.Error())
	}
	now := p.now().UTC()
	next := &config.Overlay{Schema: config.OverlaySchema, Revision: p.revision() + 1, Keys: after, WrittenAt: now, RequestID: req.RequestID}
	ev := p.auditEvent(req, peer, before, next)
	if err := al.Write(ev); err != nil {
		log.Printf("culvert-maint: policy write (revision %d) refused: its audit entry could not be appended: %q", next.Revision, err.Error())
		return nil, refuse(http.StatusServiceUnavailable, "audit_unavailable")
	}
	if err := p.writeOverlay(next); err != nil {
		return nil, p.writeFailed(ev, al, next, now, err)
	}
	p.current, p.invalid, p.lastWrite, p.unsynced = next, "", now, false
	ev.Outcome = audit.OutcomeSucceeded
	ev.TS = p.now().UTC()
	if err := al.Write(ev); err != nil {
		log.Printf("culvert-maint: WARN: could not audit the completion of a policy write; its intent entry is on file")
	}
	return p.response(false), nil
}

// writeFailed audits and answers a failed overlay write. A failure before the
// rename left the previous overlay: nothing changes here. A failure of the
// directory fsync after the rename left next as the file on disk, which the
// next start applies, so the record, the advertised revision and the fence
// follow it (a write fenced on the previous revision is stale and refused);
// the write is still reported failed, with that revision, because its
// durability is not confirmed. Caller holds mu.
func (p *PolicyState) writeFailed(ev audit.Event, al *audit.Logger, next *config.Overlay, now time.Time, err error) *policyRefusal {
	reason, kv := "overlay_write_failed", []any(nil)
	if errors.Is(err, errOverlayUnsynced) {
		p.current, p.invalid, p.lastWrite, p.unsynced = next, "", now, true
		reason, kv = "overlay_dir_sync_failed", []any{"revision", next.Revision}
	}
	ev.Outcome, ev.FailureReason, ev.TS = audit.OutcomeFailed, reason, now
	if al.Write(ev) != nil {
		log.Printf("culvert-maint: WARN: could not audit the failed policy write; its intent entry is on file")
	}
	log.Printf("culvert-maint: policy write (revision %d) failed (%s): %q", next.Revision, reason, err.Error())
	return refuse(http.StatusInternalServerError, "overlay_write_failed", kv...)
}

// admit applies the refusals that depend on state. Caller holds mu.
func (p *PolicyState) admit(req *policyWriteRequest) *policyRefusal {
	now := p.now()
	if !p.lastWrite.IsZero() && now.Sub(p.lastWrite) < policyWriteInterval {
		return refuse(http.StatusTooManyRequests, "rate_limited")
	}
	if p.cfg.PolicyLock {
		return refuse(http.StatusConflict, "policy_locked")
	}
	for k := range req.Set {
		if p.cfg.PolicyPinned(k) {
			return refuse(http.StatusConflict, "key_pinned_by_host", "key", k)
		}
	}
	if p.invalid == config.OverlayReasonSchemaNewer {
		return refuse(http.StatusConflict, "overlay_newer_schema")
	}
	if *req.ExpectedRevision != p.revision() {
		return refuse(http.StatusConflict, "revision_conflict", "revision", p.revision())
	}
	return nil
}

// auditEvent is the agent's own record of a write: verified peer, before and
// after, the revision, and the console's claimed actor marked unverified.
func (p *PolicyState) auditEvent(req *policyWriteRequest, peer auth.PeerInfo, before config.PolicyValues, next *config.Overlay) audit.Event {
	params := map[string]interface{}{
		"before":                 before,
		"after":                  next.Keys,
		"revision":               next.Revision,
		"expected_revision":      *req.ExpectedRevision,
		"request_id":             req.RequestID,
		"config_digest":          p.cfg.Digest,
		"claimed_actor_verified": false,
	}
	if req.ClaimedActor != nil {
		params["claimed_actor"] = map[string]string{"user": req.ClaimedActor.User, "source": req.ClaimedActor.Source}
	}
	return audit.Event{Actor: peer.String(), OpID: req.RequestID, Kind: AuditKindPolicyUpdate, Params: params, Outcome: audit.OutcomeStarted}
}

// response is the 200 body: the revision now on disk and what the next start
// changes. Caller holds mu.
func (p *PolicyState) response(deduped bool) map[string]any {
	pending := p.pending()
	if pending == nil {
		pending = map[string]string{}
	}
	return map[string]any{"revision": p.revision(), "deduped": deduped, "pending": pending, "overlay": p.overlayStatus()}
}
