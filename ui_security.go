package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/ca"
	"github.com/KidCarmi/Culvert/internal/fileblock"
	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/geoip"
	"github.com/KidCarmi/Culvert/internal/scanner"
	"github.com/KidCarmi/Culvert/internal/secscan"
)

// pendingCARotation holds a confirmation token for the two-step CA rotation flow.
// An admin must first request rotation (receives a token), then confirm with that token.
var pendingCARotation struct {
	sync.Mutex
	token   string
	expires time.Time
}

// ── Alert Webhooks ─────────────────────────────────────────────────────────

// webhookPayloadRejected validates the caller-supplied parts of a webhook and
// writes the 400 itself, reporting whether the request was refused.
//
// It exists so the create and update arms share ONE definition of an
// acceptable payload. They had two, which is how the event names came to be
// validated in neither: a check added to one arm is silently absent from the
// other, and `PUT` re-supplies the whole webhook, so an update is the same
// ingress as a create.
//
// urlRequired is the one real difference between the arms: a create must carry
// a URL, while an empty URL on an update preserves the stored one (see
// Store.Update), so it is a parameter rather than two copies of the walk.
//
// SEC-ALERTS-EVENTNAME-1: the subscribed event names are persisted and then
// rendered in the Alerts panel, so they are validated here at ingress rather
// than trusted because the caller holds a role. The authoritative fix for that
// sink is the escaping in static/index.html; this keeps the value from reaching
// the webhook file, a support bundle or any other consumer at all.
func webhookPayloadRejected(w http.ResponseWriter, h AlertWebhook, urlRequired bool) bool {
	if urlRequired && h.URL == "" {
		http.Error(w, "url required", http.StatusBadRequest)
		return true
	}
	if h.URL != "" {
		if err := validateWebhookURL(h.URL); err != nil {
			http.Error(w, "invalid webhook URL: "+err.Error(), http.StatusBadRequest)
			return true
		}
	}
	if err := validateWebhookEvents(h.Events); err != nil {
		http.Error(w, "invalid webhook events: "+err.Error(), http.StatusBadRequest)
		return true
	}
	return false
}

// webhookCreateRejected is the create arm's gate: the shared payload checks,
// then the store-wide MaxWebhooks limit. Writes the 400 itself and reports
// whether the request was refused; a refusal touches no state and is not
// audited, like every other payload refusal.
//
// The limit is judged against the live count, so a store loaded over the limit
// (grandfathered by Init) refuses creates until it is below it, while updates
// and deletes of the existing webhooks are unaffected.
func webhookCreateRejected(w http.ResponseWriter, h AlertWebhook) bool {
	if webhookPayloadRejected(w, h, true) {
		return true
	}
	if n := alertStore().Len(); n >= maxAlertWebhooks {
		http.Error(w, fmt.Sprintf("too many webhooks: %d configured, the limit is %d", n, maxAlertWebhooks), http.StatusBadRequest)
		return true
	}
	return false
}

// webhooksForRole lists the webhooks as role may read them. The URL is itself
// a credential for most receivers (a token in the path or query), so only the
// role that manages webhooks (operator) reads it back; below that the listing
// says where alerts go, not how to post there. List returns a copy with the
// signing secrets already blanked.
func webhooksForRole(role UIRole) []AlertWebhook {
	hooks := alertStore().List()
	if role.HasRole(RoleOperator) {
		return hooks
	}
	for i := range hooks {
		hooks[i].URL = alerts.URLOrigin(hooks[i].URL)
	}
	return hooks
}

// GET  /api/alerts/webhooks      → list webhooks (secrets redacted)
// POST /api/alerts/webhooks      → create webhook
// PUT  /api/alerts/webhooks?id=X → update webhook
// DELETE /api/alerts/webhooks?id=X → delete webhook
func apiAlertsWebhooks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		jsonOK(w, map[string]any{"webhooks": webhooksForRole(uiRole(r))})

	case http.MethodPost:
		if !requireRole(w, r, RoleOperator) {
			return
		}
		var h AlertWebhook
		if err := decodeJSON(r, &h); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if webhookCreateRejected(w, h) {
			return
		}
		h.Enabled = true
		created := alertStore().Add(h)
		// Origin only: the audit log is viewer-readable and outlives the webhook.
		auditEvent(r, "alert.webhook.create", created.ID, alerts.URLOrigin(h.URL))
		jsonOK(w, created)

	case http.MethodPut:
		if !requireRole(w, r, RoleOperator) {
			return
		}
		id := r.URL.Query().Get("id")
		if id == "" {
			http.Error(w, "id required", http.StatusBadRequest)
			return
		}
		var h AlertWebhook
		if err := decodeJSON(r, &h); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if webhookPayloadRejected(w, h, false) {
			return
		}
		if !alertStore().Update(id, h) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		// Origin only, for the create arm's reason — and recorded at all
		// because a PUT may REPOINT the webhook: a blank detail left the one
		// mutation that changes where alerts go as the only one with no
		// destination in the viewer-readable audit log. A URL-less PUT (the
		// store then preserves the existing URL) records nothing rather than
		// an empty origin that would read as "repointed to nowhere".
		auditEvent(r, "alert.webhook.update", id, alerts.URLOrigin(h.URL))
		jsonOK(w, map[string]any{"ok": true})

	case http.MethodDelete:
		if !requireRole(w, r, RoleOperator) {
			return
		}
		id := r.URL.Query().Get("id")
		if id == "" {
			http.Error(w, "id required", http.StatusBadRequest)
			return
		}
		if !alertStore().Delete(id) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		auditEvent(r, "alert.webhook.delete", id, "")
		jsonOK(w, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// POST /api/alerts/webhooks/test?id=X → fire a test payload to the webhook
func apiAlertsWebhookTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleOperator) {
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	h, ok := alertStore().GetByID(id)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// Finding 8.2: deliver synchronously so the UI gets actual result feedback.
	payload := AlertPayload{
		Event:     "test",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Actor:     "culvert",
		Host:      "test",
		Detail:    "This is a test alert from Culvert",
		Source:    "test",
	}
	ok2 := alertStore().Deliver(h, payload)
	jsonOK(w, map[string]any{"ok": ok2, "delivered": ok2})
}

// GET /api/alerts/webhooks/history — delivery history (Finding 8.1), plus
// retry-queue health so an admin can see alerting degradation (queued
// retries, permanently exhausted/dropped deliveries) without grepping logs.
func apiAlertsDeliveryHist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleViewer) {
		return
	}
	jsonOK(w, map[string]any{
		"deliveries":            alertStore().DeliveryHistory(),
		"retry_queue_depth":     alerts.RetryQueueDepth(),
		"retry_exhausted_total": alerts.RetryExhaustedTotal(),
		"retry_dropped_total":   alerts.RetryDroppedTotal(),
		// CHAOS-27: dedup-window health. Evictions mean the alert key space is
		// being flooded with unique details, so duplicate suppression is
		// degraded (more deliveries, never fewer) — the operator-visible
		// signature of a scanning wave reaching the alert plane.
		"dedup_tracked":         alertStore().DedupTracked(),
		"dedup_evictions_total": alerts.DedupEvictionsTotal(),
	})
}

// apiSecurityRoute serves /api/security. On a managed data plane the POST is
// refused (409) before apiSecurity runs: every field it writes (ip_filter_mode,
// ip_list, rate_limit_rpm, rate_limit_exempt) is carried by the control-plane
// snapshot, so a local edit would only diverge from the fleet until the next
// publish. The admin role is checked first, as apiSecurity does, so a lower
// role still gets 403. The guard sits here rather than in apiSecurity, which
// is already above the configured cognitive-complexity limit.
func apiSecurityRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && isManagedDataPlane() {
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		refuseManagedDataPlaneWrite(w, "the IP filter and rate-limit configuration")
		return
	}
	apiSecurity(w, r)
}

func apiSecurity(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		jsonOK(w, map[string]any{
			"ipFilterMode":    ipf.Mode(),
			"ipList":          ipf.List(),
			"rateLimitRPM":    rl.Limit(),
			"rateLimitOn":     rl.Enabled(),
			"rateLimitExempt": rl.ListExemptions(),
		})

	case http.MethodPost:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		apiSecurityUpdate(w, r)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// securityUpdate is the POST /api/security body: a partial update, every
// field optional (api/openapi: SecurityUpdate).
type securityUpdate struct {
	// A POINTER so "Off" is expressible (ADR-0066 RC4): nil (omitted or null)
	// leaves the mode unchanged, "" disables the filter (IPFilter.SetMode's
	// disabled mode, what GET reports for it and what the legacy "Off" radio
	// posts). As a plain string an explicit "" was indistinguishable from an
	// omitted field, so "Off" returned 200, audited and versioned, and changed
	// nothing.
	IPFilterMode *string `json:"ipFilterMode"` // nil|""|"allow"|"block"
	IPAdd        string  `json:"ipAdd"`
	IPRemove     string  `json:"ipRemove"`
	// A POINTER so an OMITTED field is distinguishable from an explicit 0
	// (SEC-SECPARTIAL-1). As a plain int it decoded to 0 when absent and
	// `>= 0` was tautologically true, so every partial update DISABLED the
	// rate limiter: three of the shipped admin UI's own buttons send exactly
	// such bodies ({ipAdd}, {ipRemove}, {ipFilterMode}), and the save and
	// version that followed made the disablement durable. An explicit 0 still
	// disables, which is what the panel's "disable" button sends.
	RateLimitRPM *int `json:"rateLimitRPM"` // nil = unchanged, 0 = disable
	// IPList is the published full replacement of the entry set. nil (omitted
	// or JSON null) leaves the list unchanged; [] clears it, exactly as a
	// restore or rollback of an empty ip_list does. It was decoded and never
	// read, so a client shrinking an allowlist got 200 with the revoked
	// addresses still admitted (security review 2026-10-17 R3).
	IPList             []string `json:"ipList"`
	RateLimitExemptAdd string   `json:"rateLimitExemptAdd"` // IP or CIDR to exempt
	RateLimitExemptDel string   `json:"rateLimitExemptDel"` // IP or CIDR to un-exempt
}

// apiSecurityUpdate validates the WHOLE body before applying any field, so a
// refused request leaves the security configuration untouched. It used to
// apply ipFilterMode before validating ipAdd and rateLimitRPM before
// validating rateLimitExemptAdd; the 400 then skipped finishSecurityUpdate,
// leaving those changes live but unaudited, unpersisted (reverted on restart)
// and unversioned.
func apiSecurityUpdate(w http.ResponseWriter, r *http.Request) {
	var body securityUpdate
	if err := decodeJSON(r, &body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if msg := body.invalid(); msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	body.apply()
	// ADR-0066 RC3: only the settings this body submitted become
	// saved-authoritative (an exemption-only edit claims neither).
	claimAdminSettings(body.claims())
	finishSecurityUpdate(w, r, body.IPList != nil)
}

// invalid returns why the body must be refused, or "" when every field can be
// applied.
func (b *securityUpdate) invalid() string {
	// The pre-fix `>= 0` guard silently IGNORED a negative value.
	if b.RateLimitRPM != nil && *b.RateLimitRPM < 0 {
		return "rateLimitRPM must be >= 0 (0 disables the rate limiter)"
	}
	// The same set the YAML/flag path accepts (config.go).
	if b.IPFilterMode != nil && !validIPFilterMode(*b.IPFilterMode) {
		return `ipFilterMode must be "allow", "block" or "" (off)`
	}
	return b.invalidEntry()
}

// invalidEntry checks every address the body would store, with the parse rule
// the admission mutators themselves use.
func (b *securityUpdate) invalidEntry() string {
	if b.IPList != nil && (b.IPAdd != "" || b.IPRemove != "") {
		return "ipList (full replace) cannot be combined with ipAdd or ipRemove"
	}
	for i, e := range b.IPList {
		if err := validateIPEntry(e); err != nil {
			return fmt.Sprintf("ipList[%d]: %v", i, err)
		}
	}
	for _, e := range []string{b.IPAdd, b.RateLimitExemptAdd} {
		if e == "" {
			continue
		}
		if err := validateIPEntry(e); err != nil {
			return err.Error()
		}
	}
	return ""
}

// apply installs a body invalid() accepted. A replacement is one owner call
// (one lock, one publish), so a reader never sees an intermediate list; with
// a mode in the same body it is Replace, otherwise ReplaceEntries keeps the
// live mode without a read-then-write race against a concurrent SetMode.
func (b *securityUpdate) apply() {
	switch {
	case b.IPList != nil && b.IPFilterMode != nil:
		logRejectedIPEntries("ipList", ipf.Replace(*b.IPFilterMode, b.IPList))
	case b.IPList != nil:
		logRejectedIPEntries("ipList", ipf.ReplaceEntries(b.IPList))
	default:
		if b.IPFilterMode != nil {
			ipf.SetMode(*b.IPFilterMode)
		}
		if b.IPAdd != "" {
			logRejectedIPEntry("ipAdd", b.IPAdd, ipf.Add(b.IPAdd))
		}
		if b.IPRemove != "" {
			ipf.Remove(b.IPRemove)
		}
	}
	if b.RateLimitRPM != nil {
		rl.Configure(*b.RateLimitRPM, time.Minute)
	}
	if b.RateLimitExemptAdd != "" {
		logRejectedIPEntry("rateLimitExemptAdd", b.RateLimitExemptAdd, rl.AddExemption(b.RateLimitExemptAdd))
	}
	if b.RateLimitExemptDel != "" {
		rl.RemoveExemption(b.RateLimitExemptDel)
	}
}

// logRejectedIPEntry reports a mutator refusing an entry invalid() accepted.
// Unreachable while both use the one admission parse rule; logged rather than
// refused, because earlier fields are already applied and must still be
// persisted, audited and versioned by finishSecurityUpdate.
func logRejectedIPEntry(field, entry string, err error) {
	if err != nil {
		logger.Printf("UI: security update: %s entry %q rejected after validation: %q",
			field, sanitizeLog(entry), sanitizeLog(err.Error()))
	}
}

func logRejectedIPEntries(field string, bad []InvalidIPEntry) {
	for i := range bad {
		logRejectedIPEntry(field, bad[i].Entry, bad[i].Err)
	}
}

// finishSecurityUpdate persists, audits and versions a security update
// apiSecurity has already applied. A failed admin_settings.json write takes
// the 2E-A response: the change stays live, 500, no normal audit, no version.
// listReplaced adds the replacement and the new entry count to the audit
// detail (addresses are not secrets, but the count is what a reviewer needs).
func finishSecurityUpdate(w http.ResponseWriter, r *http.Request, listReplaced bool) {
	logMode := strings.ReplaceAll(strings.ReplaceAll(ipf.Mode(), "\n", "_"), "\r", "_")
	logRPM := strings.ReplaceAll(fmt.Sprintf("%d", rl.Limit()), "\n", "_")
	logger.Printf("UI: security config updated (ipMode=%q rateRPM=%s ipListReplaced=%t)", logMode, logRPM, listReplaced)
	if !saveAdminSettingsForDoor(w, r, "security.update", "ip_filter+rate_limit", "security configuration") {
		return
	}
	detail := fmt.Sprintf("mode=%s rpm=%d", ipf.Mode(), rl.Limit())
	if listReplaced {
		detail += fmt.Sprintf(" ipList=replaced entries=%d", len(ipf.List()))
	}
	auditEvent(r, "security.update", "ip_filter+rate_limit", detail)
	saveConfigVersion(sessionAdmin(r), "security.update")
	pubErr := publishClusterSettingChange("security.update")
	writeClusterSettingResult(w, map[string]any{"ok": true}, pubErr)
}

// GET/POST /api/settings
func apiCACert(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		if certMgr.CACertPEM() == nil {
			http.Error(w, "CA not initialised", http.StatusServiceUnavailable)
			return
		}
		// Return JSON metadata or raw PEM depending on Accept header.
		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			jsonOK(w, certMgr.CACertInfo())
			return
		}
		writeCACertPEM(w)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// writeCACertPEM serves the Root CA certificate as a downloadable PEM file.
// Shared by /api/ca-cert (Certificates panel) and /api/ca/download (CA
// Management panel) — both routes exist for GUI back-compat, but must never
// re-diverge into two independently-maintained copies of this response.
func writeCACertPEM(w http.ResponseWriter) {
	pem := certMgr.CACertPEM()
	if pem == nil {
		http.Error(w, "CA not initialised", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="culvert-ca.pem"`)
	w.Write(pem) //nolint:errcheck // HTTP response write
}

// POST /api/certs/upload — upload a custom TLS certificate+key for the UI or MITM engine.
// Body: multipart/form-data with fields: "cert" (PEM), "key" (PEM), "target" ("ui"|"mitm")
//
// Intentionally OUT of the config-version rollback surface — this is a
// forward-only trust mutation; rolling back would silently restore
// superseded MITM/UI certs. Do NOT add saveConfigVersion here.
// See roadmap/CA-CLUSTER-ROLLBACK-CLASSIFICATION.md §2 (D-sec).
func apiCertsUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)        // enforce 1 MB limit before parsing
	if err := r.ParseMultipartForm(1 << 20); err != nil { // #nosec G120 -- body already bounded by MaxBytesReader(1 MiB) on the line above
		http.Error(w, "failed to parse form", http.StatusBadRequest)
		return
	}
	target := r.FormValue("target")
	if target != "ui" && target != "mitm" {
		http.Error(w, `target must be "ui" or "mitm"`, http.StatusBadRequest)
		return
	}
	certPEM := []byte(r.FormValue("cert"))
	keyPEM := []byte(r.FormValue("key"))
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		http.Error(w, "cert and key are required", http.StatusBadRequest)
		return
	}
	if target == "mitm" {
		// CHAOS-50: PERSIST the uploaded CA. It used to be installed in memory
		// only, so an admin who uploaded their enterprise MITM CA got a gateway
		// that silently reverted to the previous (or no) CA on the next restart —
		// the same swallowed-durability shape CHAOS-28 fixed for rotation, on the
		// other CA-install path. The response now states which happened, and the
		// recorded load failure is cleared only when the bundle actually landed.
		// Install + persist + latch clear run as one operation under caMutationMu.
		persisted, err := installAndPersistCustomMITMCA(certPEM, keyPEM)
		if err != nil {
			logger.Printf("certs upload MITM: %v", err)
			http.Error(w, mitmCAUploadRejection(err), http.StatusBadRequest)
			return
		}
		if !persisted {
			auditEvent(r, "certs.upload_mitm", "custom MITM CA", "NOT PERSISTED — in-memory only")
			jsonOK(w, map[string]any{
				"status":    "ok",
				"target":    "mitm",
				"persisted": false,
				"warning": "The uploaded CA is active but was not persisted — it exists in memory only " +
					"and will be LOST on restart. Configure a persistent CA bundle path (-ca-path / " +
					"proxy.ca_path) or restore write access to it, then upload again.",
			})
			return
		}
		auditEvent(r, "certs.upload_mitm", "custom MITM CA", "")
		jsonOK(w, map[string]any{"status": "ok", "target": "mitm", "persisted": true})
		return
	}
	// UI cert — validate, then PERSIST it (CHAOS-50 durability idiom) so a
	// restart genuinely activates it instead of silently discarding the
	// upload while telling the admin "restart required".
	if _, err := certMgr.ParseTLSPair(certPEM, keyPEM); err != nil {
		logger.Printf("certs upload UI: %v", err)
		http.Error(w, "invalid cert/key pair", http.StatusBadRequest)
		return
	}
	if err := persistCustomUITLS(certPEM, keyPEM); err != nil {
		logger.Printf("certs upload UI: persist failed: %v", err)
		warning := "The uploaded certificate is valid but could not be saved — it will NOT " +
			"be active after a restart, and the current UI certificate is unchanged. Restore " +
			"write access to the data directory, then upload again."
		if errors.Is(err, errUITLSRollbackFailed) {
			// persistCustomUITLS could not restore the previously-persisted
			// cert after the key write failed — the on-disk state is now
			// indeterminate (possibly the rejected upload, possibly paired
			// with neither the old nor the new key). Telling the admin
			// "unchanged" here would be false and could mask a broken pair
			// until the next restart.
			warning = "The uploaded certificate is valid but could not be saved, AND the " +
				"previous certificate could not be restored — the on-disk UI certificate may " +
				"now be in an inconsistent state. Do not restart the proxy until this is " +
				"resolved: check disk space/permissions on the data directory, then re-upload " +
				"a known-good certificate pair."
		}
		auditEvent(r, "certs.upload_ui", "custom UI cert", "NOT PERSISTED — validation only")
		jsonOK(w, map[string]any{
			"status":    "ok",
			"target":    "ui",
			"persisted": false,
			"warning":   warning,
		})
		return
	}
	// The pair just written already passed certMgr.ParseTLSPair above, so any
	// PRIOR corruption latch (a leftover pair from an earlier interrupted
	// upload, surfaced as ui_custom_cert_corrupt) no longer describes what's
	// on disk — clear it, or a successful re-upload would still show as
	// "corrupt, restart won't help" until the next restart re-evaluates it.
	uiCustomTLSCorrupt = false
	auditEvent(r, "certs.upload_ui", "custom UI cert (requires restart)", "")
	jsonOK(w, map[string]any{
		"status":    "ok",
		"target":    "ui",
		"persisted": true,
		"note":      "Saved. Restart the proxy to activate this certificate.",
	})
}

// apiContentScan manages DPI signature patterns.
//
//	GET/POST/DELETE /api/dpi             — canonical path (terminology governance T-10)
//	GET/POST/DELETE /api/content-scan    — deprecated alias, retained for compat
func apiContentScan(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		patterns := dpiScanner.List()
		jsonOK(w, map[string]any{
			"patterns":      patterns,
			"count":         len(patterns),
			"blocked_total": statDPIBlocked,
			// 2E-A-2 §4: DPI patterns are CLUSTER-SYNCED (config_surfaces
			// content_scan_patterns — CurrentConfigSnapshot captures
			// dpiScanner.List(), the DP apply path installs it), so on a
			// managed DP the CP is the single writer. The established
			// ownership signal (F3a-2, same as the SaaS feed surfaces).
			"editable": !isManagedDataPlane(),
		})

	case http.MethodPost:
		if !requireRole(w, r, RoleOperator) {
			return
		}
		// 2E-A-2 §4: refused BEFORE mutation on a managed DP — a local edit
		// would be silently overwritten by the next config sync or diverge
		// the node from the fleet (the established F3a-2 posture).
		if isManagedDataPlane() {
			http.Error(w, "DPI patterns are control-plane managed on this data-plane node", http.StatusConflict)
			return
		}
		var body struct {
			Pattern  string   `json:"pattern"`
			Patterns []string `json:"patterns"`
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if body.Pattern != "" {
			body.Patterns = append(body.Patterns, body.Pattern)
		}
		added := 0
		for _, p := range body.Patterns {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if err := dpiScanner.Add(p); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			logger.Printf("UI: DPI pattern added %q", p)
			added++
		}
		if err := dpiScanner.Save(); err != nil {
			// 2E-A durability truth: the patterns are live in memory (more
			// scanning — the safe direction) but the 200 must not claim a
			// durable configuration that reverts on restart.
			logger.Printf("DPI: pattern persist error: %v", err)
			auditEvent(r, "dpi.add.unpersisted",
				fmt.Sprintf("%d pattern(s) applied in memory; persist failed", added), "")
			http.Error(w, "DPI pattern(s) applied in memory but failed to persist", http.StatusInternalServerError)
			return
		}
		auditEvent(r, "dpi.add", fmt.Sprintf("%d pattern(s)", added),
			strings.Join(body.Patterns, ", "))
		saveConfigVersion(sessionAdmin(r), "dpi.add")
		// 2E-A-2 §4: DPI patterns are cluster-synced, so a successful
		// mutation publishes a fresh snapshot NOW — without the version bump
		// DPs keep enforcing the OLD pattern set until an unrelated admin
		// action publishes one. A rejected publish is reported inline as the
		// established cluster_publish_rejected fact (the local durable
		// mutation is kept — the fleet stays on the last valid snapshot).
		pubErr := publishCurrentConfigSnapshot()
		resp := map[string]any{"added": added}
		if pubErr != nil {
			resp["cluster_publish_rejected"] = pubErr.Error()
		}
		jsonOK(w, resp)

	case http.MethodDelete:
		if !requireRole(w, r, RoleOperator) {
			return
		}
		// 2E-A-2 §4: same managed-DP ownership refusal as the add path.
		if isManagedDataPlane() {
			http.Error(w, "DPI patterns are control-plane managed on this data-plane node", http.StatusConflict)
			return
		}
		pattern := strings.TrimSpace(r.URL.Query().Get("pattern"))
		if pattern == "" {
			http.Error(w, "missing pattern param", http.StatusBadRequest)
			return
		}
		dpiScanner.Remove(pattern)
		if err := dpiScanner.Save(); err != nil {
			// 2E-A durability truth: the removal is live in memory but would
			// silently return on restart — never a 2xx over that.
			logger.Printf("DPI: pattern persist error: %v", err)
			auditEvent(r, "dpi.remove.unpersisted", pattern, "removed in memory; persist failed")
			http.Error(w, "DPI pattern removed in memory but failed to persist", http.StatusInternalServerError)
			return
		}
		logger.Printf("UI: DPI pattern removed %q", pattern)
		auditEvent(r, "dpi.remove", pattern, "")
		saveConfigVersion(sessionAdmin(r), "dpi.remove")
		// 2E-A-2 §4: publish so DPs converge on the removal now. The accepted
		// 204 stays the full-success response; a rejected publish must be
		// visible to the caller, so that case alone returns 200 with the
		// established cluster_publish_rejected fact (a 204 cannot carry it).
		if pubErr := publishCurrentConfigSnapshot(); pubErr != nil {
			jsonOK(w, map[string]any{
				"removed":                  pattern,
				"cluster_publish_rejected": pubErr.Error(),
			})
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// fileBlockManagedSubject / fileProfilesManagedSubject name the CP-owned
// state of the file-block doors in the managed-DP refusal: ConfigSnapshot
// carries file_block_extensions and file_profiles and the DP apply replaces
// both (applySnapshotExtendedState, applySnapshotTrafficExceptBlocklist).
const (
	fileBlockManagedSubject    = "the file-block extension list"
	fileProfilesManagedSubject = "the file-extension profile set"
)

// GET/POST/DELETE /api/fileblock — manage the file-extension block profile
func apiFileblock(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		exts := fileBlocker.List()
		sort.Strings(exts)
		jsonOK(w, map[string]any{"extensions": exts, "count": len(exts)})

	case http.MethodPost:
		if !requireRole(w, r, RoleOperator) {
			return
		}
		if refuseManagedDataPlaneWrite(w, fileBlockManagedSubject) {
			return
		}
		var body struct {
			Extensions []string `json:"extensions"` // bulk add
			Extension  string   `json:"extension"`  // single add
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if body.Extension != "" {
			body.Extensions = append(body.Extensions, body.Extension)
		}
		added := 0
		var perrs []error
		for _, ext := range body.Extensions {
			ext = strings.TrimSpace(ext)
			if ext != "" {
				perrs = append(perrs, fileBlocker.AddErr(ext))
				logger.Printf("UI: file block extension added %q", sanitizeLog(ext))
				added++
			}
		}
		if perr := errors.Join(perrs...); perr != nil {
			respondUnpersisted(w, r, "fileblock.add", fmt.Sprintf("%d extension(s)", added), "file block extension(s)", perr)
			return
		}
		auditEvent(r, "fileblock.add", fmt.Sprintf("%d extension(s)", added), "")
		saveConfigVersion(sessionAdmin(r), "fileblock.add")
		pubErr := publishClusterSettingChange("fileblock.add")
		writeClusterSettingResult(w, map[string]any{"added": added}, pubErr)

	case http.MethodDelete:
		if !requireRole(w, r, RoleOperator) {
			return
		}
		apiFileblockRemove(w, r)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// apiFileblockRemove is the DELETE branch of apiFileblock (the caller has
// already enforced the operator role): the managed-DP refusal, then the
// removal, persisted, audited, versioned and published.
func apiFileblockRemove(w http.ResponseWriter, r *http.Request) {
	if refuseManagedDataPlaneWrite(w, fileBlockManagedSubject) {
		return
	}
	ext := strings.TrimSpace(r.URL.Query().Get("ext"))
	if ext == "" {
		http.Error(w, "missing ext param", http.StatusBadRequest)
		return
	}
	perr := fileBlocker.RemoveErr(ext)
	logger.Printf("UI: file block extension removed %q", sanitizeLog(ext))
	if perr != nil {
		respondUnpersisted(w, r, "fileblock.remove", ext, "file block extension removal", perr)
		return
	}
	auditEvent(r, "fileblock.remove", ext, "")
	saveConfigVersion(sessionAdmin(r), "fileblock.remove")
	pubErr := publishClusterSettingChange("fileblock.remove")
	writeClusterSettingNoContent(w, map[string]any{"removed": ext}, pubErr)
}

// ── File Extension Profiles API ───────────────────────────────────────────────
//
// GET    /api/fileblock/profiles          → list all profiles (legacy shape)
// GET    /api/fileblock/profiles/state    → {profiles, revision} — ONE coherent
//	committed snapshot (v2 fenced-read contract)
// POST   /api/fileblock/profiles          → create profile {name, extensions[]}
// PUT    /api/fileblock/profiles?id=X     → update profile (rename cascades by ID)
// DELETE /api/fileblock/profiles?id=X     → delete profile (reference-gated)
//
// Mutations accept an optional ?ifRevision= (the content-derived revision from
// /state): the comparison, the mutation, and the durable publish share the
// store's single critical section — never a detached handler check. A conflict
// is the structured 409 the v2 editor refreshes from.

// apiFileblockProfilesState — GET the v2 coherent management snapshot.
func apiFileblockProfilesState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleViewer) {
		return
	}
	profiles, revision := globalProfileStore.SnapshotWithRevision()
	jsonOK(w, map[string]any{"profiles": profiles, "revision": revision, "count": len(profiles)})
}

// writeFileProfileMutationError maps store errors to truthful HTTP outcomes:
// revision conflict → the SHARED 2D-B structured revision 409 ({error,
// currentRevision, yourRevision} — one dialect across every fenced surface);
// landed-content degraded durability → treated as success by the caller
// (returns false); not-found/name-taken → 4xx. Returns true when the response
// has been written.
func writeFileProfileMutationError(w http.ResponseWriter, r *http.Request, err error, notFoundStatus int) bool {
	if err == nil || errors.Is(err, fileutil.ErrReplacedNotSynced) {
		return false // success (possibly with the landed-content degradation, logged by storage health)
	}
	var conflict *fileblock.ErrRevisionConflict
	if errors.As(err, &conflict) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{ //nolint:errcheck // response write
			"error":           conflict.Error(),
			"currentRevision": conflict.Current,
			"yourRevision":    strings.TrimSpace(r.URL.Query().Get("ifRevision")),
		})
		return true
	}
	http.Error(w, err.Error(), notFoundStatus)
	return true
}

func apiFileblockProfiles(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		jsonOK(w, globalProfileStore.List())

	case http.MethodPost:
		if !requireRole(w, r, RoleOperator) {
			return
		}
		if refuseManagedDataPlaneWrite(w, fileProfilesManagedSubject) {
			return
		}
		var body struct {
			Name       string   `json:"name"`
			Extensions []string `json:"extensions"`
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		prof, err := globalProfileStore.CreateFenced(
			strings.TrimSpace(r.URL.Query().Get("ifRevision")), body.Name, body.Extensions)
		if writeFileProfileMutationError(w, r, err, http.StatusConflict) {
			return
		}
		auditEvent(r, "fileprofile.create", prof.Name, fmt.Sprintf("%d extensions", len(prof.Extensions)))
		pubErr := publishClusterSettingChange("fileprofile.create")
		writeClusterSettingResult(w, prof, pubErr)

	case http.MethodPut:
		if !requireRole(w, r, RoleOperator) {
			return
		}
		if refuseManagedDataPlaneWrite(w, fileProfilesManagedSubject) {
			return
		}
		apiFileblockProfileUpdate(w, r)

	case http.MethodDelete:
		if !requireRole(w, r, RoleOperator) {
			return
		}
		if refuseManagedDataPlaneWrite(w, fileProfilesManagedSubject) {
			return
		}
		apiFileblockProfileDelete(w, r)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// apiFileblockProfileDelete is the DELETE branch of apiFileblockProfiles (the
// caller has already enforced the operator role): the reference scan and the
// fenced durable delete as one atomic decision under the exclusive side of
// the reference-integrity gate.
func apiFileblockProfileDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		http.Error(w, "missing id param", http.StatusBadRequest)
		return
	}
	// Blocker B: reference scan + delete as one atomic decision under the
	// exclusive side of the reference-integrity gate.
	refScanDeleteLock()
	defer refScanDeleteUnlock()
	// The DELETE addresses a profile by id, but rules reference it by
	// NAME. Resolve the name under the store lock (NameByID copies it —
	// reading GetByID().Name outside the lock races a concurrent rename).
	// A bad/stale id falls through to Delete's own 404 (never a spurious
	// 409). Then block via the shared walk if any rule still references
	// the profile — deleting a referenced profile was fail-open for the
	// file-control dimension.
	// NOTE: this closes DELETE only. A profile RENAME still dangles every
	// rule holding the old name (profiles are id-keyed with a mutable
	// name) — an open fail-open the object-ID work (P3) closes; see
	// roadmap/POLICY-REFS-PLAN.md.
	if profName, ok := globalProfileStore.NameByID(id); ok {
		if deleteBlockedByReferences(w, r, "file-profile", profName, "fileprofile.delete.blocked") {
			return
		}
	}
	if err := globalProfileStore.DeleteFenced(
		strings.TrimSpace(r.URL.Query().Get("ifRevision")), id); writeFileProfileMutationError(w, r, err, http.StatusNotFound) {
		return
	}
	auditEvent(r, "fileprofile.delete", id, "")
	pubErr := publishClusterSettingChange("fileprofile.delete")
	writeClusterSettingNoContent(w, map[string]any{"deleted": id}, pubErr)
}

// apiFileblockProfileUpdate is the PUT branch of apiFileblockProfiles (the
// caller has already enforced the operator role): the
// fenced durable update by stable id, rename detection BEFORE the update, and
// the rename cascade onto running policy and the open draft candidate.
func apiFileblockProfileUpdate(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		http.Error(w, "missing id param", http.StatusBadRequest)
		return
	}
	var body struct {
		Name       string   `json:"name"`
		Extensions []string `json:"extensions"`
	}
	if err := decodeJSON(r, &body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	// Rename detection BEFORE the durable update, by stable ID (2D-C §8): a
	// true rename keeps the object ID and every referencing rule's identity;
	// only the display name changes and cascades.
	beforeName, existed := globalProfileStore.NameByID(id)
	newName := strings.TrimSpace(body.Name)
	renamed := existed && newName != "" && !strings.EqualFold(beforeName, newName)
	if err := globalProfileStore.UpdateFenced(
		strings.TrimSpace(r.URL.Query().Get("ifRevision")), id, body.Name, body.Extensions); writeFileProfileMutationError(w, r, err, http.StatusNotFound) {
		return
	}
	detail := fmt.Sprintf("%d extensions", len(body.Extensions))
	// Rename cascade onto RUNNING policy and the open draft candidate —
	// same composed cross-store operation as the category-group /
	// decryption-profile renames (2D-A §6/§7): each is a real policy
	// mutation that must survive a restart, so both persists are
	// error-aware; a failure after the durable object rename keeps the
	// (correct) in-memory cascade, is surfaced as a truthful 500 — never a
	// 2xx over a known-failed durable domain — and converges at the next
	// restart via reconcileObjectRefNames.
	var cascadeErr error
	if renamed {
		cascadeErr = cascadeFileProfileRenameDurable(id, beforeName, newName)
		detail += ", renamed from " + sanitizeLog(beforeName)
	}
	if cascadeErr != nil {
		auditEvent(r, "fileprofile.update", newName,
			detail+" — rename durable but display-name cascade not persisted: "+cascadeErr.Error())
		writeRenameCascadePersistFailure(w, "file profile", cascadeErr)
		return
	}
	auditEvent(r, "fileprofile.update", body.Name, detail)
	// The profile is in the snapshot (and a rename rewrote running rules).
	pubErr := publishClusterSettingChange("fileprofile.update")
	writeClusterSettingResult(w, map[string]any{"ok": true, "revision": globalProfileStore.Revision()}, pubErr)
}

func apiSecScanStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleViewer) {
		return
	}
	jsonOK(w, secScanStatusMap())
}

// POST /api/security-scan/feeds/sync — trigger an immediate threat feed sync.
// Returns the updated status after the sync completes.
func apiSecFeedsSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	if !globalThreatFeed.Enabled() {
		http.Error(w, "threat feeds not enabled", http.StatusServiceUnavailable)
		return
	}
	if globalThreatFeed.SourcesUnconfirmed() {
		http.Error(w, "the saved choice of threat lists was lost; choose the lists again before refreshing", http.StatusConflict)
		return
	}
	// Run the sync synchronously so the response reflects the updated data.
	globalThreatFeed.Sync()
	// Audit the manual sync — admin-only operation that mutates the data
	// driving every block decision. See docs/C15_UNKNOWN_AUDIT.md §3.2.
	auditEvent(r, "threatfeed.sync", "manual", "")
	jsonOK(w, secScanStatusMap())
}

// GET /api/security-scan/feeds/domain-allowlist — list domains exempt from
// domain-level threat feed blocking (URL-level blocking still applies).
// PUT /api/security-scan/feeds/domain-allowlist — replace the allowlist.
//
// Allowlist state is HA-distributed via ConfigSnapshot.ThreatDomainAllowlist
// (controlplane.go:104) and intentionally OUT of the config-version
// rollback surface — putting it on rollback would create a CP/DP
// dual-authority hazard. Do NOT add saveConfigVersion here.
// See roadmap/DOMAIN-ALLOWLIST-ROLLBACK-CLASSIFICATION.md.
func apiDomainAllowlist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		list := globalThreatFeed.DomainAllowlist()
		if list == nil {
			list = []string{}
		}
		contentSecGETPause("allowlist")
		// Revision derived from the SAME snapshot returned (2E-A-2 §1) — a
		// second store read could interleave with a writer and mint a token
		// for a state this response does not show.
		jsonOK(w, map[string]any{
			"domains":  list,
			"revision": domainAllowlistRevisionOf(list),
			// 2E-A-2 §4: the allowlist is CLUSTER-SYNCED (config_surfaces
			// threat_domain_allowlist — captured by CurrentConfigSnapshot,
			// applied by the DP snapshot path), so on a managed DP the CP is
			// the single writer. The established ownership signal (F3a-2).
			"editable": !isManagedDataPlane(),
		})
	case http.MethodPut:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		// 2E-A-2 §4: refused BEFORE mutation on a managed DP (established
		// F3a-2 posture) — the DP snapshot apply path is this surface's only
		// writer there, and a local edit would be silently overwritten on the
		// next sync or diverge the node from the fleet.
		if isManagedDataPlane() {
			http.Error(w, "threat-feed domain allowlist is control-plane managed on this data-plane node", http.StatusConflict)
			return
		}
		var body struct {
			Domains    []string `json:"domains"`
			IfRevision string   `json:"ifRevision"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		// 2E-A stale-writer fence (see ui_security_fence.go): the compare and
		// the replace are one serialized section, so two racing fenced admins
		// cannot both pass. An absent fence keeps the legacy contract.
		contentSecMu.Lock()
		defer contentSecMu.Unlock()
		if body.IfRevision != "" {
			if cur := domainAllowlistRevision(); cur != body.IfRevision {
				writeContentSecRevisionConflict(w, "threat-feed domain allowlist", cur, body.IfRevision)
				return
			}
		}
		if err := globalThreatFeed.SetDomainAllowlist(body.Domains); err != nil {
			// The allowlist is already live in memory (fail-safe apply,
			// same posture as the DP snapshot path) — until restart it
			// bypasses domain-level threat blocking even though the
			// client sees a 500. That transient bypass must stay
			// attributable, so record a distinct audit action instead
			// of silently dropping the trail with the success entry.
			auditEvent(r, "threatfeed.allowlist.update_unpersisted",
				fmt.Sprintf("%d domain(s) applied in memory; persist failed", len(globalThreatFeed.DomainAllowlist())), "")
			http.Error(w, "domain allowlist applied in memory but failed to persist", http.StatusInternalServerError)
			return
		}
		logger.Printf("ThreatFeed: domain allowlist updated (%d entries)", len(body.Domains))
		// Push the change to DP nodes now (mirrors the IdP handlers in
		// ui_auth.go). Without a version bump DPs keep enforcing the OLD
		// allowlist until some unrelated admin action publishes a
		// snapshot — the exact "unblock this false positive NOW" latency
		// this control exists to remove.
		//
		// 2E-A-2 §4: the publish outcome is a FACT the caller must see — a
		// rejected publish means the fleet stays on the old allowlist while
		// this node enforces the new one. Reported inline as the established
		// cluster_publish_rejected response fact (saas_feed_api.go /
		// ui_config.go import); the valid local mutation is kept per the
		// same doctrine (the fleet keeps the last valid snapshot).
		pubErr := publishCurrentConfigSnapshot()
		// Closes the audit gap flagged by
		// roadmap/DOMAIN-ALLOWLIST-ROLLBACK-CLASSIFICATION.md §3.5 and
		// ui_routes_meta.go:291 ("no direct auditEvent observed"). The
		// PUT is an admin-only, security-relevant mutation (it edits
		// the set of domains that bypass threat-feed blocking — see
		// threatfeed.go:236 DomainAllowlisted) and must leave an audit
		// trail. Object holds a count summary; detail stays empty to
		// avoid writing admin-supplied domain strings into the audit
		// ring (matches the connlimit / blockpage / upstream sibling
		// pattern in ui_config.go).
		//
		// Count is read AFTER SetDomainAllowlist via the post-normalization
		// DomainAllowlist() (threatfeed.go:255 trims, lowercases, skips
		// empty, dedupes via map), so the audit reflects what was actually
		// stored — raw len(body.Domains) over-reports when clients send
		// blanks, duplicates, or case/whitespace variants (Codex P2 on PR #284).
		stored := globalThreatFeed.DomainAllowlist()
		count := len(stored)
		auditEvent(r, "threatfeed.allowlist.update", fmt.Sprintf("%d domain(s)", count), "")
		// Count and revision from ONE committed snapshot (2E-A-2 §1).
		resp := map[string]any{"ok": true, "count": count, "revision": domainAllowlistRevisionOf(stored)}
		if pubErr != nil {
			resp["cluster_publish_rejected"] = pubErr.Error()
		}
		jsonOK(w, resp)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// POST /api/security-scan/yara/reload — reload YARA rules from the configured
// directory without restarting the proxy.
func apiSecYARAReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	dir := globalYARA.Dir() // engine moved to internal/yara; use the exported getter
	if dir == "" {
		http.Error(w, "no YARA rules directory configured", http.StatusServiceUnavailable)
		return
	}
	// 2E-A-2 §3: serialized with the rule CRUD (contentSecMu). LoadDir reads
	// the rules directory OUTSIDE y.mu and installs the result under it, so an
	// unserialized reload racing a WriteRule/DeleteRule (each of which ends in
	// its own LoadDir) could install a STALE directory read last — a compiled
	// rule set that silently does not match the files on disk.
	contentSecMu.Lock()
	defer contentSecMu.Unlock()
	if err := globalYARA.LoadDir(dir); err != nil {
		http.Error(w, "YARA reload failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// Tier 1.1: Clear hash cache so content scanned as clean under old rules
	// is re-scanned under the new rule set. Without this, new rules don't
	// apply to previously-cached content until the 1-hour TTL expires.
	globalSecScanner.CacheClear()
	auditEvent(r, "security.yara_reload", dir, "YARA rules reloaded and hash cache cleared")
	jsonOK(w, map[string]any{
		"yara_rules":    globalYARA.Count(),
		"directory":     dir,
		"cache_cleared": true,
		"warnings":      globalYARA.Warnings(),
	})
}

// Accepted ranges for the YARA engine settings. ONE definition shared by the
// admin PUT (validateYARASettings) and the restart/restore load path
// (applyAdminYARA), so a persisted value the API would refuse is refused on
// load too.
const (
	yaraTimeoutSecsMin = 1
	yaraTimeoutSecsMax = 60
	yaraMaxInflightMin = 1
	yaraMaxInflightMax = 500
)

// validateYARATimeoutSecs checks the per-regex match timeout bound.
func validateYARATimeoutSecs(n int64) error {
	if n < yaraTimeoutSecsMin || n > yaraTimeoutSecsMax {
		return fmt.Errorf("timeout_secs must be between %d and %d", yaraTimeoutSecsMin, yaraTimeoutSecsMax)
	}
	return nil
}

// validateYARAMaxInflight checks the in-flight regex-goroutine cap bound.
func validateYARAMaxInflight(n int64) error {
	if n < yaraMaxInflightMin || n > yaraMaxInflightMax {
		return fmt.Errorf("max_inflight must be between %d and %d", yaraMaxInflightMin, yaraMaxInflightMax)
	}
	return nil
}

// validateYARAPosture checks that v is one of the two posture constants; the
// engine treats any other string as fail_closed while GET would echo it.
func validateYARAPosture(field, v string) error {
	if v != yaraFailClosed && v != yaraFailOpenWithAlert {
		return fmt.Errorf("%s must be %q or %q", field, yaraFailClosed, yaraFailOpenWithAlert)
	}
	return nil
}

// validateYARASettings returns an error if any setting value is out of range.
func validateYARASettings(timeoutSecs, maxInflight int64, onTimeout, onSaturation string) error {
	if err := validateYARATimeoutSecs(timeoutSecs); err != nil {
		return err
	}
	if err := validateYARAMaxInflight(maxInflight); err != nil {
		return err
	}
	if err := validateYARAPosture("on_timeout", onTimeout); err != nil {
		return err
	}
	return validateYARAPosture("on_saturation", onSaturation)
}

// yaraSettingsPatch is the PUT body. Every setting is a pointer because the
// published SetYARASettings schema requires none of them: an OMITTED field
// keeps its current value (a body that only tunes the timeout must not turn
// the engine off by decoding the absent booleans as false). An explicit JSON
// null is indistinguishable from omission and is treated the same way.
type yaraSettingsPatch struct {
	Enabled       *bool   `json:"enabled"`
	TimeoutSecs   *int64  `json:"timeout_secs"`
	MaxInflight   *int64  `json:"max_inflight"`
	OnTimeout     *string `json:"on_timeout"`
	OnSaturation  *string `json:"on_saturation"`
	AlertDegraded *bool   `json:"alert_degraded"`
	IfRevision    string  `json:"ifRevision"`
}

// mergeOnto returns cur with every supplied field replaced.
func (p *yaraSettingsPatch) mergeOnto(cur yaraSettingsTarget) yaraSettingsTarget {
	if p.Enabled != nil {
		cur.Enabled = *p.Enabled
	}
	if p.TimeoutSecs != nil {
		cur.TimeoutSecs = *p.TimeoutSecs
	}
	if p.MaxInflight != nil {
		cur.MaxInflight = *p.MaxInflight
	}
	if p.OnTimeout != nil {
		cur.OnTimeout = *p.OnTimeout
	}
	if p.OnSaturation != nil {
		cur.OnSaturation = *p.OnSaturation
	}
	if p.AlertDegraded != nil {
		cur.AlertDegraded = *p.AlertDegraded
	}
	return cur
}

// validateSupplied validates only the fields the request carries, before the
// writer lock is taken (so a malformed body is a 400 ahead of any 409 fence
// answer, as before). Merging onto an in-range baseline lets the one shared
// validator judge exactly the supplied fields.
func (p *yaraSettingsPatch) validateSupplied() error {
	probe := p.mergeOnto(yaraSettingsTarget{
		TimeoutSecs: yaraTimeoutSecsMin, MaxInflight: yaraMaxInflightMin,
		OnTimeout: yaraFailClosed, OnSaturation: yaraFailClosed,
	})
	return validateYARASettings(probe.TimeoutSecs, probe.MaxInflight, probe.OnTimeout, probe.OnSaturation)
}

// errYARASettingsInvalid carries a validation failure of the MERGED target
// out of the save precondition so the handler can answer 400.
type errYARASettingsInvalid struct{ err error }

func (e errYARASettingsInvalid) Error() string { return e.err.Error() }

// yaraSettingsTarget is the TARGET engine posture a persist-before-apply
// settings PUT hands to saveAdminSettingsWithOverrides (2E-A).
type yaraSettingsTarget struct {
	Enabled       bool
	TimeoutSecs   int64
	MaxInflight   int64
	OnTimeout     string
	OnSaturation  string
	AlertDegraded bool
}

// GET /api/security-scan/yara/settings — read YARA engine runtime config.
// PUT /api/security-scan/yara/settings — update YARA engine runtime config.
//
// The PUT is persist-before-apply (2E-A durability truth): the settings file
// records the TARGET posture first, and only a successful write applies it to
// the live engine — a persist failure is a truthful 500 with the running
// posture untouched. The optional ifRevision fence is evaluated inside the
// same adminSettingsMu critical section (that mutex is this surface's writer
// domain), so two racing fenced admins cannot both pass the compare.
func apiSecYARASettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		// One coherent posture snapshot under the writer domain; the revision
		// fingerprints exactly the returned state (2E-A-2 §1).
		snap := yaraSettingsSnapshot()
		contentSecGETPause("yara-settings")
		m := yaraSettingsMapOf(snap)
		m["revision"] = yaraSettingsRevisionOf(snap)
		jsonOK(w, m)

	case http.MethodPut:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		putYARASettings(w, r)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// putYARASettings is the admin PUT half of apiSecYARASettings (split out so
// the dispatcher stays small). The caller has already enforced RoleAdmin.
//
// Omitted fields keep their current value: the merge runs INSIDE the writer
// critical section (adminSettingsMu, via the save precondition) against the
// live posture, and the MERGED target is validated before anything is
// persisted or applied.
func putYARASettings(w http.ResponseWriter, r *http.Request) {
	var body yaraSettingsPatch
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if err := body.validateSupplied(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var target yaraSettingsTarget
	var prev map[string]any
	err := saveAdminSettingsWithOverrides(adminSaveOverrides{
		yaraSettings: &target,
		precondition: func() error {
			if body.IfRevision != "" {
				if cur := yaraSettingsRevision(); cur != body.IfRevision {
					return errContentSecRevisionConflict{current: cur, asserted: body.IfRevision}
				}
			}
			cur := yaraSettingsLive()
			target = body.mergeOnto(cur)
			if err := validateYARASettings(target.TimeoutSecs, target.MaxInflight, target.OnTimeout, target.OnSaturation); err != nil {
				return errYARASettingsInvalid{err: err}
			}
			prev = yaraSettingsMapOf(cur)
			return nil
		},
		applyOnSuccess: func() {
			yaraSetEnabled(target.Enabled)
			yaraSetTimeoutSecs(target.TimeoutSecs)
			yaraSetMaxInflight(target.MaxInflight)
			yaraSetOnTimeout(target.OnTimeout)
			yaraSetOnSaturation(target.OnSaturation)
			yaraSetAlertDegraded(target.AlertDegraded)
			yaraRefusedPersisted.Store(nil) // the admin's saved posture is now the live one
		},
	})
	var conflict errContentSecRevisionConflict
	if errors.As(err, &conflict) {
		writeContentSecRevisionConflict(w, "YARA engine settings", conflict.current, conflict.asserted)
		return
	}
	var invalid errYARASettingsInvalid
	if errors.As(err, &invalid) {
		http.Error(w, invalid.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		logger.Printf("YARA: settings persist error: %v", err)
		http.Error(w, "YARA settings could not be persisted; the live engine posture is unchanged", http.StatusInternalServerError)
		return
	}
	auditEventDiff(r, "security.yara_settings", "yara_engine", "", prev, yaraSettingsMapOf(target))
	// Intentionally NOT calling saveConfigVersion: YARA engine
	// settings are out of the rollback surface by design (D-sec,
	// CONFIG-VERSIONING-TRIAGE.md §4.2). Rolling back could
	// un-harden yara_on_timeout / yara_on_saturation / yara_enabled
	// — silently relaxing a scanner posture the operator chose to
	// tighten.
	//
	// The response is the posture THIS PUT installed (coherent by
	// construction — never a re-read that could interleave with a
	// concurrent writer, 2E-A-2 §1).
	m := yaraSettingsMapOf(target)
	m["revision"] = yaraSettingsRevisionOf(target)
	jsonOK(w, m)
}

// apiSecYARARules handles list + CRUD for YARA rule files:
//
//	GET    /api/security-scan/yara/rules           — list rule files + contained rule names
//	GET    /api/security-scan/yara/rules/{name}    — read one rule file source (name = file stem)
//	POST   /api/security-scan/yara/rules           — create rule file (JSON body)
//	PUT    /api/security-scan/yara/rules/{name}    — update rule file (JSON body)
//	DELETE /api/security-scan/yara/rules/{name}    — remove rule file
//
// "name" in the path / body always refers to the *file stem* (no extension).
// Rule files may bundle many YARA rules; the `file_rules` field in the GET
// response maps each file to its contained rule identifiers for display.
//
// Writes go to globalYARA.Dir() (persistent /data/yara/ in Docker). Each
// mutation validates the rule source with ValidateYARASource BEFORE touching
// disk and atomically replaces the full rule set via LoadDir. Tier 2.1 + 3.2.
func apiSecYARARules(w http.ResponseWriter, r *http.Request) {
	// Extract {name} from the URL path if present.
	const prefix = "/api/security-scan/yara/rules"
	name := ""
	if len(r.URL.Path) > len(prefix) && r.URL.Path[len(prefix)] == '/' {
		name = strings.TrimPrefix(r.URL.Path, prefix+"/")
	}

	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		if name == "" {
			jsonOK(w, map[string]any{
				"directory":  globalYARA.Dir(),
				"files":      globalYARA.Files(),     // file stems — use for CRUD
				"file_rules": globalYARA.FileRules(), // filename → rule names inside
				"rules":      globalYARA.Names(),     // compiled rule names (display only)
				"warnings":   globalYARA.Warnings(),
				"count":      globalYARA.Count(),
			})
			return
		}
		src, err := globalYARA.ReadRule(name)
		if err != nil {
			http.Error(w, "read rule: "+err.Error(), http.StatusNotFound)
			return
		}
		jsonOK(w, map[string]any{
			"name":     name,
			"source":   src,
			"revision": yaraRuleRevision(src),
		})

	case http.MethodPost, http.MethodPut:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		var req struct {
			Name       string `json:"name"`
			Source     string `json:"source"`
			IfRevision string `json:"ifRevision"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
			http.Error(w, "bad JSON body: "+err.Error(), http.StatusBadRequest)
			return
		}
		// URL {name} overrides body name for PUT so the admin can't rename a
		// rule via the body payload unexpectedly.
		if name != "" {
			req.Name = name
		}
		if req.Name == "" {
			http.Error(w, "missing rule name", http.StatusBadRequest)
			return
		}
		// 2E-A stale-writer fence: a fenced CREATE asserts the "new" sentinel
		// (refused when the file already exists — never a silent replace of
		// another admin's rule); a fenced UPDATE asserts the content revision
		// of the source it edited. The compare and the write share one
		// serialized section. An absent fence keeps the legacy contract.
		contentSecMu.Lock()
		defer contentSecMu.Unlock()
		if req.IfRevision != "" {
			cur, readErr := globalYARA.ReadRule(req.Name)
			switch {
			case req.IfRevision == yaraRuleCreateSentinel:
				if readErr == nil {
					writeContentSecRevisionConflict(w, "YARA rule "+req.Name, yaraRuleRevision(cur), req.IfRevision)
					return
				}
			case readErr != nil:
				writeContentSecRevisionConflict(w, "YARA rule "+req.Name, yaraRuleCreateSentinel, req.IfRevision)
				return
			case yaraRuleRevision(cur) != req.IfRevision:
				writeContentSecRevisionConflict(w, "YARA rule "+req.Name, yaraRuleRevision(cur), req.IfRevision)
				return
			}
		}
		warnings, err := globalYARA.WriteRule(req.Name, req.Source)
		if err != nil {
			http.Error(w, "write rule: "+err.Error(), http.StatusBadRequest)
			return
		}
		// Hash cache must be cleared on any rule change (Tier 1.1 applies to CRUD).
		globalSecScanner.CacheClear()
		auditEvent(r, "security.yara_write", req.Name, fmt.Sprintf("%d warning(s)", len(warnings)))
		// Intentionally NOT calling saveConfigVersion: YARA rule files
		// are out of the rollback surface by design (D-ops,
		// CONFIG-VERSIONING-TRIAGE.md §4.2). Rules are filesystem
		// artifacts compiled at engine load, typically managed in an
		// operator's external VCS — not JSON-blob admin state.
		jsonOK(w, map[string]any{
			"name":          req.Name,
			"warnings":      warnings,
			"yara_rules":    globalYARA.Count(),
			"cache_cleared": true,
		})

	case http.MethodDelete:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		if name == "" {
			// Also accept ?name= for clients that can't DELETE with a path.
			name = r.URL.Query().Get("name")
		}
		if name == "" {
			http.Error(w, "missing rule name", http.StatusBadRequest)
			return
		}
		// 2E-A-2 §3: DELETE is a destructive write and joins the same
		// optimistic-concurrency contract as POST/PUT — an OPTIONAL
		// ifRevision assertion (legacy callers without it keep replacement
		// semantics; the v2 client always asserts), compared and acted on
		// inside the same serialized rule-mutation domain. A delete reviewed
		// against v1 must never destroy another admin's v2.
		contentSecMu.Lock()
		defer contentSecMu.Unlock()
		cur, readErr := globalYARA.ReadRule(name)
		if readErr != nil {
			// Truthful 404: the target does not exist (it may have been
			// deleted by another admin already).
			http.Error(w, "rule not found: "+sanitizeLog(name), http.StatusNotFound)
			return
		}
		if ifRev := strings.TrimSpace(r.URL.Query().Get("ifRevision")); ifRev != "" {
			if curRev := yaraRuleRevision(cur); curRev != ifRev {
				writeContentSecRevisionConflict(w, "YARA rule "+name, curRev, ifRev)
				return
			}
		}
		if err := globalYARA.DeleteRule(name); err != nil {
			// Existence was just verified, so a failure here is an I/O
			// fault, not a client error.
			http.Error(w, "delete rule: "+err.Error(), http.StatusInternalServerError)
			return
		}
		globalSecScanner.CacheClear()
		auditEvent(r, "security.yara_remove", name, "rule removed and cache cleared")
		// Intentionally NOT calling saveConfigVersion: YARA rule files
		// are out of the rollback surface by design (D-ops,
		// CONFIG-VERSIONING-TRIAGE.md §4.2). See the yara_write branch.
		jsonOK(w, map[string]any{
			"deleted":       name,
			"yara_rules":    globalYARA.Count(),
			"cache_cleared": true,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// apiSecYARAValidate dry-runs ValidateYARASource against a rule body so admins
// can check a new rule in the UI before persisting it. Tier 3.1.
func apiSecYARAValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleOperator) {
		return
	}
	var req struct {
		Source string `json:"source"`
		Rule   string `json:"rule"` // alias accepted for convenience
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		http.Error(w, "bad JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	src := req.Source
	if src == "" {
		src = req.Rule
	}
	if strings.TrimSpace(src) == "" {
		http.Error(w, "missing source", http.StatusBadRequest)
		return
	}
	names, warnings, err := ValidateYARASource(src)
	if err != nil {
		jsonOK(w, map[string]any{
			"valid":    false,
			"error":    err.Error(),
			"warnings": warnings,
		})
		return
	}
	jsonOK(w, map[string]any{
		"valid":      true,
		"rule_names": names,
		"warnings":   warnings,
	})
}

// apiSecScanExclusions exposes the admin-managed ScanExclusionStore.
//
//	GET /api/security-scan/exclusions        — return current lists
//	PUT /api/security-scan/exclusions        — replace lists ({hashes, hosts})
//
// Tier 3.3.
func apiSecScanExclusions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		hashes, hosts := globalScanExclusions.Lists()
		contentSecGETPause("exclusions")
		// Revision derived from the SAME snapshot returned (2E-A-2 §1).
		jsonOK(w, map[string]any{
			"hashes":   hashes,
			"hosts":    hosts,
			"revision": scanExclusionsRevisionOf(hashes, hosts),
		})
	case http.MethodPut:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		var req struct {
			Hashes     []string `json:"hashes"`
			Hosts      []string `json:"hosts"`
			IfRevision string   `json:"ifRevision"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
			http.Error(w, "bad JSON body: "+err.Error(), http.StatusBadRequest)
			return
		}
		// 2E-A stale-writer fence (ui_security_fence.go).
		contentSecMu.Lock()
		defer contentSecMu.Unlock()
		if req.IfRevision != "" {
			if cur := scanExclusionsRevision(); cur != req.IfRevision {
				writeContentSecRevisionConflict(w, "scan exclusions", cur, req.IfRevision)
				return
			}
		}
		globalScanExclusions.Replace(req.Hashes, req.Hosts)
		if err := globalScanExclusions.Save(); err != nil {
			// 2E-A durability truth: the exclusions are already live in memory
			// (fail-safe replace — the same posture as the domain allowlist),
			// but excluded hashes/hosts SKIP scanning, so an unpersisted
			// trust-elevation state must stay attributable and the client must
			// not see a 200 for a change that reverts on restart.
			logger.Printf("ScanExclusions: save error: %v", err)
			auditEvent(r, "security.scan_exclusions.update_unpersisted",
				fmt.Sprintf("%d hash(es), %d host(s) applied in memory; persist failed", len(req.Hashes), len(req.Hosts)), "")
			http.Error(w, "scan exclusions applied in memory but failed to persist", http.StatusInternalServerError)
			return
		}
		auditEvent(r, "security.scan_exclusions", "update", fmt.Sprintf("%d hash(es), %d host(s)", len(req.Hashes), len(req.Hosts)))
		// Intentionally NOT calling saveConfigVersion: scan exclusions
		// are out of the rollback surface by design (D-sec,
		// CONFIG-VERSIONING-TRIAGE.md §4.2). Exclusions are
		// trust-elevation lists (excluded hashes/hosts skip scanning);
		// a rollback could re-add a removed exclusion, re-trusting a
		// binary/host the operator just chose to scan. Same shape as
		// auth.password_change.
		hashes, hosts := globalScanExclusions.Lists()
		// Revision from the SAME committed snapshot returned (2E-A-2 §1).
		jsonOK(w, map[string]any{
			"hashes":   hashes,
			"hosts":    hosts,
			"revision": scanExclusionsRevisionOf(hashes, hosts),
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// apiContentScanBypass exposes the DPI per-host bypass list.
//
//	GET/PUT /api/dpi/bypass             — canonical path (terminology governance T-10)
//	GET/PUT /api/content-scan/bypass    — deprecated alias, retained for compat
//
// Tier 3.4. Cluster-synced (dpi_bypass_hosts): a control plane publishes a
// change, and on a managed data plane the list is the control plane's
// (refuseManagedDPIBypass).
func apiContentScanBypass(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		hosts := dpiScanner.BypassHosts()
		contentSecGETPause("dpi-bypass")
		// Revision derived from the SAME snapshot returned (2E-A-2 §1).
		jsonOK(w, map[string]any{
			"hosts":    hosts,
			"revision": dpiBypassRevisionOf(hosts),
			// The ownership signal the patterns GET carries: on a managed data
			// plane the control plane owns the list (dpi_bypass_hosts), so the
			// GUI shows it read-only. The store still accepts a removal until
			// the control plane has sent its list; that narrowing stays on
			// the API, not behind an editor that would mostly answer 409.
			"editable": !isManagedDataPlane(),
		})
	case http.MethodPut:
		if !requireRole(w, r, RoleAdmin) || refuseManagedDPIBypass(w) {
			return
		}
		putContentScanBypass(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// errDPIExemptHostsManagedText answers a local bypass write the control plane
// owns (named without "pass": gosec G101 reads such a constant as a credential).
const errDPIExemptHostsManagedText = "DPI bypass hosts are control-plane managed on this data-plane node: a local bypass host would exempt traffic from the control plane's DPI; change the list on the control plane"

// refuseManagedDPIBypass answers 409 on a managed data plane once its control
// plane has carried its bypass list (CFG-001 owner decision of 2026-12-19:
// control-plane owned, so a local bypass host cannot exempt a host from the
// patterns the control plane distributes). Refused before any change. Before
// that (an older control plane, or one whose list is unproven) the list is
// still the node's own and a write that only removes hosts is accepted; the
// store refuses any addition (scanner.ErrControlPlaneGoverned), which the
// PUT answers with the same 409.
func refuseManagedDPIBypass(w http.ResponseWriter) bool {
	if !isManagedDataPlane() || !dpiScanner.BypassHostsAsserted() {
		return false
	}
	http.Error(w, errDPIExemptHostsManagedText, http.StatusConflict)
	return true
}

// putContentScanBypass is PUT /api/dpi/bypass.
func putContentScanBypass(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hosts      []string `json:"hosts"`
		IfRevision string   `json:"ifRevision"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		http.Error(w, "bad JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	// 2E-A stale-writer fence (ui_security_fence.go).
	contentSecMu.Lock()
	defer contentSecMu.Unlock()
	if req.IfRevision != "" {
		if cur := dpiBypassRevision(); cur != req.IfRevision {
			writeContentSecRevisionConflict(w, "DPI bypass hosts", cur, req.IfRevision)
			return
		}
	}
	if err := dpiScanner.SetBypassHostsErr(req.Hosts); errors.Is(err, scanner.ErrControlPlaneGoverned) {
		http.Error(w, errDPIExemptHostsManagedText, http.StatusConflict) // refused before any change
		return
	}
	if err := dpiScanner.Save(); err != nil {
		// 2E-A durability truth: applied in memory (a bypass host SKIPS
		// DPI, so the transient trust-elevation must stay attributable),
		// never a 200 over a change that reverts on restart.
		logger.Printf("DPI: bypass persist error: %v", err)
		auditEvent(r, "security.dpi_bypass.update_unpersisted",
			fmt.Sprintf("%d host(s) applied in memory; persist failed", len(req.Hosts)), "")
		http.Error(w, "DPI bypass hosts applied in memory but failed to persist", http.StatusInternalServerError)
		return
	}
	auditEvent(r, "security.dpi_bypass", "update", fmt.Sprintf("%d host(s)", len(req.Hosts)))
	// Bypass hosts are in the rollback surface as of
	// roadmap/SCANNER-ROLLBACK-EXTENSION-SPEC.md (configBackup
	// .ContentScanBypassHosts); snapshot so rollback restores them.
	saveConfigVersion(sessionAdmin(r), "security.dpi_bypass")
	// Cluster-synced (dpi_bypass_hosts): a control plane publishes now.
	pubErr := publishClusterSettingChange("security.dpi_bypass")
	// Revision from the SAME committed snapshot returned (2E-A-2 §1).
	storedHosts := dpiScanner.BypassHosts()
	writeClusterSettingResult(w, map[string]any{"hosts": storedHosts, "revision": dpiBypassRevisionOf(storedHosts)}, pubErr)
}

// GET /api/security-scan/svc — returns scan microservice configuration.
func apiScanSvcConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleViewer) {
		return
	}
	resp := map[string]interface{}{
		"remote_enabled": globalRemoteScanner.Enabled(),
		// Userinfo-redacted (2E-A secret boundary): an operator URL carrying
		// embedded credentials must never echo them to a viewer surface.
		"remote_url": redactURLUserinfo(globalRemoteScanner.URL()),
	}
	if globalRemoteScanner.Enabled() {
		if err := globalRemoteScanner.Health(); err != nil {
			// BOUNDED class only. The raw error is not renderable here: an
			// unparseable base URL yields *url.Error{Op:"parse"} carrying the
			// URL — password included — which would walk straight past the
			// redaction applied to remote_url above, and a transport error
			// still carries the username. Full cause goes to the log.
			reason := secscan.ProbeFailureReason(err)
			resp["remote_status"] = "unreachable: " + reason
			logger.Printf("ScanSvc: health probe failed for %q: reason=%s",
				sanitizeLog(redactURLUserinfo(globalRemoteScanner.URL())), sanitizeLog(reason))
		} else {
			resp["remote_status"] = "connected"
		}
	}
	jsonOK(w, resp)
}

// GET    /api/security-scan/cache          — return cache stats (hits, misses, size).
// DELETE /api/security-scan/cache          — clear the entire scan verdict cache.
// DELETE /api/security-scan/cache?hash=xxx — evict a single hash from the cache.
func apiScanCache(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		if !globalSecScanner.CacheReady() {
			jsonOK(w, map[string]any{"enabled": false})
			return
		}
		hits, misses, size := globalSecScanner.CacheStats()
		jsonOK(w, map[string]any{
			"enabled":      true,
			"cache_hits":   hits,
			"cache_misses": misses,
			"cache_size":   size,
		})

	case http.MethodDelete:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		if !globalSecScanner.CacheReady() {
			http.Error(w, "scan cache not enabled", http.StatusServiceUnavailable)
			return
		}
		hash := r.URL.Query().Get("hash")
		if hash != "" {
			found := globalSecScanner.CacheEvict(hash)
			auditEvent(r, "scan_cache.evict", sanitizeLog(hash), "")
			jsonOK(w, map[string]any{"evicted": found, "hash": hash})
		} else {
			globalSecScanner.CacheClear()
			auditEvent(r, "scan_cache.clear", "all", "")
			jsonOK(w, map[string]any{"cleared": true})
		}

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// CA Management API
// ═══════════════════════════════════════════════════════════════════════════════

func apiCAStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleViewer) {
		return
	}
	info := certMgr.CACertInfo()
	info["cacheSize"] = certMgr.CertCacheLen()
	info["cacheMax"] = 10_000
	info["cacheTTL"] = "1h"
	info["leafValidity"] = "24h"
	// Only a CA Culvert generated is renewed automatically (internal/ca/provenance.go).
	info["autoRotation"] = caAutoRenewed()
	info["rotationOverlapDays"] = 30
	info["keyProvider"] = certMgr.KeyProviderName()
	expiry := certMgr.CAExpiry()
	if !expiry.IsZero() {
		info["expiresIn"] = time.Until(expiry).Round(time.Hour).String()
	}
	// CHAOS-28 usability posture. `ready` only says a CA is LOADED; a CA outside
	// its own validity window is loaded, signs nothing a client accepts, and
	// used to render as a perfectly healthy panel. These fields are what an
	// operator sees when inspected HTTPS stops working fleet-wide.
	usabilityErr := certMgr.Usable()
	info["usable"] = usabilityErr == nil
	if usabilityErr != nil {
		info["unusableReason"] = usabilityErr.Error()
	}
	caFaults := caUsabilityFailures()
	info["inspectBlocked"] = caFaults.Blocks
	info["signRefused"] = certMgr.SignRefusals()
	// rotationPersistFailures is the CUMULATIVE history; rotationPersistDegraded
	// is whether the ACTIVE CA may be memory-only right now. The panel banner
	// keys on the latter so it clears once a rotation actually persists.
	info["rotationPersistFailures"] = caFaults.PersistFailures
	info["rotationPersistDegraded"] = caFaults.PersistDegraded
	if caFaults.PersistDegraded && caFaults.PersistErr != "" {
		info["rotationPersistError"] = caFaults.PersistErr
	}
	// CHAOS-50 load/recovery posture. `ready:false` alone does not distinguish
	// "no CA configured on this node" from "the configured CA could not be
	// loaded and every inspect-matched CONNECT is being forwarded UNINSPECTED" —
	// opposite operator instructions from the same field. `inspectBypassed` is
	// the fail-OPEN counterpart to `inspectBlocked` above.
	// ONE locked snapshot for the latch and the recovery record: read as two
	// separate values they can disagree (an empty latch beside an attempt count
	// one short) while a recovery attempt is landing.
	rec := caLoadRecoveryStatus()
	loadFailure := rec.LoadFailure
	info["loadFailed"] = loadFailure != ""
	if loadFailure != "" {
		info["loadFailureReason"] = loadFailure
	}
	info["inspectBypassed"] = caInspectBypassCount()
	info["loadRecoveryAttempts"] = rec.Attempts
	info["loadRecoveryGaveUp"] = rec.GaveUp
	if rec.LastErr != "" {
		info["loadRecoveryError"] = rec.LastErr
	}
	// Dual-CA overlap status.
	info["dualCAActive"] = certMgr.SecondaryCAActive()
	if secInfo := certMgr.SecondaryCAInfo(); secInfo != nil {
		info["secondaryCA"] = secInfo
	}
	jsonOK(w, info)
}

// persistRotatedCA writes the freshly-rotated Root CA to the configured bundle
// path and reports whether it landed. It is the manual force-rotate half of the
// CHAOS-28 / CA-2 fix: this path carried the same swallowed-save defect as
// auto-rotation — it logged the error, then answered 200 and bumped the success
// counter for a CA that lives only in RAM. An operator force-rotating to RECOVER
// from an expiry outage is exactly the person who must not be told it worked.
//
// Returns true when nothing needed writing (no bundle path configured), because
// there is no durability claim to fail in that configuration.
func persistRotatedCA() bool {
	if caRuntime.path == "" {
		return true
	}
	if err := certMgr.SaveCA(caRuntime.path, caRuntime.passphrase); err != nil {
		logger.Printf("CA force-rotate: save failed: %v", err)
		noteCARotationPersistFailure(err.Error())
		return false
	}
	noteCARotationPersisted()
	return true
}

// apiCADownload is a back-compat alias of apiCACert's PEM-download branch,
// reached from the CA Management panel. See writeCACertPEM.
func apiCADownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleViewer) {
		return
	}
	writeCACertPEM(w)
}

// apiCACacheClear flushes the in-memory leaf-certificate LRU cache.
//
// Intentionally OUT of the config-version rollback surface — the leaf cache is
// ephemeral in-memory runtime state (rebuilt on demand from the Root CA), with
// no persistent config to version. Classified runtime-only (category E). Do
// NOT add saveConfigVersion here.
// See roadmap/CA-CLUSTER-ROLLBACK-CLASSIFICATION.md §3 (category E).
func apiCACacheClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	certMgr.ClearCache()
	auditEvent(r, "ca.cache_clear", "leaf_cert_cache", "")
	jsonOK(w, map[string]any{"ok": true})
}

// apiCARotate rotates the Root CA.
//
// Intentionally OUT of the config-version rollback surface — CA
// rotation is a forward-only trust decision; rolling back would
// silently restore a superseded CA, plus risk writing CA private-key
// material in plaintext to config-version snapshot files. Do NOT add
// saveConfigVersion here.
// See roadmap/CA-CLUSTER-ROLLBACK-CLASSIFICATION.md §2 (D-sec).
func apiCARotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}

	// Parse request body for two-step confirmation flow.
	var req struct {
		Confirm bool   `json:"confirm"`
		Token   string `json:"confirmation_token"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req) //nolint:errcheck // empty body is valid (step 1)
	}

	if !req.Confirm {
		// Step 1: generate confirmation token and return warning.
		var tokenBytes [16]byte
		if _, err := rand.Read(tokenBytes[:]); err != nil {
			http.Error(w, "failed to generate confirmation token", http.StatusInternalServerError)
			return
		}
		token := hex.EncodeToString(tokenBytes[:])

		pendingCARotation.Lock()
		pendingCARotation.token = token
		pendingCARotation.expires = time.Now().Add(60 * time.Second)
		pendingCARotation.Unlock()

		auditEvent(r, "ca.rotate_requested", "root_ca", "rotation confirmation token issued")
		jsonOK(w, map[string]any{
			"status":             "pending_confirmation",
			"confirmation_token": token,
			"expires_in_seconds": 60,
			"warning":            "Rotating the Root CA will invalidate all existing leaf certificates and the current CA trust chain. All client workstations and devices will need to trust the new CA certificate. This action cannot be undone.",
		})
		return
	}

	// Step 2: verify confirmation token and perform rotation.
	pendingCARotation.Lock()
	storedToken := pendingCARotation.token
	expires := pendingCARotation.expires
	pendingCARotation.token = ""
	pendingCARotation.expires = time.Time{}
	pendingCARotation.Unlock()

	if storedToken == "" || time.Now().After(expires) {
		http.Error(w, "confirmation token expired or not found — please request rotation again", http.StatusBadRequest)
		return
	}
	if req.Token != storedToken {
		http.Error(w, "invalid confirmation token", http.StatusForbidden)
		return
	}

	// Under caMutationMu so an in-flight automatic recovery attempt cannot land
	// between the install and the persist and overwrite this rotation with the
	// bundle it was already reading (see rootca_recovery.go). The HTTP response
	// is written after the lock is released.
	info, persisted, err := installAndPersistRotatedCA()
	if err != nil {
		http.Error(w, "rotation failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !persisted {
		// Still 200: the rotation DID happen and the new CA is active, so
		// reporting an error would be wrong in the other direction. The caller
		// is told what did not happen instead.
		info["persisted"] = false
		info["warning"] = "The new Root CA could not be written to disk — it exists in memory only and will be LOST on restart. Restore write access to the CA bundle path and rotate again."
		auditEvent(r, "ca.rotate", "root_ca", "force rotation via admin API (confirmed) — NOT PERSISTED, in-memory only")
		jsonOK(w, info)
		return
	}
	statCARotations.Add(1)
	auditEvent(r, "ca.rotate", "root_ca", "force rotation via admin API (confirmed)")
	jsonOK(w, info)
}

// installAndPersistRotatedCA mints a new Root CA, writes it to the configured
// bundle path, and clears the recorded load failure — as ONE operation under
// caMutationMu, so the automatic recovery loop cannot interleave with it.
//
// The latch clear is deliberately gated on the persist. A force-rotate is the
// documented manual recovery from a failed CA load and is the EVIDENCE that
// clears the recorded failure (without it, /healthz, /readyz?strict=1 and the
// support-telemetry readiness row keep reporting the fault after the operator has
// fixed it — a red probe that outlives what it describes). But a rotation that did
// not reach disk resolves only the load half, not the durability half, so the
// failure must stay recorded.
func installAndPersistRotatedCA() (info map[string]any, persisted bool, err error) {
	caMutationMu.Lock()
	defer caMutationMu.Unlock()

	if err := certMgr.InitCA(); err != nil {
		return nil, false, err
	}
	info = certMgr.CACertInfo()
	if !persistRotatedCA() {
		return info, false, nil
	}
	noteSSLInspectionRecovered("force rotation via admin API")
	return info, true, nil
}

// mitmCAUploadRejection is the 400 body for a refused MITM CA upload. A
// well-formed pair outside its validity window is named as such, or the
// operator goes looking for a mismatch that is not there; the text carries only
// the uploaded certificate's own dates (see ca.Usable).
func mitmCAUploadRejection(err error) string {
	if errors.Is(err, ca.ErrCAUnusable) {
		return "CA certificate rejected, the active CA is unchanged: " + err.Error()
	}
	return "invalid CA cert/key pair"
}

// installAndPersistCustomMITMCA is the custom-CA-upload counterpart of
// installAndPersistRotatedCA, under the same lock for the same reason.
func installAndPersistCustomMITMCA(certPEM, keyPEM []byte) (persisted bool, err error) {
	caMutationMu.Lock()
	defer caMutationMu.Unlock()

	// Refuse a CA that cannot sign BEFORE anything is replaced. LoadCustomCA
	// does not look at the validity window, and what follows it overwrites the
	// bundle: an expired upload would take the working CA out of memory and off
	// disk, fail every inspected CONNECT, and leave a bundle the next start
	// refuses to load — which comes up with no CA and forwards inspect-matched
	// traffic uninspected.
	if err := ca.CheckCustomCA(certPEM, keyPEM); err != nil {
		return false, err
	}
	if err := certMgr.LoadCustomCA(certPEM, keyPEM); err != nil {
		return false, err
	}
	// Unlike persistRotatedCA's force-rotate caller — where an ephemeral,
	// in-memory-only CA was already the documented behavior with no bundle
	// path configured, so "no failure" is the right answer — an uploaded
	// custom CA is an admin-supplied secret the admin was just told is
	// "persisted". No bundle path configured means there is nowhere to
	// write it, so this must report false (in-memory only), not reuse
	// persistRotatedCA's "no durability claim to fail" semantics.
	if caRuntime.path == "" {
		return false, nil
	}
	if !persistRotatedCA() {
		return false, nil
	}
	noteSSLInspectionRecovered("custom MITM CA uploaded via admin API")
	return true, nil
}

// apiCAKeyProvider returns the current key provider status for HSM/KMS UI.
func apiCAKeyProvider(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleViewer) {
		return
	}
	providerName := certMgr.KeyProviderName()
	jsonOK(w, map[string]any{
		"provider":     providerName,
		"isExternal":   providerName != "local",
		"caReady":      certMgr.Ready(),
		"dualCAActive": certMgr.SecondaryCAActive(),
	})
}

// ═══════════════════════════════════════════════════════════════════════════════
// OCSP Management API
// ═══════════════════════════════════════════════════════════════════════════════

// apiOCSPConfig manages OCSP/CRL revocation-check posture.
//
// Intentionally OUT of the config-version rollback surface — relaxing
// revocation checking via rollback would silently re-permit traffic
// to certs the admin deliberately tightened against. Do NOT add
// saveConfigVersion here.
// See roadmap/CA-CLUSTER-ROLLBACK-CLASSIFICATION.md §2 (D-sec).
func apiOCSPConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		var lastFailClosedAt string
		if t := globalOCSP.LastFailClosedAt(); !t.IsZero() {
			lastFailClosedAt = t.Format(time.RFC3339)
		}
		resp := map[string]any{
			"enabled":          globalOCSP.Enabled(),
			"cacheLen":         globalOCSP.CacheLen(),
			"failClosedTotal":  globalOCSP.FailClosedTotal(),
			"revokedTotal":     globalOCSP.RevokedTotal(),
			"lastFailClosedAt": lastFailClosedAt,
			// CHAOS-65: which handshakes actually consult the checker.
			// "Working perfectly" and "never consulted" otherwise render
			// identically — both are all-zero counters.
			"coverage":                   ocspCoverage(),
			"uncheckedEnforcingPaths":    ocspUncheckedEnforcingPaths(),
			"notForCertificateTotal":     globalOCSP.NotForCertificateTotal(),
			"unauthorizedResponderTotal": globalOCSP.UnauthorizedResponderTotal(),
			"malformedResponseTotal":     globalOCSP.MalformedTotal(),
			"staleResponseTotal":         globalOCSP.StaleTotal(),
			"unknownStatusTotal":         globalOCSP.UnknownTotal(),
			"responderBlockedTotal":      globalOCSP.ResponderBlockedTotal(),
			"respondersTruncatedTotal":   globalOCSP.RespondersTruncatedTotal(),
		}
		// Upstream mTLS client-cert health rides the same admin surface as
		// OCSP — both are loaded together by loadMTLSAndOCSP — so an admin
		// can tell "not configured" apart from "configured but failed to
		// load / expiring soon" without SSH or a log grep.
		if mc := mtlsClientCertHealth(); mc.configured {
			resp["mtlsClientCertConfigured"] = true
			resp["mtlsClientCertLoaded"] = mc.loaded
			resp["mtlsClientCertFile"] = mc.file
			if mc.loaded {
				resp["mtlsClientCertNotAfter"] = mc.notAfter.UTC().Format(time.RFC3339)
				resp["mtlsClientCertDaysRemaining"] = daysUntil(mc.notAfter)
			}
			if mc.lastError != "" {
				resp["mtlsClientCertLastError"] = mc.lastError
			}
		}
		jsonOK(w, resp)
	case http.MethodPost:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		var body struct {
			Enabled bool `json:"enabled"`
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if body.Enabled {
			globalOCSP.Enable()
			// P5.3: route through swapUpstreamTransport so the OCSP
			// verify callbacks land on the operator's TLS template
			// (upstreamOpTLSCfg). The swap attaches a Clone of the
			// updated template to the new transport — the stdlib's
			// lazy h2 setup mutates the clone, not the template.
			swapUpstreamTransport(func(old *http.Transport) *http.Transport {
				if upstreamOpTLSCfg == nil {
					upstreamOpTLSCfg = &tls.Config{MinVersion: tls.VersionTLS13}
				}
				if upstreamOpTLSCfg.MinVersion == 0 {
					upstreamOpTLSCfg.MinVersion = tls.VersionTLS13
				}
				ConfigureTLSConfigOCSP(upstreamOpTLSCfg)
				return cloneTransport(old)
			})
			// CHAOS-65 / OCSP-8: the admin enabling this must learn the same
			// thing the startup banner says — the check does not reach
			// inspected HTTPS origin handshakes.
			logOCSPCoverageWarning()
		} else {
			globalOCSP.Disable()
		}
		auditEvent(r, "ocsp.toggle", fmt.Sprintf("enabled=%v", body.Enabled), "")
		jsonOK(w, map[string]any{"ok": true, "enabled": globalOCSP.Enabled()})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// GeoIP Config API
// ═══════════════════════════════════════════════════════════════════════════════

func apiGeoIPConfig(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, RoleViewer) {
		return
	}
	resp := map[string]any{
		"enabled": geoip.Enabled(),
		"dbPath":  uiCfgGeoIPDB,
	}
	if built, ok := geoip.BuildTime(); ok && !built.IsZero() {
		resp["dbBuildDate"] = built.Format(time.RFC3339)
		resp["dbAgeDays"] = geoipDBAgeDays(time.Since(built))
	}
	// Surface a failed database load (bad path, corrupt/expired .mmdb) so an
	// admin can tell "disabled — never configured" apart from "disabled — the
	// configured database won't open" without reading the process log. See
	// destCountry policy rules, which fail closed (no match) the same way in
	// both cases.
	if msg, at, ok := geoip.LoadError(); ok {
		resp["lastError"] = msg
		resp["lastErrorAt"] = at.UTC().Format(time.RFC3339)
	}
	jsonOK(w, resp)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Logger Config API
// ═══════════════════════════════════════════════════════════════════════════════

// registerSecurityRoutes wires the security panel: TLS inspect (CA + cert
// upload + SSL bypass), DPI content scanning, ClamAV/YARA/threat-feed
// scanning, alert webhooks, OCSP, and GeoIP status. All routes are gated
// by uiAuthMiddleware; per-handler RBAC is the handler's responsibility.
func registerSecurityRoutes(mux *http.ServeMux) {
	// ── Core security knobs + TLS inspect ─────────────────────────────────
	mux.HandleFunc("/api/security", apiSecurityRoute)
	mux.HandleFunc("/api/ca-cert", apiCACert)
	mux.HandleFunc("/api/certs/upload", apiCertsUpload)
	mux.HandleFunc("/api/ssl-bypass", apiSSLBypass)
	mux.HandleFunc("/api/content-scan", apiContentScan) // legacy alias; canonical path is /api/dpi (terminology governance T-10)
	mux.HandleFunc("/api/dpi", apiContentScan)

	// ── Security scanning (ClamAV / YARA / Threat Feeds) ─────────────────
	mux.HandleFunc("/api/security-scan/status", apiSecScanStatus)                   // GET
	mux.HandleFunc("/api/security-scan/feeds/sources", apiSecFeedSources)           // GET/POST — which lists are fetched, URLhaus Auth-Key
	mux.HandleFunc("/api/security-scan/feeds/sync", apiSecFeedsSync)                // POST — force immediate sync
	mux.HandleFunc("/api/security-scan/feeds/domain-allowlist", apiDomainAllowlist) // GET/PUT — threat feed domain allowlist
	mux.HandleFunc("/api/security-scan/yara/reload", apiSecYARAReload)              // POST — reload YARA rules from dir
	mux.HandleFunc("/api/security-scan/yara/rules", apiSecYARARules)                // GET/POST/PUT/DELETE — list / CRUD YARA rule files
	mux.HandleFunc("/api/security-scan/yara/rules/", apiSecYARARules)               // PUT/DELETE /api/security-scan/yara/rules/{name}
	mux.HandleFunc("/api/security-scan/yara/validate", apiSecYARAValidate)          // POST — dry-run validate a YARA rule source
	mux.HandleFunc("/api/security-scan/yara/settings", apiSecYARASettings)          // GET/PUT — YARA engine runtime config
	mux.HandleFunc("/api/security-scan/decompression", apiSecScanDecompression)     // GET/PUT — CHAOS-106 decompression ratio bound
	mux.HandleFunc("/api/security-scan/exclusions", apiSecScanExclusions)           // GET/PUT — scan exclusion hashes/hosts
	mux.HandleFunc("/api/security-scan/svc", apiScanSvcConfig)                      // GET — scan service mode info
	mux.HandleFunc("/api/security-scan/cache", apiScanCache)                        // GET/DELETE — scan verdict cache stats & purge
	mux.HandleFunc("/api/content-scan/bypass", apiContentScanBypass)                // GET/PUT — legacy alias; canonical path is /api/dpi/bypass (T-10)
	mux.HandleFunc("/api/dpi/bypass", apiContentScanBypass)                         // GET/PUT — DPI bypass host list

	// ── Alert webhooks ───────────────────────────────────────────────────
	mux.HandleFunc("/api/alerts/webhooks", apiAlertsWebhooks)             // GET list / POST create
	mux.HandleFunc("/api/alerts/webhooks/test", apiAlertsWebhookTest)     // POST — test-fire
	mux.HandleFunc("/api/alerts/webhooks/history", apiAlertsDeliveryHist) // GET — delivery history (Finding 8.1)

	// ── CA management ────────────────────────────────────────────────────
	mux.HandleFunc("/api/ca/status", apiCAStatus)            // GET — CA info + cache + rotation + dual-CA
	mux.HandleFunc("/api/ca/key-provider", apiCAKeyProvider) // GET key provider status
	mux.HandleFunc("/api/ca/download", apiCADownload)        // GET — PEM download
	mux.HandleFunc("/api/ca/cache-clear", apiCACacheClear)   // POST — clear leaf cert cache
	mux.HandleFunc("/api/ca/rotate", apiCARotate)            // POST — force CA rotation

	// ── OCSP management ─────────────────────────────────────────────────
	mux.HandleFunc("/api/ocsp", apiOCSPConfig) // GET status / POST toggle

	// ── GeoIP status ────────────────────────────────────────────────────
	mux.HandleFunc("/api/geoip", apiGeoIPConfig)
}

// cascadeFileProfileRenameDurable cascades a file-profile rename onto the
// RUNNING policy and the open draft candidate and reports the first
// persistence failure of either domain (the in-memory cascade is kept; the
// caller surfaces a truthful 500 and the next restart converges).
func cascadeFileProfileRenameDurable(id, beforeName, newName string) error {
	var cascadeErr error
	// One durable commit of the running store (CLU-010): a publication waits
	// for the write.
	if _, perr := policyStore.applyDurably(func() int {
		return policyStore.CascadeFileProfileRename(id, beforeName, newName)
	}); perr != nil && !errors.Is(perr, fileutil.ErrReplacedNotSynced) {
		cascadeErr = fmt.Errorf("running policy: %w", perr)
	}
	if derr := policyDraft.cascadeFileProfileRename(id, beforeName, newName); derr != nil {
		if cascadeErr != nil {
			return fmt.Errorf("%w; draft candidate: %w", cascadeErr, derr)
		}
		return fmt.Errorf("draft candidate: %w", derr)
	}
	return cascadeErr
}
