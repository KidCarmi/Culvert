package main

import (
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/pac"
	"github.com/KidCarmi/Culvert/internal/reqlog"
	"github.com/KidCarmi/Culvert/internal/secscan"
	"github.com/KidCarmi/Culvert/internal/urlcat"
)

// GET /api/audit — return configuration-change audit entries (newest first).
// Supports pagination via ?offset=N&limit=M (default: offset=0, limit=500).
// Supports date filtering via ?from=UNIX_MS&to=UNIX_MS.
// Use ?source=file to read from the persistent JSONL audit log file instead of
// the in-memory ring buffer (default: memory for backwards compat) (Finding 6.2).
// Use ?format=csv or ?format=json to download the matched entries as an
// attachment instead of the normal paginated API response, mirroring
// apiExport's traffic-log download shape (GAP-MON-02: the Audit panel had no
// bulk-export parity with the traffic log's CSV/JSON buttons, forcing an
// operator to script `curl /api/audit?source=file` for a compliance handoff).
// An export request defaults to the persistent file (the durable compliance
// record) and a higher entry cap, since the point is capturing history beyond
// the in-memory ring — both stay overridable via the existing ?source=/&limit=.
func apiAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleViewer) {
		return
	}
	q := r.URL.Query()
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	fromTS, _ := strconv.ParseInt(q.Get("from"), 10, 64)
	toTS, _ := strconv.ParseInt(q.Get("to"), 10, 64)
	if offset < 0 {
		offset = 0
	}
	format := q.Get("format")
	exporting := format == "csv" || format == "json"
	if limit <= 0 || limit > 10000 {
		if exporting {
			limit = 10000
		} else {
			limit = 500
		}
	}
	source := q.Get("source")
	if exporting && source == "" {
		source = "file"
	}
	var entries []AuditEntry
	var total int
	if source == "file" {
		entries, total = auditGetPersistent(offset, limit, fromTS, toTS)
	} else {
		entries, total = auditGetMemory(offset, limit, fromTS, toTS)
	}
	if exporting {
		writeAuditExport(w, format, entries)
		return
	}
	jsonOK(w, map[string]any{"entries": entries, "count": len(entries), "total": total, "offset": offset, "limit": limit})
}

// writeAuditExport streams audit entries as a downloadable attachment, same
// Content-Disposition convention as apiExport's traffic-log download.
func writeAuditExport(w http.ResponseWriter, format string, entries []AuditEntry) {
	ts := time.Now().Format("20060102-150405")
	switch format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="culvert-audit-%s.csv"`, ts))
		cw := csv.NewWriter(w)
		cw.Write([]string{"timestamp", "time", "actor", "action", "object", "object_id", "detail", "before", "after"}) //nolint:errcheck // CSV write
		for i := range entries {
			e := &entries[i]
			cw.Write(csvTextRow( //nolint:errcheck // CSV write
				fmt.Sprintf("%d", e.TS), e.Time, e.Actor, e.Action, e.Object, e.ObjectID, e.Detail, e.Before, e.After,
			))
		}
		cw.Flush()
	default: // json
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="culvert-audit-%s.json"`, ts))
		json.NewEncoder(w).Encode(map[string]any{ //nolint:errcheck // HTTP response write
			"exported": ts,
			"count":    len(entries),
			"entries":  entries,
		})
	}
}

// GET /api/stats
func apiStats(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, RoleViewer) {
		return
	}
	total := atomic.LoadInt64(&statTotal)
	blocked := atomic.LoadInt64(&statBlocked)
	authFail := atomic.LoadInt64(&statAuthFail)
	allowed := total - blocked - authFail
	if allowed < 0 {
		allowed = 0
	}
	// Fleet-freeze status: non-empty when the CP's last config publish was
	// rejected at commit (over cap/bytes), so the fleet is stuck on the last
	// valid snapshot. Surfaced on the always-polled /api/stats so the dashboard
	// can raise a persistent banner instead of the operator having to run the
	// diagnose verb (the failure this feature exists to make un-silent).
	publishRejected, publishRejectedAt := globalConfigStore.LastPublishError()
	rosterRoleClamps := cfg.ActiveRosterRoleClamps()
	jsonOK(w, map[string]any{
		"total":       total,
		"allowed":     allowed,
		"blocked":     blocked,
		"authFail":    authFail,
		"blocklistSz": bl.Count(),
		"uptime":      uptime(),
		"proxyPort":   cfg.ProxyPort,
		"uiPort":      cfg.UIPort,
		"authEnabled": cfg.AuthEnabled(),
		"serverTime":  time.Now().Format("2006-01-02 15:04:05"),
		// Persistent request-log health: non-zero means writes are failing
		// (e.g. disk full) and the on-disk history is incomplete.
		"logWriteErrors": reqlog.WriteErrors(),
		// Persistent AUDIT-log health. Non-zero means admin-action entries did
		// not reach the durable JSONL file (disk full, read-only remount, failed
		// post-rotation reopen), so the compliance record is incomplete — the
		// in-memory ring keeps only the newest 500 entries and is wiped on
		// restart, so this is the only way an operator can see the gap.
		"auditLogWriteErrors": auditWriteErrors(),
		// CHAOS-61: the CLUSTER half of the same compliance record. A Data Plane
		// node whose Control Plane link is down drops the oldest unsent audit
		// events once its bounded push queue fills, so the CENTRALIZED trail has
		// a gap even though this node's own local audit file is complete. The
		// remedy is restoring the CP link, not freeing disk — previously visible
		// only via /healthz or the culvert_audit_cluster_push_drops_total
		// Prometheus metric, invisible to an operator without a metrics scraper
		// or a manual health-probe curl. auditClusterPushDropsTotal aggregates
		// every DP's latest heartbeat-reported count when this node is a Control
		// Plane, so the documented single-pane-of-glass dashboard reflects the
		// whole fleet rather than reading zero forever on the node an admin
		// actually looks at (a DP's own /api/stats still reports its own count).
		"auditClusterPushDrops": auditClusterPushDropsTotal(),
		// Enrolled Data Plane nodes whose drop count cannot be trusted
		// (disconnected, or a pre-upgrade build that does not report one), so
		// the dashboard reports centralized-audit completeness as unknown
		// rather than reading a missing or stale zero as complete.
		"auditClusterPushUnreportingNodes": auditClusterPushUnreportingNodes(),
		// SEC-RBAC-ROLE-1. Non-zero means ui_users.json carries a role this
		// build does not enroll; the account was clamped to viewer at load, so
		// its effective authority is deliberately lower than the file states.
		// uiRosterRoleClamped is the pre-T-64 name, shipped since v1.0.252;
		// it stays as a deprecated alias for one release window so existing
		// dashboards and parsers keep the signal.
		"adminRosterRoleClamped": rosterRoleClamps,
		"uiRosterRoleClamped":    rosterRoleClamps,
		// Non-zero means the async JSONL persistence queue saturated: no
		// entry was lost, but request goroutines waited on the disk.
		"logBackpressure": reqlog.Backpressure(),
		// Non-zero means the async PROCESS-log queue (internal/logsink; every
		// POLICY_ALLOW/BLOCK/DROP line plus general logger.Printf output)
		// saturated: no line was lost, but the caller waited for queue room.
		// A distinct subsystem from logBackpressure above (request-log JSONL
		// persistence) — previously visible only via the culvert_logsink_
		// backpressure_total Prometheus metric, invisible to an operator
		// without a metrics scraper wired up.
		"processLogBackpressure": logSinkBackpressure(),
		// Process-log write failures (console + process log file). Same fault
		// class as logWriteErrors/auditLogWriteErrors above, but for the
		// POLICY_ALLOW/BLOCK/DROP line-per-request stream — previously visible
		// only via the culvert_logsink_write_errors_total Prometheus metric,
		// invisible to an operator without a metrics scraper wired up.
		"processLogWriteErrors": logSinkWriteErrors(),
		// Audit/request-log persistence state: if the operator configured a
		// file path but the engine could not open it at startup (bad
		// permissions, missing directory, full disk), both silently fall
		// back to volatile in-memory storage — wiped on every restart — with
		// only a startup log line as evidence. "Configured" true + "Persisted"
		// false means that silent fallback is currently active.
		"auditLogConfigured":   auditLogConfiguredPath != "",
		"auditLogPersisted":    auditPersistActive(),
		"auditLogPath":         auditLogConfiguredPath,
		"requestLogConfigured": requestLogConfiguredPath != "",
		"requestLogPersisted":  requestLogPersistActive(),
		"requestLogPath":       requestLogConfiguredPath,
		// Admin-API RBAC enforcement mode ("enforce"/"shadow"). Surfaced here
		// (in addition to the Governance panel) so shadow mode — where the
		// metadata-driven role gate is log-only, not blocking — is visible
		// on the Dashboard instead of requiring the admin to know to check
		// the Governance nav item.
		"c2Mode": c2Mode(),
		// CFG-001: true on an enrolled data plane, where the ownership gate
		// refuses local changes to control-plane settings. The console says so
		// on the affected views before an admin edits a form.
		"managedDataPlane": isManagedDataPlane(),
		// Cluster config-publish freeze (empty = healthy).
		"configPublishRejected":   publishRejected,
		"configPublishRejectedAt": publishRejectedAt,
		// CHAOS-63: login attempts refused because the submitted username
		// exceeded the byte bound (rejected before lockout/credential
		// evaluation). Previously visible only via the
		// culvert_login_oversize_rejected_total Prometheus metric or the
		// rate-limited process log — invisible to an operator without a
		// metrics scraper wired up. A climbing count means an unauthenticated
		// source is probing /api/auth/login.
		"loginOversizeRejected": loginOversizeRejected.Load(),
		// SEC-REQID-1: client-supplied X-Request-Id / Traceparent headers
		// replaced because they were over-long or carried bytes that must not
		// reach the process log. The request itself is never refused, so
		// without this count the probing is invisible to an operator who has
		// no metrics scraper or shell access to the log.
		"tracingHeaderRejected": requestIDRejected.Load() + traceparentRejected.Load(),
		// CHAOS-92: client-supplied request paths clamped before being retained
		// in a log line, a block page or the request-log URI. Same reason as the
		// sibling above and not the CHAOS-69 one: the request is never refused,
		// so the caller sees nothing and neither does an operator without a
		// metrics scraper or shell access to the log. Enforcement still sees the
		// whole path; only the retained copy is bounded.
		"retainedPathTruncated": retainedPathTruncated.Load(),
		// CHAOS-88: proxied requests whose signed session named an identity
		// provider that is no longer enabled. Deleting or disabling an IdP is
		// the operator's revocation lever, and the refusal it now causes looks
		// exactly like a user with no cookie — so without this count the
		// operator cannot tell whether the revocation reached live traffic at
		// all. Expected to rise once after the change and settle as clients
		// re-authenticate.
		"sessionProviderRevoked": sessionProviderRevokedCount(),
	})
}

// GET /api/dashboard/health — System health data
func apiDashboardHealth(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, RoleViewer) {
		return
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	jsonOK(w, map[string]any{
		"memAllocMB":    float64(mem.Alloc) / 1024 / 1024,
		"memSysMB":      float64(mem.Sys) / 1024 / 1024,
		"goroutines":    runtime.NumGoroutine(),
		"numGC":         mem.NumGC,
		"sseClients":    hub.ClientCount(),
		"sseEvicted":    hub.Evicted(),
		"sseRejected":   hub.Rejected(),
		"blocklistSize": bl.Count(),
		"logStore":      logStoreHealth(),
	})
}

// GET /api/dashboard/threats — Threat engine breakdown
func apiDashboardThreats(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, RoleViewer) {
		return
	}
	scanCounters := secscan.Counters()
	jsonOK(w, map[string]any{
		"clamav":     scanCounters.ClamBlocked,
		"yara":       scanCounters.YARABlocked,
		"dpi":        atomic.LoadInt64(&statDPIBlocked),
		"threatFeed": scanCounters.ThreatFeedBlocked,
	})
}

// GET /api/dashboard/top-rules — Top policy rules by hit count
func apiDashboardTopRules(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, RoleViewer) {
		return
	}
	rules := policyStore.List()
	// Sort by HitCount descending, take top 10
	sort.Slice(rules, func(i, j int) bool { return rules[i].HitCount > rules[j].HitCount })
	if len(rules) > 10 {
		rules = rules[:10]
	}
	type ruleHit struct {
		Name   string `json:"name"`
		Action string `json:"action"`
		Hits   int64  `json:"hits"`
	}
	result := make([]ruleHit, 0, len(rules))
	for i := range rules {
		if rules[i].HitCount > 0 {
			name := rules[i].Name
			if name == "" {
				name = fmt.Sprintf("Rule #%d", rules[i].Priority)
			}
			result = append(result, ruleHit{Name: name, Action: string(rules[i].Action), Hits: rules[i].HitCount})
		}
	}
	jsonOK(w, map[string]any{"rules": result})
}

// GET /api/timeseries
func apiTimeseries(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, RoleViewer) {
		return
	}
	total, allowed, blocked := tsGet()
	jsonOK(w, map[string]any{"data": total, "allowed": allowed, "blocked": blocked})
}

// apiLogsSource returns the log entries the caller wants to filter over:
// either the in-memory ring buffer (default) or the persistent JSONL file
// when source=file is set. On file read error it writes an HTTP 500 and
// returns ok=false; on success it returns the entries newest-first.
func apiLogsSource(w http.ResponseWriter, r *http.Request) (entries []LogEntry, ok bool) {
	if r.URL.Query().Get("source") != "file" {
		return logGet(), true
	}
	fileEntries, err := requestLogReadPersistent()
	if err != nil {
		logger.Printf("WARN apiLogs: persistent log read: %v", err)
		http.Error(w, "persistent log read error", http.StatusInternalServerError)
		return nil, false
	}
	return fileEntries, true
}

// GET /api/logs?filter=...&status=...&level=...&method=...&from=...&to=...&source=file
// from/to accept Unix timestamps (seconds) or ISO 8601 (RFC 3339) strings.
// source=file reads from the persistent JSONL request log file (newest-first,
// capped at reqlog.MaxPersistentReturn entries); any other value reads from
// the in-memory ring buffer.
func apiLogs(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, RoleViewer) {
		return
	}
	// source=store queries the Badger-backed history store (deep pagination
	// over retained history that survives restart). Handled separately because
	// it pushes the time range + offset/limit down into the store rather than
	// loading every entry into memory.
	if r.URL.Query().Get("source") == "store" {
		apiLogsServeStore(w, r)
		return
	}
	all, ok := apiLogsSource(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	fromMs, toMs, offsetVal, limitVal, errMsg := parseLogQueryWindow(q)
	if errMsg != "" {
		http.Error(w, errMsg, http.StatusBadRequest)
		return
	}
	page, total := filterLogPage(all, fromMs, toMs, offsetVal, limitVal, buildLogFilterPredicate(q))
	jsonOK(w, map[string]any{"logs": page, "total": total})
}

// filterLogPage scans an entry slice newest-first and returns ONE page of the
// matches plus the exact count of every match. It backs the in-memory-ring and
// JSONL branches of GET /api/logs; the store-backed branch pushes the same
// window into the query instead.
//
// The scan visits every entry — it has to, because `total` is exact — but it
// COPIES only the entries that land inside [offset, offset+limit). The
// pre-change loop appended every match into a slice grown from zero capacity
// and then sliced that result down to `limit`, so a dashboard poll over the
// full 5 000-entry ring allocated ~7.5 MB of doubling-growth backing arrays and
// then discarded all but `limit` of the 352-byte entries it had just copied
// (measured: 9.9 MB/op unfiltered, 9.3 MB/op for a 50-row page — see
// ui_logs_page_bench_test.go and the frozen pre-change shape it benchmarks
// against). Entries are read through a pointer so the loop never copies a
// non-matching entry at all, and the caller's backing array is never mutated.
//
// The returned page is nil, not an empty slice, when nothing lands in the
// window: the pre-change handler emitted `"logs": null` for an out-of-range
// offset and for an empty ring, and that wire shape is preserved.
func filterLogPage(all []LogEntry, fromMs, toMs int64, offset, limit int, pred func(*LogEntry) bool) (page []LogEntry, total int) {
	// CWE-770, and the shape of this guard is deliberate (CodeQL "Slice memory
	// allocation with excessive size value", alert 425). `limit` arrives from
	// the client's `limit` query parameter and sizes the reservation below, so
	// the bound is checked HERE rather than trusted from the caller — the same
	// reason the SSRF guards sit inline at their dial sites instead of behind a
	// wrapper (conventions.md, "Security-sensitive I/O and logging").
	//
	// The value is READ ONLY INSIDE the check, so the allocation is reached
	// only on a path where the bound is known to hold. Clamping instead
	// (`if limit > max { limit = max }`) leaves the allocation after the
	// control-flow merge, where the bound no longer dominates it — that was the
	// first attempt at this fix and CodeQL rejected it, correctly: on the merged
	// path nothing proves which branch supplied the value.
	//
	// parseLogQueryWindow already clamps to this same constant, so every
	// current caller takes the checked branch with its value unchanged. A zero
	// or negative limit reserves nothing and pages nothing; `total` is still
	// counted in full.
	pageLimit := apiLogsMaxLimit
	if limit <= apiLogsMaxLimit {
		pageLimit = limit
	}

	// Reserve once, for the whole page. The cap is bounded by the page limit
	// and by the snapshot's own length; `offset` is deliberately NOT in this
	// expression, even though it would shave the reservation when paging past
	// the end of the data, because it is the other client-controlled value and
	// keeping it out of the allocation keeps the bound to one guarded input.
	//
	// Trade-off, stated rather than engineered around: this sizes the page by
	// the REQUESTED limit, where the pre-change shape grew with the number of
	// MATCHES. A narrow filter with a large limit therefore over-allocates (one
	// allocation, worst case `limit` entries ~= 1.76 MB at the 5 000 clamp,
	// which is the size of the snapshot the caller is already holding, versus
	// ~12 kB before). That is one allocation on a rare operator query, against
	// 7.5 MB of doubling-growth garbage on the poll every open dashboard tab
	// issues every 3 s. Sizing by matches would mean growing the slice again,
	// which is the cost being removed; it is not worth the complexity.
	if pageCap := min(pageLimit, len(all)); pageCap > 0 {
		page = make([]LogEntry, 0, pageCap)
	}
	for i := range all {
		e := &all[i]
		if fromMs != 0 && e.TS < fromMs {
			continue
		}
		if toMs != 0 && e.TS > toMs {
			continue
		}
		if !pred(e) {
			continue
		}
		if total >= offset && len(page) < pageLimit {
			page = append(page, *e)
		}
		total++
	}
	if len(page) == 0 {
		page = nil
	}
	return page, total
}

// apiLogsMaxLimit clamps a single /api/logs page so one query cannot demand an
// unbounded response (CWE-770); offset pagination still reaches every entry.
const apiLogsMaxLimit = 5000

// buildLogFilterPredicate returns a predicate matching the host/IP, status,
// level, method, and identity query params. Shared by the in-memory and history
// query paths so the filter semantics stay identical.
func buildLogFilterPredicate(q url.Values) func(*LogEntry) bool {
	filterHost := strings.ToLower(q.Get("filter"))
	filterStatus := strings.ToUpper(q.Get("status"))
	filterLevel := strings.ToUpper(q.Get("level"))
	filterMethod := strings.ToUpper(q.Get("method"))
	filterIdentity := strings.ToLower(q.Get("identity"))
	// ADR-0011 Phase 3 drill-down: structured dec.* filters on the nested decryption block.
	// The enum fields (outcome/decision_source/fail_category) are bounded lowercase tokens,
	// so an exact case-folded match is right; profile_id is an opaque ID, matched exactly.
	// A record with no dec block never matches ANY dec.* filter — those select decryption
	// sessions specifically. The predicate is shared by the in-memory ring and the history
	// store, so both drill-down paths stay consistent.
	filterDecOutcome := q.Get("dec_outcome")
	filterDecSource := q.Get("dec_decision_source")
	filterDecFailCat := q.Get("dec_fail_category")
	filterDecProfile := q.Get("dec_profile_id")
	return func(e *LogEntry) bool {
		if filterHost != "" && !strings.Contains(strings.ToLower(e.Host), filterHost) &&
			!strings.Contains(strings.ToLower(e.IP), filterHost) {
			return false
		}
		if filterStatus != "" && e.Status != filterStatus {
			return false
		}
		if filterLevel != "" && e.Level != filterLevel {
			return false
		}
		if filterMethod != "" && e.Method != filterMethod {
			return false
		}
		if filterIdentity != "" && !strings.Contains(strings.ToLower(e.Identity), filterIdentity) {
			return false
		}
		if filterDecOutcome != "" && (e.Dec == nil || !strings.EqualFold(e.Dec.Outcome, filterDecOutcome)) {
			return false
		}
		if filterDecSource != "" && (e.Dec == nil || !strings.EqualFold(e.Dec.DecisionSource, filterDecSource)) {
			return false
		}
		if filterDecFailCat != "" && (e.Dec == nil || !strings.EqualFold(e.Dec.FailCategory, filterDecFailCat)) {
			return false
		}
		if filterDecProfile != "" && (e.Dec == nil || e.Dec.ProfileID != filterDecProfile) {
			return false
		}
		return true
	}
}

// parseLogQueryWindow parses from/to (Unix seconds → millis, per
// parseTimestampParam; LogEntry.TS is millis), offset, and a clamped limit.
// Returns a non-empty errMsg (for a 400) when from/to are malformed.
func parseLogQueryWindow(q url.Values) (fromMs, toMs int64, offset, limit int, errMsg string) {
	fromTS, fromErr := parseTimestampParam(q.Get("from"))
	if fromErr != nil {
		return 0, 0, 0, 0, "invalid 'from' parameter: use Unix timestamp or ISO 8601"
	}
	toTS, toErr := parseTimestampParam(q.Get("to"))
	if toErr != nil {
		return 0, 0, 0, 0, "invalid 'to' parameter: use Unix timestamp or ISO 8601"
	}
	if fromTS != 0 {
		fromMs = fromTS * 1000
	}
	if toTS != 0 {
		toMs = toTS*1000 + 999 // include the whole second
	}
	limit = 1000
	if lq := q.Get("limit"); lq != "" {
		if v, err := strconv.Atoi(lq); err == nil && v > 0 {
			limit = v
		}
	}
	if limit > apiLogsMaxLimit {
		limit = apiLogsMaxLimit
	}
	if oq := q.Get("offset"); oq != "" {
		if v, err := strconv.Atoi(oq); err == nil && v >= 0 {
			offset = v
		}
	}
	return fromMs, toMs, offset, limit, ""
}

// apiLogsServeStore answers GET /api/logs?source=store by querying the
// Badger-backed history store. Time range (from/to), filters, and offset/limit
// are pushed down so deep pages ("page 20 = yesterday") are served without
// loading the whole history into memory. Returns an empty result when the
// history store is disabled. from/to are Unix seconds (parseTimestampParam),
// converted to the store's millisecond keys here.
func apiLogsServeStore(w http.ResponseWriter, r *http.Request) {
	// ADR-FE-002 Monitor contract: a `cursor` parameter (present, even
	// empty = first page) selects keyset pagination with NO exact total.
	// Requests without it keep the legacy offset/limit/total behavior
	// byte-compatible for existing clients.
	if r.URL.Query().Has("cursor") {
		apiLogsServeStoreCursor(w, r)
		return
	}
	ls := globalLogStore.Load()
	if ls == nil {
		jsonOK(w, map[string]any{"logs": []LogEntry{}, "total": 0, "history": false})
		return
	}
	q := r.URL.Query()
	fromMs, toMs, offsetVal, limitVal, errMsg := parseLogQueryWindow(q)
	if errMsg != "" {
		http.Error(w, errMsg, http.StatusBadRequest)
		return
	}
	logs, total, err := ls.Query(fromMs, toMs, offsetVal, limitVal, buildLogFilterPredicate(q))
	if err != nil {
		logger.Printf("WARN apiLogs: history store query: %v", err)
		http.Error(w, "history query error", http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]any{"logs": logs, "total": total, "history": true})
}

// apiLogsRetention serves the history-store on/off switch, retention policy,
// usage, and a live disk-usage estimate.
//
//	GET (viewer): enabled state, retention days / max GB, usage, estimate.
//	PUT (admin):  enable/disable saving and/or update retention. Persisted to
//	              admin_settings.json so it survives restart (no YAML needed).
func apiLogsRetention(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		jsonOK(w, logStoreRetentionView())
	case http.MethodPut:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		apiLogsRetentionUpdate(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// apiLogsRetentionUpdate handles the admin PUT: parse + validate retention, then
// apply the enable/disable/retention change and persist.
func apiLogsRetentionUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled         *bool    `json:"enabled"`
		RetentionDays   *int     `json:"retentionDays"`
		RetentionMaxGB  *float64 `json:"retentionMaxGB"`
		CriticalDiskPct *int     `json:"criticalDiskPct"`
	}
	if err := decodeJSON(r, &body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	// Critical disk threshold is independent of the store being enabled.
	if !applyCriticalDiskPct(w, body.CriticalDiskPct) {
		return // out-of-range error already written
	}
	// Settings-only change (just the critical-disk threshold): apply, audit, and
	// return without requiring the store to be on. An all-nil body falls through
	// to the retention path below, which audits its own no-op/409 — so we never
	// return a 2xx without an audit (keeps C2c's AuditExpected contract honest).
	if body.CriticalDiskPct != nil && body.Enabled == nil && body.RetentionDays == nil && body.RetentionMaxGB == nil {
		auditEvent(r, "logstore.disk_threshold", "history", fmt.Sprintf("criticalDiskPct=%d", *body.CriticalDiskPct))
		adminSettingsSave()
		jsonOK(w, logStoreRetentionView())
		return
	}
	days, gb, ok := resolveRetentionTarget(w, body.RetentionDays, body.RetentionMaxGB)
	if !ok {
		return // validation error already written
	}
	if !applyRetentionUpdate(w, r, body.Enabled, days, gb) {
		return // applyRetentionUpdate already wrote the error response
	}
	// Enforce a (possibly lowered) size cap promptly in the background.
	if ls := globalLogStore.Load(); ls != nil {
		go ls.RunRetention()
	}
	adminSettingsSave()
	jsonOK(w, logStoreRetentionView())
}

// applyCriticalDiskPct validates and applies an optional critical-disk-usage
// threshold (50–99). Returns false after writing a 400 if out of range; nil
// pointer is a no-op success.
func applyCriticalDiskPct(w http.ResponseWriter, p *int) bool {
	if p == nil {
		return true
	}
	if *p < 50 || *p > 99 {
		http.Error(w, "criticalDiskPct must be between 50 and 99", http.StatusBadRequest)
		return false
	}
	setCriticalDiskPct(*p)
	return true
}

// resolveRetentionTarget resolves the effective retention (provided value, else
// the current store's, else 0) and validates the bounds. Returns ok=false after
// writing a 400 on a range violation.
func resolveRetentionTarget(w http.ResponseWriter, rdays *int, rgb *float64) (days int, gb float64, ok bool) {
	if ls := globalLogStore.Load(); ls != nil {
		days, gb = ls.RetentionDays(), ls.RetentionMaxGB()
	}
	if rdays != nil {
		days = *rdays
	}
	if rgb != nil {
		gb = *rgb
	}
	if days < 0 || days > 3650 {
		http.Error(w, "retentionDays must be between 0 and 3650", http.StatusBadRequest)
		return 0, 0, false
	}
	if gb < 0 || gb > 10000 {
		http.Error(w, "retentionMaxGB must be between 0 and 10000", http.StatusBadRequest)
		return 0, 0, false
	}
	return days, gb, true
}

// applyRetentionUpdate performs the enable/disable/retention-only action. It
// writes the HTTP error and returns false on failure; true on success.
func applyRetentionUpdate(w http.ResponseWriter, r *http.Request, enabled *bool, days int, gb float64) bool {
	switch {
	case enabled != nil && !*enabled:
		setLogStoreDesired(days, gb) // remember retention across the disable
		disableLogStore()
		auditEvent(r, "logstore.disable", "history", "")
	case enabled != nil && *enabled:
		if err := enableLogStore(resolveLifecycleCtx(), logStoreDir, days, gb); err != nil {
			// enableLogStore records the desired retention only on success, so a
			// failure leaves it intact.
			if errors.Is(err, errLogStoreEncMismatch) {
				http.Error(w, "saved logs use a different encryption key — purge saved logs, then enable again", http.StatusConflict)
				return false
			}
			// A DIFFERENT remedy from the mismatch above, which is why it is a
			// distinct sentinel: the saved history is still intact and still
			// decryptable, but only by the salt sidecar that went missing. The
			// key is never re-minted over an existing store (CHAOS-62), so
			// restoring that one file recovers the history — purging is the
			// fallback for an operator who cannot, and it is irreversible.
			if errors.Is(err, errLogStoreSaltUnusable) {
				http.Error(w, "saved logs exist but their encryption salt file is missing or damaged — restore the .salt sidecar next to the history store from a backup to recover them, or purge saved logs to start fresh (this discards the saved history)", http.StatusConflict)
				return false
			}
			// Log the detail; return a generic message so a filesystem path
			// can't leak in the HTTP response.
			logger.Printf("WARN apiLogsRetention: enable failed: %v", err)
			http.Error(w, "cannot enable history store", http.StatusInternalServerError)
			return false
		}
		auditEvent(r, "logstore.enable", "history", fmt.Sprintf("days=%d maxGB=%g", days, gb))
	default:
		// No enable change: update retention only (store must be on).
		ls := globalLogStore.Load()
		if ls == nil {
			http.Error(w, "history store is off — enable it first", http.StatusConflict)
			return false
		}
		ls.SetRetention(days, gb)
		setLogStoreDesired(days, gb)
		auditEvent(r, "logstore.retention", "history", fmt.Sprintf("days=%d maxGB=%g", days, gb))
	}
	return true
}

// apiLogsPurge deletes all stored history (admin only). Works whether saving is
// on (drops the live store) or off (resets the on-disk store — the migration
// path when switching encryption on/off).
func apiLogsPurge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	if err := purgeLogStore(); err != nil {
		logger.Printf("WARN apiLogsPurge: %v", err)
		http.Error(w, "purge failed", http.StatusInternalServerError)
		return
	}
	auditEvent(r, "logstore.purge", "history", "all entries deleted")
	jsonOK(w, logStoreRetentionView())
}

// parseTimestampParam parses a timestamp string that is either a Unix timestamp
// (integer seconds) or an ISO 8601 / RFC 3339 datetime string.
// Returns (0, nil) for empty input, (unix, nil) on success, or (0, err) on failure.
// GET /api/top-hosts?n=20
func apiTopHosts(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, RoleViewer) {
		return
	}
	n := 20
	if s := r.URL.Query().Get("n"); s != "" {
		if v, err := fmt.Sscanf(s, "%d", &n); v == 0 || err != nil {
			n = 20
		}
	}
	if n <= 0 || n > 100 {
		n = 20
	}
	jsonOK(w, map[string]any{"hosts": topHosts.Top(n)})
}

// GET/POST/DELETE /api/blocklist
func apiConfigExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}

	// F30: Section-specific export via ?section= query parameter.
	// Supported: blocklist, policy, rewrite, sslbypass, fileblock, ipfilter, all (default).
	section := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("section")))

	// While the rewrite management-identity degradation is latched the live
	// StableIDs are KNOWN-ephemeral, so any export that would carry
	// RewriteRules — the rewrite section, and the full export the default arm
	// serves for "all"/empty/unknown sections — answers the one structured
	// rewrite-identity 503 instead of recording them as an authoritative
	// backup (which a later import would install as durable identity).
	// Sections that carry no rewrite identity stay available unchanged.
	// requireRole above deliberately precedes this disclosure.
	if d := rewriteIdentityDegraded(); d != nil {
		switch section {
		case "blocklist", "policy", "sslbypass", "fileblock", "ipfilter",
			"pac", "alerts", "blockpage", "upstream", "connlimit":
			// no rewrite identity in these exports
		default: // "rewrite", "all", empty, or unknown → the full export
			writeRewriteIdentityDegraded(w, d)
			return
		}
	}

	b := configBackup{
		Version:    configBackupVersion,
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
	}
	filename := "culvert-config-export"

	switch section {
	case "blocklist":
		b.BlocklistMode = bl.Mode()
		b.Blocklist = bl.List()
		filename = "culvert-blocklist"
	case "policy":
		b.PolicyRules = policyStore.List()
		b.DefaultAction = defaultPolicyAction()
		filename = "culvert-policy"
	case "rewrite":
		b.RewriteRules = rewriter.List()
		filename = "culvert-rewrite"
	case "sslbypass":
		b.SSLBypass = sslBypass.List()
		filename = "culvert-sslbypass"
	case "fileblock":
		b.FileBlockExtensions = fileBlocker.List()
		filename = "culvert-fileblock"
	case "ipfilter":
		b.IPFilterMode = ipf.Mode()
		b.IPList = ipf.List()
		filename = "culvert-ipfilter"
	case "pac":
		pc := pacStore.Get()
		b.PACProxyHost = pc.ProxyHost
		b.PACProxyPort = pc.ProxyPort
		b.PACExclusions = pc.Exclusions
		profCfg := pacProfiles.Get() // single Get (torn-capture guard)
		b.PACProfiles = nonNilProfiles(profCfg.Profiles)
		b.PACPools = nonNilPools(profCfg.Pools)
		filename = "culvert-pac"
	case "alerts":
		b.AlertWebhooks = alertStore().List()
		filename = "culvert-alerts"
	case "blockpage":
		b.BlockPageHTML = getBlockPageHTML()
		filename = "culvert-blockpage"
	case "upstream":
		// 2F-D (C5): the versioned v2 representation; credentials omitted
		// by construction (no legacy list, no marker, no material).
		b.UpstreamProxiesV2 = upstreamExportNow()
		b.UpstreamCredentials = upstreamCredentialsOmitted
		filename = "culvert-upstream"
	case "connlimit":
		b.ConnLimitEnabled = connLimiter.Enabled()
		b.ConnLimitMaxPerIP = connLimiter.MaxPerIP()
		filename = "culvert-connlimit"
	default: // "all" or empty — full export
		b.BlocklistMode = bl.Mode()
		b.Blocklist = bl.List()
		b.PolicyRules = policyStore.List()
		b.DefaultAction = defaultPolicyAction()
		b.RewriteRules = rewriter.List()
		b.SSLBypass = sslBypass.List()
		b.ContentScanPatterns = dpiScanner.List()
		b.FileBlockExtensions = fileBlocker.List()
		b.IPFilterMode = ipf.Mode()
		b.IPList = ipf.List()
		b.RateLimitRPM = rl.Limit()
		b.RateLimitExempt = rl.ListExemptions()
		pc := pacStore.Get()
		b.PACProxyHost = pc.ProxyHost
		b.PACProxyPort = pc.ProxyPort
		b.PACExclusions = pc.Exclusions
		fullProfCfg := pacProfiles.Get() // single Get (torn-capture guard)
		b.PACProfiles = nonNilProfiles(fullProfCfg.Profiles)
		b.PACPools = nonNilPools(fullProfCfg.Pools)
		// Alert webhooks (secrets excluded by List()).
		b.AlertWebhooks = alertStore().List()
		// Block page template.
		if html := getBlockPageHTML(); html != "" {
			b.BlockPageHTML = html
		}
		// Upstream proxies (2F-D, C5): versioned v2 representation, credentials omitted.
		b.UpstreamProxiesV2 = upstreamExportNow()
		b.UpstreamCredentials = upstreamCredentialsOmitted
		// Connection limits.
		b.ConnLimitEnabled = connLimiter.Enabled()
		b.ConnLimitMaxPerIP = connLimiter.MaxPerIP()
		// Category taxonomy + DPI bypass hosts (config-surface registry rows
		// url_categories / category_groups / content_scan_bypass_hosts).
		// Previously rollback-only: a "full" export could not round-trip
		// category policy, so a restored backup silently dropped every
		// category-group rule's referents.
		b.URLCategories = catStore.All()
		b.CategoryGroups = globalCategoryGroups.List()
		b.DecryptionProfiles = globalDecryptionProfiles.List()
		b.ContentScanBypassHosts = dpiScanner.BypassHosts()
		// SaaS signed category-feed CONFIGURATION + overrides (F3a-2). Exported as
		// configuration only — never the node-local runtime/activation/floor state,
		// which is off every surface by construction (no configBackup binding). The
		// URL/protocol are captured RESOLVED (always non-empty), so a same-version
		// round-trip restores them exactly; a pre-F3a-2 backup lacks these fields.
		exportSaaSFeedConfig(&b)
		b.CategoryOverrides = captureCategoryOverrides()
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.json"`, filename))
	json.NewEncoder(w).Encode(b) //nolint:errcheck
	auditEvent(r, "config.export", filename, fmt.Sprintf("section=%s exported at %s", section, b.ExportedAt))
}

// importPreviewSection describes the effect an import would have on one
// collection-typed config section: how many entries the backup carries
// (Incoming), how many currently exist (Current), and a human-readable Effect.
// Only sections the import would actually touch (Incoming > 0) are emitted.
type importPreviewSection struct {
	Section  string `json:"section"`
	Incoming int    `json:"incoming"`
	Current  int    `json:"current"`
	Effect   string `json:"effect"`
	Note     string `json:"note,omitempty"`
}

// importPreviewSetting describes a scalar (non-collection) setting the import
// would apply. Unlike collections these overwrite rather than accumulate, so
// they carry no count — just the value that would be set.
type importPreviewSetting struct {
	Setting string `json:"setting"`
	Value   string `json:"value"`
}

// importSectionEffect renders the effect string for a collection section under
// the given mode. Callers only invoke this for incoming > 0 (a zero-incoming
// section is a no-op in both modes — import never wipes on an absent field).
func importSectionEffect(replaceMode bool, incoming, current int) string {
	if replaceMode {
		return fmt.Sprintf("replace %d existing with %d incoming", current, incoming)
	}
	return fmt.Sprintf("add %d to %d existing", incoming, current)
}

// buildImportPreview computes the read-only preview of an import: the
// per-collection change summary and the scalar settings that would be applied.
// It mirrors apiConfigImport's section membership and mode semantics exactly
// (replace clears then loads; merge appends/upserts) but mutates nothing —
// every count is read from the live store, every incoming count from the
// parsed backup.
func buildImportPreview(b *configBackup, pol importPolicyPreview, replaceMode bool, planned *upstreamImportPlanned) ([]importPreviewSection, []importPreviewSetting) {
	var sections []importPreviewSection
	add := func(name string, incoming, current int, note string) {
		if incoming == 0 {
			return // absent/empty field — no change in either mode
		}
		sections = append(sections, importPreviewSection{
			Section:  name,
			Incoming: incoming,
			Current:  current,
			Effect:   importSectionEffect(replaceMode, incoming, current),
			Note:     note,
		})
	}
	// addFixed emits a section whose effect is FIXED regardless of the import
	// mode — for the two sections whose apply path ignores the mode flag
	// (upstream proxies always replace via SetProxies; rate-limit exemptions
	// always append). Using the generic mode-aware add() for these would make
	// the preview claim the opposite of what the import does.
	addFixed := func(name string, incoming, current int, effect, note string) {
		if incoming == 0 {
			return
		}
		sections = append(sections, importPreviewSection{
			Section:  name,
			Incoming: incoming,
			Current:  current,
			Effect:   effect,
			Note:     note,
		})
	}

	// Policy rules: merge now UPSERTS by identity (ID then name), so report the
	// real update/add split instead of a flat "add N" — and drop the old
	// duplicate-accumulation warning, which no longer applies.
	polCur := len(policyStore.List())
	if replaceMode || len(b.PolicyRules) == 0 {
		add("Policy Rules", len(b.PolicyRules), polCur, "")
	} else {
		// The split comes from running the merge itself against a scratch copy
		// of the policy (previewImportPolicy), so it counts what the apply will
		// do, skips included.
		addFixed("Policy Rules", len(b.PolicyRules), polCur, pol.effect,
			"merge upserts by ID then name — duplicates no longer accumulate")
	}
	add("Blocklist", len(b.Blocklist), bl.Count(), "")

	taxonomyNote := ""
	if !replaceMode {
		taxonomyNote = "merge upserts by name"
	}
	add("URL Categories", len(b.URLCategories), len(catStore.All()), taxonomyNote)
	add("Category Groups", len(b.CategoryGroups), len(globalCategoryGroups.List()), taxonomyNote)
	add("Decryption Profiles", len(b.DecryptionProfiles), len(globalDecryptionProfiles.List()), taxonomyNote)

	// Category overrides (F3a-2): mirror importCategoryOverrides — an empty/absent
	// set skips (import never wipes), a populated set merges (upsert by host) or
	// replaces. add()'s incoming==0 guard matches the never-wipe apply semantics.
	ovInc := 0
	if b.CategoryOverrides != nil {
		ovInc = categoryOverridesCount(*b.CategoryOverrides)
	}
	ovCur := 0
	if cur := captureCategoryOverrides(); cur != nil {
		ovCur = categoryOverridesCount(*cur)
	}
	add("Category Overrides", ovInc, ovCur, taxonomyNote)

	add("Rewrite Rules", len(b.RewriteRules), len(rewriter.List()), "")
	add("SSL Bypass", len(b.SSLBypass), len(sslBypass.List()), "")
	add("Content Scan Patterns", len(b.ContentScanPatterns), len(dpiScanner.List()), "")
	add("Content Scan Bypass Hosts", len(b.ContentScanBypassHosts), len(dpiScanner.BypassHosts()), "")
	add("File Block Extensions", len(b.FileBlockExtensions), fileBlocker.Count(), "")
	add("IP Filter List", len(b.IPList), len(ipf.List()), "")
	// Rate-limit exemptions: apiConfigImport always APPENDS (rl.AddExemption),
	// even in replace mode — the effect is additive regardless of mode.
	rlExemptCur := len(rl.ListExemptions())
	addFixed("Rate Limit Exemptions", len(b.RateLimitExempt), rlExemptCur,
		fmt.Sprintf("add %d to %d existing", len(b.RateLimitExempt), rlExemptCur),
		"import always appends exemptions (mode-independent)")
	add("PAC Exclusions", len(b.PACExclusions), len(pacStore.Get().Exclusions), "")
	add("Alert Webhooks", len(b.AlertWebhooks), len(alertStore().List()), "")
	// Upstream proxies (2F-D): the row is derived from the whole-file plan
	// (counts only); the plan itself travels beside the sections.
	if planned != nil && planned.Plan != nil {
		c := planned.Plan.Counts
		incoming := len(planned.Plan.Incoming) + planned.Plan.YAMLOwnedSkipped
		addFixed("Upstream Proxies", incoming, len(upstreamPool.Document().Entries),
			fmt.Sprintf("preserve %d, create %d, update %d, requiresReplacement %d; retain %d, remove %d",
				c[planPreserve], c[planCreate], c[planUpdate], c[planRequiresReplacement], c[planRetain], c[planRemove]),
			"identity-keyed plan; credentials are never imported (see plan)")
	}

	return sections, buildImportSettingsPreview(b)
}

// buildImportSettingsPreview reports the scalar (non-collection) settings an
// import would apply. Split from buildImportPreview to keep each under the
// cyclop threshold; mirrors apiConfigImport's scalar-field guards exactly.
func buildImportSettingsPreview(b *configBackup) []importPreviewSetting {
	var settings []importPreviewSetting
	setting := func(name, value string) {
		settings = append(settings, importPreviewSetting{Setting: name, Value: value})
	}
	if action, ok := parseDefaultAction(b.DefaultAction); ok {
		setting("Default Policy Action", action)
	}
	if b.BlocklistMode == "allow" || b.BlocklistMode == "block" {
		setting("Blocklist Mode", b.BlocklistMode)
	}
	if b.IPFilterMode != "" {
		setting("IP Filter Mode", b.IPFilterMode)
	}
	if b.RateLimitRPM > 0 {
		setting("Rate Limit", fmt.Sprintf("%d req/min", b.RateLimitRPM))
	}
	if b.PACProxyHost != "" {
		setting("PAC Proxy Host", b.PACProxyHost)
	}
	if b.PACProxyPort != 0 {
		setting("PAC Proxy Port", fmt.Sprintf("%d", b.PACProxyPort))
	}
	if b.BlockPageHTML != "" {
		setting("Block Page", "custom template")
	}
	if b.ConnLimitMaxPerIP > 0 {
		state := "disabled"
		if b.ConnLimitEnabled {
			state = "enabled"
		}
		setting("Connection Limit", fmt.Sprintf("%d per IP (%s)", b.ConnLimitMaxPerIP, state))
	}
	// SaaS feed config (F3a-2): gated on SaaSFeedProtocol != "" to mirror
	// importSaaSFeedConfig's apply gate exactly — a pre-extension backup (protocol
	// absent) applies nothing, so the preview must report nothing.
	if b.SaaSFeedProtocol != "" {
		mgmt := "unmanaged"
		if b.SaaSFeedManaged {
			mgmt = "managed"
		}
		state := "disabled"
		if b.SaaSFeedEnabled {
			state = "enabled"
		}
		setting("SaaS Feed", fmt.Sprintf("%s, %s (%s)", mgmt, state, b.SaaSFeedProtocol))
		if b.SaaSFeedURL != "" {
			setting("SaaS Feed URL", b.SaaSFeedURL)
		}
		if b.SaaSFeedRefreshSeconds != 0 {
			setting("SaaS Feed Refresh", fmt.Sprintf("%ds", b.SaaSFeedRefreshSeconds))
		}
	}
	return settings
}

// writeImportPreview renders the read-only dry-run response for an import: the
// per-section change summary and the scalar settings that would be applied. It
// mutates nothing (the audit-ring append mirrors the also-read-only
// config.export path and satisfies the route's AuditExpected metadata).
func writeImportPreview(w http.ResponseWriter, r *http.Request, b *configBackup, checks importRuleChecks, replaceMode bool, planned *upstreamImportPlanned) {
	pol := previewImportPolicy(b, checks, replaceMode) // once: effect and warnings from one simulation
	sections, settings := buildImportPreview(b, pol, replaceMode, planned)
	mode := "merge"
	if replaceMode {
		mode = "replace"
	}
	auditEvent(r, "config.import.preview", mode, fmt.Sprintf("from config exported %s", b.ExportedAt))
	resp := map[string]any{
		"dryRun":     true,
		"mode":       mode,
		"exportedAt": b.ExportedAt,
		"sections":   sections,
		"settings":   settings,
	}
	// The per-rule warnings the commit would return (same function): rules a
	// merge would skip, and rules this node could not verify.
	// Plus the default-action warning the commit would return (POL-007):
	// a non-canonical value is reported, not applied. A fresh slice, so
	// pol.warnings is never appended to in place.
	setImportWarnings(resp, append(append([]string(nil), pol.warnings...), importDefaultActionWarnings(b.DefaultAction)...))
	if planned != nil && planned.Plan != nil {
		// 2F-D (C9): the complete upstream plan + the deterministic digest a
		// commit may echo (?importDigest=) to be refused if the document moved.
		resp["plan"] = planned.Plan
		resp["importDigest"] = planned.Digest
		resp["upstream"] = planned.Result
	}
	jsonOK(w, resp)
}

// importPolicyRules applies the backup's policy rules under the given mode.
// Replace mode swaps the whole set; merge mode UPSERTS by identity — match by
// stable ULID first (idempotent re-import), then a one-time name fallback for
// pre-ID / hand-authored backups, else create fresh — so a re-import does not
// accumulate duplicates (POLICY-ARCHITECTURE-FUTURE §1). Returns one warning
// string per merge-mode rule that failed validation and was skipped, so the
// caller can surface them to the admin instead of leaving them only in the
// process log. Both modes validate with the same per-rule core
// (policy_ruleset_ingress.go).
func importPolicyRules(b *configBackup, checks importRuleChecks, replaceMode bool) []string {
	// Object-reference IDs are re-derived from the submitted NAMES, exactly like
	// the interactive write path (stampObjectRefIDs): enforcement is
	// ID-authoritative (failOpenScopeForRule, MatchesCategoryByID), so a backup
	// carrying a hand-edited decryptionProfileId/destCategoryGroupId that
	// disagrees with the displayed name would otherwise enforce the hidden ID
	// while UI/export/diff review shows the benign name. The taxonomy +
	// profiles sections import before this (leaf-first), so names resolve
	// against the just-imported objects; an unknown name leaves the ID empty
	// (name fallback, same as interactive).
	// Replace mode: the set was validated whole at the door, before any section
	// applied (importIngressRefusal), by the same per-rule core the merge path
	// and the policy API use. What is left to report is what could not be
	// verified on this node.
	if replaceMode && len(b.PolicyRules) > 0 {
		rules := make([]PolicyRule, len(b.PolicyRules))
		copy(rules, b.PolicyRules)
		for i := range rules {
			stampObjectRefIDs(&rules[i])
		}
		policyStore.ReplaceAll(rules)
		warnings, _ := validateIngressRuleset(b.PolicyRules, checks)
		return logImportRuleWarnings(warnings)
	}
	return logImportRuleWarnings(mergeImportedRules(policyStore, b.PolicyRules, checks).warnings)
}

// setImportWarnings adds the warnings key to an import answer when there is
// something to report.
func setImportWarnings(resp map[string]any, warnings []string) {
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
}

// logImportRuleWarnings writes each per-rule import warning to the process log
// (they are already sanitized and bounded) and returns them for the response.
func logImportRuleWarnings(warnings []string) []string {
	for _, w := range warnings {
		logger.Printf("ConfigImport: %s", sanitizeLog(w))
	}
	return warnings
}

// importFileBlockExtensions applies an imported file-block extension list.
// Replace mode installs the set in one change-aware step (CLU-010 R1:
// importing the set the store already holds proves nothing); merge mode adds
// each extension.
func importFileBlockExtensions(exts []string, replaceMode bool) {
	if replaceMode && len(exts) > 0 {
		fileBlocker.ReplaceAll(exts)
		return
	}
	for _, ext := range exts {
		fileBlocker.Add(ext)
	}
}

// POST /api/config/import — import configuration from an exported JSON file.
// Each section is applied atomically; partial failures are logged but do not abort.
// With ?dryRun=true the handler returns a read-only preview and applies nothing.
func apiConfigImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	var (
		b          configBackup
		ruleChecks importRuleChecks // per-rule verdicts, computed once at the door
	)
	if refusal := decodeImportBackup(r, &b, &ruleChecks); refusal != "" {
		http.Error(w, refusal, http.StatusBadRequest)
		return
	}

	// Import mode: "replace" clears existing state before importing;
	// "merge" (default) appends to existing state.
	replaceMode := importReplaceRequested(r)

	// CFG-001: on a managed data plane a file that would change a setting
	// the control plane owns is refused whole, before the preview, before
	// any store is touched and before any audit or version — and the
	// sections that agree with the control plane are then dropped, so the
	// preview and the apply below cover this node's own settings only.
	la := currentLocalAuthority()
	if conflicts := la.importAuthorityConflicts(&b, currentImportComparable()); len(conflicts) > 0 {
		http.Error(w, importAuthorityRefusal(conflicts), http.StatusConflict)
		return
	}
	la.dropControlPlaneOwnedImport(&b)

	// Dry-run/preview: compute what the import WOULD change and return the
	// summary WITHOUT touching any store. Read-only — no audit, no config
	// version, no admin-settings write. This is the safety gate the import UI
	// shows before an admin commits a (potentially destructive replace-mode)
	// import (P2 import-preview, POLICY-ARCHITECTURE-FUTURE §6).
	// 2F-D: the upstream section is PLANNED over the whole file before any
	// store is touched (C9). A dry-run returns the plan + digest and applies
	// nothing; a commit refuses 409 credential_clear_required (with the
	// complete plan) here, before routing, PAC, upstream or any other store
	// is mutated, and re-plans under the authoritative lock at apply time.
	upstreamPlanned, err := upstreamPlanImport(&b, replaceMode, upstreamPool.Document())
	if err != nil {
		writeUpstreamPlanRefusal(w, err)
		return
	}
	if importDryRunRequested(r) {
		writeImportPreview(w, r, &b, ruleChecks, replaceMode, upstreamPlanned)
		return
	}

	// SaaS feed config (F3a-2). On a managed Data Plane the feed policy is
	// control-plane-governed and was refused or dropped above (CFG-001).
	// Strict-validate the incoming feed config through the F3a-1 boundary
	// (reject legacy/unsupported protocol or URL, and any invalid override) so
	// a bad backup is refused whole, never partially applied.
	if err := validateSaaSFeedImport(&b); err != nil {
		http.Error(w, "invalid saas feed config: "+sanitizeLog(err.Error()), http.StatusBadRequest)
		return
	}

	// URL-category pre-validation (Blocker C, before ANY store mutation): every
	// INCOMING category must satisfy the canonical per-category host cap — the
	// whole import is refused (400), never truncated or partially applied. Only
	// the incoming payload is judged: a legacy over-cap category already live
	// (grandfathered by startup Load) does not block an import that leaves it
	// untouched, and merge-mode upserts replace a category's hosts wholesale by
	// name, so validating the incoming entries covers every installed change.
	if err := urlcat.ValidateEntries(b.URLCategories); err != nil {
		http.Error(w, "invalid url categories: "+sanitizeLog(err.Error()), http.StatusBadRequest)
		return
	}

	// PAC pre-validation (before ANY store mutation): strictly validate the
	// IMPORTED PAC fields themselves so a malformed backup is rejected whole
	// with actionable errors instead of silently importing junk. Pre-existing
	// live entries are untouched by this gate — only the incoming payload is
	// judged, and the tolerant apply below never rejects.
	if !importPACPreValidationOK(w, &b, replaceMode) {
		return
	}

	// Alert-webhook pre-validation (before ANY store mutation), same posture as
	// the two gates above: the whole import is refused, never partially
	// applied. See importAlertWebhooksRejected.
	if importAlertWebhooksRejected(w, &b, replaceMode) {
		return
	}

	// Blocker B (exclusive side): from here down the import both REMOVES
	// shared objects (replace mode) and INSTALLS references wholesale, so the
	// whole apply region holds the reference-integrity gate exclusively —
	// no rule/group write or object delete can interleave with it.
	refScanDeleteLock()
	defer refScanDeleteUnlock()
	la.refreshCoupledGovernedImport(&b)

	// Bulk candidate reference integrity (§16, before ANY store mutation):
	// construct the EFFECTIVE imported candidate under this request's
	// merge/replace semantics — never-wipe preserved, absent sections keep
	// their live objects — and validate its whole object graph. A dangling
	// PolicyRule→CategoryGroup / PolicyRule→DecryptionProfile / category-name
	// reference refuses the ENTIRE import (400): the leaf-first apply order
	// below guarantees ordering, not resolvability, and a partially-imported
	// graph leaves DENY/DROP rules that silently stop matching. Judged INSIDE
	// the exclusive gate so the live halves cannot shift between verdict and
	// apply.
	if err := validateImportCandidateRefs(&b, replaceMode); err != nil {
		http.Error(w, "import refused, dangling object reference: "+sanitizeLog(err.Error()), http.StatusBadRequest)
		return
	}

	// Rewrite identity uniqueness (2D-C §22): duplicate stable IDs within the
	// incoming payload are a corrupted backup — refuse the WHOLE import before
	// any mutation rather than silently re-identifying one claimant.
	if err := validateRewriteStableIDs(b.RewriteRules); err != nil {
		http.Error(w, "import refused: "+sanitizeLog(err.Error()), http.StatusBadRequest)
		return
	}

	// Upstream apply (2F-D): FIRST among the mutations and durable-before-
	// anything-else — the plan is recomputed under the admin-settings lock
	// against the document as it is NOW, the dry-run digest (when the client
	// echoed one) is revalidated, and a stale/refused plan answers 409 with
	// zero mutation of any section.
	var upstreamResult *upstreamImportResult
	if upstreamPlanned != nil && upstreamPlanned.Plan != nil {
		applied, err := upstreamImportApply(&b, replaceMode, strings.TrimSpace(r.URL.Query().Get("importDigest")))
		if err != nil {
			writeUpstreamPlanRefusal(w, err)
			return
		}
		if applied != nil && applied.Plan != nil {
			res := applied.Result
			upstreamResult = &res
		}
	}

	// Blocklist. Feed attribution is carried across a replace-mode
	// rebuild — ClearAll+Add would otherwise strand every feed entry as
	// unattributed (Codex P1, PR #447).
	feedSrcSnap := bl.SnapshotFeedSources()
	if replaceMode && len(b.Blocklist) > 0 {
		bl.ClearAll()
	}
	for _, h := range b.Blocklist {
		bl.Add(h)
	}
	bl.RestoreFeedSources(feedSrcSnap)
	bl.Save()
	if b.BlocklistMode == "allow" || b.BlocklistMode == "block" {
		bl.SetMode(b.BlocklistMode)
	}

	// URL categories + category groups — BEFORE policy rules, matching
	// applyConfigBackup's leaf-first dependency order (rules reference groups,
	// groups reference categories by name).
	importCategoryTaxonomy(&b, replaceMode)

	// Category overrides (F3a-2) — leaf-first, before policy rules. Import never
	// wipes: an absent/empty override set skips in both modes (an explicit clear is
	// a rollback-only capability). Pre-validated above.
	importCategoryOverrides(&b, replaceMode)

	// Policy rules — replace or upsert-by-identity (extracted to keep the
	// handler under the nestif complexity threshold). A replace-mode set was
	// validated whole at the door (decodeImportBackup) and cannot get here
	// with an invalid rule. In merge mode a rule that fails validation is
	// skipped (not aborted whole); collect why, so "ok:true" never hides a
	// silently-dropped rule from the admin (see warnings below).
	// The durable write is checked, not assumed: the imported rules are live
	// from here on, and a swallowed failure answered "ok" while the policy file
	// still held the previous rules — a restart then reverted the import.
	warnings, policyPersistErr := importPolicyRulesDurably(&b, ruleChecks, replaceMode)
	// Exact "allow"/"deny" applies; anything else keeps the current action
	// (unchanged) and is reported instead of ignored silently (POL-007).
	warnings = append(warnings, applyImportDefaultAction(b.DefaultAction)...)

	// Rewrite rules (2D-C stable-identity trust semantics, §22/§37):
	//   - replace: the incoming set installs wholesale; valid unique stable IDs
	//     from a modern export are preserved verbatim, legacy ID-less rules are
	//     server-generated at publication (candidate migration).
	//   - merge: upsert by stable identity — an incoming rule carrying the
	//     stableId of a live rule REPLACES it in place (idempotent re-import,
	//     mirroring the policy-rule merge doctrine); everything else appends in
	//     order with server-generated identity.
	// Duplicate stable IDs WITHIN the incoming payload were rejected by the
	// pre-mutation gate (whole import 400). The install is DURABLE through the
	// AdminSettings owner — persist target, then publish (§24).
	if len(b.RewriteRules) > 0 {
		var target []RewriteRule
		if replaceMode {
			target = append([]RewriteRule(nil), b.RewriteRules...)
		} else {
			target = mergeImportedRewriteRules(rewriter.List(), b.RewriteRules)
		}
		if err := installRewriteRulesDurable(target); err != nil {
			logger.Printf("ConfigImport: rewrite slice not applied (persist failed): %v", err)
		}
	}

	// SSL bypass.
	if replaceMode && len(b.SSLBypass) > 0 {
		_ = sslBypass.Set(b.SSLBypass)
	} else {
		for _, p := range b.SSLBypass {
			_ = sslBypass.Add(p)
		}
	}
	sslBypass.Save()

	// Content scan patterns. Track replace-mode success: bypass hosts share
	// the content_scan.json envelope, and a failed pattern replace must not
	// be followed by a bypass import + Save — that would persist a mixed
	// old-patterns/new-bypass envelope matching neither the backup nor the
	// prior state. Mirrors applyConfigBackup's guard on the same envelope
	// (PR #557 Codex review). Merge-mode Add failures stay per-pattern and
	// additive, so they don't gate the bypass import.
	patternsOK := true
	if replaceMode && len(b.ContentScanPatterns) > 0 {
		if err := dpiScanner.Set(b.ContentScanPatterns); err != nil {
			patternsOK = false
			reason := strings.ReplaceAll(err.Error(), "\n", "")
			logger.Printf("ConfigImport: content scan patterns rejected: %s — skipping bypass-host import (shared envelope)", reason)
			warnings = append(warnings, fmt.Sprintf("content scan patterns rejected, bypass hosts NOT imported: %s", reason))
		}
	} else {
		for _, p := range b.ContentScanPatterns {
			_ = dpiScanner.Add(p)
		}
	}
	if patternsOK {
		// DPI bypass hosts — applied before the single Save so both halves
		// of the envelope persist atomically.
		warnings = append(warnings, importScanBypassHostsWarnings(&b, replaceMode)...)
		if err := dpiScanner.Save(); err != nil {
			// 2E-A durability truth: the patterns are live in memory (more
			// scanning — the safe direction), but the answer must not claim
			// a durable import that reverts on restart.
			logger.Printf("ConfigImport: DPI patterns persist failed (enforced in memory, not on disk): %v", err)
			warnings = append(warnings, "DPI patterns and bypass hosts applied in memory but not persisted; they revert on restart")
		}
	}

	importFileBlockExtensions(b.FileBlockExtensions, replaceMode)

	// Security.
	if b.IPFilterMode != "" {
		ipf.SetMode(b.IPFilterMode)
	}
	if replaceMode && len(b.IPList) > 0 {
		ipf.ClearAll()
	}
	// Bulk load: one pass, one view publish (an Add loop is quadratic).
	// Invalid entries stay silently skipped, as the Add loop did — but the
	// skip reason is now surfaced to the admin instead of only the log.
	for _, bad := range ipf.AddAll(b.IPList) {
		// bad.Err's message embeds the rejected entry verbatim (e.g.
		// *net.AddrError), so sanitize the WHOLE error text, not just
		// bad.Entry — otherwise a crafted backup entry reaches the log/API
		// response a second time, unsanitized, via %v on the error.
		reason := sanitizeLog(bad.Err.Error())
		logger.Printf("ConfigImport: invalid IP filter entry %q: %s", sanitizeLog(bad.Entry), reason)
		warnings = append(warnings, fmt.Sprintf("IP filter entry %q skipped: %s", bad.Entry, reason))
	}
	if b.RateLimitRPM > 0 {
		rl.Configure(b.RateLimitRPM, time.Minute)
	}
	// Bulk load: one pass, one view publish (an AddExemption loop is
	// quadratic). Invalid entries stay silently skipped rather than joining
	// `warnings` the way invalid IP-filter entries do above — surfacing them
	// would change this endpoint's response, which is a contract change and
	// not this change's concern.
	_ = rl.AddExemptions(b.RateLimitExempt)

	// PAC configuration.
	if b.PACProxyHost != "" || b.PACProxyPort != 0 || len(b.PACExclusions) > 0 {
		pc := pacStore.Get()
		if replaceMode {
			pc = pacImportReplaceBase(pc, la)
		}
		if b.PACProxyHost != "" {
			pc.ProxyHost = b.PACProxyHost
		}
		if b.PACProxyPort != 0 {
			pc.ProxyPort = b.PACProxyPort
		}
		if len(b.PACExclusions) > 0 {
			if replaceMode {
				pc.Exclusions = b.PACExclusions
			} else {
				pc.Exclusions = append(pc.Exclusions, b.PACExclusions...)
			}
		}
		_ = pacStore.Set(pc)
	}

	// PAC profiles/pools (PAC initiative PR 2): import never wipes —
	// absent/empty fields skip in both modes; merge upserts by ID; replace
	// replaces the whole set. Pre-validated above; tolerant Set here.
	// 2F-E correction round 4: the read-modify-write runs inside the shared
	// PAC writer transaction boundary (pacProfilesWriterLock — lock order
	// gate → pacProfilesAPIMu), so a lifecycle publish parked between its
	// intent and its commit can neither interleave with nor overwrite it.
	// 2F-E correction round 7: a pending lifecycle intent of every profile
	// the import CHANGES is settled durably before the write
	// (pacSettlePendingBeforeWrite); if that cannot be persisted the PAC
	// profiles slice is not applied and the response says so.
	var pacProfilesNotApplied string
	if len(b.PACProfiles) > 0 || len(b.PACPools) > 0 {
		unlock := pacProfilesWriterLock()
		cur := pacProfiles.Get()
		cand := importPACProfilesCandidate(cur, &b, replaceMode)
		if err := pacSettlePendingBeforeWrite(cur, cand); err != nil {
			logger.Printf("ConfigImport: PAC profiles slice not applied: %q", sanitizeLog(err.Error()))
			pacProfilesNotApplied = err.Error()
		} else {
			_ = pacProfiles.Set(cand)
		}
		unlock()
	}

	// Alert webhooks (Finding 10.3).
	if len(b.AlertWebhooks) > 0 {
		if replaceMode {
			// Clear existing webhooks before importing.
			for _, wh := range alertStore().List() {
				alertStore().Delete(wh.ID)
			}
		}
		for _, wh := range b.AlertWebhooks {
			alertStore().Add(wh)
		}
	}

	// Block page template (Finding 10.3).
	if b.BlockPageHTML != "" {
		if err := setBlockPageHTML(b.BlockPageHTML); err != nil {
			reason := strings.ReplaceAll(err.Error(), "\n", "")
			logger.Printf("ConfigImport: block page template error: %s", reason)
			warnings = append(warnings, fmt.Sprintf("block page template rejected, not imported: %s", reason))
		}
	}

	// Upstream proxies: applied FIRST (above) under the authoritative lock;
	// the durable v2 document already carries the planned state.

	// Connection limits (Finding 10.3).
	if b.ConnLimitMaxPerIP > 0 {
		if b.ConnLimitEnabled {
			connLimiter.Enable(b.ConnLimitMaxPerIP)
		} else {
			connLimiter.Disable()
		}
	}

	// SaaS feed config (F3a-2). Never-wipe: applied only when the backup carries it
	// (SaaSFeedProtocol set). Pre-validated above; publishes to the durable holder
	// only (persisted by adminSettingsSave below) — no downloader/legacy syncer.
	importSaaSFeedConfig(&b)

	importMode := "merge"
	if replaceMode {
		importMode = "replace"
	}
	auditEvent(r, "config.import", importMode, importAuditDetail(b.ExportedAt, policyPersistErr))
	saveConfigVersion(sessionAdmin(r), "config.import")
	// Snapshot the admin-settings layer (rate limit, IP filter, rewrite
	// rules, block page, conn limit, upstream pool, …) so the imported state
	// survives a restart — import previously left it runtime-only. The gated
	// settings the backup carried are claimed first (ADR-0066 RC3), so an
	// imported off value is authoritative too; those it did not carry stay
	// as they were.
	claimAdminSettings(importAdminSettingClaims(&b))
	adminSettingsSave()
	// Republish the cluster snapshot: import is a recovery path operators use
	// interchangeably with rollback (which already republishes) — DPs must
	// converge on the imported state without waiting for an unrelated
	// mutation (Palo fleet review, ops finding 2). The imported config is
	// applied locally regardless; if it exceeds a cluster-sync cap the publish
	// is rejected at commit — report that inline so the admin knows the fleet
	// did not receive it (the local import still succeeded).
	pubErr := publishCurrentConfigSnapshot()
	resp := map[string]any{"ok": true, "mode": importMode, "exportedAt": b.ExportedAt}
	// "ok:true" must never be the whole story: everything appended to
	// warnings above was a section that was silently skipped rather than
	// aborting the import, previously visible only in the process log — an
	// admin restoring a backup after an incident needs to know before they
	// walk away believing every rule/pattern/entry from the backup is live.
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	if upstreamResult != nil {
		// 2F-D (C5): counts only — never an id, authority or credential.
		resp["upstream"] = *upstreamResult
	}
	if pubErr != nil {
		resp["cluster_publish_rejected"] = pubErr.Error()
	}
	if pacProfilesNotApplied != "" {
		resp["pac_profiles_not_applied"] = pacProfilesNotApplied
	}
	writeImportResult(w, resp, policyPersistErr)
}

// writeImportResult answers a completed import: 200 with resp, or the
// not-durable 500 when the imported policy rules could not be written to disk.
func writeImportResult(w http.ResponseWriter, resp map[string]any, policyPersistErr error) {
	if policyPersistErr != nil {
		writeImportPolicyNotDurable(w, resp)
		return
	}
	jsonOK(w, resp)
}

// importPolicyRulesDurably applies the imported policy rules and writes them
// as ONE durable commit of the running store (CLU-010): it holds the store's
// commit lock across the apply and the write, so a publication captures the
// rules before the import or after its write returned. It does not roll back
// (a failed write leaves the import live and is answered as not durable).
func importPolicyRulesDurably(b *configBackup, checks importRuleChecks, replaceMode bool) ([]string, error) {
	policyStore.commitMu.Lock()
	defer policyStore.commitMu.Unlock()
	warnings := importPolicyRules(b, checks, replaceMode)
	return warnings, persistImportedPolicy()
}

// persistImportedPolicy writes the imported running policy to disk and reports
// only a write that did NOT land. A replaced-but-parent-not-synced result
// (fileutil.ErrReplacedNotSynced) means the policy file already carries the
// imported rules, so it is logged and treated as persisted, as every other
// policy writer does; answering "not persisted" for it would be untrue in the
// other direction.
func persistImportedPolicy() error {
	err := persistRunningPolicy()
	if errors.Is(err, fileutil.ErrReplacedNotSynced) {
		logWarnf("Config import: policy rules written but parent-dir sync failed: %v", err)
		return nil
	}
	return err
}

// importAuditDetail is the config.import audit detail. When the imported
// policy could not be written to disk it says so: the audit entry is the
// durable record an operator reads after the fact.
func importAuditDetail(exportedAt string, policyPersistErr error) string {
	detail := fmt.Sprintf("from config exported %s", exportedAt)
	if policyPersistErr != nil {
		detail += " — policy rules applied in memory but NOT DURABLE (policy file write failed)"
	}
	return detail
}

// writeImportPolicyNotDurable answers an import whose policy rules are live
// but were not written to the policy file. 500, as a rollback in the same
// state answers (rolled_back_not_durable): the operation did not fully
// succeed. The body says the running configuration HAS changed, so the fix is
// the storage followed by a re-save, not a retry believed to start from the
// old state. The write error itself goes to the log only; it can carry a
// filesystem path.
func writeImportPolicyNotDurable(w http.ResponseWriter, resp map[string]any) {
	logger.Printf("Config import applied in memory but FAILED to persist the policy rules — see the config.import audit entry and the storage_path row of /api/diagnostics")
	resp["ok"] = false
	resp["status"] = "imported_not_durable"
	resp["applied"] = true
	resp["policy_persisted"] = false
	resp["error"] = "import applied to the running configuration but the policy rules could not be written to disk; they will be lost on restart"
	// Machine-readable recovery: the import must not be read as "nothing
	// happened, send it again". A replace-mode re-import is idempotent; a
	// merge-mode re-import is not (alert webhooks are appended again).
	resp["retry_safe"] = resp["mode"] == "replace"
	resp["recovery"] = "fix the data directory, then save the policy again (any policy edit, or re-import in replace mode); do not re-import in merge mode, which appends alert webhooks a second time"
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	json.NewEncoder(w).Encode(resp) //nolint:errcheck // best-effort HTTP response write; client disconnects are not actionable
}

// importAlertWebhooksRejected is apiConfigImport's alert-webhook
// pre-validation gate. It runs before ANY store mutation and before the
// reference-integrity lock: the whole import is refused with a 400, never
// partially applied, and a refusal is neither audited nor versioned (the audit
// and the config version are written only once the import has succeeded).
//
// Count (CWE-770): the store holds at most maxAlertWebhooks, the same limit
// the admin API's create arm enforces. The effective count is the one the
// apply step would leave: replace mode clears the live webhooks before adding
// the incoming ones, so only the incoming ones count; merge mode appends every
// incoming webhook to the live ones (Add assigns a fresh ID, so nothing is
// upserted). Each Add rewrites and fsyncs the whole webhook file, so an
// unbounded list made one request O(N²) fsync'd I/O.
//
// Shape: SEC-ALERTS-EVENTNAME-1 is enforced at apiAlertsWebhooks'
// webhookPayloadRejected, which its comment calls the one definition of an
// acceptable payload and credits with keeping an unvalidated value "from
// reaching the webhook file, a support bundle or any other consumer at
// all". The import was the second write ingress and ran neither check,
// so a backup carrying an arbitrary event name or a non-http(s) URL landed
// in the store with a 200. The sinks downstream hold (the Alerts panel
// escapes, and ssrf.SafeDialContext plus the scheme barrier refuse a bad
// URL at egress), which is why this is defence in depth rather than a live
// XSS or SSRF — but the bound and the character class exist so the value
// never reaches the file, and only validating one of two ingresses is the
// shape of gap that produced the original finding.
func importAlertWebhooksRejected(w http.ResponseWriter, b *configBackup, replaceMode bool) bool {
	if len(b.AlertWebhooks) == 0 {
		return false // section absent: import never wipes, nothing to judge
	}
	effective := len(b.AlertWebhooks)
	if !replaceMode {
		effective += alertStore().Len()
	}
	if effective > maxAlertWebhooks {
		http.Error(w, fmt.Sprintf("import refused: %d alert webhooks after import, the limit is %d", effective, maxAlertWebhooks), http.StatusBadRequest)
		return true
	}
	for i := range b.AlertWebhooks {
		if err := validateWebhookURL(b.AlertWebhooks[i].URL); err != nil {
			http.Error(w, fmt.Sprintf("invalid alert webhook %d: %s", i+1, sanitizeLog(err.Error())), http.StatusBadRequest)
			return true
		}
		if err := validateWebhookEvents(b.AlertWebhooks[i].Events); err != nil {
			http.Error(w, fmt.Sprintf("invalid alert webhook %d events: %s", i+1, sanitizeLog(err.Error())), http.StatusBadRequest)
			return true
		}
	}
	return false
}

// importPACPreValidationOK strictly validates the PAC fields of an import
// payload BEFORE any store mutation, writing a structured 400 and returning
// false on failure. Only the incoming payload is judged; the tolerant apply
// path never rejects.
func importPACPreValidationOK(w http.ResponseWriter, b *configBackup, replaceMode bool) bool {
	var issues []pac.ValidationIssue
	if b.PACProxyHost != "" || b.PACProxyPort != 0 || len(b.PACExclusions) > 0 {
		_, is := pac.ValidateConfig(PACConfig{
			ProxyHost:  b.PACProxyHost,
			ProxyPort:  b.PACProxyPort,
			Exclusions: b.PACExclusions,
		})
		issues = append(issues, is...)
	}
	// Profiles/pools are validated as the EXACT candidate the apply step
	// would install (merged against existing state), so a profile that
	// references an already-present pool passes and a dangling reference
	// fails — before any mutation.
	if len(b.PACProfiles) > 0 || len(b.PACPools) > 0 {
		candidate := importPACProfilesCandidate(pacProfiles.Get(), b, replaceMode)
		issues = append(issues, pac.ValidateProfilesConfig(candidate)...)
	}
	if len(issues) == 0 {
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]any{ //nolint:errcheck // best-effort error body
		"error":  "PAC configuration in import failed validation",
		"issues": issues,
	})
	return false
}

// importPACProfilesCandidate builds the exact profiles/pools config an
// import would install: replace mode swaps whole non-empty sets; merge mode
// upserts by ID (existing objects updated in place, new ones appended).
// Import never wipes — absent/empty payload fields keep the current set.
func importPACProfilesCandidate(cur pac.ProfilesConfig, b *configBackup, replaceMode bool) pac.ProfilesConfig {
	if replaceMode {
		if len(b.PACPools) > 0 {
			cur.Pools = b.PACPools
		}
		if len(b.PACProfiles) > 0 {
			cur.Profiles = b.PACProfiles
		}
		return cur
	}
	for pi := range b.PACPools {
		in := b.PACPools[pi]
		replaced := false
		for i := range cur.Pools {
			if cur.Pools[i].ID == in.ID {
				cur.Pools[i] = in
				replaced = true
				break
			}
		}
		if !replaced {
			cur.Pools = append(cur.Pools, in)
		}
	}
	for pi := range b.PACProfiles {
		in := b.PACProfiles[pi]
		replaced := false
		for i := range cur.Profiles {
			if cur.Profiles[i].ID == in.ID {
				in.Revision = cur.Profiles[i].Revision + 1
				cur.Profiles[i] = in
				replaced = true
				break
			}
		}
		if !replaced {
			cur.Profiles = append(cur.Profiles, in)
		}
	}
	return cur
}

// importCategoryTaxonomy applies URL categories then category groups from an
// import backup, in that order — groups reference categories by name and
// policy rules (applied by the caller AFTER this) reference groups, the same
// leaf-first chain as applyConfigBackup (configversion.go). Empty/absent
// slices are skipped in BOTH modes: import never wipes (an old backup without
// these fields must not clear live taxonomy); explicit wipes are a
// rollback-surface capability only. Merge mode upserts by name (incoming
// wins) so re-importing an edited backup updates entries instead of
// duplicating them.
// MaxHostsPerCategory is enforced by the caller's pre-apply gate
// (urlcat.ValidateEntries over the INCOMING entries, apiConfigImport) —
// judged before ANY store mutation so an over-cap backup refuses the whole
// import. The merge branch deliberately installs through the unchecked
// ReplaceAll: the merged set may contain a legacy over-cap category the
// import leaves untouched (grandfathered by startup Load), and merge-mode
// upserts replace hosts wholesale by name, so validating the incoming
// entries covers every change this call installs (Blocker C).
func importCategoryTaxonomy(b *configBackup, replaceMode bool) {
	if len(b.URLCategories) > 0 {
		if replaceMode {
			catStore.ReplaceAll(b.URLCategories)
		} else {
			catStore.ReplaceAll(mergeByName(catStore.All(), b.URLCategories,
				func(e CategoryEntry) string { return e.Name }))
		}
		catStore.Save()
		// The imported taxonomy's BuiltIn entries are served from the effective view, so
		// the import only reaches policy evaluation after a recompose. importCategoryOverrides
		// runs its own recompose but early-returns on an absent/empty override set, which is
		// the common case for a taxonomy-only import.
		recomposeSignedFeedTaxonomy()
	}
	if len(b.CategoryGroups) > 0 {
		if replaceMode {
			globalCategoryGroups.ReplaceAll(b.CategoryGroups)
		} else {
			globalCategoryGroups.ReplaceAll(mergeByName(globalCategoryGroups.List(), b.CategoryGroups,
				func(g CategoryGroup) string { return g.Name }))
		}
		globalCategoryGroups.Save()
	}
	// Decryption profiles — import never wipes (absent/empty skips); merge = upsert
	// by name. Applied before policy rules (this runs inside importCategoryTaxonomy,
	// called before the rule import) so a rule's DecryptionProfile ref resolves.
	if len(b.DecryptionProfiles) > 0 {
		if replaceMode {
			globalDecryptionProfiles.ReplaceAll(b.DecryptionProfiles)
		} else {
			globalDecryptionProfiles.ReplaceAll(mergeByName(globalDecryptionProfiles.List(), b.DecryptionProfiles,
				func(p DecryptionProfile) string { return p.Name }))
		}
		globalDecryptionProfiles.Save()
	}
}

// importScanBypassHostsWarnings is importScanBypassHosts for the import
// handler: a refusal (a managed data plane, CFG-001) is logged and returned
// as the import's warning; nothing changed.
func importScanBypassHostsWarnings(b *configBackup, replaceMode bool) []string {
	if err := importScanBypassHosts(b, replaceMode); err != nil {
		logger.Printf("ConfigImport: DPI bypass hosts not imported: %v", err)
		return []string{"DPI bypass hosts NOT imported: " + err.Error()}
	}
	return nil
}

// importScanBypassHosts applies the DPI bypass-host half of the
// content_scan.json envelope. The caller runs this before its single
// dpiScanner.Save() so patterns and bypass hosts persist in one atomic
// envelope write. Empty/absent is skipped in both modes (no import wipes).
// On a managed data plane the store refuses an import that would add a host,
// or change the list once the control plane has carried it (CFG-001:
// control-plane owned); the error says so and nothing changed.
func importScanBypassHosts(b *configBackup, replaceMode bool) error {
	if len(b.ContentScanBypassHosts) == 0 {
		return nil
	}
	if replaceMode {
		return dpiScanner.SetBypassHostsErr(b.ContentScanBypassHosts)
	}
	merged := b.ContentScanBypassHosts
	existing := dpiScanner.BypassHosts()
	seen := make(map[string]struct{}, len(existing)+len(merged))
	union := make([]string, 0, len(existing)+len(merged))
	for _, h := range append(existing, merged...) {
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		union = append(union, h)
	}
	return dpiScanner.SetBypassHostsErr(union)
}

// mergeByName upserts incoming entries into existing by case-insensitive
// name: matches are replaced in place (incoming wins), new names are
// appended. Existing order is preserved so a merge-mode import doesn't
// reshuffle the operator's list.
func mergeByName[T any](existing, incoming []T, name func(T) string) []T {
	merged := make([]T, len(existing))
	copy(merged, existing)
	idx := make(map[string]int, len(merged))
	for i := range merged {
		idx[strings.ToLower(name(merged[i]))] = i
	}
	for i := range incoming {
		key := strings.ToLower(name(incoming[i]))
		if j, ok := idx[key]; ok {
			merged[j] = incoming[i]
		} else {
			idx[key] = len(merged)
			merged = append(merged, incoming[i])
		}
	}
	return merged
}

// GET/POST /api/session-secret — shared session signing key management.
func apiSessionSecret(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		shared := os.Getenv("CULVERT_SESSION_SECRET") != ""
		source, configRejected, fileUnusable := sessionKeyStatus()
		jsonOK(w, map[string]any{
			"shared": shared, "persisted": sessionSecretPersisted(),
			"key_source": source, "config_secret_rejected": configRejected,
			"persisted_key_unusable": fileUnusable,
		})
	case http.MethodPost:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		if msg := sessionSecretRotationRefusal(); msg != "" {
			http.Error(w, msg, http.StatusConflict)
			return
		}
		var body struct {
			Secret string `json:"secret"` // hex-encoded, ≥64 chars (32 bytes)
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if body.Secret == "" {
			http.Error(w, "secret is required (64+ hex chars)", http.StatusBadRequest)
			return
		}
		key, err := hex.DecodeString(body.Secret)
		if err != nil || len(key) < 32 {
			http.Error(w, "secret must be ≥32 bytes of hex (64 hex chars)", http.StatusBadRequest)
			return
		}
		// Synchronized setter — rotation happens while concurrent requests
		// compute session MACs (internal/session owns the lock). The key is
		// then persisted to its own node-local 0600 file so a restart does
		// not bring back the key rotated away from (session_secret_persist.go).
		// Credential path: no config version, before or after this change.
		detail := "shared session key updated via GUI"
		envOverride := os.Getenv("CULVERT_SESSION_SECRET") != ""
		if envOverride {
			detail += "; CULVERT_SESSION_SECRET is set and overrides it at the next restart"
		}
		if err := rotateSessionSecret(key); err != nil {
			// 2E-A durability truth: the new key is live (existing sessions
			// are already invalidated) but the 200 must not claim a rotation
			// that a restart would revert.
			logger.Printf("Session: rotated session secret persist error: %q", sanitizeLog(err.Error()))
			auditEvent(r, "settings.session_secret.unpersisted", "rotated in memory; persist failed", detail)
			http.Error(w, "session secret applied in memory but failed to persist", http.StatusInternalServerError)
			return
		}
		auditEvent(r, "settings.session_secret", "rotated", detail)
		adminSettingsSave()
		// Deliberate secret sync (session_hmac row): cross-node sessions need
		// every enrolled data plane on the rotated key.
		pubErr := publishClusterSettingChange("settings.session_secret")
		writeClusterSettingResult(w, map[string]any{"ok": true, "overridden_by_env": envOverride}, pubErr)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// GET/POST /api/session-timeout — read or change the UI session lifetime.
func apiSessionTimeout(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		jsonOK(w, map[string]any{"hours": int(getSessionTTL().Hours())})
	case http.MethodPost:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		var body struct {
			Hours int `json:"hours"`
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if body.Hours < 1 || body.Hours > 168 {
			http.Error(w, "hours must be 1–168", http.StatusBadRequest)
			return
		}
		SetSessionTTL(time.Duration(body.Hours) * time.Hour)
		if !saveAdminSettingsForDoor(w, r, "settings.session_timeout", fmt.Sprintf("%dh", body.Hours), "session timeout") {
			return
		}
		auditEvent(r, "settings.session_timeout", fmt.Sprintf("%dh", body.Hours), "")
		jsonOK(w, map[string]any{"ok": true, "hours": body.Hours})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// GET/POST /api/ui-allow-ips — manage the admin panel IP access allowlist.
// GET    → returns current list (empty = all IPs allowed).
// POST   → {"ips": ["10.0.0.0/8", "192.168.1.5"]} — replaces the full list.
//
//	Send empty array [] to remove all restrictions.
func apiUIAllowIPs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		jsonOK(w, map[string]any{"ips": ListUIAllowedCIDRs()})
	case http.MethodPost:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		postUIAllowIPs(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// postUIAllowIPs replaces the admin-UI IP allowlist.
//
// Order: validate → self-lockout refusal → apply → claim → synchronous persist
// → audit. A non-empty list that would not admit the caller's own client IP is
// refused with 409 before anything changes (finding F11: recovery used to
// mean hand-editing admin_settings.json). A failed admin_settings.json write
// takes the 2E-A response (saveAdminSettingsForDoor): 500 and the
// "settings.ui_allow_ips.unpersisted" audit; the list stays enforced in memory
// like every admin-settings door, never a 200 over a restriction that
// vanishes at the next restart. No config version: the allowlist is not on
// the rollback surface (it never was).
func postUIAllowIPs(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IPs []string `json:"ips"`
	}
	if err := decodeJSON(r, &body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	nets, err := parseUIAllowedCIDRs(body.IPs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if msg := uiAllowIPsSelfLockout(r, nets); msg != "" {
		http.Error(w, msg, http.StatusConflict)
		return
	}
	setUIAllowedNets(nets)
	noteAccessCIDRResult(accessCIDRUIAllow, nil)
	claimAdminSettings(claimUIAllowIPs) // ADR-0066 RC3: full replace, [] included
	entries := fmt.Sprintf("%d entries", len(body.IPs))
	if !saveAdminSettingsForDoor(w, r, "settings.ui_allow_ips", entries, "admin UI IP allowlist") {
		return
	}
	auditEvent(r, "settings.ui_allow_ips", entries, strings.Join(body.IPs, ", "))
	jsonOK(w, map[string]any{"ok": true, "ips": ListUIAllowedCIDRs()})
}

// syslogConfigured tracks whether syslog was initialised SUCCESSFULLY so the UI
// can reflect it AND so admin_settings persistence only re-saves a working addr
// (see admin_settings.go:447 — never persist a connect-failed target).
var syslogConfigured string // the addr string, empty = not configured

// syslogConfiguredAddr records the operator-configured syslog/SIEM target
// regardless of whether InitSyslog actually connected (mirrors
// auditLogConfiguredPath). buildOperatorContract's checkSyslogFeed compares
// it against the live globalSyslogHandle handle so the Diagnostics panel can tell an
// intentional "no SIEM feed" apart from a configured feed that silently failed
// to connect at startup — the latter previously left only one startup log line
// as signal while the /api/syslog readback reported the feed as "not
// configured". Kept in sync at both startup paths (loadObservability,
// applyAdminServices) and the runtime API (apiSyslogConfig enable/disable).
var syslogConfiguredAddr string

// auditLogConfiguredPath / requestLogConfiguredPath record the operator-
// configured persistent-log path (set in loadObservability regardless of
// whether the underlying engine's Init() actually succeeded). apiStats
// compares these against {audit,requestLog}PersistActive() so the GUI can
// tell an intentional in-memory-only setup apart from a configured path
// that silently fell back to volatile storage on open failure.
var (
	auditLogConfiguredPath   string
	requestLogConfiguredPath string
)

// GET/POST /api/syslog — configure remote syslog/SIEM forwarding at runtime.
// GET  → returns current syslog address and format.
// POST → {"addr": "udp://10.0.0.1:514", "format": "rfc5424"} — reconnects immediately.
//
//	Send addr="" to disable forwarding.
func apiSyslogConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		// CHAOS-81: drops alone is cumulative and unreadable — it cannot
		// distinguish a feed that is dark now from one that healed last week.
		// The delivery snapshot carries the time axis the counter lacks.
		//
		// EVERY counter comes from the snapshot, never from the live Writer.
		// Reading sw.Drops()/sw.Panics() directly meant this endpoint dropped
		// back to the CURRENT writer's totals, so a runtime re-point reset
		// them here while /metrics and the adjacent `delivered` field kept the
		// process-lifetime ones — reloading the admin UI erased the loss
		// history at exactly the moment an operator re-points to remediate,
		// and contradicted the contract's own "cumulative and monotonic"
		// wording (Codex P2, PR #1494). The snapshot also removes the ordering
		// note the old pair needed: it reads panics and drops from one
		// lock-free Stats() snapshot, so they cannot skew against each other.
		snap := syslogFeedState()
		// A feed is PRESENT when an operator asked for a collector, not when a
		// Writer happens to exist — the same predicate the metrics plane uses.
		// Gating on Configured alone reported `neverDelivered:false` beside
		// `degraded:true` for a target whose boot dial failed, i.e. it denied
		// the one fact that verdict rests on (Codex P2, PR #1494).
		present := snap.Configured || snap.Intended
		// EVERY field comes from the one snapshot, so every one of them
		// belongs to the same generation. The previous shape read the serving
		// address (and its format) through syslogConfiguredSnapshot — a
		// DIFFERENT lock, therefore a different generation — and the verdict
		// from the delivery snapshot, so the two could describe different
		// targets; and because `addr` carried the SERVING address, a failed
		// boot dial answered `addr:""` beside `degraded:true`, which the
		// legacy panel reads as "not configured": it cleared the operator's
		// own address out of the form and hid the loss row on the one feed
		// that is losing everything (Codex P2, PR #1494).
		//
		// The two targets are now named separately and never conflated:
		//   addr        — what the operator ASKED for (the intent; the serving
		//                 address when there is no separate intent on record).
		//                 This is the field the form and admin_settings.json
		//                 are about, so it must not vanish when a dial fails.
		//   servingAddr — what is actually being served, "" when nothing is.
		//   targetMet   — whether those two are the same collector, i.e.
		//                 whether `format`, `lastSuccessUnix`,
		//                 `deliveryProvable` and the queue fields (all
		//                 properties of the SERVING writer) describe `addr`.
		// `degraded`/`neverDelivered`/`secondsSinceEvent` are the verdict on
		// the INTENT, which is what makes naming both mandatory rather than
		// cosmetic.
		configuredAddr := snap.IntendedTarget
		if configuredAddr == "" {
			configuredAddr = snap.Target
		}
		// snap.writer was captured under the health record's lock, so reading
		// the format off it is both one-generation AND free of the
		// check-then-act nil-deref a concurrent disable used to allow here.
		format := "rfc3164"
		if snap.writer != nil {
			format = snap.writer.Format()
		}
		jsonOK(w, map[string]any{
			"addr": configuredAddr, "format": format, "drops": snap.Drops, "panics": snap.Panics,
			"servingAddr":       snap.Target,
			"targetMet":         snap.Target != "" && snap.Target == configuredAddr,
			"delivered":         snap.Delivered,
			"degraded":          snap.Degraded,
			"neverDelivered":    present && snap.NeverDelivered,
			"lastSuccessUnix":   unixOrZero(snap.LastSuccess),
			"secondsSinceEvent": int64(snap.Age.Seconds()),
			"lastFailureReason": snap.Reason,
			"queueDepth":        snap.QueueDepth,
			"queueCap":          snap.QueueCap,
			"deliveryProvable":  present && !snap.UDP,
		})
	case http.MethodPost:
		handleSyslogConfigPost(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleSyslogConfigPost is the POST half of /api/syslog: validate the body,
// then either disable forwarding or (re)point it at a new collector. Split out
// of apiSyslogConfig, behaviour unchanged, to keep that handler inside the
// repository's configured complexity/length bars (cyclop 15, funlen 80/50)
// after CHAOS-78 tightened its handle discipline. Named for the
// method it serves, not apiXxx, because it is NOT a routed handler — the route
// table and the mux still name apiSyslogConfig (mirrors
// handleSupportDebugLevelPost).
func handleSyslogConfigPost(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	var body struct {
		Addr   string `json:"addr"`
		Format string `json:"format"`
	}
	if err := decodeJSON(r, &body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	body.Addr = strings.TrimSpace(body.Addr)
	body.Format = strings.TrimSpace(body.Format)
	if body.Format != "" && body.Format != "rfc3164" && body.Format != "rfc5424" {
		http.Error(w, "format must be \"rfc3164\" or \"rfc5424\"", http.StatusBadRequest)
		return
	}
	if body.Addr == "" {
		// Disable syslog.
		// CHAOS-81: clear the writer AND tell the plane the feature is gone
		// as one serialized transition, or a switched-off feed keeps
		// exporting culvert_syslog_up 1 (and a concurrent re-point could
		// interleave with the two halves). disableActiveSyslog swaps the
		// handle to nil before closing what it displaced (CHAOS-78).
		disableActiveSyslog()
		auditEvent(r, "settings.syslog", "disabled", "")
		adminSettingsSave()
		jsonOK(w, map[string]any{"ok": true, "addr": "", "format": "rfc3164"})
		return
	}
	if err := InitSyslog(body.Addr, body.Format); err != nil {
		http.Error(w, "syslog connect error: "+err.Error(), http.StatusBadRequest)
		return
	}
	// InitSyslog published syslogConfigured/syslogConfiguredAddr inside the
	// same critical section as the writer; assigning them here would
	// reopen the enable/disable interleave they were moved to close.
	//
	// The effective format is derived, not read back off the handle. It is
	// the same normalisation NewWriter applies ("" => rfc3164) and the
	// value was already validated above, so the two cannot disagree — and
	// deriving it avoids reading a handle a concurrent disable or re-point
	// can replace between the publish and the read-back (CHAOS-78).
	format := body.Format
	if format == "" {
		format = "rfc3164"
	}
	auditEvent(r, "settings.syslog", body.Addr, "syslog forwarding enabled (format="+format+")")
	adminSettingsSave()
	jsonOK(w, map[string]any{"ok": true, "addr": body.Addr, "format": format})
}

// POST /api/syslog/test — send a test message to the configured syslog target.
func apiSyslogTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	// The verdict and the writer to probe come from ONE snapshot. Loading the
	// writer on its own and probing it meant that, after a re-point whose dial
	// failed, this endpoint probed the PREVIOUS collector and answered
	// `delivered` — "the collector accepted the test event", ok:true — while
	// `syslog_feed_down` was firing and the `syslog_feed` row's own
	// OperatorAction was pointing the operator at this very endpoint to
	// confirm the fix. noteSyslogDeliveryRecovered correctly refuses to clear
	// that episode for a superseded writer's delivery, so the alert stayed up
	// while the test said it had worked: two contradictory statements on one
	// operator surface, which is the defect this plane exists to remove
	// (CodeRabbit, PR #1494). It is the superseded-target finding at a THIRD
	// surface, after the alert wording and the recovery clear.
	//
	// The question is asked through snap.IntentUnmet — the ONE definition,
	// shared with the snapshot and the recovery path — and never by comparing
	// the two target strings here. A second definition would also miss the
	// pending-dial grace and report `superseded` for an intent a boot dial is
	// still deciding.
	snap := syslogFeedState()
	if snap.writer == nil {
		http.Error(w, "syslog not configured", http.StatusServiceUnavailable)
		return
	}
	if snap.IntentUnmet {
		jsonOK(w, map[string]any{
			"ok":      false,
			"outcome": "superseded",
			"message": "the configured collector has no connection; forwarding is still serving the previous target, so a test would exercise the wrong collector and nothing was sent",
		})
		return
	}
	sw := snap.writer
	// CHAOS-66: this used to Write and answer {"ok": true} unconditionally.
	// Once delivery became asynchronous that confirmed only that a channel
	// send succeeded — it returned ok for a collector that had been dead for a
	// week, while checkSyslogFeed's own OperatorAction pointed operators here
	// to "confirm connectivity". A probe that cannot fail is worse than no
	// probe. syslogDeliveryProbe waits, bounded, for the drain goroutine to
	// report an actual outcome for this line.
	outcome, detail := syslogDeliveryProbe(sw)
	jsonOK(w, map[string]any{
		"ok":      outcome == "delivered" || outcome == "sent",
		"outcome": outcome,
		"message": detail,
	})
}

// GET/POST /api/security — IP filter + rate limiter config
func apiSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jsonOK(w, map[string]any{
			"authEnabled":        cfg.AuthEnabled(),
			"user":               cfg.GetUser(), // password is NEVER returned
			"proxyPort":          cfg.ProxyPort,
			"uiPort":             cfg.UIPort,
			"defaultAuthOutcome": string(cfg.DefaultAuthOutcome()), // "Default" | "Exempt"
		})

	case http.MethodPost:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		var body struct {
			User string `json:"user"`
			Pass string `json:"pass"`
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		// CHAOS-70 round 3. This branch used to call cfg.SetAuth and NOTHING
		// ELSE, and it is reached from the GUI's Settings panel
		// (saveSettings(), static/index.html). Three faults, all measured
		// against the real handler:
		//
		//  1. It persisted NOTHING. SetAuth mirrors the credential into
		//     c.uiUsers, but no roster write followed and AdminSettings does
		//     not carry the admin credential, so a rotated admin password
		//     answered 200 {"ok":true}, was audited as settings.update,
		//     authenticated live — and reverted at the next restart, where the
		//     OLD (leaked) password authenticated again. That is the same
		//     "rotate a leaked password" hazard this sweep exists for, except
		//     UNCONDITIONAL: no disk fault required.
		//  2. It accepted an EMPTY password. Complexity was validated only
		//     `if body.Pass != ""`, so {"user":"x","pass":""} installed
		//     bcrypt("") as an ADMIN credential — and, for a new username, an
		//     admin ACCOUNT that authenticates with no password. The GUI form
		//     sends whatever the password box holds, so leaving it blank while
		//     editing the username reached this by accident.
		//  3. It accepted an EMPTY user, which is SetAuth's documented way to
		//     DISABLE local authentication. Clearing both fields therefore
		//     switched off local admin auth with a "Settings saved" toast.
		//
		// Fixing (1) alone would have been a REGRESSION: persisting is what
		// makes (2) and (3) survive a restart, so the three are one change.
		// Running without credentials stays supported — through the
		// defaultAuthOutcome endpoint, which is explicit about it — not by
		// blanking a text field.
		if strings.TrimSpace(body.User) == "" {
			http.Error(w, "user is required; to run unmatched traffic without credentials set "+
				"defaultAuthOutcome=Exempt instead", http.StatusBadRequest)
			return
		}
		if err := validatePasswordComplexity(body.Pass); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := cfg.SetAuthDurably(body.User, body.Pass); err != nil && !rosterChangeCommitted(err) {
			if refuseRosterChange(w, r, "settings.update", "auth", err) {
				return
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		logger.Printf("UI: auth settings updated (user=%q)", sanitizeLog(body.User))
		auditEvent(r, "settings.update", "auth", fmt.Sprintf("user=%s", body.User))
		jsonOK(w, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// PUT /api/settings/default-auth-outcome — set the global default authentication
// behavior. (Also reachable at the legacy /api/settings/unauth-mode path, kept
// as a back-compat alias.) Scoped auth rules always evaluate first; this
// default applies only to unmatched traffic, and Exempt is NOT an allow —
// Stage-2 policy and default-deny still apply.) Accepts
// {"defaultAuthOutcome":"Default"|"Exempt"}.
func apiDefaultAuthOutcome(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	var body struct {
		DefaultAuthOutcome string `json:"defaultAuthOutcome"`
	}
	if err := decodeJSON(r, &body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	// Only the two v1 global defaults are valid; anything else is rejected
	// (reserved outcomes like CredentialRequired are not valid global defaults).
	switch AuthOutcome(body.DefaultAuthOutcome) {
	case OutcomeDefault, OutcomeExempt:
	default:
		http.Error(w, `defaultAuthOutcome must be "Default" or "Exempt"`, http.StatusBadRequest)
		return
	}
	outcome := AuthOutcome(body.DefaultAuthOutcome)
	// Durable-or-nothing (2C.0c): the checked setter rolls the in-memory value
	// back on a pre-replacement persist failure, so this endpoint can never
	// 2xx a global authentication default that would silently revert on the
	// next restart. ErrReplacedNotSynced counts as landed with the value kept
	// (the rename already carries the new content — the setter's documented
	// contract), matching the policy-write commit doctrine.
	if err := cfg.setDefaultAuthOutcomeChecked(outcome); err != nil {
		if errors.Is(err, fileutil.ErrReplacedNotSynced) {
			logWarnf("Settings: defaultAuthOutcome persisted but parent-dir sync failed: %v", err)
		} else {
			logWarnf("Settings: defaultAuthOutcome persist failed (rolled back): %v", err)
			http.Error(w, "failed to persist defaultAuthOutcome — the setting was rolled back, nothing durable changed", http.StatusInternalServerError)
			return
		}
	}
	adminSettingsSave()
	if outcome == OutcomeExempt {
		auditEvent(r, "settings.update", "defaultAuthOutcome", "Exempt — unmatched traffic is open (not Allow; Stage-2 policy still governs); scoped auth rules still enforce")
	} else {
		auditEvent(r, "settings.update", "defaultAuthOutcome", "Default — unmatched traffic requires authentication")
	}
	logger.Printf("UI: default authentication set to %q", sanitizeLog(string(outcome)))
	// The snapshot carries this as an informational mirror (data planes do not
	// enforce it); publishing keeps the served mirror equal to the CP's value.
	pubErr := publishClusterSettingChange("settings.default_auth_outcome")
	writeClusterSettingResult(w, map[string]any{"ok": true, "defaultAuthOutcome": string(outcome)}, pubErr)
}

// GET/PUT /api/settings/log-level — view/change runtime log level.
func apiLogLevel(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		jsonOK(w, map[string]string{"level": GetLogLevel().String()})
	case http.MethodPut:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		var body struct {
			Level string `json:"level"`
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		upper := strings.ToUpper(strings.TrimSpace(body.Level))
		if upper != "DEBUG" && upper != "INFO" && upper != "WARN" && upper != "ERROR" {
			http.Error(w, "level must be DEBUG/INFO/WARN/ERROR", http.StatusBadRequest)
			return
		}
		SetLogLevel(ParseLogLevel(upper))
		logger.Printf("UI: log level changed to %s", strings.ReplaceAll(upper, "\n", ""))
		auditEvent(r, "settings.log_level", upper, "")
		adminSettingsSave()
		jsonOK(w, map[string]string{"level": upper})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// refuseManagedNetworkSettingsWrite applies the managed-DP ownership refusal
// to POST /api/settings/network only when the request would CHANGE a
// CP-synced field: base_url (ConfigSnapshot.ProxyBaseURL) or
// trust_forwarded_headers (ConfigSnapshot.TrustForwardedHeaders), both
// replaced on every DP apply (applyExternalAuthSnapshotSettings). ui_sans
// and trusted_proxy_cidrs are node-local (config_surfaces.go: not
// ClusterSynced), so a body that resubmits the CP values unchanged — what
// the settings panel sends — still edits them on a data plane. The base URL
// is compared in its stored form (SetProxyBaseURL trims trailing slashes).
func refuseManagedNetworkSettingsWrite(w http.ResponseWriter, baseURL string, trustForwarded bool) bool {
	if strings.TrimRight(baseURL, "/") == proxyExternalBaseURL && trustForwarded == trustForwardedHeaders {
		return false
	}
	return refuseManagedDataPlaneWrite(w, "the external base URL and forwarded-header trust configuration")
}

// GET/POST /api/settings/network — network & TLS settings (base_url, ui_sans, trust_forwarded_headers).
func apiNetworkSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		resp := map[string]any{
			"base_url":                proxyExternalBaseURL,
			"ui_sans":                 uiExtraSANs,
			"trust_forwarded_headers": trustForwardedHeaders,
			"trusted_proxy_cidrs":     ListTrustedProxyCIDRs(),
			"ui_tls_fallback":         uiTLSFallbackActive,
			"ui_tls_fallback_reason":  uiTLSFallbackReason,
			"ui_custom_cert_uploaded": customUITLSFilesPresent(),
			"ui_custom_cert_active":   uiCustomTLSActive,
			"ui_custom_cert_corrupt":  uiCustomTLSCorrupt,
		}
		// The admin UI's OWN serving certificate expiry — distinct from the
		// MITM inspection root CA and the outbound upstream mTLS client
		// cert, which already surface theirs on other panels. Only known
		// once a custom cert/key pair (uploaded here, or set via
		// -tls-cert/-tls-key) has actually bound; omitted entirely for the
		// auto self-signed fallback, which is not operator-configured.
		if notAfter, known := adminUITLSCertExpiry(); known {
			resp["ui_tls_cert_not_after"] = notAfter.UTC().Format(time.RFC3339)
			resp["ui_tls_cert_days_remaining"] = daysRemainingFloor(notAfter)
		}
		jsonOK(w, resp)
	case http.MethodPost:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		var body struct {
			BaseURL               string   `json:"base_url"`
			UISANs                []string `json:"ui_sans"`
			TrustForwardedHeaders bool     `json:"trust_forwarded_headers"`
			TrustedProxyCIDRs     []string `json:"trusted_proxy_cidrs"`
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if refuseManagedNetworkSettingsWrite(w, body.BaseURL, body.TrustForwardedHeaders) {
			return
		}
		// Validate + apply the trusted-proxy set BEFORE the other mutations so
		// an invalid CIDR rejects the whole update without partial application.
		if err := SetTrustedProxyCIDRs(body.TrustedProxyCIDRs); err != nil {
			http.Error(w, "invalid trusted_proxy_cidrs: "+err.Error(), http.StatusBadRequest)
			return
		}
		noteAccessCIDRResult(accessCIDRTrustedProxy, nil)
		SetProxyBaseURL(body.BaseURL)
		uiExtraSANs = body.UISANs
		trustForwardedHeaders = body.TrustForwardedHeaders
		safeSANs := make([]string, len(body.UISANs))
		for i, s := range body.UISANs {
			safeSANs[i] = strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\r", "")
		}
		safeTrustFwd := strings.ReplaceAll(fmt.Sprintf("%v", body.TrustForwardedHeaders), "\n", "")
		logger.Printf("UI: network settings updated (base_url=%q, ui_sans=%v, trust_fwd=%s)",
			sanitizeLog(body.BaseURL), safeSANs, safeTrustFwd)
		// ADR-0066 RC3: the body is a full replace of all four fields (an
		// absent field is applied as empty), so every accepted request saves
		// them, empty and off included.
		claimAdminSettings(claimNetworkSettings | claimUISANs | claimTrustedProxyCIDRs)
		if !saveAdminSettingsForDoor(w, r, "settings.network", "updated", "network settings") {
			return
		}
		auditEvent(r, "settings.network", "updated", fmt.Sprintf("base_url=%s trust_fwd=%s sans=%v",
			strings.ReplaceAll(body.BaseURL, "\n", ""), safeTrustFwd, safeSANs))
		// Intentionally NOT calling saveConfigVersion: these operational
		// settings are not in the rollback capture/apply surface.
		// Automatic rollback would be genuinely dangerous in ways the
		// rollback API doesn't communicate:
		//   - trustForwardedHeaders flip-back can re-enable a
		//     previously-disabled header-spoofing attack vector;
		//   - uiExtraSANs changes trigger UI cert regeneration —
		//     rollback causes cert churn that breaks browser
		//     cert-pin caches;
		//   - proxyExternalBaseURL controls OIDC redirect URIs and
		//     PAC generation — rolling back to an old URL breaks
		//     OIDC because registered redirect URIs on the IdP side
		//     don't change in sync.
		// Operators who need to revert these specific settings should
		// re-POST with the old values. Category D' (direction A)
		// finding from roadmap/CONFIG-VERSIONING-TRIAGE.md +
		// roadmap/CATEGORY-D-PRIME-DIRECTION.md §4.
		// Keep connected DPs aligned for SAML/OIDC callback generation.
		_ = publishCurrentConfigSnapshot()
		jsonOK(w, map[string]string{"status": "ok"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// GET/POST/DELETE /api/rewrite — manage header rewrite rules
func apiLoggerConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		jsonOK(w, map[string]any{
			"logFile":   uiCfgLogFile,
			"logMaxMB":  uiCfgLogMaxMB,
			"logFormat": uiCfgLogFormat,
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// Metrics Config API
// ═══════════════════════════════════════════════════════════════════════════════

func apiMetricsConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		jsonOK(w, map[string]any{
			"tokenSet": metricsToken != "",
			"path":     "/metrics",
		})
	case http.MethodPost:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		var body struct {
			Token string `json:"token"`
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		metricsToken = body.Token
		claimAdminSettings(claimMetricsToken) // ADR-0066 RC3: "" (cleared) included
		auditEvent(r, "settings.metrics_token", "updated", "")
		adminSettingsSave()
		jsonOK(w, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// Connection Limit API
// ═══════════════════════════════════════════════════════════════════════════════

// refuseManagedConnLimitCapWrite applies the managed-DP ownership refusal to
// POST /api/connlimit only when the request would install a per-IP cap other
// than the current one. ConfigSnapshot carries the cap (max_conns_per_ip,
// applied with SetMaxPerIP) but no enablement decision (CHAOS-112:
// conn_limit_enabled is node-local), so turning the limiter on or off at the
// fleet's cap stays a local edit. A disable request never touches the cap.
func refuseManagedConnLimitCapWrite(w http.ResponseWriter, enabled *bool, maxPerIP int) bool {
	if enabled != nil && !*enabled {
		return false
	}
	if maxPerIP <= 0 || maxPerIP == connLimiter.MaxPerIP() {
		return false
	}
	return refuseManagedDataPlaneWrite(w, "the per-IP connection cap")
}

func apiConnLimit(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		jsonOK(w, map[string]any{
			"enabled":       connLimiter.Enabled(),
			"maxPerIP":      connLimiter.MaxPerIP(),
			"activeIPs":     connLimiter.ActiveIPs(),
			"rejectedTotal": connLimiter.Rejected(),
		})
	case http.MethodPost:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		var body struct {
			Enabled  *bool `json:"enabled"`
			MaxPerIP int   `json:"maxPerIP"`
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if refuseManagedConnLimitCapWrite(w, body.Enabled, body.MaxPerIP) {
			return
		}
		// ADR-0066 RC3: a disable or a cap the door applies is claimed; a
		// body that applies neither (no field, or enabled without a cap)
		// changes nothing and claims nothing.
		if body.Enabled != nil && !*body.Enabled {
			connLimiter.Disable()
			claimAdminSettings(claimConnLimit)
		} else if body.MaxPerIP > 0 {
			connLimiter.Enable(body.MaxPerIP)
			claimAdminSettings(claimConnLimit)
		}
		limit := fmt.Sprintf("enabled=%v max=%d", connLimiter.Enabled(), connLimiter.MaxPerIP())
		if !saveAdminSettingsForDoor(w, r, "connlimit.update", limit, "connection limit") {
			return
		}
		auditEvent(r, "connlimit.update", limit, "")
		// The snapshot carries the cap only; enablement stays node-local
		// (applySnapshotTrafficExceptBlocklist, CHAOS-112).
		pubErr := publishClusterSettingChange("connlimit.update")
		writeClusterSettingResult(w, map[string]any{"ok": true, "enabled": connLimiter.Enabled(), "maxPerIP": connLimiter.MaxPerIP()}, pubErr)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// Block Page Template API
// ═══════════════════════════════════════════════════════════════════════════════

func apiBlockPage(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		jsonOK(w, map[string]any{"html": getBlockPageHTML()})
	case http.MethodPut:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		var body struct {
			HTML string `json:"html"`
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if body.HTML == "" {
			http.Error(w, "html is required", http.StatusBadRequest)
			return
		}
		if err := setBlockPageHTML(body.HTML); err != nil {
			http.Error(w, "invalid template: "+err.Error(), http.StatusBadRequest)
			return
		}
		auditEvent(r, "blockpage.update", "block_page_template", "")
		adminSettingsSave()
		jsonOK(w, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// Upstream Proxy Chaining API
// ═══════════════════════════════════════════════════════════════════════════════

// upstreamDirectFallbackStatus is the CHAOS-11 fail-open visibility block
// shared by the upstream GET surfaces: whether the pool is currently
// bypassed to direct egress and how many requests have fallen back.
func upstreamDirectFallbackStatus() map[string]any {
	active, total := upstreamPool.DirectFallback()
	return map[string]any{"active": active, "total": total}
}

// ═══════════════════════════════════════════════════════════════════════════════
// Cluster / Multi-Node API
// ═══════════════════════════════════════════════════════════════════════════════

func resolveOTLPHeaders(name, value string) map[string]string {
	n := strings.TrimSpace(name)
	v := strings.TrimSpace(value)
	if n != "" && v != "" {
		return map[string]string{n: v}
	}
	if h := globalOTLP.Headers(); len(h) > 0 {
		return h
	}
	return nil
}

// GET/POST /api/otlp - configure OpenTelemetry OTLP/HTTP export (metrics + traces).
func apiOTLPConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		// Check if auth headers are configured (don't expose the actual value).
		headers := globalOTLP.Headers()
		hasAuth := len(headers) > 0
		authName := ""
		for k := range headers {
			authName = k // return the header NAME (not value) so UI can show it
			break
		}
		jsonOK(w, map[string]any{
			"enabled":        globalOTLP.Enabled(),
			"endpoint":       globalOTLP.Endpoint(),
			"hasAuth":        hasAuth,
			"authHeaderName": authName,
			"metricsHealth":  globalOTLP.Health(),
			"tracesHealth":   globalOTLPTraces.Health(),
		})
	case http.MethodPost:
		apiOTLPConfigPost(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// pacImportReplaceBase is the PAC configuration a replace-mode import starts
// from. The exclusions are control-plane-governed on a managed data plane
// (CFG-001): there a replace resets only the node-owned host and port and
// keeps the published exclusions; elsewhere it starts empty.
func pacImportReplaceBase(cur PACConfig, la localAuthority) PACConfig {
	if la.mayChange("pac_exclusions") {
		return PACConfig{}
	}
	return PACConfig{Exclusions: cur.Exclusions}
}

// apiOTLPConfigPost configures or disables OTLP export (admin).
func apiOTLPConfigPost(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	var body struct {
		Endpoint        string `json:"endpoint"`
		AuthHeaderName  string `json:"authHeaderName"`
		AuthHeaderValue string `json:"authHeaderValue"`
	}
	if err := decodeJSON(r, &body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	body.Endpoint = strings.TrimSpace(body.Endpoint)
	// CFG-001: the endpoint is control-plane-governed on a managed data
	// plane (a disable is a change too); the export headers are this node's.
	// Compared as Configure stores it (trailing "/" stripped).
	if strings.TrimRight(body.Endpoint, "/") != globalOTLP.Endpoint() && refuseGovernedRowWrite(w, "otlp_endpoint") {
		return
	}
	if body.Endpoint == "" {
		stopOTLPPair()                // one transition for the pair (CHAOS-130)
		claimAdminSettings(claimOTLP) // ADR-0066 RC3: export off is the admin's choice
		if !saveAdminSettingsForDoor(w, r, "settings.otlp", "disabled", "OTLP export setting") {
			return
		}
		auditEvent(r, "settings.otlp", "disabled", "")
		// "" is an active clear on data planes (otlp_endpoint row).
		pubErr := publishClusterSettingChange("settings.otlp")
		writeClusterSettingResult(w, map[string]any{"ok": true, "enabled": false}, pubErr)
		return
	}
	// Inline SSRF guard: validate scheme + reject private hosts (CodeQL CWE-918).
	epURL, err := url.Parse(body.Endpoint)
	if err != nil || (epURL.Scheme != "http" && epURL.Scheme != "https") {
		http.Error(w, "endpoint must use http or https scheme", http.StatusBadRequest)
		return
	}
	if err := isPrivateHost(epURL.Hostname()); err != nil {
		http.Error(w, "endpoint must not resolve to a private network", http.StatusBadRequest)
		return
	}
	headers := resolveOTLPHeaders(body.AuthHeaderName, body.AuthHeaderValue)
	configureOTLPPair(body.Endpoint, headers)
	claimAdminSettings(claimOTLP)
	// Origin only: the audit log is viewer-readable and GET /api/otlp is not.
	// A collector URL can carry its credential in userinfo, path or query.
	auditObject := alerts.URLOrigin(body.Endpoint)
	if !saveAdminSettingsForDoor(w, r, "settings.otlp", auditObject, "OTLP export setting") {
		return
	}
	auditEvent(r, "settings.otlp", auditObject, "OTLP export enabled (metrics + traces)")
	pubErr := publishClusterSettingChange("settings.otlp")
	writeClusterSettingResult(w, map[string]any{"ok": true, "enabled": true, "endpoint": body.Endpoint}, pubErr)
}

// registerDashboardRoutes wires the dashboard / live-stats endpoints. All
// routes are gated by uiAuthMiddleware; per-handler RBAC is the handler's
// responsibility.
func registerDashboardRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/stats", apiStats)
	mux.HandleFunc("/api/dashboard/health", apiDashboardHealth)
	mux.HandleFunc("/api/dashboard/threats", apiDashboardThreats)
	mux.HandleFunc("/api/dashboard/top-rules", apiDashboardTopRules)
	mux.HandleFunc("/api/timeseries", apiTimeseries)
	mux.HandleFunc("/api/logs", apiLogs)
	mux.HandleFunc("/api/logs/retention", apiLogsRetention)
	mux.HandleFunc("/api/logs/purge", apiLogsPurge)
	mux.HandleFunc("/api/top-hosts", apiTopHosts)
	mux.HandleFunc("/api/audit", apiAudit)
	mux.HandleFunc("/api/events", apiEvents) // SSE live dashboard
	mux.HandleFunc("/api/country-traffic", apiCountryTraffic)
}

// registerSettingsRoutes wires the Settings admin panel — Option A panel
// grouping: handlers may live in logger.go, metrics.go, otlp.go,
// connlimit.go, etc., but they are registered here because the admin
// panel groups them under "Settings". All routes are gated by
// uiAuthMiddleware; per-handler RBAC is the handler's responsibility.
func registerSettingsRoutes(mux *http.ServeMux) {
	// ── Core settings + raw export ────────────────────────────────────────
	mux.HandleFunc("/api/settings", apiSettings)
	mux.HandleFunc("/api/export", apiExport)

	// ── Backup / restore / config versioning ──────────────────────────────
	mux.HandleFunc("/api/config/export", apiConfigExport)                // GET — download exported config JSON
	mux.HandleFunc("/api/config/import", apiConfigImport)                // POST — restore from exported config JSON
	mux.HandleFunc("/api/config/versions", apiConfigVersions)            // GET list / POST rollback
	mux.HandleFunc("/api/config/diff", apiConfigDiff)                    // GET diff between versions
	mux.HandleFunc("/api/config/rollback-scope", apiConfigRollbackScope) // GET settings excluded from rollback

	// ── Auth / network / session settings ─────────────────────────────────
	mux.HandleFunc("/api/settings/default-auth-outcome", apiDefaultAuthOutcome) // PUT — toggle proxy auth requirement
	mux.HandleFunc("/api/settings/unauth-mode", apiDefaultAuthOutcome)          // PUT — legacy alias, kept for back-compat
	mux.HandleFunc("/api/settings/log-level", apiLogLevel)                      // GET/PUT runtime log level
	mux.HandleFunc("/api/settings/network", apiNetworkSettings)                 // GET/POST network & TLS settings
	mux.HandleFunc("/api/session-timeout", apiSessionTimeout)                   // GET/POST session TTL (hours)
	mux.HandleFunc("/api/session-secret", apiSessionSecret)                     // GET/POST shared signing key
	mux.HandleFunc("/api/ui-allow-ips", apiUIAllowIPs)                          // GET/POST UI access IP allowlist

	// ── Syslog / logger / metrics / OTLP / connlimit (handlers in
	// dedicated files, registered here per Option A). ─────────────────────
	mux.HandleFunc("/api/syslog", apiSyslogConfig)          // GET/POST syslog forwarding
	mux.HandleFunc("/api/syslog/test", apiSyslogTest)       // POST syslog test message
	mux.HandleFunc("/api/logger", apiLoggerConfig)          //
	mux.HandleFunc("/api/metrics-config", apiMetricsConfig) //
	mux.HandleFunc("/api/otlp", apiOTLPConfig)              //
	mux.HandleFunc("/api/connlimit", apiConnLimit)          // GET status / POST update
}

// mergeImportedRewriteRules is the merge-mode rewrite import: an incoming rule
// whose stableId matches a live rule REPLACES it in place (idempotent
// re-import); everything else is appended in order with server-generated
// identity (its client-supplied stableId is discarded).
func mergeImportedRewriteRules(live, incoming []RewriteRule) []RewriteRule {
	target := live
	for _, in := range incoming {
		replaced := false
		if in.StableID != "" {
			for j := range target {
				if target[j].StableID == in.StableID {
					target[j] = in
					replaced = true
					break
				}
			}
		}
		if !replaced {
			in.StableID = "" // appended rule: server-generated identity
			target = append(target, in)
		}
	}
	return target
}

// exportSaaSFeedConfig writes the signed-feed configuration into a backup. A
// configuration this binary cannot honour (a pre-F3 legacy mirror URL kept
// through migration, or a newer feed-store schema) is already treated as
// invalid here, so the feed is OFF; exporting it verbatim produced a backup
// the import gate refuses whole (400), so the node's own backup could not be
// restored. It is exported as this version enforces it: the same management
// flag, enabled=false, the built-in URL (empty) and a valid interval. That is
// importable, and an explicit disable still reaches the target instead of
// leaving an enabled target enabled. Config-version capture is deliberately
// unchanged: a rollback on this node restores the raw values.
func exportSaaSFeedConfig(b *configBackup) {
	if _, err := resolvedSaaSFeedConfig(); err != nil {
		logger.Printf("ConfigExport: saas feed configuration exported as disabled: this version cannot honour it: %q", sanitizeLog(err.Error()))
	}
	b.SaaSFeedManaged = captureSaaSFeedManaged()
	b.SaaSFeedEnabled = captureSaaSFeedEnabled()
	b.SaaSFeedURL = captureSaaSFeedURL()
	b.SaaSFeedProtocol = captureSaaSFeedProtocol()
	b.SaaSFeedRefreshSeconds = captureSaaSFeedRefreshSeconds()
}
