// ui_logs_cursor.go — the ADR-FE-002 Monitor keyset-cursor contract for
// GET /api/logs?source=store. Activated ONLY when the request carries a
// `cursor` parameter (present-but-empty = first page), so every existing
// offset/limit client keeps its exact current behavior and `total` field.
//
// The cursor is OPAQUE and STATELESS: base64url(JSON{v, ts, seq, fp}).
//   - ts/seq name a history-entry position (the store's own time-ordered
//     key pair): the last RETURNED entry on a normal page, or the last raw
//     entry SCANNED when the walk was stopped by its scan budget
//     (scan_limited — the sparse-filter continuation point). No Badger key
//     bytes, file paths, or other datastore internals are exposed, and the
//     decoded pair is VALIDATED against the request's time window before
//     use, so a forged cursor can only reposition pagination inside the
//     same window it already reads.
//   - fp is a bounded fingerprint of the query the cursor belongs to
//     (from/to + every filter param). A cursor presented with different
//     query parameters is refused with 400 — a cursor from query A can
//     never silently page query B.
//   - Decoding is bounded (length cap before base64), malformed input is a
//     controlled 400, and no server-side session state is involved.
package main

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/KidCarmi/Culvert/internal/logcursor"
)

const (
	// apiLogsCursorDefaultLimit is the Monitor page size (ADR-FE-002: 100).
	apiLogsCursorDefaultLimit = 100
	// apiLogsCursorMaxLimit is deliberately conservative — the legacy 5000
	// offset ceiling is NOT the normal UI behavior.
	apiLogsCursorMaxLimit = 500
)

// apiLogsCursorScanBudget overrides the raw-scan budget handed to
// QueryPageWithBudget. 0 (the production value, never changed at runtime)
// means the engine default (scanCap); tests set a small budget so the
// scan-limited continuation contract is provable through the real handler
// without a 500k-entry fixture.
var apiLogsCursorScanBudget = 0

// apiLogsServeStoreCursor serves the cursor-mode history page (ADR-FE-002).
// Response: {logs, next_cursor, has_more, history, snapshot_at, limit} —
// deliberately NO total: rendering pagination must never require scanning
// matching history past the page (the old offset path's exact-count cost).
func apiLogsServeStoreCursor(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fromMs, toMs, _, _, errMsg := parseLogQueryWindow(q)
	if errMsg != "" {
		http.Error(w, errMsg, http.StatusBadRequest)
		return
	}
	limit := apiLogsCursorDefaultLimit
	if lq := q.Get("limit"); lq != "" {
		if v, err := strconv.Atoi(lq); err == nil && v > 0 {
			limit = v
		}
	}
	if limit > apiLogsCursorMaxLimit {
		limit = apiLogsCursorMaxLimit
	}
	snapshotAt := time.Now().UTC().Format(time.RFC3339)

	ls := globalLogStore.Load()
	if ls == nil {
		jsonOK(w, map[string]any{
			"logs": []LogEntry{}, "next_cursor": "", "has_more": false,
			"scan_limited": false,
			"history":      false, "snapshot_at": snapshotAt, "limit": limit,
		})
		return
	}

	fp := logcursor.Fingerprint(q)
	var afterTS int64
	var afterSeq uint32
	if raw := strings.TrimSpace(q.Get("cursor")); raw != "" {
		c, err := logcursor.Decode(raw, fp, fromMs, toMs)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		afterTS, afterSeq = c.TS, c.Seq
	}

	page, err := ls.QueryPageWithBudget(fromMs, toMs, afterTS, afterSeq, limit, apiLogsCursorScanBudget, buildLogFilterPredicate(q))
	if err != nil {
		logger.Printf("WARN apiLogs: history cursor query: %v", err)
		http.Error(w, "history query error", http.StatusInternalServerError)
		return
	}
	// Continuation contract (sparse-filter forward progress):
	//   - scan_limited=true  ⇒ the raw-scan budget stopped this walk before
	//     the window was exhausted: more HISTORY remains to be SEARCHED (no
	//     further match is proven). The cursor resumes strictly after the
	//     last raw entry already evaluated (LastScan*) — issued even when
	//     ZERO rows were returned, so an already-proven non-matching range
	//     is never rescanned and continuation always makes forward progress.
	//   - scan_limited=false + has_more=true ⇒ a look-ahead MATCH proved
	//     another result exists; the cursor resumes after the last RETURNED
	//     entry so that match is returned first on the next page.
	//   - has_more=false ⇒ the window is exhausted: a true terminal page.
	next := ""
	switch {
	case page.ScanLimited:
		next = logcursor.Encode(logcursor.Cursor{V: 1, TS: page.LastScanTS, Seq: page.LastScanSeq, FP: fp})
	case page.HasMore && len(page.Entries) > 0:
		next = logcursor.Encode(logcursor.Cursor{V: 1, TS: page.NextTS, Seq: page.NextSeq, FP: fp})
	}
	jsonOK(w, map[string]any{
		"logs": page.Entries, "next_cursor": next, "has_more": page.HasMore,
		"scan_limited": page.ScanLimited,
		"history":      true, "snapshot_at": snapshotAt, "limit": limit,
	})
}
