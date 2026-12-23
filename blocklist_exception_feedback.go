package main

import (
	"fmt"
	"strings"
)

// Operator feedback for POST /api/blocklist/exceptions.
//
// An exception is the operator's "unblock this" lever, so a silent no-op is
// worse here than on the blocklist itself: the site stays blocked and the
// panel says the exception was added. The handler dropped an over-length entry
// with only a log line, stored a pasted URL or host:port that can never equal
// a destination hostname, and reported an entry that exempts a whole
// top-level domain ("com", "*.com") only in the process log.
//
// This file only DESCRIBES the outcome. What is accepted, stored and matched
// is unchanged; the fields are additive on a response whose schema is an open
// object. The keys and caps match POST /api/blocklist (blocklist_add_feedback.go).

// blocklistExceptionWarning reports why a stored exception key will not
// behave as the operator expects, or "" for an ordinary hostname pattern.
// stored must be the key AddExceptionErr keeps (trimmed, then normalized), so
// a trailing dot or a Unicode IDN — which the exception store canonicalizes —
// is not flagged.
func blocklistExceptionWarning(stored string) string {
	if reason := blocklistEntryMatchWarning(stored); reason != "" {
		return reason
	}
	// A single label exempts a whole top-level domain: isExcepted walks every
	// parent label, so "com" unblocks every .com host. Narrower than the store's
	// own log heuristic, which also fires on an ordinary "*.example.com".
	if tld := strings.TrimPrefix(stored, "*."); tld != "" && !strings.Contains(tld, ".") && !strings.Contains(tld, ":") {
		return fmt.Sprintf("exempts every host under %s from blocking; enter the specific hostname if that is not intended",
			strings.TrimPrefix(stored, "*."))
	}
	return ""
}

// exceptionAddResponse builds the POST /api/blocklist/exceptions body. `ok`
// and `added` keep their existing meaning; the rest is new.
func (o *blocklistAddOutcome) exceptionAddResponse(stored []string, added int) map[string]any {
	seen := make(map[string]struct{}, len(stored))
	var warnings []blocklistEntryNote
	warningCount := 0
	for _, key := range stored {
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if reason := blocklistExceptionWarning(key); reason != "" {
			warningCount++
			if len(warnings) < blocklistAddNoteCap {
				warnings = append(warnings, blocklistEntryNote{Host: key, Reason: reason})
			}
		}
	}
	resp := map[string]any{
		"ok":            true,
		"added":         added,
		"skipped_count": o.skippedCount,
		"warning_count": warningCount,
	}
	if len(o.skipped) > 0 {
		resp["skipped"] = o.skipped
	}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	return resp
}
