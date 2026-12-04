package main

import "net/http"

// respondUnpersisted is the 2E-A durability-truth response for an operator
// door whose store has no rollback primitive (the DPI and threat-allowlist
// doors in ui_security.go are the precedent).
//
// The change stays applied in memory, so enforcement is exactly what it would
// have been; only the response changes. A 200 would claim a durable
// configuration that silently reverts on restart. The caller returns right
// after this without saveConfigVersion and without a publish: a version would
// record, and a publish would push to the fleet, a configuration this node's
// disk does not hold.
//
// action is the door's normal audit action; the audit row is
// "<action>.unpersisted". what names the change in the response body.
func respondUnpersisted(w http.ResponseWriter, r *http.Request, action, object, what string, err error) {
	logger.Printf("UI: %s persist error: %q", action, sanitizeLog(err.Error()))
	auditEvent(r, action+".unpersisted", object, what+" applied in memory; persist failed")
	http.Error(w, what+" applied in memory but failed to persist", http.StatusInternalServerError)
}
