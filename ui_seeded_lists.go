package main

// ui_seeded_lists.go — the admin doors of CLU-010 seeded-configuration
// adoption (seeded_lists.go):
//
//	GET  /api/cluster/seeded-lists        status of every seedable list (viewer)
//	POST /api/cluster/seeded-lists/adopt  adopt one seeded list as it stands (admin)
//
// The POST body names a list and the fingerprint the operator read; it
// carries no list content (unknown fields are refused), so the door can only
// flip an already-seeded list to fleet authority, never edit configuration.

import (
	"errors"
	"fmt"
	"net/http"
)

// seededAdoptAction is the audit and configuration-version action.
const seededAdoptAction = "seeded_list.adopt"

// apiSeededLists serves the status table.
func apiSeededLists(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleViewer) {
		return
	}
	jsonOK(w, map[string]any{"lists": seededListStatuses()})
}

type seededAdoptRequest struct {
	List        string `json:"list"`
	Fingerprint string `json:"fingerprint"`
}

// apiSeededListAdopt is the adoption door. Order (the RC2 door order):
// durable adopt (provenance, then the owner's durable save) → early return
// on a persist failure → audit → configuration version → publish → result.
func apiSeededListAdopt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	var req seededAdoptRequest
	if err := decodeStrictJSONBody(r, &req, 4096); err != nil || req.List == "" || req.Fingerprint == "" {
		http.Error(w, "body must be {\"list\": <name>, \"fingerprint\": <fingerprint read from GET /api/cluster/seeded-lists>}", http.StatusBadRequest)
		return
	}
	actor := sessionAdmin(r)
	res, err := adoptSeededList(req.List, req.Fingerprint, actor)
	if err != nil {
		writeSeededAdoptError(w, r, req.List, err)
		return
	}
	body := map[string]any{"ok": true, "list": req.List, "adopted": true, "changed": res.Changed, "adoption": res.Record}
	if !res.Changed {
		jsonOK(w, body) // idempotent repeat: nothing changed, nothing to audit or publish
		return
	}
	auditEvent(r, seededAdoptAction, sanitizeLog(req.List),
		fmt.Sprintf("source=%s fingerprint=%s", sanitizeLog(res.Record.Source), sanitizeLog(res.Record.Fingerprint)))
	saveConfigVersion(actor, seededAdoptAction)
	pubErr := publishClusterSettingChange(seededAdoptAction)
	writeClusterSettingResult(w, body, pubErr)
}

// writeSeededAdoptError maps an adoption refusal or failure to its response.
func writeSeededAdoptError(w http.ResponseWriter, r *http.Request, list string, err error) {
	var mismatch *seededListMismatchError
	switch {
	case errors.Is(err, errSeededListUnknown):
		http.Error(w, "unknown list", http.StatusBadRequest)
	case errors.As(err, &mismatch):
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": "stale_fingerprint", "current_fingerprint": mismatch.current})
	case errors.Is(err, errSeededListProven):
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": "already_authoritative"})
	case errors.Is(err, errSeededListNotSeeded):
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": "not_seeded"})
	default:
		// Nothing changed: the owner took its authority back, and the
		// provenance record was rolled back (or never written).
		logger.Printf("UI: %s persist error for %q: %q", seededAdoptAction, sanitizeLog(list), sanitizeLog(err.Error()))
		auditEvent(r, seededAdoptAction+".unpersisted", sanitizeLog(list), "adoption not persisted; nothing changed")
		http.Error(w, "adoption failed to persist; nothing changed", http.StatusInternalServerError)
	}
}
