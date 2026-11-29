package main

// ha_write_gate.go — ADR-0064 part C: a node that cannot show it leads (a
// legacy leader revalidating after a restart) accepts no change to DISTRIBUTED
// configuration from the admin API. Independent services stay available: the
// proxy keeps enforcing its last configuration, every read works, and
// authentication, diagnostics, support and the HA endpoints themselves (the
// recovery actions live there) are never refused by this gate.

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// haGatedWriteDomains are the uiRoutes domains whose mutations change state a
// leader distributes to the fleet (ConfigSnapshot content, cluster trust).
var haGatedWriteDomains = map[string]bool{
	"policy": true, "security": true, "settings": true, "pac": true,
	"cdr": true, "mcp": true, "cluster": true, "release": true,
}

// haWriteHold reports why distributed-configuration writes are refused right
// now, or held=false. One predicate, consulted by the admin write gate and the
// SIGHUP reload: the legacy restart revalidation (part C), and whatever
// haPublishAuthorized refuses (a leader role without the fencing lease).
func haWriteHold() (reason string, held bool) {
	if globalHA.legacyRevalidationPending() {
		r, _ := globalHA.intentGate()
		return r, true
	}
	if ok, why := haPublishAuthorized(); !ok {
		return why, true
	}
	if globalHA.Status().Role == "standby" {
		// A standby's distributed configuration is the leader's: a change made
		// here commits locally, cannot be published, and is overwritten by the
		// next sync. Refuse it and say where to make it.
		return "this node is an HA standby: its configuration is replicated from the leader, so make the change on the leader", true
	}
	return "", false
}

// haWriteGated reports whether r is a mutation this gate covers.
func haWriteGated(r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/api/cluster/ha") {
		return false // enable / promote: the recovery actions
	}
	if haGatedIdPProfilePath(r.URL.Path) {
		// Decided by the HTTP method itself: the IdP router is registered for
		// every method under one "mutating" entry, and its GETs (a profile, its
		// groups) are reads that must stay available.
		return haMutatingMethod(r.Method)
	}
	meta, ok := getC2Index().Lookup(r.URL.Path)
	if !ok || !haGatedWriteDomains[meta.Domain] {
		return false
	}
	pol, ok := meta.PolicyForMethod(r.Method)
	return ok && pol.Mutating
}

// haWriteGateMiddleware refuses gated mutations with 503 and the reason.
func haWriteGateMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reason, held := haWriteHold(); held && haWriteGated(r) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":  "configuration changes are refused: this node is not authorized to distribute configuration",
				"reason": reason,
				"code":   "ha_write_hold",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// addAuthorityStatus adds the leadership-authority view
// to an HA status response.
func addAuthorityStatus(resp map[string]any) {
	if state, reason := haAuthorityStatus(); state != "" {
		resp["authority"] = state
		resp["authority_reason"] = reason
		resp["authority_action"] = "Wait for the standby to poll this node (automatic), or restore it. " +
			"If the standby is permanently gone, promote this node: POST /api/cluster/ha/promote. That asks the standby " +
			"once more; if it answers as leader this node joins it instead. Otherwise this node leads a new term and " +
			"forgets the standby, so later restarts resume by themselves until a standby syncs again."
	}
	resp["leadership_held"] = haLeadershipHeld()
	ok, why := haPublishAuthorized()
	resp["publish_authorized"] = ok
	if !ok {
		resp["publish_hold_reason"] = why
	}
}

// apiAssertLegacyLeadership is the promote endpoint's behaviour on a node that
// is revalidating: the operator asserts that the standby is gone and this node
// leads. Admin role was checked by the caller.
func apiAssertLegacyLeadership(w http.ResponseWriter, r *http.Request) {
	if !assertLegacyLeadership() {
		refuseLegacyAssertion(w, r)
		return
	}
	st := globalHA.Status()
	warning := "leadership was asserted by an operator without evidence from the standby, which did not answer as " +
		"leader when asked: if it promoted and is merely unreachable from here, two leaders now exist. This node " +
		"now leads a new term with no standby on record"
	jsonOK(w, map[string]any{"ok": true, "role": st.Role, "term": st.Term, "warning": warning})
	auditAdd(AuditEntry{
		TS:     time.Now().UnixMilli(),
		Time:   time.Now().Format("2006-01-02 15:04:05"),
		Actor:  sessionAdmin(r),
		Action: "cluster.ha-promote",
		Object: "self",
		Detail: "operator asserted leadership on a restarted legacy leader (term=" + strconv.FormatUint(st.Term, 10) +
			"), a new term; the standby address and the standby-synced record were cleared; WARNING: " + warning,
	})
}

// refuseLegacyAssertion answers an assertion that did not make this node the
// leader. When the peer answered as leader the node has joined it as standby
// (what a restart does on that evidence without any operator): the refusal
// names the peer and its term, and the attempt is audited. Joining rather than
// only refusing, because a node left gated beside a peer it knows is leading
// serves nobody, and the join is the automatic outcome of that evidence anyway.
func refuseLegacyAssertion(w http.ResponseWriter, r *http.Request) {
	term, leads := legacyAssertionMetPeer()
	if !leads {
		http.Error(w, "promote failed: leadership could not be resumed (see logs)", http.StatusConflict)
		return
	}
	st := globalHA.Status()
	msg := "promote refused: the peer " + st.PeerAddr + " answers as HA leader (term " + strconv.FormatUint(term, 10) +
		"), so it is not gone. This node did not take leadership"
	if st.Role == "standby" {
		msg += " and has joined that peer as standby"
	}
	http.Error(w, msg, http.StatusConflict)
	auditAdd(AuditEntry{
		TS:     time.Now().UnixMilli(),
		Time:   time.Now().Format("2006-01-02 15:04:05"),
		Actor:  sessionAdmin(r),
		Action: "cluster.ha-promote",
		Object: "self",
		Detail: "operator assertion of leadership REFUSED: " + sanitizeLog(msg),
	})
}

// haGatedIdPProfilePath reports whether path is an Identity Provider PROFILE
// mutation. The "auth" domain as a whole is not gated — login, logout,
// sessions, password change, TOTP and the IdP login flows are independent
// services and stay available — but IdP profiles are part of the distributed
// snapshot (ConfigSnapshot.IdPProfiles) and their create, update, delete and
// legacy-LDAP import handlers publish. Discovery and connection tests change
// nothing and are not gated.
func haGatedIdPProfilePath(path string) bool {
	switch path {
	case "/api/idp", "/api/idp/legacy-ldap/import":
		return true
	case "/api/idp/discover", "/api/idp/test", "/api/idp/legacy-ldap":
		return false
	}
	return strings.HasPrefix(path, "/api/idp/")
}

// haMutatingMethod reports whether an HTTP method changes state.
func haMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}
