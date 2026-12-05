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

// haWriteHold reports why distributed-configuration writes are refused right
// now, or held=false. One predicate, consulted by the admin write gate and the
// SIGHUP reload: an open HA intent episode (an unreadable HA config, or the
// legacy restart revalidation of part C), and whatever
// haPublishAuthorized refuses (a leader role without the fencing lease). An HA
// standby is NOT held: what it changes locally is its own business until the
// next sync, as before this change (the HA bundle replaces only what it
// carries), and its node-local settings are its own.
func haWriteHold() (reason string, held bool) {
	// Any open intent episode holds, not only one already marked legacy: an
	// unreadable HA config cannot tell whether this node still leads, and a
	// read that recovers a legacy leader config probes its peer before the
	// episode is marked legacy. A change accepted in either window is
	// overwritten if the node then joins its promoted peer (Codex, #2171).
	if r, gated := globalHA.intentGate(); gated {
		return r, true
	}
	if globalHA.bootRevalidationHeld() {
		return "this node restarted as HA leader without a fencing lease and has not yet established that it still " +
			"leads (its Control Plane listener is not bound, or the check is running)", true
	}
	if ok, why := haPublishAuthorized(); !ok {
		return why, true
	}
	return "", false
}

// haWriteGated reports whether r is a mutation this gate covers: a mutating
// method of a route classified DISTRIBUTED (ha_write_classes.go).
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
	if !ok {
		return false
	}
	pol, ok := meta.PolicyForMethod(r.Method)
	return ok && pol.Mutating && haRouteDistributed(meta.Path, meta.Domain)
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
		resp["promise_status"] = promiseStatus() // rule 2: the standby promise (ADR-0064 part C)
		resp["authority_action"] = "Wait for the standby to poll this node and promise not to promote (automatic), or restore it. " +
			"If the standby is permanently gone, promote this node: POST /api/cluster/ha/promote. That asks the standby " +
			"once more; if it answers as leader this node joins it instead, and if it answers at all (starting, " +
			"refusing, rejecting the token) the request is refused — retry once it has settled, or, if it never will, " +
			"redeploy this node as a standby of the node that leads (--ha-join); disable HA here only once that peer no " +
			"longer serves this fleet. Otherwise this node leads a new term and " +
			"keeps the former standby only as an address to ask, so later restarts resume by themselves until a " +
			"standby syncs again."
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
	out := assertLegacyLeadership()
	if !out.leads && out.asserted {
		reportAssertionRecordedNotResumed(w, r)
		return
	}
	if !out.leads {
		refuseLegacyAssertion(w, r, out.probe)
		return
	}
	st := globalHA.Status()
	if !out.asserted {
		// Something else established leadership before the assertion was
		// applied — a standby's poll (the resume keeps the term and the
		// standby on record), or another HA action. Say so: the assertion
		// did nothing.
		msg := "this node leads, but not by this assertion: a standby's poll (or another HA action) established it " +
			"first, so the assertion was not applied (no new term; a standby on record stays on record)"
		jsonOK(w, map[string]any{"ok": true, "role": st.Role, "term": st.Term, "asserted": false, "message": msg})
		auditAdd(AuditEntry{
			TS: time.Now().UnixMilli(), Time: time.Now().Format("2006-01-02 15:04:05"), Actor: sessionAdmin(r),
			Action: "cluster.ha-promote", Object: "self",
			Detail: "operator assertion of leadership NOT APPLIED: " + msg + " (term=" + strconv.FormatUint(st.Term, 10) + ")",
		})
		return
	}
	warning := "leadership was asserted by an operator without evidence from the standby, which did not answer when " +
		"asked: if it promoted and is merely unreachable from here, two leaders now exist. This node now leads a new " +
		"term with no standby on record; the former standby is still asked on every restart, and is joined if it leads. " +
		manualPromoteSessionKeyWarning
	jsonOK(w, map[string]any{"ok": true, "role": st.Role, "term": st.Term, "asserted": true, "warning": warning})
	auditAdd(AuditEntry{
		TS:     time.Now().UnixMilli(),
		Time:   time.Now().Format("2006-01-02 15:04:05"),
		Actor:  sessionAdmin(r),
		Action: "cluster.ha-promote",
		Object: "self",
		Detail: "operator asserted leadership on a restarted legacy leader (term=" + strconv.FormatUint(st.Term, 10) +
			"), a new term; the standby address and the standby-synced record were cleared (the former address is kept " +
			"as a probe-only target); WARNING: " + warning,
	})
}

// reportAssertionRecordedNotResumed answers an assertion whose new scope WAS
// persisted (a new term, the standby record cleared) but whose resume then
// failed — for example its save stalled past the decision deadline. The
// assertion is not undone: the next attempt resumes the saved scope by rule 1
// without a further assertion. It is therefore audited here, as made, so the
// leadership a later retry exposes always traces to the operator who
// authorized it (Codex P2 on #2171). It commits nothing itself.
func reportAssertionRecordedNotResumed(w http.ResponseWriter, r *http.Request) {
	msg := "promote incomplete: the operator assertion was recorded (a new term; the standby record was cleared and " +
		"the former standby is kept only as an address to ask) but leadership could not be resumed yet (see logs). " +
		"This node resumes it on its next attempt without a further assertion, unless the former standby then answers " +
		"as leader, in which case it joins it"
	http.Error(w, msg, http.StatusConflict)
	auditAdd(AuditEntry{
		TS:     time.Now().UnixMilli(),
		Time:   time.Now().Format("2006-01-02 15:04:05"),
		Actor:  sessionAdmin(r),
		Action: "cluster.ha-promote",
		Object: "self",
		Detail: "operator assertion of leadership RECORDED, leadership not yet resumed: " + msg,
	})
}

// refuseLegacyAssertion answers an assertion that did not make this node the
// leader. When the peer answered as leader the node has joined it as standby
// (what a restart does on that evidence without any operator): the refusal
// names the peer and its term. When the peer answered without leading —
// starting, refusing, holding, rejecting the token, or slow on an established
// connection — it is not gone: the refusal says so, asks for a retry and names
// the exit (redeploy this node as a standby; disable HA here only once the
// peer no longer serves this fleet). Both are audited.
func refuseLegacyAssertion(w http.ResponseWriter, r *http.Request, probe haPeerProbe) {
	if !probe.leads && !probe.alive {
		http.Error(w, "promote failed: leadership could not be resumed (see logs)", http.StatusConflict)
		return
	}
	st := globalHA.Status()
	peer := st.PeerAddr
	if peer == "" {
		peer = probe.addr // not standby (could not join): name the address that answered
	}
	var msg string
	if probe.leads {
		msg = "promote refused: the peer " + peer + " answers as HA leader (term " + strconv.FormatUint(probe.term, 10) +
			"), so it is not gone. This node did not take leadership"
		if st.Role == "standby" {
			msg += " and has joined that peer as standby"
		}
	} else {
		// One rule for every answer that is not a leader reply, a rejected
		// token included (legacyPeerNotGone): the peer is not gone, and the
		// exit does not depend on whether it ever settles.
		msg = "promote refused: the peer " + peer + " " + legacyPeerNotGone(probe) + ". This node did not take " +
			"leadership; if the peer leads once it has settled, this node joins it by itself"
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
