package main

// dp_ownership_gate.go — CFG-001: the one enforcement point for the admin
// doors of a managed data plane. A route whose every mutation writes a
// control-plane-governed registry row (config_authority.go) is refused here,
// with 409, before its handler runs; a route that mixes governed and
// node-owned fields names the rows it guards and its handler refuses only a
// change to them, through the same refusal. Handler-level refusals that
// predate this gate stay as the backstop, the same defence in depth as
// requireRole under the C2 metadata gate.
//
// TestDPOwnershipGate_* derive completeness from the HA write classification
// (ha_write_classes.go), which maps every distributed route to the
// ConfigSnapshot fields it writes: each such field bound to a governed row
// must be covered here, or the route must say why its handler owns the
// decision.

import (
	"net/http"
	"sort"
	"strings"
)

// dpRouteGate classifies one admin route for a managed data plane.
type dpRouteGate struct {
	// rows: refused whole — every mutating method writes these governed rows.
	rows []string
	// handler: the route writes a governed row only for some requests; its
	// handler guards these rows (handlerRows) and this says how.
	handler     string
	handlerRows []string
	// local: the route writes no governed state on a data plane; why.
	local string
}

func dpWhole(rows ...string) dpRouteGate { return dpRouteGate{rows: rows} }
func dpHandler(why string, rows ...string) dpRouteGate {
	return dpRouteGate{handler: why, handlerRows: rows}
}
func dpLocal(why string) dpRouteGate { return dpRouteGate{local: why} }

var saasFeedRows = []string{"saas_feed_managed", "saas_feed_enabled", "saas_feed_url", "saas_feed_protocol", "saas_feed_refresh_seconds"}

// dpRouteGates is keyed by uiRoutes path.
var dpRouteGates = map[string]dpRouteGate{
	"/api/policy":                               dpWhole("policy_rules"),
	"/api/policy/reorder":                       dpWhole("policy_rules"),
	"/api/policy/move":                          dpWhole("policy_rules"),
	"/api/policy/draft/commit":                  dpWhole("policy_rules"),
	"/api/authpolicy":                           dpWhole("policy_rules"),
	"/api/authpolicy/reorder":                   dpWhole("policy_rules"),
	"/api/default-action":                       dpWhole("default_action"),
	"/api/category-groups":                      dpWhole("category_groups"),
	"/api/decryption-profiles":                  dpWhole("decryption_profiles"),
	"/api/urlcat":                               dpWhole("url_categories"),
	"/api/urlcat/host":                          dpWhole("url_categories"),
	"/api/rewrite":                              dpWhole("rewrite_rules"),
	"/api/fileblock":                            dpWhole("file_block_extensions"),
	"/api/fileblock/profiles":                   dpWhole("file_profiles"),
	"/api/ssl-bypass":                           dpWhole("ssl_bypass"),
	"/api/content-scan":                         dpWhole("content_scan_patterns"),
	"/api/dpi":                                  dpWhole("content_scan_patterns"),
	"/api/dpi/bypass":                           dpHandler("adding a bypass host is refused; removing one stays allowed until the control plane has sent its list, then every change is refused (CFG-001 decision 1, the scanner's governed store)", "content_scan_bypass_hosts"),
	"/api/content-scan/bypass":                  dpHandler("adding a bypass host is refused; removing one stays allowed until the control plane has sent its list, then every change is refused (CFG-001 decision 1, the scanner's governed store)", "content_scan_bypass_hosts"),
	"/api/security":                             dpWhole("ip_filter_mode", "ip_list", "rate_limit_rpm", "rate_limit_exempt"),
	"/api/security-scan/feeds/domain-allowlist": dpWhole("threat_domain_allowlist"),
	"/api/saas-feed/settings":                   dpWhole(saasFeedRows...),
	"/api/saas-feed/overrides":                  dpWhole("category_overrides"),
	"/api/blocklist/mode":                       dpWhole("blocklist_mode"),
	"/api/pac/profiles":                         dpWhole("pac_profiles"),
	"/api/pac/profiles/":                        dpWhole("pac_profiles"),
	"/api/pac/pools":                            dpWhole("pac_pools"),
	"/api/pac/pools/":                           dpWhole("pac_pools"),
	"/api/session-secret":                       dpWhole("session_hmac"),
	"/api/cluster/node-groups":                  dpWhole("node_groups"),
	"/api/cluster/bandwidth":                    dpWhole("bandwidth_policies"),
	"/api/cluster/seeded-lists/adopt":           dpWhole("ssl_bypass", "content_scan_patterns", "file_block_extensions", "url_categories", "decryption_profiles", "file_profiles", "threat_domain_allowlist"),

	"/api/blocklist/exceptions": dpHandler("adding an exception is refused; removing this node's own exception stays allowed until the control plane "+
		"has sent its set, then every change is refused (CFG-001 decision 1, refuseManagedBlocklistExceptions)", "blocklist_exceptions"),
	"/api/blocklist":  dpHandler("POST adds this node's own manual blocks; DELETE refuses removing an entry the control plane supplied (apiBlocklist)", "blocklist"),
	"/api/pac-config": dpHandler("the proxy host and port are this node's; a change to the exclusions is refused (apiPACConfig)", "pac_exclusions"),
	"/api/otlp":       dpHandler("the export headers are this node's; a change to the endpoint is refused (apiOTLPConfig)", "otlp_endpoint"),
	"/api/settings/network": dpHandler("UI SANs and trusted proxy CIDRs are this node's; a change to the base URL or forwarded-header trust is refused (refuseManagedNetworkSettingsWrite)",
		"base_url", "trust_forwarded_headers"),
	"/api/idp":                    dpHandler("creating a profile is refused (apiIdPList, refuseManagedDataPlaneWrite)", "idp_profiles"),
	"/api/idp/":                   dpHandler("updating or deleting a profile is refused (apiIdPItem, refuseManagedDataPlaneWrite)", "idp_profiles"),
	"/api/idp/legacy-ldap/import": dpHandler("importing the legacy LDAP settings as a profile is refused (apiIdPLegacyLDAPImport)", "idp_profiles"),
	"/api/connlimit":              dpHandler("enabling or disabling is this node's; a change to the per-IP cap is refused (apiConnLimit)", "conn_limit_max_per_ip"),
	"/api/config/import":          dpHandler("a file that would change a governed setting is refused whole; the rest imports (importAuthorityConflicts)", "policy_rules", "blocklist"),
	"/api/config/versions":        dpHandler("a rollback restores node-owned settings and leaves governed ones as published (applyConfigBackup)", "policy_rules", "blocklist"),

	"/api/blocklist/feed": dpLocal("decided, CFG-001 decision 2: this node may run its own blocklist feeds as separately attributed " +
		"sources. The bound is in the blocklist store, not this gate: in allow mode a local entry is never enforced (a grant), " +
		"and a feed purge or refresh never removes an entry the control plane supplies (store provenance, #2411)"),
	"/api/blocklist/feed/sync":             dpLocal("decided, CFG-001 decision 2: runs this node's own blocklist feeds, bounded as for /api/blocklist/feed"),
	"/api/policy-learning/recommendations": dpLocal("accepting a recommendation writes this node's policy draft only; committing the draft is refused"),
	"/api/security-scan/feeds/sync": dpLocal("decided, CFG-001 decision 2: this node's own threat-feed refresh adds to the intelligence the " +
		"control plane sends and never takes over or drops a control-plane entry (threatfeed provenance, #2411)"),
}

// dpGatedRows returns the governed rows the gate refuses for r on a managed
// data plane, or nil.
func dpGatedRows(r *http.Request) []string {
	if !haMutatingMethod(r.Method) {
		return nil
	}
	meta, ok := getC2Index().Lookup(r.URL.Path)
	if !ok {
		return nil
	}
	pol, ok := meta.PolicyForMethod(r.Method)
	if !ok || !pol.Mutating {
		return nil
	}
	g, ok := dpRouteGates[meta.Path]
	if !ok {
		return nil
	}
	la := localAuthority{managed: true}
	var out []string
	for _, id := range g.rows {
		if !la.mayChange(id) {
			out = append(out, id)
		}
	}
	return out
}

// dpOwnershipGateMiddleware refuses a mutation of a governed route on a
// managed data plane. It runs after the role gates: a session below the
// route's role is left to them (403), so the gate never answers a request
// the session could not have made anyway.
func dpOwnershipGateMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isManagedDataPlane() {
			if rows := dpGatedRows(r); len(rows) > 0 {
				if d := c2Evaluate(r, getC2Index()); d.Matched && !d.WouldDeny {
					refuseGovernedRowWrite(w, rows...)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// refuseGovernedRowWrite writes the managed-DP 409 for a change to the given
// rows when this node is a managed data plane and any of them is governed,
// and reports whether it did. The ONE refusal for governed rows: the gate
// above and the field-level doors call it.
func refuseGovernedRowWrite(w http.ResponseWriter, rowIDs ...string) bool {
	la := currentLocalAuthority()
	var governed []string
	for _, id := range rowIDs {
		if !la.mayChange(id) {
			governed = append(governed, id)
		}
	}
	if len(governed) == 0 {
		return false
	}
	sort.Strings(governed)
	subject := "the setting " + governed[0]
	if len(governed) > 1 {
		subject = "the settings " + strings.Join(governed, ", ")
	}
	return refuseManagedDataPlaneWrite(w, subject)
}

// hotReloadDistributedRows are the registry rows the SIGHUP reload's
// distributed part writes (applyHotReloadDistributed).
var hotReloadDistributedRows = []string{"blocklist", "policy_rules", "default_action", "rate_limit_rpm", "ip_filter_mode", "rewrite_rules"}

// hotReloadDistributedGoverned reports whether the distributed part of a
// SIGHUP reload is control-plane-governed under la, and why. Every row of it
// is governed on a managed data plane (pinned by a test), so it is skipped
// whole, the way the HA hold skips it.
func hotReloadDistributedGoverned(la localAuthority) (string, bool) {
	for _, id := range hotReloadDistributedRows {
		if !la.mayChange(id) {
			return "control-plane managed on this data-plane node: the control plane's snapshot decides these settings", true
		}
	}
	return "", false
}
