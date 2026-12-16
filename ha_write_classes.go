package main

// ha_write_classes.go — ADR-0064 part C: which admin mutations the
// revalidation write hold (ha_write_gate.go) refuses.
//
// The hold exists because a node that cannot show it leads must not change
// what a leader DISTRIBUTES: that change could not be published, and if the
// node turns out to be the peer's standby the next sync replaces it. A setting
// that belongs to this node alone is an independent service and stays
// writable. The line is drawn per route, not per panel domain: a domain mixes
// both (the "cluster" domain holds the fleet's node groups and this node's
// upstream proxy pool), and the SIGHUP reload makes the same split
// (applyHotReloadDistributed / applyHotReloadNodeLocal).
//
// A route is DISTRIBUTED when the state it writes is carried to other nodes:
//   - "snapshot:<field>" — a ConfigSnapshot field (the configuration data
//     planes and the standby receive);
//   - "bundle:<field>"   — an HAStateBundle field outside the snapshot (the
//     cluster store — enrolled nodes, tokens, revocations, labels, drain — and
//     the cluster CA).
//
// Everything else is NODE-LOCAL and carries the reason. A route that only
// evaluates (a simulation, a validation, a test send) changes no state and is
// node-local too. TestHAWriteClasses_* cross-check the table against uiRoutes,
// ConfigSnapshot and HAStateBundle, so a new route in one of these domains
// cannot fall into a class by omission.

// haWriteCandidateDomains are the uiRoutes domains whose mutating routes must
// each be classified below. Domains outside it (auth, dashboard, support,
// setup, static) are never held: their mutations are this node's sessions,
// logs, support material and diagnostics. The identity-provider PROFILE
// routes are the exception, gated by haGatedIdPProfilePath
// (snapshot:idp_profiles).
var haWriteCandidateDomains = map[string]bool{
	"policy": true, "security": true, "settings": true, "pac": true,
	"cdr": true, "mcp": true, "cluster": true, "release": true,
}

// haRouteClass is one route's classification.
type haRouteClass struct {
	carries []string // distributed: the snapshot/bundle fields it writes
	local   string   // node-local: why
}

func haDist(fields ...string) haRouteClass { return haRouteClass{carries: fields} }
func haLocal(why string) haRouteClass      { return haRouteClass{local: why} }

const (
	whyEvaluation   = "evaluation only: changes no state"
	whyAdminLocal   = "this node's own settings file; not in ConfigSnapshot or the HA bundle"
	whyProcessLocal = "this process's own runtime setting; not in ConfigSnapshot or the HA bundle"
)

// haRouteClasses classifies every mutating route of haWriteCandidateDomains,
// keyed by its uiRoutes path.
var haRouteClasses = map[string]haRouteClass{
	// ── policy ──
	"/api/blocklist":                                haDist("snapshot:blocked_hosts"),
	"/api/blocklist/mode":                           haLocal("the blocklist list mode is this node's .mode sidecar; ConfigSnapshot carries the hosts only"),
	"/api/blocklist/feed":                           haDist("snapshot:blocked_hosts"),
	"/api/blocklist/feed/sync":                      haDist("snapshot:blocked_hosts"),
	"/api/blocklist/exceptions":                     haDist("snapshot:blocked_hosts"),
	"/api/fileblock":                                haDist("snapshot:file_block_extensions"),
	"/api/fileblock/profiles":                       haDist("snapshot:file_profiles"),
	"/api/rewrite":                                  haDist("snapshot:rewrite_rules"),
	"/api/policy":                                   haDist("snapshot:policy_rules"),
	"/api/policy/reorder":                           haDist("snapshot:policy_rules"),
	"/api/policy/move":                              haDist("snapshot:policy_rules"),
	"/api/policy/test":                              haLocal(whyEvaluation),
	"/api/policy/draft":                             haLocal("a staged draft on this node; it reaches the rulebase only through /api/policy/draft/commit, which is held"),
	"/api/policy/draft/commit":                      haDist("snapshot:policy_rules"),
	"/api/policy/draft/revert":                      haLocal("discards this node's staged draft; the rulebase is untouched"),
	"/api/authpolicy":                               haDist("snapshot:policy_rules"),
	"/api/authpolicy/reorder":                       haDist("snapshot:policy_rules"),
	"/api/authpolicy/killswitch":                    haLocal("the auth-exempt kill switch is a runtime switch of this process"),
	"/api/default-action":                           haDist("snapshot:default_action"),
	"/api/category-groups":                          haDist("snapshot:category_groups"),
	"/api/decryption-profiles":                      haDist("snapshot:decryption_profiles"),
	"/api/decryption/redaction":                     haLocal("the destination-privacy posture and its key are node-local by contract (not exported, rolled back or synced)"),
	"/api/traffic/redaction":                        haLocal("alias of /api/decryption/redaction: node-local by contract"),
	"/api/decryption-exclusions":                    haLocal("learned auto-exclusions are this node's own observations"),
	"/api/decryption-exclusions/tunables":           haLocal(whyAdminLocal),
	"/api/policy-learning/config":                   haLocal(whyAdminLocal),
	"/api/policy-learning/session":                  haLocal("a learning session observes this node's traffic"),
	"/api/policy-learning/recommendations":          haDist("snapshot:policy_rules"),
	"/api/policy-learning/recommendations/generate": haLocal("generates recommendations from this node's observations; applying one is held"),
	"/api/urlcat":                                   haDist("snapshot:url_categories"),
	"/api/urlcat/host":                              haDist("snapshot:url_categories"),
	"/api/saas-feed/settings":                       haDist("snapshot:saas_feed_managed", "snapshot:saas_feed_enabled", "snapshot:saas_feed_url", "snapshot:saas_feed_protocol", "snapshot:saas_feed_refresh_seconds"),
	"/api/saas-feed/overrides":                      haDist("snapshot:category_overrides"),
	"/api/saas-feed/refresh":                        haLocal("fetches the feed on this node; data planes fetch it themselves from saas_feed_url"),
	"/api/blockpage":                                haLocal(whyAdminLocal),

	// ── pac ──
	"/api/pac-config":              haDist("snapshot:pac_exclusions"),
	"/api/pac/profiles":            haDist("snapshot:pac_profiles"),
	"/api/pac/profiles/":           haDist("snapshot:pac_profiles"),
	"/api/pac/pools":               haDist("snapshot:pac_pools"),
	"/api/pac/pools/":              haDist("snapshot:pac_pools"),
	"/api/pac/simulate":            haLocal(whyEvaluation),
	"/api/pac/analyze":             haLocal(whyEvaluation),
	"/api/pac/posture/diff":        haLocal(whyEvaluation),
	"/api/pac/posture/exceptions/": haLocal("PAC posture exceptions are this node's review records; not in ConfigSnapshot or the HA bundle"),

	// ── security ──
	"/api/security":                             haDist("snapshot:ip_filter_mode", "snapshot:ip_list", "snapshot:rate_limit_rpm", "snapshot:rate_limit_exempt"),
	"/api/certs/upload":                         haLocal("this node's MITM CA or admin-UI certificate"),
	"/api/ssl-bypass":                           haDist("snapshot:ssl_bypass_patterns"),
	"/api/content-scan":                         haDist("snapshot:dpi_patterns"),
	"/api/dpi":                                  haDist("snapshot:dpi_patterns"),
	"/api/content-scan/bypass":                  haLocal("scanner bypass hosts are this node's scanner setting; ConfigSnapshot carries the DPI patterns only"),
	"/api/dpi/bypass":                           haLocal("alias of /api/content-scan/bypass"),
	"/api/security-scan/feeds/sync":             haDist("snapshot:threat_feed_urls", "snapshot:threat_feed_domains"),
	"/api/security-scan/feeds/domain-allowlist": haDist("snapshot:threat_domain_allowlist"),
	"/api/security-scan/yara/reload":            haLocal("this node's YARA engine"),
	"/api/security-scan/yara/rules":             haLocal("this node's YARA rule files"),
	"/api/security-scan/yara/rules/":            haLocal("this node's YARA rule files"),
	"/api/security-scan/yara/validate":          haLocal(whyEvaluation),
	"/api/security-scan/yara/settings":          haLocal("this node's YARA engine settings"),
	"/api/security-scan/decompression":          haLocal("this node's scanner decompression limits"),
	"/api/security-scan/exclusions":             haLocal("this node's scan-exclusion file"),
	"/api/security-scan/cache":                  haLocal("clears this node's scan-result cache"),
	"/api/alerts/webhooks":                      haLocal("this node's own alert delivery"),
	"/api/alerts/webhooks/test":                 haLocal(whyEvaluation),
	"/api/ca/cache-clear":                       haLocal("clears this node's leaf-certificate cache"),
	"/api/ca/rotate":                            haDist("bundle:ca_cert_pem", "bundle:cluster_state"),
	"/api/ocsp":                                 haLocal("this node's OCSP checking"),

	// ── settings ──
	"/api/settings":                      haDist("snapshot:auth_enabled"),
	"/api/config/import":                 haDist("snapshot:policy_rules", "snapshot:blocked_hosts"),
	"/api/config/versions":               haDist("snapshot:policy_rules", "snapshot:blocked_hosts"),
	"/api/settings/default-auth-outcome": haDist("snapshot:default_auth_outcome"),
	"/api/settings/unauth-mode":          haDist("snapshot:default_auth_outcome"),
	"/api/settings/log-level":            haLocal(whyProcessLocal),
	"/api/settings/network":              haDist("snapshot:proxy_base_url", "snapshot:trust_forwarded_headers"),
	"/api/session-timeout":               haLocal("the admin-UI session lifetime of this node"),
	"/api/session-secret":                haDist("snapshot:session_hmac"),
	"/api/ui-allow-ips":                  haLocal("the admin-UI address allowlist of this node"),
	"/api/syslog":                        haLocal("this node's own log export"),
	"/api/syslog/test":                   haLocal(whyEvaluation),
	"/api/metrics-config":                haLocal("this node's metrics endpoint token"),
	"/api/otlp":                          haDist("snapshot:otlp_endpoint"),
	"/api/connlimit":                     haDist("snapshot:max_conns_per_ip"),

	// ── cluster ──
	"/api/upstream":            haLocal("this node's upstream proxy pool (the SIGHUP reload applies it during the hold too)"),
	"/api/upstream/health":     haLocal("this node's upstream proxy pool"),
	"/api/upstream/entries":    haLocal("this node's upstream proxy pool"),
	"/api/upstream/entries/":   haLocal("this node's upstream proxy pool"),
	"/api/cluster/mode":        haDist("snapshot:cp_addresses"), // activating the control plane publishes the snapshot (activateControlPlane)
	"/api/cluster/tokens":      haDist("bundle:cluster_state"),
	"/api/cluster/revoke":      haDist("bundle:cluster_state"),
	"/api/cluster/labels":      haDist("bundle:cluster_state"),
	"/api/cluster/node-groups": haDist("snapshot:node_groups"),
	"/api/cluster/drain":       haDist("bundle:cluster_state"),
	"/api/cluster/ca":          haDist("bundle:ca_cert_pem", "bundle:ca_key_encrypted"),
	"/api/cluster/ha":          haLocal("the HA recovery actions are never held (ha_write_gate.go)"),
	"/api/cluster/ha/promote":  haLocal("the HA recovery actions are never held (ha_write_gate.go)"),
	"/api/cluster/bandwidth":   haDist("snapshot:bandwidth_policies"),
	// CLU-010 seeded-configuration adoption proves one of these lists.
	"/api/cluster/seeded-lists/adopt": haDist("snapshot:ssl_bypass_patterns", "snapshot:dpi_patterns",
		"snapshot:file_block_extensions", "snapshot:url_categories", "snapshot:decryption_profiles",
		"snapshot:file_profiles", "snapshot:threat_domain_allowlist"),

	// ── cdr ── this node's CDR instances file (cdr_startup.go); not in
	// ConfigSnapshot or the HA bundle.
	"/api/cdr/config":                    haLocal("this node's CDR integration"),
	"/api/cdr/instances":                 haLocal("this node's CDR instances file"),
	"/api/cdr/instances/enroll":          haLocal("this node's CDR instances file"),
	"/api/cdr/instances/enroll/recover":  haLocal("this node's CDR instances file"),
	"/api/cdr/instances/enroll/receipts": haLocal("this node's CDR instances file"),
	"/api/cdr/instances/revoke":          haLocal("this node's CDR instances file"),
	"/api/cdr/policies":                  haLocal("this node's CDR integration"),
	"/api/cdr/test":                      haLocal(whyEvaluation),

	// ── release ── release dispatch drives the install agents configured on
	// this node; nothing of it is in ConfigSnapshot or the HA bundle.
	"/api/releases/dispatch":        haLocal("release dispatch to this node's configured agents"),
	"/api/releases/dispatch/resume": haLocal("release dispatch to this node's configured agents"),
	"/api/releases/catalog-refresh": haLocal("refreshes this node's release catalog"),

	// ── mcp ── the MCP gateway and management state is distributed as
	// signed envelopes inside ConfigSnapshot.
	"/api/mcp/servers/refresh":                         haDist("snapshot:mcp_management_snapshot"),
	"/api/mcp/policy-simulate":                         haLocal(whyEvaluation),
	"/api/mcp/publications":                            haDist("snapshot:mcp_gateway_snapshot"),
	"/api/mcp/publication-decision":                    haDist("snapshot:mcp_gateway_snapshot"),
	"/api/mcp/approval-decision":                       haDist("snapshot:mcp_gateway_snapshot"),
	"/api/mcp/tool-approvals":                          haDist("snapshot:mcp_gateway_snapshot"),
	"/api/mcp/tool-approval-decision":                  haDist("snapshot:mcp_gateway_snapshot"),
	"/api/mcp/config":                                  haDist("snapshot:mcp_gateway_snapshot", "snapshot:mcp_management_snapshot"),
	"/api/mcp/rollback":                                haDist("snapshot:mcp_gateway_snapshot"),
	"/api/mcp/rollout/transition":                      haDist("snapshot:mcp_management_snapshot"),
	"/api/mcp/rollout/scope":                           haDist("snapshot:mcp_management_snapshot"),
	"/api/mcp/rollout/scope/validate":                  haLocal(whyEvaluation),
	"/api/mcp/rollout/emergency":                       haDist("snapshot:mcp_management_snapshot"),
	"/api/mcp/rollout/rehearse-rollback":               haDist("snapshot:mcp_management_snapshot"),
	"/api/mcp/rollout/rehearse-rollback-authoritative": haDist("snapshot:mcp_management_snapshot"),
	"/api/mcp/canary/shadow-exit-review":               haDist("snapshot:mcp_management_snapshot"),
}

// haRouteDistributed reports whether a mutation of the route at path (its
// uiRoutes pattern) is held. An UNCLASSIFIED route of a candidate domain is
// held — fail closed; the classification tests make it a test failure first.
func haRouteDistributed(path, domain string) bool {
	if c, ok := haRouteClasses[path]; ok {
		return len(c.carries) > 0
	}
	return haWriteCandidateDomains[domain]
}
