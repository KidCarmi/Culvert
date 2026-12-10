package main

import "strings"

// readiness_classes.go — the operational class of every /ready row
// (contract UPG-901).
//
// Each row says what its failure means for the node and for maintenance:
//
//	critical  The node is not fit to serve. A failing critical row makes the
//	          default /ready verdict not_ready (503), so a load balancer holds
//	          traffic off and every maintenance gate (upgrade, image rollback,
//	          restore health check, startup reconcile, runtime health) fails.
//	degraded  The node serves its traffic but a subsystem is impaired. The
//	          default verdict stays ready (200); a maintenance step completes
//	          and records the row as a warning; /ready?strict=1 fails on it.
//	advisory  Informational: nothing is impaired (an empty policy on a fresh
//	          install, an optional feature). Never gates, never warns.
//
// Why critical is exactly the rows that gated before this table existed, and
// not more. The degraded rows report the ENVIRONMENT of the image (a CA that
// expired, a control plane that does not answer, a feed origin, a port another
// process holds, a quarantined state file), not whether the image works. A
// degraded row that made maintenance fail would make every upgrade of a data
// plane fail during a control-plane outage, and would make runtime recovery
// roll back an image that is not at fault. And the default verdict is an
// external interface (docs/OPERATIONS.md): load balancers and Kubernetes probes
// use it, and the report-only decisions behind each degraded row (CHAOS-09,
// -54, -57, -71, -113, RISK-027, F3b-4, the CA-expiry fail-closed rule) are
// deliberate. A probe that wants dependency-degraded nodes ejected uses
// /ready?strict=1, unchanged.
const (
	readinessCritical = "critical"
	readinessDegraded = "degraded"
	readinessAdvisory = "advisory"
)

// readinessRowClass is the class of every fixed row name. Rows named
// state_file_<kind> are degraded (readinessClassOf). A row that is not listed
// here cannot ship: TestReadiness_EveryRowIsClassified reads every row name the
// source writes.
var readinessRowClass = map[string]string{
	// Critical: the node cannot serve correctly.
	"session_secret":            readinessCritical, // no signed sessions: the admin plane is unmanageable
	"config_snapshot_validator": readinessCritical, // the control-plane apply path is broken
	"shutdown":                  readinessCritical, // SIGTERM accepted: the listener is about to close
	"startup":                   readinessCritical, // the node has not finished starting (ADR-0065)
	"clamav":                    readinessCritical, // configured scanning cannot run (fail-closed, CHAOS-116)

	// Degraded: traffic is served, a subsystem or a dependency is impaired.
	"ca":          readinessDegraded, // inspection CA failed to load or is outside its validity
	"cluster_ca":  readinessDegraded, // cluster CA unusable
	"cp_poll":     readinessDegraded, // DP: polling the control plane has failed past its grace
	"node_cert":   readinessDegraded, // DP: node certificate renewal failing
	"socks5":      readinessDegraded, // SOCKS5 listener unbound or failing
	"admin_ui":    readinessDegraded, // admin UI listener unbound
	"cp_grpc":     readinessDegraded, // CP: gRPC listener for other nodes unbound
	"scan_svc":    readinessDegraded, // scan sidecar listener unbound or flapping
	"mcp_gateway": readinessDegraded, // MCP gateway invalid, degraded or stopped
	"saas_feed":   readinessDegraded, // signed SaaS feed stale or untrusted (embedded baseline still serves)

	// Advisory: nothing is impaired.
	"policy_loaded": readinessAdvisory, // "no rules" on a fresh install is a valid default-deny posture
	"geoip":         readinessAdvisory, // present only when loaded; never fails
	"yara":          readinessAdvisory, // present only when loaded; never fails
	"frontend_v2":   readinessAdvisory, // experimental preview UI, disabled by default
}

// readinessStateFilePrefix names the per-kind quarantined-state-file rows.
const readinessStateFilePrefix = "state_file_"

// readinessClassOf returns the class of row name. A name this build does not
// list is degraded: it reports, it never takes a serving node out of rotation,
// and the classification test keeps it from shipping unlisted.
func readinessClassOf(name string) string {
	if c, ok := readinessRowClass[name]; ok {
		return c
	}
	if strings.HasPrefix(name, readinessStateFilePrefix) {
		return readinessDegraded
	}
	return readinessDegraded
}

// classifyReadiness stamps every row with its class and returns the default
// verdict: false (not_ready) exactly when a critical row fails.
func classifyReadiness(checks map[string]*readinessCheck) (ready bool) {
	ready = true
	for name, c := range checks {
		c.Class = readinessClassOf(name)
		if c.Class == readinessCritical && c.Status == "fail" {
			ready = false
		}
	}
	return ready
}
