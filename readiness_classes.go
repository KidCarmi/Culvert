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

// ── Fault scope: where a failing CRITICAL row's fault lives ──────────────────
//
// A class answers one question — what does this row's failure mean for THIS
// NODE's traffic. It does not answer the other one, which only the maintenance
// plane asks: is the IMAGE at fault? Those are different questions, and the
// comment above says so itself ("the degraded rows report the ENVIRONMENT of
// the image … A degraded row that made maintenance fail … would make runtime
// recovery roll back an image that is not at fault"). The trouble is that the
// sentence is true of one CRITICAL row too.
//
// `clamav` is critical because scanning must fail CLOSED (CHAOS-116): a node
// that cannot reach the daemon must not serve unscanned traffic, so the 503 is
// right and does not move. But clamd is a SEPARATE CONTAINER, reached over TCP
// (`-clamav-addr tcp:clamav:3310` in docker-compose.yml), with its own restart
// policy, its own OOM and its own ~250 MB signature load — none of which the
// proxy image can cause or cure. Feeding that verdict to a plane that reacts by
// REPLACING THE IMAGE is how a clamd restart came to put back an older proxy
// (CHAOS-132): the recovery cannot fix the cause, and the node is left running
// an image the operator did not install.
//
// So every critical row also says where its fault lives. The scope changes no
// verdict here — /ready's status code and every row's class are exactly what
// they were — and it changes no maintenance GATE: a failing critical row still
// fails every gate, environment-scoped or not (UPG-901). It is read only by the
// two paths that change an image with NO OPERATOR IN THE LOOP: the runtime
// recovery's trigger and the startup reconcile's resumed gate, which now need
// evidence that implicates the image before they move one.
const (
	// readinessScopeImage: the fault is in this image or its own state, so
	// putting back another image is evidence-based recovery.
	readinessScopeImage = "image"
	// readinessScopeEnvironment: the fault is outside the image — another
	// container, a dependency, the host — so no image change can cure it.
	readinessScopeEnvironment = "environment"
)

// readinessCriticalScope is the fault scope of every CRITICAL row, and of
// exactly those: a degraded or advisory row never gates anything, so it has no
// scope and carries none on the wire.
// TestReadiness_EveryCriticalRowHasAScope keeps this table and the critical
// class in agreement, so a new critical row cannot ship without deciding
// whether an autonomous image change could ever be the right answer to it.
var readinessCriticalScope = map[string]string{
	// The image, or state only this image writes.
	"session_secret":            readinessScopeImage, // this process could not establish its signing secret
	"config_snapshot_validator": readinessScopeImage, // pure code in this image rejects its own identity contract
	"shutdown":                  readinessScopeImage, // this process is leaving; nothing outside it is wrong
	"startup":                   readinessScopeImage, // this process has not finished starting

	// Outside the image.
	"clamav": readinessScopeEnvironment, // a separate container's daemon over TCP (CHAOS-116 keeps the 503)
}

// readinessScopeOf returns the fault scope of row name: empty for any row that
// is not critical, and — fail-closed for the maintenance plane — image for a
// critical row this build has not scoped, which is the scope under which an
// autonomous image change stays permitted exactly as before.
func readinessScopeOf(name string) string {
	if readinessClassOf(name) != readinessCritical {
		return ""
	}
	if s, ok := readinessCriticalScope[name]; ok {
		return s
	}
	return readinessScopeImage
}

// classifyReadiness stamps every row with its class, and every critical row
// with its fault scope, and returns the default verdict: false (not_ready)
// exactly when a critical row fails. The scope never changes the verdict.
func classifyReadiness(checks map[string]*readinessCheck) (ready bool) {
	ready = true
	for name, c := range checks {
		c.Class = readinessClassOf(name)
		c.Scope = readinessScopeOf(name)
		if c.Class == readinessCritical && c.Status == "fail" {
			ready = false
		}
	}
	return ready
}
