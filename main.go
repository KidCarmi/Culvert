// Culvert — Enterprise-grade open source HTTP/HTTPS proxy
// https://github.com/KidCarmi/Culvert
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/obs"
)

// caPassphraseEnv holds the name of the environment variable that supplies the
// CA private-key encryption passphrase. Using an env var keeps the passphrase
// out of CLI history and process listings (shift-left: secrets management).
// This is an env-var name, NOT a credential — the false-positive is suppressed.
const caPassphraseEnv = "CULVERT_CA_PASSPHRASE" // #nosec G101 -- env-var name, not a credential

const logStorePassphraseEnv = "CULVERT_LOG_PASSPHRASE" // #nosec G101 -- env-var name, not a credential

// haTokenEnv supplies the HA standby join token, for the same reason
// caPassphraseEnv exists: the token is the AES-256-GCM key-wrapping passphrase
// for the CLUSTER CA private key in the HA state bundle (see
// controlplane_server.go CAKeyEncrypted), so a reader of it can join as a
// standby, pull the bundle and unwrap that key.
//
// -ha-token was the only channel, which put the value in argv:
// /proc/<pid>/cmdline is readable by any account in the PID namespace, while
// /proc/<pid>/environ is restricted to the process owner. The flag is kept for
// compatibility and still wins when both are set; the env var is what the
// shipped HA compose uses. This is an env-only startup secret with no admin
// API or GUI surface, the same recorded exception the two passphrases above
// take (conventions.md, "UI, configuration and API changes").
const haTokenEnv = "CULVERT_HA_TOKEN" // #nosec G101 -- env-var name, not a credential

var logger *log.Logger

// appLifecycleCtx is the lifecycle context for all background goroutines.
// Cancelled on graceful shutdown. Exposed at package level so that API
// handlers (e.g. enabling CP mode at runtime) can start background tasks.
var appLifecycleCtx context.Context

var appLifecycleCancel context.CancelFunc

// blFeedSyncer is the process-wide blocklist feed syncer, set in main().
var blFeedSyncer *BlocklistSyncer

var clusterDBPathGlobal string // persisted cluster state path, set at startup

// dataDir is the base directory for persisted runtime state (node groups, bandwidth policies, etc.).
var dataDir = "/data"

// startupState carries locals across the extracted init functions so each
// one stays a simple `initX(s *startupState)` call. Private, plain struct,
// no methods — purely a mechanical scope-crossing device introduced by
// PR2's main() extraction.
type startupState struct {
	// clusterActivation is the late half of cluster start-up, produced by
	// initClusterIdentity and run once by activateClusterRoles.
	clusterActivation *clusterActivation
	// ── CLI flag pointers (all set in parseFlags) ─────────────────────────
	configPath               *string
	proxyPort                *int
	uiPortFlag               *int
	user                     *string
	pass                     *string
	blockFile                *string
	logFilePath              *string
	logMaxMB                 *int
	tlsCert                  *string
	tlsKey                   *string
	rateLimitRPM             *int // -rate-limit (deprecated alias; see rateLimitRPMCanonical)
	rateLimitRPMCanonical    *int // -rate-limit-rpm (canonical; terminology governance T-29)
	rateLimitRPMFlagSet      bool // true iff -rate-limit was explicitly passed (flag.Visit; distinguishes an explicit 0 from "not passed" — see loadFileConfigAndFlags)
	rateLimitRPMCanonicalSet bool // true iff -rate-limit-rpm was explicitly passed
	ipMode                   *string
	socks5Port               *int
	socks5Bind               *string
	metricsTok               *string
	cpGRPCAddr               *string
	cpGRPCCert               *string
	cpGRPCKey                *string
	cpGRPCCA                 *string
	haJoin                   *string
	haToken                  *string
	haAutoFailover           *bool
	haEtcdEndpoints          *string
	haEtcdCert               *string
	haEtcdKey                *string
	haEtcdCA                 *string
	haLeaseTTL               *int
	dpCPAddr                 *string
	dpNodeID                 *string
	dpCert                   *string
	dpKey                    *string
	dpCA                     *string
	policyFile               *string
	caPath                   *string
	auditLog                 *string
	requestLogPath           *string
	requestLogMaxMB          *int
	syslogAddr               *string
	syslogFormat             *string
	otlpEndpoint             *string
	uiAllowIP                *string
	trustedProxyCIDRs        *string
	sessionHrs               *int
	geoIPDB                  *string
	clamavAddr               *string
	yaraRulesDir             *string
	threatFeedDB             *string
	uiUsersFile              *string
	fileProfilesFile         *string
	idpProfilesFile          *string
	uiNoTLS                  *bool
	catFeedDB                *string
	catFeedURL               *string
	catSyncIntvl             *string
	enrollURL                *string
	clusterDB                *string
	clusterInsecureFlag      *bool
	revocationsFile          *string
	scanSvcListen            *string
	scanSvcURL               *string
	updaterURLFlag           *string // deprecated: legacy updater removed; parsed-but-ignored
	updaterURLAllowFlag      *string // deprecated: legacy updater removed; parsed-but-ignored
	uiSANsFlag               *string
	trustFwdHeaders          *bool
	resetPwUser              *string
	supportBundleOut         *string
	backupOut                *string
	backupEncrypt            *bool
	restoreIn                *string
	restoreMode              *string
	restoreConfirm           *confirmFlag
	prepareDowngrade         *bool
	downgradeTargetSchema    *int
	restoreAcceptDPReenroll  *bool
	restoreAllowCounterRB    *bool
	listLeftovers            *bool
	cleanupLeftovers         *bool
	cleanupOlderThan         *string
	cleanupKeepLast          *int
	listBackups              *bool
	listBackupsDir           *string
	printDataEpoch           *bool
	cdrEnabledFlag           *bool
	cdrEndpointFlag          *string
	cdrFailModeFlag          *string
	cdrProfileFlag           *string
	cdrModeFlag              *string
	cdrTimeoutFlag           *int
	cdrMaxSizeFlag           *int
	cdrFingerprintFlag       *string
	cdrCertsDirFlag          *string

	// ── Derived locals shared across init functions ──────────────────────
	fc             *FileConfig
	pPort          int
	uPort          int
	socks5PortVal  int    // resolved in loadFileConfigAndFlags; reused by initSOCKS5 and validatePortCollisions
	socks5BindVal  string // resolved + validated in loadFileConfigAndFlags; "" = all interfaces (the historical default)
	lPath          string
	blPath         string
	lMaxMB         int
	authU          string
	authP          string
	cert           string
	key            string
	rlRPM          int
	ipModeVal      string
	enrolledConfig *dpEnrollmentConfig
	geoDBVal       string

	// ── Shutdown handles (carried to runProxyUntilShutdown) ──────────────
	logCloser       interface{ Close() error }
	rlCleanupCancel context.CancelFunc
	feedSyncer      *FeedSyncer
	scanSvc         *ScanService
	adminUISrv      *http.Server      // P1.1 / S4.AdminUI: graceful shutdown handle
	socks5Srv       *socks5Supervisor // P1.5 / S4.SOCKS5: listener-close shutdown handle (CHAOS-66: the supervisor owns bind→serve→rebind)

	// hitCounterSaverDone closes once the hit-counter saver goroutine has made
	// its on-cancel save and exited; hitCountersPath is the file it writes.
	// The hit-counter-flush shutdown hook waits on the first and then saves
	// to the second. Nil/empty when the saver never started.
	hitCounterSaverDone <-chan struct{}
	hitCountersPath     string
}

// main is the composition root: process-level preconditions (argv, data dir,
// single-writer lock, file config, logger, lifecycle context), then the ONE
// ordered start-up sequence (runStartupSequence), then serving until shutdown.
func main() {
	// Positional subcommand: `culvert bootstrap-resolve ...` fetches + verifies the
	// signed release catalog and emits the fresh-install decision, then exits. It
	// must run BEFORE the global flag set is defined (it is not a flag).
	maybeRunBootstrapResolve(os.Args)
	// Positional subcommand: `culvert policy-check <file>...` lists every rule
	// this version would refuse (the POL-005 upgrade preflight), then exits.
	maybeRunPolicyPreflight(os.Args)

	// PR-C1: the persisted-state root (default /data) is resolved ONCE from
	// CULVERT_DATA_DIR before the flag set and before any one-shot command,
	// so every consumer of dataDir sees one value for the life of the process.
	applyDataDirFromEnv()

	s := &startupState{}
	parseFlags(s)
	// CHAOS-122: refuse an argv flag.Parse could not fully consume. Go's flag
	// package stops at the first non-flag token and silently drops every flag
	// after it, so this is the difference between a loud refusal and a process
	// that boots with those settings at their defaults while reporting healthy
	// (CHAOS-121a was one instance of the class). BEFORE the one-shot dispatch
	// and therefore before anything touches dataDir: a rejected argv changes
	// nothing on disk. Exit 2 is the flag package's own usage-error code, which
	// runBootstrapResolve already returns for the same class. See argv_guard.go.
	if err := checkPositionalArgs(s); err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: %v\n", err)
		os.Exit(2)
	}
	handleOneShotCommands(s)
	// RISK-005: refuse to boot on a data dir left missing by a restore commit
	// that was killed mid-rename (would otherwise start empty + silently lose
	// data). Runs AFTER the one-shots so --list/--cleanup-restore-leftovers and
	// --restore can still operate on the orphaned state.
	if err := checkInterruptedRestore(dataDir); err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: %v\n", err)
		os.Exit(1)
	}
	// CHAOS-103: take the single-writer lock on the persisted-state root before
	// anything writes to it, and refuse the boot when a LIVE process already
	// holds it. Same slot and same mechanism as the refusal above, for the same
	// reasons: after the one-shots (so --list/--restore still reach an orphaned
	// directory) and before initLogger (whose rotation can rename a log file the
	// other process is still writing to). Only a positively identified holder
	// refuses; an unobservable lock state degrades with a notice emitted once the
	// application logger exists. See datadir_writer_lock.go.
	if err := checkDataDirSingleWriter(dataDir); err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: %v\n", err)
		os.Exit(1)
	}
	// An in-place restore that did not commit is undone here, before anything
	// reads the data directory and only while this process holds the
	// single-writer lock taken just above (restore_inplace.go).
	if err := recoverInPlaceRestoreAtBoot(dataDir, dataDirWriterLockHandle != nil); err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: %v\n", err)
		os.Exit(1)
	}
	setInsecureFlag(s)
	runEnrollmentMode(s)
	loadFileConfigAndFlags(s)
	initUIExtras(s)
	initLogger(s)
	logDataDirWriterLockNotice() // CHAOS-103: an undetermined single-writer lock, now loggable
	checkDataEpochAtBoot()       // ADR-0062 slice 6a: before any store loads; never lowers the marker
	if dataDirOverridden() {
		logger.Printf("DataDir: persisted-state root set by %s: %s", dataDirEnv, dataDir)
	}
	initMemoryBackstop() // P0-2: soft GOMEMLIMIT so a large config-apply degrades to GC, not OOM
	initLifecycleContext(s)
	defer appLifecycleCancel() // kept in main() for panic safety; initLifecycleContext only creates the context.

	proxySrv := runStartupSequence(s)
	quit, _ := installSignalHandlers(s)
	runProxyUntilShutdown(s, proxySrv, quit)
}

// runStartupSequence is the ONE ordered start-up sequence: every init slice,
// in the order the process depends on, from the first store to the last
// listener. main() calls it and nothing else does; the real-binary start-up
// tests (startup_sequence_binary_test.go) therefore exercise exactly this
// order, and startup_sequence_order_test.go pins its phases structurally:
//
//	Phase 1  node services and cluster IDENTITY (who this node is, what it trusts)
//	Phase 2  every configuration store, loaded and bound to its file, then the
//	         cross-store reconciliations
//	Phase 3  role ACTIVATION (control-plane publish+bind+HA resume, standby
//	         join, data-plane last-good replay + polling)
//	Phase 4  traffic gates and listeners
//
// The order is load-bearing throughout, which is why this is a flat list of
// statements rather than a table: the reader sees the sequence the process
// runs. Returns the started proxy server for the serve loop.
//
//nolint:funlen // single-pass boot orchestration; splitting hides the startup order
func runStartupSequence(s *startupState) *http.Server {
	// ── Phase 1: node services and cluster identity ─────────────────────────
	// From here until markNodeReady the node is LIVE and NOT READY
	// (node_lifecycle.go): a control plane's early listener, bound by
	// initClusterIdentity, answers every peer "starting".
	enterStartupIdentityPhase()
	initAuth(s)
	// Durable Authentication Posture (ADR-0063): open the marker BEFORE any
	// path that can activate a proxy identity provider (registry load, legacy
	// providers, cluster snapshots); the missing-marker migration completes in
	// loadPersistentAdminState once every source of evidence is loaded.
	initProxyAuthPosture(proxyAuthPosturePath())
	initSession(s)
	initObservability(s)
	initLogStore(s)
	initGeoIP(s)
	initUIAccessPolicy(s)
	initPAC(s)
	initLegacyAuthProviders(s)
	initMetricsToken(s)
	// Cluster IDENTITY only (cluster_startup.go): node identity, cluster DB,
	// cluster CA, HA lease arming, a data plane's role claim. The role does
	// not start acting until activateClusterRoles, after the stores below.
	initClusterIdentity(s)

	// ── Phase 2: configuration stores, then cross-store reconciliation ──────
	enterStartupStoresPhase()
	// Configuration-store generation tracking (config_store_generations.go)
	// arms FIRST: background writers start inside this phase (the threat
	// feed syncer in initScanning, the blocklist feeds in
	// initBackgroundServices), and a change they make before arming would
	// go uncounted. A store load is not a mutation, so arming before the
	// loads records nothing spurious.
	armConfigStoreGenerations()
	initConnAndRateLimit(s)
	initBlocklist(s)
	initRootCA(s)
	initPolicy(s)
	initURLCategories(s)
	initFileBlocking(s)
	// 2D-A/2D-C rename recovery: ONE pass, and its position is load-bearing —
	// every store it reads must already be loaded: policy + draft (initPolicy),
	// category groups + decryption profiles (initURLCategories), and file
	// profiles (initFileBlocking — the 2D-C final correction: running before it
	// reconciled FileProfileID names against an EMPTY store, so a crashed
	// rename's stale display name survived every restart). Converges any
	// denormalized object display names a crashed/failed rename left stale
	// (the stable object-link IDs kept enforcement correct throughout). No-op —
	// no write, no version movement — on a clean boot. Runs long before any
	// listener starts (startUI / startProxy come after the init block).
	reconcileObjectRefNames()
	// POL-008: report stored rules whose category / category-group reference
	// no category authority resolves. Here, not in PolicyStore.Load: the
	// authorities (catStore, groups, effective view, community DB) load in
	// initURLCategories, AFTER initPolicy — judging at Load would report every
	// category reference as dangling. Read-only; enforcement is unchanged.
	armUnresolvedCategoryRefReporting()
	initSSLBypassAndDPI(s)
	initH2InspectServer() // PR3d: eager-build the shared graceful-shutdown H2 server
	initRewriteAndDefaultAction(s)
	initScanning(s)
	// CLU-010 seeded-configuration adoption (seeded_adoptions.go): after
	// every seeding step above (URL categories, file blocking, SSL bypass
	// and DPI, the threat feed), load the adoption provenance and re-prove
	// an adopted list whose store keeps no file.
	initSeededAdoptions(s)
	initUpstreamProxy(s)
	initCDR(s)
	initMTLSAndOCSP(s)
	initBackgroundServices(s)
	initSOCKS5(s)
	initPersistentAdminState(s)
	initPolicyLearning(s)  // ADR-0025: disabled-by-default advisory learning engine (governed via AdminSettings; no SWG effect when off)
	initMCPRuntime(s)      // PR-5: disabled-by-default MCP listener runtime (no SWG effect when off)
	initMCPToolTrust(s)    // ADR-0034: disabled-by-default tool-trust store + catalog Usable projection. MUST run after initMCPRuntime (needs the published inventory) and BEFORE initMCPRollout, whose restore() runs the Shadow preflight that reads catalog.Usable — otherwise a valid persisted Shadow rollout is clamped to Disabled every restart before approved tools are re-promoted.
	initMCPRollout(s)      // PR-11: disabled-by-default rollout composition (Gateway/Management isolated)
	initMCPDistribution(s) // PR-12: disabled-by-default DP applier composition (after rollout state is restored)
	loadReleaseManagement(resolveReleaseStartupConfig())
	// Every configuration store is bound to its file: register those files
	// with the config durability ledger (storage_ledger_targets.go) before
	// the activation, whose standby/data-plane replay writes them.
	registerConfigLedgerTargets()

	// ── Phase 3: role activation ────────────────────────────────────────────
	// Every store CurrentConfigSnapshot captures, and every store a snapshot
	// apply writes into, is loaded and bound to its file above. Only now does
	// a control plane publish + bind + resume HA leadership, a standby join
	// its leader, and a data plane replay its last-good snapshot and start
	// polling. Nothing may be added between here and the stores that loads or
	// reconciles configuration (TestStartupSequence_* enforce both directions).
	enterStartupActivationPhase()
	activateClusterRoles(s)
	// A data plane's last-good replay replaced the rulebase, and a replaced
	// rule starts with fresh, zeroed counter cells: put the persisted hit
	// history back before anything can save or serve them.
	restoreHitCountsAfterActivation()
	// 2F-B (C1): complete the post-commit effects of any PAC publish/rollback
	// that was proven committed but not fully recorded when the previous
	// process stopped (config version, cluster publication, success audit,
	// terminal record). It runs AFTER the activation — where it ran before
	// the activation moved behind the stores — because one of those effects is
	// a cluster publication, and nothing publishes before the role is active
	// (publishCurrentConfigSnapshot). Every store the config version captures
	// is loaded above; the loader itself (initPAC) only settled the
	// node-local half.
	pacReconcileAllLifecycles()
	// Stores loaded, role active, reconciliation complete: the node is READY.
	markNodeReady()

	// ── Phase 4: traffic gates and listeners ────────────────────────────────
	// After the activation, so neither SOCKS5 nor the proxy serves before a
	// data plane's last-good replay: the SOCKS5 pre-posture gate (its socket
	// has been bound since initSOCKS5), the admin UI, then the proxy listener.
	// Known exception: the MCP runtime listener (initMCPRuntime, off by
	// default) binds in phase 2 and enforces its own durable local state.
	openTrafficGates()
	startAdminUI(s)
	return buildAndStartProxyServer(s)
}

// parseFlags reads every CLI flag into the shared startup state.
func parseFlags(s *startupState) {
	// ── CLI flags ────────────────────────────────────────────────────────────
	s.configPath = flag.String("config", "", "Path to config.yaml (optional)")
	s.proxyPort = flag.Int("port", 0, "Proxy port (overrides config)")
	s.uiPortFlag = flag.Int("ui-port", 0, "Web UI port (overrides config)")
	s.user = flag.String("user", "", "Basic auth username")
	s.pass = flag.String("pass", "", "Basic auth password")
	s.blockFile = flag.String("blocklist", "", "Blocklist file path")
	s.logFilePath = flag.String("logfile", "", "Log file path")
	s.logMaxMB = flag.Int("log-max-mb", 0, "Log rotation size in MB (default 50; overrides config)")
	s.tlsCert = flag.String("tls-cert", "", "TLS cert file for UI (optional)")
	s.tlsKey = flag.String("tls-key", "", "TLS key file for UI (optional)")
	s.rateLimitRPM = flag.Int("rate-limit", 0, "Max requests/min per IP (0=off). Deprecated: use -rate-limit-rpm")
	s.rateLimitRPMCanonical = flag.Int("rate-limit-rpm", 0, "Max requests/min per IP (0=off); canonical flag, matches rate_limit_rpm on every other surface")
	s.ipMode = flag.String("ip-filter-mode", "", "IP filter mode: allow|block (empty=off)")
	s.socks5Port = flag.Int("socks5-port", 0, "SOCKS5 proxy port (0=disabled)")
	s.socks5Bind = flag.String("socks5-bind", "", "IP address to bind the SOCKS5 listener to, e.g. 127.0.0.1 (empty=all interfaces; hostnames rejected)")
	s.metricsTok = flag.String("metrics-token", "", "Bearer token for /metrics (empty=open)")
	s.cpGRPCAddr = flag.String("cp-grpc-addr", "", "ControlPlane gRPC listen addr e.g. :50051 (empty=off)")
	s.cpGRPCCert = flag.String("cp-grpc-cert", "", "ControlPlane gRPC TLS cert (mTLS)")
	s.cpGRPCKey = flag.String("cp-grpc-key", "", "ControlPlane gRPC TLS key")
	s.cpGRPCCA = flag.String("cp-grpc-ca", "", "ControlPlane gRPC CA for mTLS client validation")
	s.haJoin = flag.String("ha-join", "", "HA standby: leader CP gRPC address to sync from (e.g. cp1:50051)")
	s.haToken = flag.String("ha-token", "", "HA standby: authentication token (from leader's deploy command)")
	s.haAutoFailover = flag.Bool("ha-auto-failover", false, "HA: allow the standby to self-promote on leader loss. DEFAULT OFF — 2-node active/passive has no witness, so unattended auto-promotion can split-brain (ADR-0004/RISK-001). Off = manual failover. With -ha-etcd-endpoints the fencing lease arbitrates instead and this flag is ignored (ADR-0005).")
	s.haEtcdEndpoints = flag.String("ha-etcd-endpoints", "", "HA fencing lease: comma-separated etcd endpoints (e.g. https://etcd1:2379). Enables SAFE automatic failover — every path to leadership is lease-arbitrated (ADR-0005). Empty = legacy manual failover.")
	s.haEtcdCert = flag.String("ha-etcd-cert", "", "HA fencing lease: client certificate for etcd mTLS")
	s.haEtcdKey = flag.String("ha-etcd-key", "", "HA fencing lease: client key for etcd mTLS")
	s.haEtcdCA = flag.String("ha-etcd-ca", "", "HA fencing lease: CA certificate to validate the etcd server")
	s.haLeaseTTL = flag.Int("ha-lease-ttl", 0, "HA fencing lease TTL in seconds (failover latency ≈ TTL; minimum 3; 0 = cluster.lease_ttl_seconds from config, or 10)")
	s.dpCPAddr = flag.String("dp-cp-addr", "", "DataPlane: ControlPlane gRPC addr to connect to (comma-separated for HA failover)")
	s.dpNodeID = flag.String("dp-node-id", "", "DataPlane: node identifier (default=hostname)")
	s.dpCert = flag.String("dp-cert", "", "DataPlane gRPC client TLS cert")
	s.dpKey = flag.String("dp-key", "", "DataPlane gRPC client TLS key")
	s.dpCA = flag.String("dp-ca", "", "DataPlane gRPC CA cert")
	s.policyFile = flag.String("policy", "", "Policy rules JSON file path")
	s.caPath = flag.String("ca-path", "", "Path to persist encrypted Root CA bundle (optional)")
	s.auditLog = flag.String("audit-log", "", "Persistent audit log file path (JSONL, appended)")
	s.requestLogPath = flag.String("request-log", "", "Persistent request log file path (JSONL, rotated)")
	s.requestLogMaxMB = flag.Int("request-log-max-mb", 0, "Request log rotation size in MB (default 100; overrides config)")
	s.syslogAddr = flag.String("syslog", "", "Remote syslog addr e.g. udp://10.0.0.1:514 or tcp://host:601")
	s.syslogFormat = flag.String("syslog-format", "", "Syslog message format: rfc3164 (default) or rfc5424")
	s.otlpEndpoint = flag.String("otlp-endpoint", "", "OTLP/HTTP collector base URL for metrics and traces export (e.g. https://otlp.example.com:4318); a collector at a private address is refused")
	s.uiAllowIP = flag.String("ui-allow-ip", "", "Comma-separated CIDRs/IPs allowed to access admin UI (empty=all)")
	s.trustedProxyCIDRs = flag.String("trusted-proxy-cidrs", "", "Comma-separated CIDRs/IPs of reverse proxies whose X-Forwarded-For is trusted for admin-UI client-IP (empty=never trust XFF)")
	s.sessionHrs = flag.Int("session-timeout", 0, "Admin UI session lifetime in hours (1-168, 0=default 8h)")
	s.geoIPDB = flag.String("geoip-db", "", "Path to a country MMDB database, e.g. GeoLite2-Country.mmdb (empty=GeoIP disabled)")
	s.clamavAddr = flag.String("clamav-addr", "", "ClamAV address: unix:/run/clamav/clamd.sock or tcp:host:port")
	s.yaraRulesDir = flag.String("yara-rules-dir", "", "Directory containing *.yar/*.yara YARA rule files")
	s.threatFeedDB = flag.String("threat-feed-db", "", "Path for persisted threat feed JSON database")
	s.uiUsersFile = flag.String("ui-users-file", "", "Path to persist admin UI users across restarts (e.g. /data/ui_users.json)")
	s.fileProfilesFile = flag.String("fileprofiles-file", "", "Path to persist file extension profiles (e.g. /data/fileprofiles.json)")
	s.idpProfilesFile = flag.String("idp-profiles-file", "", "Path to persist IdP profiles (OIDC/SAML SSO) across restarts (e.g. /data/idp_profiles.json); overrides proxy.idp_profiles_file")
	s.uiNoTLS = flag.Bool("ui-no-tls", false, "Disable auto self-signed TLS; serve admin UI over plain HTTP")
	s.catFeedDB = flag.String("cat-feed-db", "", "Directory for BadgerDB URL category community feed (empty=disabled)")
	s.catFeedURL = flag.String("cat-feed-url", "", "Override URL for the UT1 category tarball (default: UT1 Capestat)")
	s.catSyncIntvl = flag.String("cat-sync-interval", "24h", "How often to re-sync the URL category feed (e.g. 12h, 24h)")
	s.enrollURL = flag.String("enroll", "", "Enrollment URL from Control Plane (e.g. culvert://enroll/host:50051/TOKEN?ca-fp=sha256:...)")
	s.clusterDB = flag.String("cluster-db", "", "Path to persist cluster state (e.g. /data/cluster.json)")
	s.clusterInsecureFlag = flag.Bool("cluster-insecure", false, "Allow insecure (non-TLS) gRPC for development — NEVER use in production")
	s.revocationsFile = flag.String("revocations-file", "", "Path to persist session revocations across restarts (e.g. /data/revocations.json)")
	s.scanSvcListen = flag.String("scan-svc-listen", "", "Run as scan microservice sidecar on this address (e.g. :8484)")
	s.scanSvcURL = flag.String("scan-svc-url", "", "Remote scan service URL (e.g. http://scan-svc:8484) — disables local ClamAV/YARA")
	s.updaterURLFlag = flag.String("updater-url", "", "deprecated: legacy updater sidecar removed; flag accepted but ignored")
	s.updaterURLAllowFlag = flag.String("updater-url-allowlist", "", "deprecated: legacy updater sidecar removed; flag accepted but ignored")
	s.uiSANsFlag = flag.String("ui-san", "", "Additional TLS SANs for self-signed cert (comma-separated IPs/hostnames)")
	s.trustFwdHeaders = flag.Bool("trust-forwarded-headers", false, "Trust X-Forwarded-* headers (enable when behind reverse proxy)")
	s.resetPwUser = flag.String("reset-password", "", "Reset admin password and exit (format: username:newpassword)")
	s.supportBundleOut = flag.String("support-bundle", "", "Write a redacted csb/1 support bundle to the given path and exit; runs headless (no server) over the minimal L0 collector set (M1 recovery one-shot)")
	s.backupOut = flag.String("backup", "", "Pack /data into a tar.gz at the given path and exit (D1.3a)")
	s.backupEncrypt = flag.Bool("encrypt", false, "Encrypt the --backup tarball with AES-256-GCM (D1.4); requires "+backupPassphraseEnv+" env var. Lose the passphrase, lose the backup.")
	s.restoreIn = flag.String("restore", "", "Validate a backup tarball and print restore plan (dry-run; D1.3b.1)")
	s.restoreMode = flag.String("mode", "", "Restore mode: full | trust-root-only | state-only (D1.3b.2a; default: full)")
	s.restoreConfirm = &confirmFlag{}
	flag.Var(s.restoreConfirm, "confirm", "Commit the restore destructively (D1.3b.2b) or the leftover cleanup; for --prepare-downgrade, --confirm <word> carries the Tier-3 confirmation word printed by the dry-run. Without --confirm every one of these is a dry-run.")
	s.prepareDowngrade = flag.Bool("prepare-downgrade", false, "Rewrite admin_settings.json for the frozen predecessor binary (unseals parent-proxy credentials into the legacy list, removes upstream_proxies_v2) and exit; dry-run unless --confirm <word> (2F-D)")
	s.downgradeTargetSchema = flag.Int("target-schema", 0, "Target admin-settings schema for --prepare-downgrade (only the frozen predecessor's schema is supported) (2F-D)")
	s.restoreAcceptDPReenroll = flag.Bool("accept-dp-reenrollment", false, "Acknowledge that restoring will require enrolled DPs to re-enroll (D1.3b.2a/b)")
	s.restoreAllowCounterRB = flag.Bool("allow-counter-rollback", false, "Acknowledge that restoring will roll back TOTP counters for some users (D1.3b.2a/b)")
	s.listLeftovers = flag.Bool("list-restore-leftovers", false, "List restore leftover .bak/.staging dirs (siblings of dataDir) and exit (D1.3c)")
	s.cleanupLeftovers = flag.Bool("cleanup-restore-leftovers", false, "Plan/execute cleanup of restore leftover .bak/.staging dirs and exit; dry-run unless --confirm is set (D1.3c)")
	s.cleanupOlderThan = flag.String("older-than", "", "Cleanup filter: only candidates older than this duration (strict time.ParseDuration syntax, e.g. 168h, 720h) (D1.3c)")
	s.cleanupKeepLast = flag.Int("keep-last", 0, "Cleanup filter: always keep the N newest .bak directories; .staging is unaffected (D1.3c)")
	s.listBackups = flag.Bool("list-backups", false, "List backup archives in --backup-dir (default /backup) as a JSON array on stdout and exit (D1.6b)")
	s.listBackupsDir = flag.String("backup-dir", "/backup", "Directory scanned by --list-backups; must be an absolute path (D1.6b)")
	s.printDataEpoch = flag.Bool("print-data-epoch", false, "Print the data directory's data epoch and this build's readable range as JSON and exit (ADR-0062 slice 6a)")
	// CDR / Sluice integration (Phase 1: single-instance client with TOFU pinning).
	s.cdrEnabledFlag = flag.Bool("cdr-enabled", false, "Enable Sluice CDR integration (strip macros/JS/OLE from downloads)")
	s.cdrEndpointFlag = flag.String("cdr-endpoint", "", "Sluice gRPC endpoint (e.g. sluice:8443)")
	s.cdrFailModeFlag = flag.String("cdr-fail-mode", "", "Behaviour when Sluice is unreachable: open (default) | closed")
	s.cdrProfileFlag = flag.String("cdr-default-profile", "", "Sanitization profile name sent when no policy matches (default: \"default\")")
	s.cdrModeFlag = flag.String("cdr-default-mode", "", "Default Mode: ENFORCE (default) | REPORT_ONLY | BYPASS_WITH_REPORT")
	s.cdrTimeoutFlag = flag.Int("cdr-timeout-sec", 0, "Per-file CDR deadline in seconds (>=30, default 35)")
	s.cdrMaxSizeFlag = flag.Int("cdr-max-file-size-mb", 0, "Reject CDR payloads larger than this (default 50 MB)")
	s.cdrFingerprintFlag = flag.String("cdr-server-fingerprint", "", "TOFU-pinned SHA-256 of Sluice's server cert (hex; 'sha256:' prefix optional)")
	s.cdrCertsDirFlag = flag.String("cdr-certs-dir", "", "Directory holding Sluice mTLS client bundle (ca.pem, client.pem, client.key)")
	flag.Parse()
	// firstNonZero (used throughout loadFileConfigAndFlags) cannot tell an
	// explicit "0" apart from a flag the operator never passed — every
	// "0=off" CLI flag in this program shares that limitation. For the two
	// rate-limit flags specifically that ambiguity is load-bearing (the
	// canonical -rate-limit-rpm must be able to explicitly disable a
	// nonzero -rate-limit/config.yaml value during a migration window, PR
	// #1504 review), so their presence is tracked separately via
	// flag.Visit, which iterates only flags that were actually set.
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "rate-limit":
			s.rateLimitRPMFlagSet = true
		case "rate-limit-rpm":
			s.rateLimitRPMCanonicalSet = true
		}
	})
}

// refuseOneShotOnUnfinishedRestore stops a one-shot that reads or rewrites the
// data directory while an in-place restore is unfinished: it would archive or
// rewrite content that is neither the previous state nor the restored one, and
// exit 0. The restore, leftover and backup-listing one-shots are not routed
// through here; they are how that state is inspected and resolved.
func refuseOneShotOnUnfinishedRestore(what string) {
	if err := refuseOnUnfinishedInPlaceRestore(dataDir, what); err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: %v\n", err)
		os.Exit(1)
	}
}

// handleOneShotCommands handles one-shot CLI commands that exit before starting the proxy.
//
// distinct os.Exit semantics and its own error reporting. Splitting per
// branch into helpers would scatter the exit codes and obscure the
// dispatcher shape — readability beats the metric here.
//
//nolint:cyclop,gocognit // Flat one-shot dispatch table: each branch has
func handleOneShotCommands(s *startupState) {
	// ── One-shot: recovery support bundle (M1) — headless, no server ──────
	if *s.supportBundleOut != "" {
		refuseOneShotOnUnfinishedRestore("support bundle")
		if err := runSupportBundleCommand(*s.supportBundleOut); err != nil {
			fmt.Fprintf(os.Stderr, "Support bundle error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// ── One-shot: backup/export (D1.3a unencrypted; D1.4 encrypted) ───────
	if *s.backupOut != "" {
		refuseOneShotOnUnfinishedRestore("backup")
		if err := runBackupCommand(s); err != nil {
			fmt.Fprintf(os.Stderr, "Backup error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// ── One-shot: prepare-downgrade (2F-D, C10) — dry-run unless --confirm <word> ──
	if *s.prepareDowngrade {
		refuseOneShotOnUnfinishedRestore("prepare-downgrade")
		if err := runPrepareDowngradeCommand(s, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "Prepare-downgrade error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// ── One-shot: restore (D1.3b.1 dry-run + D1.3b.2a analyzer + D1.3b.2b commit) ─
	//nolint:nestif // Same one-shot dispatch shape as --reset-password
	// and --backup; flattening into helpers would scatter the dry-run
	// vs commit branching and obscure the os.Exit semantics.
	if *s.restoreIn != "" {
		passphrase := os.Getenv(caPassphraseEnv)
		mode, merr := parseRestoreMode(*s.restoreMode)
		if merr != nil {
			fmt.Fprintf(os.Stderr, "Restore validation error: %v\n", merr)
			os.Exit(1)
		}
		opts := restoreOpts{
			Mode:                 mode,
			AcceptDPReenrollment: *s.restoreAcceptDPReenroll,
			AllowCounterRollback: *s.restoreAllowCounterRB,
			BackupPassphrase:     os.Getenv(backupPassphraseEnv),
		}
		if s.restoreConfirm.Bool() {
			if err := runRestoreCommit(*s.restoreIn, dataDir, passphrase, opts); err != nil {
				fmt.Fprintf(os.Stderr, "Restore commit error: %v\n", err)
				os.Exit(1)
			}
		} else {
			if err := runRestoreDryRun(*s.restoreIn, dataDir, passphrase, opts); err != nil {
				fmt.Fprintf(os.Stderr, "Restore validation error: %v\n", err)
				os.Exit(1)
			}
		}
		os.Exit(0)
	}
	// ── One-shot: list restore leftovers (D1.3c) ───────────────────────────
	if *s.listLeftovers {
		if err := runListLeftovers(dataDir); err != nil {
			fmt.Fprintf(os.Stderr, "List leftovers error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// ── One-shot: list backup archives (D1.6b) ─────────────────────────────
	if *s.listBackups {
		if err := runListBackups(*s.listBackupsDir, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "List backups error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// ── One-shot: data epoch (ADR-0062 slice 6a) — read-only ───────────────
	if *s.printDataEpoch {
		refuseOneShotOnUnfinishedRestore("data epoch")
		if err := runPrintDataEpoch(os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "Data epoch error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// ── One-shot: cleanup restore leftovers (D1.3c) ────────────────────────
	if *s.cleanupLeftovers {
		if err := runCleanupCommand(s); err != nil {
			fmt.Fprintf(os.Stderr, "Cleanup error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// ── One-shot: password reset (Finding 5.1) ─────────────────────────────
	if *s.resetPwUser != "" {
		if err := runResetPasswordCommand(s); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

// runResetPasswordCommand handles the --reset-password one-shot admin
// recovery command (Finding 5.1). Extracted so the dispatch table in
// handleOneShotCommands stays flat, matching the run*Command convention
// used by --backup/--restore/--cleanup-restore-leftovers.
func runResetPasswordCommand(s *startupState) error {
	parts := strings.SplitN(*s.resetPwUser, ":", 2)
	if len(parts) != 2 || parts[0] == "" || len(parts[1]) < 8 {
		return fmt.Errorf("usage: --reset-password username:newpassword (min 8 chars)")
	}
	// One-shots run before initLogger, and the roster loader logs through the
	// package logger on its missing-file and residual-quarantine paths. Without
	// this, --reset-password panicked on a nil logger exactly when the roster is
	// absent or a .corrupt.* sibling sits beside it — the states this break-glass
	// exists to repair. Same guard as maybeRunBootstrapResolve.
	if logger == nil {
		logger = log.New(os.Stderr, "", 0)
	}
	release, err := takeResetPasswordWriterLock(dataDir)
	if err != nil {
		return err
	}
	defer release()
	usersPath := *s.uiUsersFile
	if usersPath == "" {
		usersPath = filepath.Join(dataDir, "ui_users.json")
	}
	cfg.SetUIUsersFile(usersPath)
	if err := cfg.LoadUIUsersFile(); err != nil {
		// A missing file loads as nil (first-run case, handled below by
		// SetUIUser creating the roster from scratch). CHAOS-05 quarantines
		// present-but-corrupt JSON by moving the bad file aside BEFORE
		// returning its parse error, so nothing left at usersPath means the
		// failure was already handled and starting fresh is the intended
		// recovery. Anything still present at usersPath here is an
		// UNRESOLVED load failure — wrong file ownership after an image
		// upgrade (the container runs as the non-root "proxy" user), a
		// bind-mount source that resolved to the wrong file type, a
		// transient I/O fault — and must never be silently overwritten:
		// SetUIUser+SaveUIUsersFile below would replace an intact roster
		// with a single freshly-created admin, destroying every other
		// admin/operator/viewer account and TOTP enrollment for good.
		//
		// Proceed ONLY when Lstat itself affirmatively proves usersPath is
		// gone (os.IsNotExist). Any other Lstat outcome — the path exists,
		// or Lstat fails for its own reason (e.g. a transient EIO, or an
		// ENOTDIR from a path component that resolved to the wrong file
		// type) — is not proof of absence, so it must abort too: falling
		// through here would still risk destroying an intact roster once
		// storage recovers and the save below succeeds (Codex review).
		if _, statErr := os.Lstat(usersPath); !os.IsNotExist(statErr) {
			return fmt.Errorf("refusing to reset password: %s failed to load (%w) and its presence could not be ruled out (stat: %v); fix the underlying issue (permissions, file type) and retry — proceeding would risk destroying the existing admin roster", usersPath, err, statErr)
		}
	}
	if err := cfg.SetUIUser(parts[0], parts[1], RoleAdmin); err != nil {
		return fmt.Errorf("error: %w", err)
	}
	// SEC-TOTP-1: --reset-password is the documented break-glass for a lost
	// admin credential (GAP-IAM-01: host/container shell is the ONLY admin
	// recovery path), and it has always dropped the account's TOTP enrollment as
	// a side effect of SetUIUser replacing the roster record. An operator who
	// has lost the authenticator as well as the password needs that, so the
	// behaviour is kept EXACTLY — but SetUIUser no longer removes a second
	// factor on any path, so the removal is now explicit here and, unlike
	// before, ANNOUNCED. This is the one place a second factor may be dropped
	// without proving possession of it; it requires host access and it says so.
	clearedTOTP := cfg.UserHasTOTP(parts[0])
	if clearedTOTP {
		cfg.ClearTOTP(parts[0])
	}
	if err := cfg.SaveUIUsersFile(); err != nil {
		return fmt.Errorf("error saving: %w", err)
	}
	fmt.Printf("Password reset for %q (role=admin). You can now start the proxy.\n", parts[0])
	if clearedTOTP {
		fmt.Printf("WARNING: TOTP two-factor enrollment for %q was removed by this break-glass reset. "+
			"The account is now single-factor — re-enroll it before returning the appliance to service.\n", parts[0])
	}
	return nil
}

// runCleanupCommand parses cleanup-restore-leftovers flags and dispatches
// to runCleanupLeftovers. Extracted from handleOneShotCommands so the
// dispatch table stays flat (avoids nestif on the cleanup branch).
// runBackupCommand dispatches the --backup one-shot. Without --encrypt,
// produces a D1.3a unencrypted tar.gz. With --encrypt, demands the
// CULVERT_BACKUP_PASSPHRASE env var, warns on short passphrases, and
// produces a D1.4 AES-256-GCM-sealed blob. Refuses to overwrite an
// existing output path (matches D1.3a semantics).
func runBackupCommand(s *startupState) error {
	if *s.backupEncrypt {
		passphrase := os.Getenv(backupPassphraseEnv)
		if passphrase == "" {
			return fmt.Errorf("--encrypt requires %s env var (D1.4 does not support interactive prompts)", backupPassphraseEnv)
		}
		if len(passphrase) < backupPassphraseMinLen {
			fmt.Fprintf(os.Stderr, "WARN: backup passphrase is shorter than %d chars; AES-256 strength is gated by passphrase entropy\n", backupPassphraseMinLen)
		}
		if err := runBackupEncrypted(*s.backupOut, dataDir, passphrase); err != nil {
			return err
		}
		fmt.Printf("Backup written to %s (encrypted, AES-256-GCM, PBKDF2-SHA256/%d)\n", *s.backupOut, backupEncKDFIters)
		return nil
	}
	if err := runBackup(*s.backupOut, dataDir); err != nil {
		return err
	}
	fmt.Printf("Backup written to %s\n", *s.backupOut)
	return nil
}

func runCleanupCommand(s *startupState) error {
	var older time.Duration
	if *s.cleanupOlderThan != "" {
		d, perr := time.ParseDuration(*s.cleanupOlderThan)
		if perr != nil {
			return fmt.Errorf("invalid --older-than: %w", perr)
		}
		if d <= 0 {
			return fmt.Errorf("--older-than must be positive")
		}
		older = d
	}
	if *s.cleanupKeepLast < 0 {
		return fmt.Errorf("--keep-last must be >= 0")
	}
	return runCleanupLeftovers(dataDir, cleanupOpts{
		Confirm:   s.restoreConfirm.Bool(),
		OlderThan: older,
		KeepLast:  *s.cleanupKeepLast,
	})
}

// setInsecureFlag propagates the --cluster-insecure flag to the package global.
func setInsecureFlag(s *startupState) {
	clusterInsecure = *s.clusterInsecureFlag
}

// runEnrollmentMode enrolls with a Control Plane when --enroll is set.
func runEnrollmentMode(s *startupState) {
	// ── Enrollment mode — enroll then continue as DP ────────────────────
	if *s.enrollURL != "" {
		ec, err := enrollAtBoot(*s.enrollURL)
		if err != nil {
			log.Fatalf("Enrollment failed: %v", err)
		}
		s.enrolledConfig = ec
	}
}

// loadFileConfigAndFlags loads the config file and resolves CLI flag overrides.
func loadFileConfigAndFlags(s *startupState) {
	// ── Load file config (if provided) ──────────────────────────────────────
	s.fc = &FileConfig{}
	if *s.configPath != "" {
		loaded, err := loadFileConfig(*s.configPath)
		if err != nil {
			log.Fatalf("Cannot load config file: %v", err)
		}
		s.fc = loaded
		fmt.Printf("[Culvert] Loaded config from %s\n", *s.configPath)
	}

	// CLI flags override file config.
	s.pPort = firstNonZero(*s.proxyPort, s.fc.Proxy.Port, 8080)
	s.uPort = firstNonZero(*s.uiPortFlag, s.fc.Proxy.UIPort, 9090)
	s.socks5PortVal = firstNonZero(*s.socks5Port, s.fc.Proxy.SOCKS5Port)
	// Checked on the RESOLVED values (after CLI overrides and firstNonZero
	// defaults), not the raw config.yaml fields: a raw-field check would both
	// reject a config a CLI override later makes non-colliding, and miss a
	// collision created by an omitted field silently taking its default
	// (e.g. ui_port explicitly 8080 with port omitted, which defaults to
	// 8080 too). Must run before any of the three listeners bind, so a
	// collision fails fast here instead of deep into startup with a bare
	// OS-level "listen tcp :N: bind: address already in use".
	if err := validatePortRanges(s.pPort, s.uPort, s.socks5PortVal); err != nil {
		log.Fatalf("Invalid port configuration: %v", err)
	}
	if err := validatePortCollisions(s.pPort, s.uPort, s.socks5PortVal); err != nil {
		log.Fatalf("Invalid port configuration: %v", err)
	}
	// The SOCKS5 bind address is validated on the RESOLVED value for the same
	// reason: config.yaml's proxy.socks5_bind is checked at load time, but the
	// -socks5-bind flag bypasses that gate. This runs before setupLogger, so it
	// exits through log.Fatalf like the port checks above.
	s.socks5BindVal = mustResolveSOCKS5Bind(s.socks5Bind, s.fc.Proxy.SOCKS5Bind)
	s.lPath = firstStr(*s.logFilePath, s.fc.Proxy.LogFile)
	s.blPath = firstStr(*s.blockFile, s.fc.Proxy.Blocklist)
	s.lMaxMB = firstNonZero(*s.logMaxMB, s.fc.Proxy.LogMaxMB, 50)
	// TrimSpace BOTH candidates before the precedence pick, not just the
	// winner afterward: firstStr treats any non-empty string — including one
	// that is pure whitespace — as "the CLI flag was set", so an untrimmed
	// merge lets a whitespace-only -user (e.g. a deployment wrapper's
	// -user "$ADMIN_USER" with an unset $ADMIN_USER rendering inside a
	// literal-space placeholder) silently shadow a real config.yaml
	// auth.user with a value that itself collapses to nothing (Codex
	// review, PR #1443 — the CDR-fingerprint whitespace bug's shape, applied
	// to this field's CLI/YAML precedence rather than its final storage;
	// resolveAuthStartupConfig's own TrimSpace on the winning value handles
	// a whitespace-carrying YAML value, such as a literal block scalar's
	// trailing newline, but cannot recover a YAML value this precedence
	// pick already discarded).
	s.authU = firstStr(strings.TrimSpace(*s.user), strings.TrimSpace(s.fc.Auth.User))
	s.authP = firstStr(*s.pass, s.fc.Auth.Pass)
	s.cert = firstStr(*s.tlsCert, s.fc.Proxy.TLSCert)
	s.key = firstStr(*s.tlsKey, s.fc.Proxy.TLSKey)
	s.cert, s.key = resolveUITLSCertKey(s.cert, s.key)
	// Precedence by explicit presence, not by firstNonZero: an operator
	// passing "-rate-limit-rpm 0" to explicitly disable a nonzero
	// -rate-limit/config.yaml value during a migration window must have
	// that 0 win, which a nonzero-based merge cannot express (PR #1504
	// review). fc.Security.RateLimit already reflects YAML-side precedence
	// (reconcileDeprecatedRateLimitKey), including an explicit
	// rate_limit_rpm: 0 there.
	switch {
	case s.rateLimitRPMCanonicalSet:
		s.rlRPM = *s.rateLimitRPMCanonical
	case s.rateLimitRPMFlagSet:
		s.rlRPM = *s.rateLimitRPM
	default:
		s.rlRPM = s.fc.Security.RateLimit
	}
	// Checked on the RESOLVED value, mirroring validatePortRanges just above:
	// FileConfig.validateLimits only rejects a negative security.rate_limit/
	// rate_limit_rpm in config.yaml, which a CLI flag bypasses entirely. Without
	// this, a typo like "-rate-limit-rpm=-1" would reach loadConnAndRateLimit's
	// "> 0" enable check and silently behave as disabled instead of failing
	// startup (Codex review, PR #1504).
	if err := validateRateLimitRPM(s.rlRPM); err != nil {
		log.Fatalf("Invalid rate limit configuration: %v", err)
	}
	s.ipModeVal = firstStr(*s.ipMode, s.fc.Security.IPFilterMode)
	// config.yaml's security.ip_filter_mode is validated at load time
	// (FileConfig.validateEnums, via loadFileConfig -> fc.validate()) — an
	// unrecognized value there refuses to start with a clear error. The CLI
	// flag -ip-filter-mode reaches the exact same merged value with no
	// equivalent gate: it was stored verbatim and handed straight to
	// IPFilter.SetMode (connlimit_startup.go), which treats any value other
	// than "", "allow", or "block" as CORRUPTION and fails closed — denying
	// ALL proxied traffic — with no startup error naming the bad flag (see
	// IPFilter.Allowed, security.go). A simple case typo like
	// "-ip-filter-mode Allow" would silently blackhole every request instead
	// of refusing to boot, the same silent-failure shape closed for
	// -cdr-fail-mode / -cdr-server-fingerprint above. Checked on the RESOLVED
	// value (mirrors validatePortRanges/validatePortCollisions just above) so
	// a CLI override and a config.yaml value are held to the same standard
	// regardless of which one supplied it.
	if !validIPFilterMode(s.ipModeVal) {
		log.Fatalf("Invalid -ip-filter-mode %q: must be \"allow\" or \"block\" (empty disables the filter)", s.ipModeVal)
	}
}

// initUIExtras is the PR3 expansion shim: resolve the UI-extras slice
// (TLS SANs + trust-forwarded-headers) and apply it.
func initUIExtras(s *startupState) {
	loadUIExtras(resolveUIExtrasStartupConfig(s.fc, *s.uiSANsFlag, *s.trustFwdHeaders))
}

// initLogger sets up the rotating logger and stores the closer on startupState.
func initLogger(s *startupState) {
	// ── Logger ───────────────────────────────────────────────────────────────
	var err error
	logger, s.logCloser, err = setupLogger(s.lPath, s.lMaxMB, s.fc.LogFormat)
	if err != nil {
		log.Fatalf("Logger setup failed: %v", err)
	}
	SetLogLevel(ParseLogLevel(s.fc.LogLevel))
	// Route internal/* package logs (obs facade) into the same logger. Published
	// once here at startup, before any traffic is served (ADR-0003 seam).
	obs.SetSink(func(line string) { logger.Print(line) })
	// Config was parsed before the logger existed; report deprecated keys now.
	s.fc.logDeprecatedRateLimitKey()
}

// initLifecycleContext creates the app-wide lifecycle context.
func initLifecycleContext(s *startupState) {
	// ── Lifecycle context for all background goroutines ─────────────────────
	appLifecycleCtx, appLifecycleCancel = context.WithCancel(context.Background()) // #nosec G118 -- cancel is deferred in main()
}

// initAuth wires basic auth and loads persisted UI users. P4.4 / S1:
// the implementation lives in auth_startup.go + auth_startup_config.go;
// this is a thin shim that resolves the slice config and hands it to
// the loader. All five inputs are already-resolved scalars from
// startupState (4 fields populated by loadFileConfigAndFlags, plus
// *s.uiUsersFile which is CLI-only). The `cfg` package-global
// singleton is unchanged — the loader only wraps existing cfg
// method calls.
func initAuth(s *startupState) {
	loadAuth(resolveAuthStartupConfig(
		s.pPort,
		s.uPort,
		s.authU,
		s.authP,
		*s.uiUsersFile,
	))
}

// initSession is the PR3 expansion shim: resolve the session slice
// (HMAC secret + revocations file + TTL) and apply it.
func initSession(s *startupState) {
	cfg := resolveSessionStartupConfig(s.fc, *s.revocationsFile, *s.sessionHrs)
	if err := loadSession(cfg); err != nil {
		logger.Printf("Session: failed to load revocations: %v", err)
	}
}

// initObservability configures syslog, OTLP export, and persistent
// audit/request logs. P4.3 / S1: the implementation lives in
// observability_startup.go + observability_startup_config.go; this is
// a thin shim that resolves the slice config and hands it to the
// loader. No carry to startupState — the file handles stay on their
// owning packages' state (globalSyslogHandle, internal/audit, internal/reqlog)
// and continue to be released by the existing syslog-close / audit-log-
// close / request-log-close shutdown hooks.
func initObservability(s *startupState) {
	cfg := resolveObservabilityStartupConfig(
		s.fc,
		*s.syslogAddr,
		*s.syslogFormat,
		*s.otlpEndpoint,
		*s.auditLog,
		*s.requestLogPath,
		*s.requestLogMaxMB,
	)
	// config.yaml's syslog_format is validated at load (validateEnums) and the
	// admin API refuses an unknown format, but -syslog-format reaches the same
	// resolved value with no gate: a typo such as "RFC5424" booted, framed
	// every line as RFC 3164, and reported/persisted the misspelled format.
	if !validSyslogFormat(cfg.SyslogFormat) {
		logFatalf("Invalid -syslog-format %q: must be \"rfc3164\" or \"rfc5424\"", sanitizeLog(cfg.SyslogFormat))
	}
	loadObservability(cfg)
}

// initGeoIP is the PR3 expansion shim: resolve the GeoIP DB slice, stash
// the resolved path on startupState for startAdminUI, and apply it.
func initGeoIP(s *startupState) {
	cfg := resolveGeoIPStartupConfig(s.fc, *s.geoIPDB)
	s.geoDBVal = cfg.DBPath
	loadGeoIP(cfg)
}

// initUIAccessPolicy is the PR3 expansion shim: resolve the UI access
// policy slice (IP allowlist + base URL + IdP registry) and apply it.
func initUIAccessPolicy(s *startupState) {
	cfg := resolveUIAccessPolicyStartupConfig(s.fc, *s.uiAllowIP, *s.trustedProxyCIDRs, *s.idpProfilesFile)
	if err := loadUIAccessPolicy(cfg); err != nil {
		log.Fatalf("%v", err)
	}
}

// initPAC is the PR3 expansion shim: resolve the PAC slice (config
// path + default proxy port) and apply it.
func initPAC(s *startupState) {
	cfg := resolvePACStartupConfig(dataDir, s.pPort)
	if err := loadPAC(cfg); err != nil {
		log.Fatalf("%v", err)
	}
}

// initLegacyAuthProviders is the PR3 expansion shim: resolve the legacy
// LDAP / OIDC-introspection provider slice and apply it.
func initLegacyAuthProviders(s *startupState) {
	c := resolveLegacyAuthProvidersStartupConfig(s.fc, s.authU)
	if err := loadLegacyAuthProviders(c); err != nil {
		log.Fatalf("%v", err)
	}
}

// initMetricsToken is the PR3 expansion shim: resolve the /metrics Bearer
// token slice and apply it.
func initMetricsToken(s *startupState) {
	loadMetricsToken(resolveMetricsTokenStartupConfig(s.fc, *s.metricsTok))
}

// initClusterIdentity resolves the cluster slice config and runs the EARLY
// half of cluster start-up (cluster_startup.go loadClusterIdentity): identity,
// cluster DB, cluster CA, lease arming, and a data plane's role claim. The
// late half is kept on the startup state for activateClusterRoles. The
// fresh-enrollment result is a runtime input passed alongside the config.
func initClusterIdentity(s *startupState) {
	s.clusterActivation = loadClusterIdentity(
		resolveClusterStartupConfig(s.fc, dataDir, clusterCLIFlags{
			ClusterDB:       *s.clusterDB,
			CPGRPCAddr:      *s.cpGRPCAddr,
			CPGRPCCert:      *s.cpGRPCCert,
			CPGRPCKey:       *s.cpGRPCKey,
			CPGRPCCA:        *s.cpGRPCCA,
			HAJoin:          *s.haJoin,
			HAToken:         resolveHATokenInput(*s.haToken, os.Getenv(haTokenEnv)),
			HAAutoFailover:  *s.haAutoFailover,
			HAEtcdEndpoints: *s.haEtcdEndpoints,
			HAEtcdCert:      *s.haEtcdCert,
			HAEtcdKey:       *s.haEtcdKey,
			HAEtcdCA:        *s.haEtcdCA,
			HALeaseTTLSec:   *s.haLeaseTTL,
			DPCPAddr:        *s.dpCPAddr,
			DPNodeID:        *s.dpNodeID,
			DPCert:          *s.dpCert,
			DPKey:           *s.dpKey,
			DPCA:            *s.dpCA,
		}),
		appLifecycleCtx,
		s.enrolledConfig,
	)
}

// activateClusterRoles runs the LATE half of cluster start-up: the role starts
// acting (cluster_startup.go). Position in runStartupSequence is the contract:
// after every store loader and reconciliation, before every traffic gate.
func activateClusterRoles(s *startupState) {
	s.clusterActivation.activate()
}

// restoreHitCountsAfterActivation re-applies the persisted per-rule hit
// history after the cluster role has activated.
//
// initPersistentAdminState restores it once, into the rules the policy file
// loaded (loadHitCounters → RestoreHitCounts). On a data plane the activation
// then replays the last-good snapshot through PolicyStore.ReplaceAll, which
// gives EVERY rule — changed or not — new counter cells at zero. Before the
// activation moved behind the store loaders the replay ran first and the one
// restore came after it; with nothing restoring after the replay, the next
// periodic or shutdown save would write the zeros and the history would be
// gone for good.
//
// RestoreHitCounts is idempotent by construction (each cell records the
// baseline it has already received), so on a node whose activation replaced
// nothing — a control plane, a standalone gateway, a data plane with no
// last-good snapshot — this adds nothing: counts are not doubled. No traffic
// has flowed yet (the gates open after markNodeReady), so no live hit exists
// to lose. It reads the in-memory baseline loadHitCounters kept, not the
// file, so a save that raced in between cannot have damaged it.
func restoreHitCountsAfterActivation() {
	RestoreHitCounts()
}

// openTrafficGates releases the gates that hold a bound listener closed until
// the node's enforcement state is complete. Today that is the SOCKS5
// pre-posture gate (CHAOS-102, socks5_posture_gate.go): initSOCKS5 arms it
// before binding, the admission posture is restored by
// initPersistentAdminState, and — the reason the release lives here rather
// than there — a data plane's last-good snapshot is replayed by
// activateClusterRoles. A no-op on a node with no SOCKS5 listener.
// Unconditional: every failure mode of the steps above is surfaced by its own
// log line, alert and readiness row, and none of them leaves the gate closed.
func openTrafficGates() {
	releaseSOCKS5PostureGate()
}

// initConnAndRateLimit configures per-IP connection limits, IP filter, and
// rate limiter. P4.2 / S1: the implementation lives in connlimit_startup.go
// + connlimit_startup_config.go; this is a thin shim that resolves the
// slice config, hands it to the loader, and stores the returned cancel
// func on startupState so the early-phase `rate-limit-cleanup-cancel`
// shutdown hook (main.go:1428–1430) can stop the cleanup goroutine.
// s.ipModeVal and s.rlRPM are the already-resolved values from
// loadFileConfigAndFlags — keep them as the single source of truth for
// the CLI / FileConfig precedence rules.
func initConnAndRateLimit(s *startupState) {
	s.rlCleanupCancel = loadConnAndRateLimit(
		resolveConnAndRateLimitStartupConfig(s.fc, s.ipModeVal, s.rlRPM),
		appLifecycleCtx,
	)
}

// initBlocklist loads the blocklist from disk and starts the blocklist feed
// syncer. P4.1 / S1: the implementation lives in blocklist_startup.go +
// blocklist_startup_config.go; this is a thin shim that resolves the slice
// config and hands it to the loader. s.blPath is the already-resolved path
// from loadFileConfigAndFlags — keep it as the single source of truth for
// path precedence.
func initBlocklist(s *startupState) {
	loadBlocklist(resolveBlocklistStartupConfig(s.fc, s.blPath), appLifecycleCtx)
}

// initRootCA resolves the Root-CA slice config and hands it to the loader
// (rootca_startup*.go). The passphrase is read from env HERE (never CLI —
// shift-left secret hygiene) and passed as a param so the resolver stays pure.
func initRootCA(s *startupState) {
	cfg := resolveRootCAStartupConfig(s.fc, *s.caPath, os.Getenv(caPassphraseEnv))
	cfg.LegacyProvenance = os.Getenv(caProvenanceEnv)
	loadRootCA(cfg, appLifecycleCtx)
}

// initPolicy loads the policy rules file into the global policy store.
func initPolicy(s *startupState) {
	// ── Policy engine ─────────────────────────────────────────────────────────
	polPath := firstStr(*s.policyFile, s.fc.Proxy.PolicyFile)
	if polPath != "" {
		if err := policyStore.Load(polPath); err != nil {
			logFatalf("%s", startupPolicyFileError(err, polPath))
		}
		logger.Printf("Policy: %d rule(s) loaded from %s", len(policyStore.List()), polPath)
	} else {
		// Use an in-memory store (no persistence until a path is set).
		policyStore.path = ""
		logger.Printf("Policy: in-memory only (set -policy <file> for persistence)")
	}
	// policy-draft (G2): wire the candidate persistence path (sibling of the
	// policy file) and reload any draft a prior run left pending. In-memory
	// policy ⇒ in-memory draft.
	initPolicyDraft(polPath)
}

// initURLCategories loads URL categories, category groups, SaaS feed, and the community BadgerDB feed.
// initURLCategories resolves the URL-categories slice config and hands it to
// the loader (urlcategories_startup*.go); the returned UT1 feed syncer (nil
// when the community feed is disabled) is stashed on startupState.
func initURLCategories(s *startupState) {
	s.feedSyncer = loadURLCategories(
		resolveURLCategoriesStartupConfig(s.fc, dataDir, *s.catFeedDB, *s.catFeedURL, *s.catSyncIntvl),
		appLifecycleCtx,
	)
}

// initLogStore opens the Badger-backed request-log history store when a path is
// configured, wires it as the process-wide globalLogStore, and starts the size
// retention janitor parented to appLifecycleCtx. Disabled (no-op) when no path
// is set — the in-memory ring and optional JSONL writer still operate.
// initLogStore resolves the persistent log-store slice config and hands it to
// the loader. Implementation lives in logstore_startup_config.go (pure
// resolver + DTO) + logstore_startup.go (loader); env values are read HERE so
// the resolver stays pure (slice convention).
func initLogStore(s *startupState) {
	loadLogStore(
		resolveLogStoreStartupConfig(s.fc, dataDir,
			os.Getenv(logStorePassphraseEnv), os.Getenv(caPassphraseEnv)),
		appLifecycleCtx,
	)
}

// initFileBlocking sets up the file-extension blocker and named file-type profiles.
// initFileBlocking is the PR3 follow-up pilot shim: resolve the
// file-blocking slice of FileConfig and hand it to the domain loader.
// Behaviour is unchanged — loader errors are logged (non-fatal) so
// startup continues with in-memory defaults, matching the original body.
func initFileBlocking(s *startupState) {
	if err := loadFileBlocking(resolveFileBlockStartupConfig(s.fc, *s.fileProfilesFile, dataDir)); err != nil {
		logger.Printf("FileProfiles: load error (%v) — using in-memory defaults", err)
	}
}

// initSSLBypassAndDPI loads SSL bypass patterns and the DPI content scanner patterns.
// initSSLBypassAndDPI is the PR3 pilot shim: resolve the inspection-rules
// slice of FileConfig and hand it to the domain loader. Behaviour and fatal
// semantics are unchanged — the loader returns errors, main fails fast.
func initSSLBypassAndDPI(s *startupState) {
	if err := loadInspectionRules(resolveInspectionRulesConfig(s.fc, dataDir)); err != nil {
		logFatalf("inspection rules: %v", err)
	}
}

// initRewriteAndDefaultAction is the PR3 expansion shim: resolve the
// header-rewrite + default-policy-action slice and apply it. Passes
// the CONFIGURED policy-rule count so the loader can derive the zero-
// trust-vs-passthrough default when fc.DefaultAction is unset.
//
// The count is policyStore.ConfiguredRuleCount(). initPolicy (and therefore
// policyStore.Load) runs earlier in the init block; a policy file holding a
// rule this build cannot enforce has already stopped startup there (POL-005),
// so a count of zero here means a genuinely empty or absent policy.
func initRewriteAndDefaultAction(s *startupState) {
	cfg := resolveRewriteDefaultActionStartupConfig(s.fc)
	loadRewriteAndDefaultAction(cfg, policyStore.ConfiguredRuleCount())
}

// initScanning wires up ClamAV, YARA, threat feeds, and the optional scan microservice sidecar.
// initScanning resolves the security-scanning slice config and hands it to
// the loader (scanning_startup*.go); the returned sidecar service (nil unless
// --scan-svc-listen) is stashed on startupState for graceful shutdown.
func initScanning(s *startupState) {
	s.scanSvc = loadScanning(
		resolveScanningStartupConfig(s.fc, scanningCLIFlags{
			ClamAVAddr:    *s.clamavAddr,
			YARARulesDir:  *s.yaraRulesDir,
			ThreatFeedDB:  *s.threatFeedDB,
			ScanSvcURL:    *s.scanSvcURL,
			ScanSvcListen: *s.scanSvcListen,
		}, dataDir),
		appLifecycleCtx,
	)
}

// initUpstreamProxy configures parent-proxy chaining. Runs even when the
// YAML seeds no proxies so the pool records the configured circuit-breaker
// parameters and the health-check loop starts — GUI-added proxies (restored
// from admin_settings.json or POSTed to /api/upstream) then inherit both.
func initUpstreamProxy(s *startupState) {
	initUpstreamPool(s.fc)
}

// initCDR wires Sluice CDR configuration, persistent state, client, and health poller.
// initCDR resolves the CDR (Sluice) slice config and hands it to the loader
// (cdr_startup*.go). CLI flag values are packed here; the runtime
// enable-sentinel is read by the loader (filesystem side effect).
func initCDR(s *startupState) {
	// Mirror config.yaml's cdr.fail_mode validation (validateCDR, config.go)
	// on the CLI path: an invalid -cdr-fail-mode value must fail loud at
	// startup, not silently reach CDRFailOpen() — which treats any value
	// other than the exact string "closed" as fail-OPEN.
	if fm := *s.cdrFailModeFlag; !validCDRFailMode(fm) {
		log.Fatalf("Invalid -cdr-fail-mode %q: must be \"open\" or \"closed\"", fm)
	}
	// Same mirroring for -cdr-server-fingerprint: config.yaml's
	// cdr.server_fingerprint is hex/length-validated at load time
	// (validateCDR), but the CLI flag reaches the exact same
	// CDRConfig.ServerFingerprint field with no equivalent gate. An invalid
	// value here doesn't fail startup at all — it sails through to
	// buildCDRTLSConfig (cdr.go), which rejects it only when the CDR client
	// dials, logging a NON-FATAL "CDR: initial client dial failed, CDR
	// effectively disabled" (loadCDR, cdr_startup.go). With the default
	// fail-open FailMode, that silently disables CDR content sanitization for
	// every request from then on, with nothing at startup pointing at the
	// typo'd flag. (validCDRServerFingerprint trims internally, so a
	// whitespace-only value validates as "unset" here; resolveCDRStartupConfig
	// carries the matching trim on the CLI/YAML merge side — see there.)
	if msg := validCDRServerFingerprint(*s.cdrFingerprintFlag); msg != "" {
		log.Fatalf("Invalid -cdr-server-fingerprint %q: %s", *s.cdrFingerprintFlag, msg)
	}
	resolved := resolveCDRStartupConfig(s.fc, dataDir, cdrCLIFlags{
		Enabled:     *s.cdrEnabledFlag,
		Endpoint:    *s.cdrEndpointFlag,
		FailMode:    *s.cdrFailModeFlag,
		Profile:     *s.cdrProfileFlag,
		Mode:        *s.cdrModeFlag,
		TimeoutSec:  *s.cdrTimeoutFlag,
		MaxSizeMB:   *s.cdrMaxSizeFlag,
		Fingerprint: *s.cdrFingerprintFlag,
		CertsDir:    *s.cdrCertsDirFlag,
	})
	// Same mirroring for cdr.timeout_sec / -cdr-timeout-sec: config.yaml's
	// value is range-validated at load time (validateCDR), but ONLY when
	// cdr.enabled is already true IN THE FILE — validateCDR returns
	// immediately for a disabled block, so a config.yaml shipped with
	// cdr.enabled: false and an out-of-range cdr.timeout_sec (e.g. staged
	// ahead of turning CDR on later) passes load-time validation untouched.
	// Checking only the raw -cdr-timeout-sec flag (as a first pass here did)
	// misses that value entirely when the operator instead flips CDR on via
	// -cdr-enabled without ever touching -cdr-timeout-sec: the CLI flag
	// reads as 0 ("unset"), so the bad YAML value survives the merge in
	// resolveCDRStartupConfig untouched (Codex review, PR #1480). Validating
	// the RESOLVED value — after CLI/YAML merge, gated on the RESOLVED
	// (post-merge) Enabled — closes both the CLI-flag typo and the
	// dormant-then-enabled config.yaml case; a value that will never take
	// effect (CDR stays disabled) is deliberately left unvalidated, matching
	// validateCDR's own posture. An out-of-range value here isn't merely
	// rejected late: left unvalidated, it becomes the per-file gRPC deadline
	// (cdr_pool.go/cdr_proxy.go), shorter than Sluice's own 30s processing
	// cap, so ordinary files reliably miss the deadline and every scan comes
	// back as a client-side timeout — which, under the default fail-open
	// FailMode, silently skips CDR sanitization on every request that hits
	// it, with nothing at startup naming the cause.
	//
	// "Enabled" here must be the EFFECTIVE enablement loadCDR will act on,
	// which also includes the runtime sentinel (/data/cdr_enabled, written by
	// the GUI toggle or first-enrollment auto-enable). The resolver
	// deliberately excludes the sentinel, so gating on resolved.CDR.Enabled
	// alone let a sentinel-enabled node boot with an invalid dormant
	// config.yaml timeout (Codex review, PR #1480).
	if msg := cdrStartupTimeoutError(resolved, cdrRuntimeEnabled()); msg != "" {
		log.Fatalf("Invalid cdr.timeout_sec/-cdr-timeout-sec %d: %s", resolved.CDR.TimeoutSec, msg)
	}
	loadCDR(
		resolved,
		appLifecycleCtx,
	)
}

// initMTLSAndOCSP is the PR3 expansion shim: resolve the upstream
// mTLS + OCSP slice and apply it.
func initMTLSAndOCSP(s *startupState) {
	loadMTLSAndOCSP(resolveMTLSOCSPStartupConfig(s.fc))
}

// initBackgroundServices starts the SSE broadcaster and the alert-retry queue.
// It resolves the (now config-free) background-services slice and hands it to
// the loader (background_services_startup*.go).
func initBackgroundServices(s *startupState) {
	loadBackgroundServices(
		resolveBackgroundServicesStartupConfig(s.fc),
		appLifecycleCtx,
	)
}

// initSOCKS5 starts the optional SOCKS5 listener. The accept loop is owned
// by socks5Server (constructed inside startSOCKS5), which is Stop'able via
// runProxyUntilShutdown. P1.5 / S4.SOCKS5.
func initSOCKS5(s *startupState) {
	// ── SOCKS5 server (optional) ─────────────────────────────────────────────
	// s.socks5PortVal is resolved once in loadFileConfigAndFlags (and already
	// checked there for collisions against pPort/uPort) — reused here rather
	// than recomputed so the bound port is guaranteed to be the same value
	// that was validated.
	//
	// SWG-901: the Stage-2 policy mode is installed BEFORE the bind, so
	// the first served connection already sees it. Startup-only by design
	// (recorded GUI-parity deferral, socks5_policy.go). The posture
	// disclosure reads the installed mode, so it runs after: logging and
	// diagnostics only, a no-op when SOCKS5 is disabled.
	installSOCKS5PolicyMode(s.fc.Proxy.SOCKS5PolicyMode, s.socks5PortVal > 0)
	noteSOCKS5PolicyListener(s.socks5PortVal)
	if s.socks5PortVal > 0 {
		// CHAOS-102: arm the pre-posture gate BEFORE the bind. startSOCKS5
		// blocks until the first bind(2) resolves and the accept loop is
		// serving by the time it returns, while the GUI-persisted admission
		// posture is restored on the NEXT line of main (initPersistentAdminState
		// -> LoadAdminSettings -> applyAdminSecurity). Arming here is what
		// guarantees there is no moment in which the socket exists and the gate
		// does not. Released in loadPersistentAdminState.
		armSOCKS5PostureGate()
		s.socks5Srv = startSOCKS5(s.socks5BindVal, s.socks5PortVal)
	}
}

// initPersistentAdminState initializes config versioning, node groups, bandwidth, hit counters, and admin settings.
// initPersistentAdminState resolves the persistent-admin-state slice config
// and hands it to the loader (persistent_admin_state_startup*.go). The loader
// documents the ordering contract (probe → versioning → stores → hit counters
// → admin settings LAST).
func initPersistentAdminState(s *startupState) {
	cfg := resolvePersistentAdminStateStartupConfig(dataDir)
	s.hitCountersPath = cfg.HitCountersPath
	s.hitCounterSaverDone = loadPersistentAdminState(cfg, appLifecycleCtx)
}

// initPolicyLearning resolves the policy-learning slice config and hands it to
// the loader (policy_learning_startup*.go). Enablement is AdminSettings-governed
// (ADR-0025 M5A) and OFF by default: with no admin ever having enabled the
// feature this is a true no-op — no engine, no file, no goroutine. There is
// deliberately no CLI/YAML/env enablement path, so the resolver reads only
// node-local paths.
func initPolicyLearning(s *startupState) {
	loadPolicyLearning(resolvePolicyLearningStartupConfig(s.fc, dataDir))
}

// startAdminUI wires UI globals and launches the admin UI server.
// The server's listen goroutine is spawned inside startUI; the returned
// *http.Server handle is stashed on startupState so runProxyUntilShutdown
// can call Shutdown(ctx) on it during graceful teardown. P1.1 / S4.AdminUI.
func startAdminUI(s *startupState) {
	// ── Web UI ────────────────────────────────────────────────────────────
	uiCfgGeoIPDB = s.geoDBVal
	uiCfgLogFile = s.lPath
	uiCfgLogMaxMB = s.lMaxMB
	uiCfgLogFormat = s.fc.LogFormat
	s.adminUISrv = startUI(s.uPort, s.cert, s.key, *s.uiNoTLS)
}

// buildAndStartProxyServer constructs the proxy HTTP server and logs startup.
func buildAndStartProxyServer(s *startupState) *http.Server {
	// ── Proxy server ─────────────────────────────────────────────────────────
	// NOTE: http.ServeMux cannot be used here because it "cleans" URLs and
	// issues a 301 redirect when the path is empty — which is always the case
	// for CONNECT requests (HTTPS tunnels). Using a plain HandlerFunc avoids
	// the redirect and lets handleRequest receive every proxy request directly.
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if routeProxyListenerBuiltin(w, r) {
			return
		}
		handleRequest(w, r)
	})

	proxySrv := &http.Server{
		Addr:         fmt.Sprintf(":%d", s.pPort),
		Handler:      proxyHandler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	logger.Printf("Proxy: http://localhost:%d", s.pPort)
	if s.authU != "" {
		logger.Printf("Auth: enabled (user: %s)", s.authU)
	}
	return proxySrv
}

// sighupReloader owns the SIGHUP hot-reload goroutine. The goroutine exits
// when ctx is cancelled (lifecycle shutdown); on exit it calls signal.Stop
// on the signal channel so the OS-level signal handler is detached cleanly.
// P1.4 / S4.SIGHUP.
//
// The signal channel is supplied by the caller — production wires a
// signal.Notify-registered channel; tests pass an unregistered channel
// (signal.Stop is documented as a no-op for channels that were never
// registered, so the production teardown path is safe to exercise from tests).
type sighupReloader struct {
	sigCh  chan os.Signal
	reload func()
	done   chan struct{}
}

// newSighupReloader wires a reloader to the given signal channel and reload
// callback. The reloader does not register the channel — it expects the
// caller to have done so (production) or to pass an unregistered channel
// (tests).
func newSighupReloader(sigCh chan os.Signal, reload func()) *sighupReloader {
	return &sighupReloader{
		sigCh:  sigCh,
		reload: reload,
		done:   make(chan struct{}),
	}
}

// Done returns a channel that is closed after run returns. The
// implementation defers close(r.done) first and signal.Stop second; defers
// run LIFO, so signal.Stop runs before close(done) — the signal handler is
// detached before Done closes.
func (r *sighupReloader) Done() <-chan struct{} { return r.done }

// run blocks until ctx is cancelled. On each SIGHUP received it invokes
// the reload callback. Non-SIGHUP values are ignored. A closed signal
// channel terminates the loop (ok == false) so a stale or test-controlled
// channel cannot spin the reload callback. Must not be called more than
// once on the same reloader.
func (r *sighupReloader) run(ctx context.Context) {
	defer close(r.done)
	defer signal.Stop(r.sigCh)
	for {
		select {
		case <-ctx.Done():
			return
		case sig, ok := <-r.sigCh:
			if !ok {
				return
			}
			if sig == syscall.SIGHUP {
				r.reload()
			}
		}
	}
}

// installSignalHandlers registers SIGINT/SIGTERM/SIGHUP handlers and spawns the SIGHUP
// hot-reload goroutine. Returns the quit and sighup channels (caller uses quit to block).
func installSignalHandlers(s *startupState) (quit, sighup chan os.Signal) {
	// ── Graceful shutdown ────────────────────────────────────────────────────
	quit = make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	// ── Hot config reload (SIGHUP) ──────────────────────────────────────────
	// P1.4 / S4.SIGHUP: the SIGHUP loop is owned by sighupReloader and parented
	// to appLifecycleCtx. The reload behaviour (configPath → loadFileConfig →
	// applyHotReload) is preserved exactly.
	sighup = make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	reloader := newSighupReloader(sighup, func() {
		if *s.configPath == "" {
			logger.Println("SIGHUP received but no -config path set; ignoring")
			recordConfigFileReload(configReloadNoConfigPath)
			return
		}
		logger.Printf("SIGHUP received — reloading config from %s", *s.configPath)
		reloaded, err := loadFileConfig(*s.configPath)
		if err != nil {
			logger.Printf("Config reload error: %v — keeping current config", err)
			recordConfigFileReload(classifyConfigFileReloadErr(err))
			return
		}
		reloaded.logDeprecatedRateLimitKey()
		s.keepCLIOverridesOnReload(reloaded)
		recordConfigFileReloadApplied(applyHotReload(reloaded))
		logger.Println("Config reload finished")
	})
	go reloader.run(appLifecycleCtx)
	return quit, sighup
}

// awaitShutdownSignal blocks until SIGINT/SIGTERM arrives and marks the process
// as shutting down before it returns, so nothing can run between "the signal
// was accepted" and "/ready stopped saying ready" (see shutdownStarted).
func awaitShutdownSignal(quit <-chan os.Signal) {
	<-quit
	shutdownStarted.Store(true)
}

// runProxyUntilShutdown starts the proxy goroutine, blocks on quit, then
// runs the graceful shutdown sequence via shutdownRegistry. Hook execution
// order, per-hook log messages, and the 30s shutdown budget's start point
// are byte-equivalent to the previous hand-ordered body. P2.2 / S5.
//
// Two registries by design: the early registry (HA, gRPC, CDR, lifecycle
// cancel, rate-limit cleanup) runs with context.Background() — these calls
// pre-dated the 30s ctx in the original body and were never under any
// shutdown timeout. The late registry (scan-svc, admin UI, SOCKS5, proxy,
// tunnel drain, log/syslog/db closers) runs under a fresh 30s ctx whose
// `cancel` is deferred to the end. Splitting the sequence into two
// registries keeps the 30s budget scoped exactly as it was pre-PR.
func runProxyUntilShutdown(s *startupState, proxySrv *http.Server, quit chan os.Signal) {
	go func() {
		if err := proxySrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logFatalf("Proxy error: %v", err)
		}
	}()

	awaitShutdownSignal(quit)
	logger.Println("Shutting down gracefully…")

	// CHAOS-56: arm the escalation path BEFORE the sequence starts. Until
	// now signal.Notify had taken SIGINT/SIGTERM away from the Go runtime's
	// default terminate behaviour and nothing read `quit` again, so a second
	// signal — an impatient operator's Ctrl-C, an orchestrator escalating —
	// landed in the channel buffer and did nothing at all. The only way to
	// end a stalled shutdown was SIGKILL, which is exactly the outcome the
	// escalation is trying to avoid.
	stopEscalation := armShutdownEscalation(quit, os.Exit)
	defer stopEscalation()

	early, late := newShutdownRegistry(), newShutdownRegistry()
	registerEarlyShutdownHooks(early, s)
	registerLateShutdownHooks(late, s, proxySrv)
	runShutdownSequence(early, late, defaultShutdownBudget)

	// Disarm as soon as the sequence is done, not at function exit: a stray
	// signal arriving in the gap would otherwise turn a shutdown that
	// COMPLETED into exit status 1. stop is idempotent, so the defer above
	// stays as the backstop for the paths that do not reach here.
	stopEscalation()

	// NOTE: the log sink is closed by the last flush hook, so this line
	// reaches stderr/stdout only if the process log has not been redirected
	// to a file-backed sink. The operator-visible completion record is the
	// "flushing durable state…" line runShutdownSequence emits BEFORE the
	// flush phase.
	logger.Println("Stopped.")
}

// armShutdownEscalation watches for a SECOND shutdown signal while the
// shutdown sequence runs and exits the process immediately when one arrives,
// flushing the process log first so the reason survives. Returns a function
// that stops the watcher.
//
// `exit` is injected so the escalation contract is testable without killing
// the test binary. CHAOS-56.
//
// A second signal is an explicit operator instruction to stop waiting, so it
// is honoured immediately rather than shortening a budget: the flush hooks
// that have already run are on disk, and the ones that have not are exactly
// what the operator has decided not to wait for. Exit code 1 (not 0) because
// the shutdown did not complete — an orchestrator reading the exit status
// must not record a forced teardown as a clean stop.
func armShutdownEscalation(quit <-chan os.Signal, exit func(int)) (stop func()) {
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
		case sig := <-quit:
			if !shouldEscalate(done) {
				return
			}
			logger.Printf("Second %v during shutdown — exiting immediately; in-flight tunnels and unflushed state are dropped", sig)
			flushLogSink()
			exit(1)
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done) }) }
}

// shouldEscalate reports whether a signal just received on the quit channel
// should force an exit, given the escalation's disarm channel. False once the
// escalation has been disarmed.
//
// This exists as its own function because the case it guards is one Go makes
// NON-DETERMINISTIC: when the disarm and a second signal become ready at the
// same moment, the watcher's select picks uniformly between them, so half the
// time it took the signal branch and reported a shutdown that had COMPLETED as
// exit status 1 (Codex P2 on this PR). Re-checking the disarm makes
// "disarmed first" win every time.
//
// A gate that raced the scheduler to reproduce the tie could only ever be
// probabilistic, and this repo's rule is that a gate which can flake gets muted
// (see CHAOS-54's rejected scaling gates). Splitting the decision out makes it
// pin deterministically instead.
func shouldEscalate(done <-chan struct{}) bool {
	select {
	case <-done:
		return false
	default:
		return true
	}
}

// seedYARARules copies bundled starter rules from /app/yara to the target
// directory on first boot. Only copies if the target is empty or doesn't exist.
// This ensures starter rules are available when yaraDir points to a persistent
// volume (e.g. /data/yara) that starts empty on first deployment.
func seedYARARules(targetDir string) {
	const bundledDir = "/app/yara"
	if targetDir == bundledDir {
		return // same directory, no seeding needed
	}
	// Check if target already has rules.
	entries, _ := filepath.Glob(filepath.Join(targetDir, "*.yar"))
	yaraEntries, _ := filepath.Glob(filepath.Join(targetDir, "*.yara"))
	if len(entries)+len(yaraEntries) > 0 {
		return // already has rules, don't overwrite
	}
	// Check if bundled dir exists.
	bundled, _ := filepath.Glob(filepath.Join(bundledDir, "*.yar"))
	bundledYara, _ := filepath.Glob(filepath.Join(bundledDir, "*.yara"))
	bundled = append(bundled, bundledYara...)
	if len(bundled) == 0 {
		return // no bundled rules to seed
	}
	_ = os.MkdirAll(targetDir, 0o750)
	copied := 0
	for _, src := range bundled {
		data, err := os.ReadFile(src) // #nosec G304 -- src is from filepath.Glob on admin-configured bundledDir
		if err != nil {
			continue
		}
		// filepath.Base strips any directory component; filepath.Clean prevents traversal.
		safeName := filepath.Base(filepath.Clean(src))
		dst := filepath.Join(targetDir, safeName)
		// Verify the resolved path stays inside targetDir (defense-in-depth).
		if filepath.Dir(dst) != filepath.Clean(targetDir) {
			continue
		}
		if err := os.WriteFile(dst, data, 0o600); err == nil { // #nosec G703,G306 -- dst is validated by filepath.Dir containment check above
			copied++
		}
	}
	if copied > 0 {
		logger.Printf("YARA: seeded %d starter rule(s) from %s to %s", copied, bundledDir, targetDir)
	}
}

func firstNonZero(vals ...int) int {
	for _, v := range vals {
		if v != 0 {
			return v
		}
	}
	return 0
}

// validatePortRanges checks the three RESOLVED listener ports (proxy, admin
// UI, SOCKS5 — already merged through firstNonZero(CLI, config.yaml,
// default)) fall within the valid TCP port range 1-65535.
// config.yaml's proxy.port/ui_port/socks5_port are range-checked by
// FileConfig.validateLimits, but that check runs on the raw YAML fields
// BEFORE CLI-flag overrides are merged in loadFileConfigAndFlags — a value
// that reaches this function only via a CLI flag never passes through
// validateLimits at all, and previously flowed straight to
// http.Server{Addr: fmt.Sprintf(":%d", port)} unchecked, surfacing only as
// a bare ListenAndServe error well into startup (after the admin UI is
// already listening). Checking here, on the resolved values, closes that
// gap for both the YAML and CLI paths identically — mirrors
// validatePortCollisions's resolved-value approach and SOCKS5-disabled
// exemption.
func validatePortRanges(proxyPort, uiPort, socks5Port int) error {
	named := []struct {
		name string
		port int
	}{
		{"proxy port", proxyPort},
		{"UI port", uiPort},
		{"SOCKS5 port", socks5Port},
	}
	for _, n := range named {
		if n.port == 0 {
			continue
		}
		if n.port < 1 || n.port > 65535 {
			return fmt.Errorf("%s must be 1-65535, got %d", n.name, n.port)
		}
	}
	return nil
}

// validateRateLimitRPM checks the RESOLVED per-IP rate limit (already merged
// through the canonical/deprecated-flag presence switch and
// firstNonZero(CLI, config.yaml) in loadFileConfigAndFlags). FileConfig's own
// validateLimits rejects a negative security.rate_limit/rate_limit_rpm, but
// that check runs on the raw YAML fields before CLI overrides are applied —
// exactly the gap validatePortRanges/validatePortCollisions close for the
// three listener ports — so a CLI-only negative value (e.g. a
// "-rate-limit-rpm=-1" typo) would otherwise reach loadConnAndRateLimit's
// "> 0" enable check and be silently treated as "disabled" rather than
// failing startup (Codex review, PR #1504).
func validateRateLimitRPM(n int) error {
	if n < 0 {
		return fmt.Errorf("rate limit must be >= 0, got %d", n)
	}
	return nil
}

// validatePortCollisions checks the three RESOLVED listener ports (proxy,
// admin UI, SOCKS5 — already merged through firstNonZero(CLI, config.yaml,
// default)) for duplicates. SOCKS5's documented "disabled" sentinel (0) is
// exempt. Returns an error naming the two colliding ports, or nil.
func validatePortCollisions(proxyPort, uiPort, socks5Port int) error {
	named := []struct {
		name string
		port int
	}{
		{"proxy port", proxyPort},
		{"UI port", uiPort},
		{"SOCKS5 port", socks5Port},
	}
	for i := range named {
		if named[i].port == 0 {
			continue
		}
		for j := i + 1; j < len(named); j++ {
			if named[j].port == 0 {
				continue
			}
			if named[i].port == named[j].port {
				return fmt.Errorf("%s and %s must not both be %d", named[i].name, named[j].name, named[i].port)
			}
		}
	}
	return nil
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// initUpstreamPool configures upstream proxy chaining from the file config.
// initUpstreamPool resolves the upstream-pool slice config and hands it to
// the loader (upstream_pool_startup*.go).
func initUpstreamPool(fc *FileConfig) {
	loadUpstreamPool(resolveUpstreamPoolStartupConfig(fc), appLifecycleCtx)
}

// clusterCADir returns the directory the cluster CA lives in: beside the
// cluster state file.
func clusterCADir(clusterDBPath string) string {
	return filepath.Dir(clusterDBPath)
}

// legacyClusterCADir reproduces the CA directory earlier releases derived
// from the cluster state path: the text before the last "/", or "." when the
// path has none. For a root-level state file ("/cluster.json") that is "",
// which InitOrLoad cleaned to ".", so those releases created the CA in the
// process working directory (the Docker image's WORKDIR). It is used only to
// find a CA such a release already created; nothing is generated there.
func legacyClusterCADir(clusterDBPath string) string {
	if idx := strings.LastIndex(clusterDBPath, "/"); idx >= 0 {
		return filepath.Clean(clusterDBPath[:idx])
	}
	return "."
}

// clusterCAFilePresent reports whether dir holds either half of the cluster
// CA pair. Any error other than not-exist counts as present, so the caller
// keeps that directory and InitOrLoad surfaces the error (fail closed)
// instead of looking elsewhere.
func clusterCAFilePresent(dir string) bool {
	for _, name := range []string{"cluster-ca.crt", "cluster-ca.key"} {
		p, err := safeCAPath(dir, name)
		if err != nil {
			return true
		}
		if _, err := os.Stat(p); err == nil || !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

// chooseClusterCADir returns dir unless an upgrade must keep a CA at its
// legacy location: the two directories differ, dir holds no CA file and
// legacyDir holds one. The legacy CA is then loaded in place (no copy, so
// the key file and its permissions are untouched) rather than a new CA being
// generated in dir, which would break mTLS trust for every enrolled node. A
// partial pair at the legacy location is chosen too, so InitOrLoad fails
// closed on it instead of bootstrapping a replacement CA.
func chooseClusterCADir(dir, legacyDir string) (string, bool) {
	if filepath.Clean(dir) == filepath.Clean(legacyDir) || clusterCAFilePresent(dir) || !clusterCAFilePresent(legacyDir) {
		return dir, false
	}
	return legacyDir, true
}

// initClusterCA initialises the cluster CA for node enrollment.
func initClusterCA(clusterDBPath string) {
	initClusterCAIn(clusterCADir(clusterDBPath), legacyClusterCADir(clusterDBPath))
}

// initClusterCAIn loads or creates the cluster CA in dir, falling back to an
// existing CA in legacyDir per chooseClusterCADir.
func initClusterCAIn(dir, legacyDir string) {
	chosen, legacy := chooseClusterCADir(dir, legacyDir)
	if legacy {
		logger.Printf("ClusterCA: no CA in %q; loading the existing CA from legacy directory %q (stop the process and move its cluster-ca.* and "+provenanceKeyringFile+" files to %q to adopt the new location)",
			sanitizeLog(dir), sanitizeLog(chosen), sanitizeLog(dir))
	}
	if err := globalClusterCA.InitOrLoad(chosen); err != nil {
		logger.Printf("ClusterCA: init error: %v — enrollment disabled", err)
	}
}

// enableControlPlane activates Control Plane mode: starts the gRPC listener,
// initialises the cluster CA, and starts the heartbeat monitor.
//
// This is the SYNCHRONOUS entry point, used by the live admin API
// (`apiClusterMode`) and by the HA promote callback. A listener that cannot
// come up is reported as an error — which is what it always did here, and the
// asymmetry CHAOS-71 found was that the BOOT path took the same error and
// called `logFatalf` on it. The boot path is now
// `enableControlPlaneResilient`; see cp_grpc_bind.go for the finding.
//
// Idempotent: returns an error if already CP.
func enableControlPlane(grpcAddr, certFile, keyFile, caFile, clusterDBPath string) error {
	return activateControlPlane(grpcAddr, certFile, keyFile, caFile, clusterDBPath, false, nil)
}

// enableControlPlaneResilient is the BOOT path's entry point: identical to
// enableControlPlane except that a first-attempt listener failure is TOLERATED
// — the supervisor keeps retrying at a bounded rate and this node serves
// traffic meanwhile — instead of terminating the process.
//
// onActivated runs ONCE, after the CP role is claimed on an observed bind. It
// carries the work that must not happen until the listener is real; on the boot
// path that is the HA leadership resume.
func enableControlPlaneResilient(grpcAddr, certFile, keyFile, caFile, clusterDBPath string, onActivated func()) error {
	return activateControlPlane(grpcAddr, certFile, keyFile, caFile, clusterDBPath, true, onActivated)
}

// activateControlPlane is the shared body: one-time preparation, then the
// listener, then the role.
//
// cpActivationMu is the OUTER lock and is taken for the whole operation —
// preparation, bind and role claim are four individually-atomic steps that are
// jointly not, so un-serialised two concurrent activations could each bind and
// the later role claim could point at a socket the other one is serving (the
// `caMutationMu` pattern, §18). clusterRoleMu is taken INSIDE it, briefly, by
// the readers and by commitActivation (claimRole) — never held across the
// bind, which is what lets the supervisor goroutine claim the role on a later
// successful attempt without deadlocking against a starter waiting on it.
func activateControlPlane(grpcAddr, certFile, keyFile, caFile, clusterDBPath string, tolerateFirstFailure bool, onActivated func()) error {
	// An undo still draining (deactivateControlPlane) holds the role it is
	// about to restore: wait it out, OUTSIDE the lock its release takes, so a
	// promote retry gets "deactivating, retry" rather than "already running"
	// (Codex P1 4303232156 on #1645).
	if err := awaitCPDeactivation(cpListenerStopWait()); err != nil {
		return err
	}
	cpActivationMu.Lock()
	defer cpActivationMu.Unlock()
	if cpDeactivation != nil {
		return fmt.Errorf("%w — retry once it completes", errCPDeactivating)
	}

	alreadyCP := isControlPlaneRole()
	if alreadyCP {
		return fmt.Errorf("already running as control-plane")
	}
	if grpcAddr == "" {
		return fmt.Errorf("gRPC listen address is required")
	}
	if cpSupervisor != nil {
		return fmt.Errorf("a control-plane listener is already starting")
	}

	// CHAOS-01: seed + arm the durable config-version floor BEFORE the first
	// publish so a restarted (or HA-promoted) CP never re-issues version
	// numbers at or below what running DPs have already seen.
	//
	// CHAOS-71: this preparation runs ONCE, outside the retry loop, and that
	// placement is deliberate. Folding it into the retried unit would
	// re-publish a config version and rewrite the durable floor file on EVERY
	// rebind attempt — a write every 30 s for the length of an outage, to
	// re-derive state that has not changed.
	globalConfigStore.armVersionPersistence(filepath.Join(dataDir, cpConfigVersionFile))
	// ADR-0064 part D3c-2a: the provenance keyring exists before the first
	// commit, stored beside the cluster CA. On an HA-configured node a keyring
	// that cannot be loaded or persisted means this node does not lead.
	if err := ensureActivationKeyring(clusterDBPath); err != nil {
		return err
	}
	// ADR-0064 part D: this activation's lineage is durable before its first
	// commit (the initial publish below). On an HA-configured node a lineage
	// that cannot be written means this node does not become a control plane.
	if err := openActivationLineage(); err != nil {
		return err
	}
	// CHAOS-71: from here on the CP address list is owned by its source, so a
	// full publish captured before a delayed bind can never overwrite the list
	// the activation publishes (ConfigStore.Update).
	globalConfigStore.setCPAddressSource(buildCPAddressList)
	// Initial publish. A commit-time rejection (startup config already over a
	// cluster-sync cap) is logged + alerted + surfaced via LastPublishError;
	// the CP still serves locally, so boot continues.
	_ = publishCurrentConfigSnapshot()
	initClusterCA(clusterDBPath)

	cfg := cpListenerConfig{addr: grpcAddr, certFile: certFile, keyFile: keyFile, caFile: caFile}
	sup, err := startControlPlaneListener(cfg, tolerateFirstFailure, onActivated)
	if err != nil {
		// Refused: no supervisor, no role — so no address-list owner either
		// (Codex review of #1556). The resilient boot path does not return
		// here on a bind failure; it keeps the ownership its retries need.
		globalConfigStore.releaseCPAddressSource()
		return err
	}
	cpSupervisor = sup

	// The role is claimed by the supervisor on an OBSERVED bind — never here.
	// A first-attempt failure therefore leaves the node `standalone` and the
	// supervisor claims the role itself when a later attempt succeeds, so
	// there is exactly ONE writer of that transition
	// (commitActivation). All this does is say which happened.
	if sup.currentServer() == nil {
		logger.Printf("ControlPlane: gRPC listener on %s is not up yet — this node stays standalone and keeps "+
			"serving proxy traffic while the listener retries in the background",
			strings.ReplaceAll(grpcAddr, "\n", ""))
		return nil
	}
	logger.Printf("ControlPlane: enabled (gRPC %s)", strings.ReplaceAll(grpcAddr, "\n", ""))
	return nil
}

// atomicWriteFile writes data to path durably: unique temp in same dir,
// chmod, fsync(file), close, rename, fsync(parent dir).
// Cleans up the temp file on any error after creation.
//
// Parent-dir fsync semantics (after the rename has succeeded):
//   - If the parent dir cannot be opened, skip silently (some filesystems and
//     Windows do not allow opening a directory for sync). The rename itself
//     has already published the new file.
//   - If d.Sync() returns EINVAL / ENOTSUP / EOPNOTSUPP, the filesystem does
//     not support fsync on directories — skip silently. The temp+rename above
//     already provides every durability guarantee that filesystem can offer.
//   - Any other Sync error is propagated as a real durability failure.
//   - The dir handle is always closed; a Close error is propagated only when
//     Sync did not already report an error.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	// Delegates to internal/fileutil (ADR-0003 seam). Kept as a thin wrapper so
	// all existing call sites stay unchanged.
	return fileutil.AtomicWrite(path, data, perm)
}

// keepCLIOverridesOnReload removes from a freshly parsed config file what the
// command line overrides, so a SIGHUP reload keeps the precedence start-up
// resolved (loadFileConfigAndFlags, initPolicy). It covers the reloadable
// settings that have a flag: blocklist, policy, rate limit, IP filter mode.
//
//   - Paths: a file the flag names is re-read instead of the config.yaml one.
//     Loading the config.yaml path would also rebind the store to it, and
//     admin edits saved there are lost at the next start.
//   - Rate limit and IP filter mode: dropped, not replaced by the flag value,
//     because the live value may be one saved through the admin UI, which
//     start-up restores over both the flag and config.yaml.
//
// A setting config.yaml does not mention stays untouched by the reload.
func (s *startupState) keepCLIOverridesOnReload(fc *FileConfig) {
	keepPath := func(key, flagPath string, yamlPath *string) {
		if flagPath == "" || *yamlPath == "" || *yamlPath == flagPath {
			return
		}
		logger.Printf("Reload: %s in config.yaml NOT applied: the command line overrides it with %q", key, sanitizeLog(flagPath))
		*yamlPath = flagPath
	}
	keepPath("proxy.blocklist", *s.blockFile, &fc.Proxy.Blocklist)
	keepPath("proxy.policy_file", *s.policyFile, &fc.Proxy.PolicyFile)

	if (s.rateLimitRPMCanonicalSet || s.rateLimitRPMFlagSet) && (fc.Security.RateLimitRPM != nil || fc.Security.RateLimit > 0) {
		logger.Printf("Reload: security.rate_limit_rpm in config.yaml NOT applied: the command line overrides it")
		fc.Security.RateLimitRPM, fc.Security.RateLimit = nil, 0
	}
	if *s.ipMode != "" && fc.Security.IPFilterMode != "" {
		logger.Printf("Reload: security.ip_filter_mode in config.yaml NOT applied: the command line overrides it")
		fc.Security.IPFilterMode = ""
	}
}

// applyHotReload applies safe-to-reload config values from a freshly parsed
// FileConfig. It only touches settings that can be changed without restarting
// listeners (blocklist, policy, rewrite rules, rate limit, default action, etc.).
// It returns the settings the file sets that this reload did NOT apply, for
// the config_file_reload diagnostics row (config_reload_status.go).
func applyHotReload(fc *FileConfig) (notApplied []string) {
	// ADR-0066 RC6: the reload's effect is read around it, then audited,
	// versioned and published as an admin door's (sighup_reload_audit.go).
	before := captureHotReloadPosture()
	policyReloaded := false
	// ADR-0064: the DISTRIBUTED part of a reload obeys the same hold as an
	// admin write (a node that cannot show it leads, a leader role without the
	// lease). The node-local part — this node's own upstream proxy pool — is
	// an independent service and still applies (the admin gate draws the same
	// line per route: ha_write_classes.go).
	reason, held := haWriteHold()
	if !held {
		// CFG-001: on a managed data plane every setting of the distributed
		// part is control-plane-governed; the control plane's snapshot, not
		// this node's YAML, decides them.
		if why, governed := hotReloadDistributedGoverned(currentLocalAuthority()); governed {
			reason, held = why, true
		}
	}
	if held {
		logger.Printf("Reload: distributed configuration (blocklist, policy, default action, rate limit, IP filter, "+
			"rewrite rules) NOT reloaded: %q; node-local settings are applied. Send SIGHUP again once the hold is cleared",
			sanitizeLog(reason))
		notApplied = distributedReloadSettings(fc)
	} else {
		policyReloaded, notApplied = applyHotReloadDistributed(fc)
	}
	if !applyHotReloadNodeLocal(fc) {
		notApplied = append(notApplied, reloadSettingUpstream)
	}
	// Last: a distributed change, a reloaded policy file included, reaches the
	// fleet now, with everything else this reload applied.
	recordHotReload(before, captureHotReloadPosture(), reason, held, fc.Proxy.PolicyFile, policyReloaded)
	return notApplied
}

// applyHotReloadDistributed applies the settings a leader distributes, and
// reports whether the policy file was reloaded and which settings the file sets
// were not applied.
func applyHotReloadDistributed(fc *FileConfig) (policyReloaded bool, notApplied []string) {
	// Blocklist
	if fc.Proxy.Blocklist != "" {
		if err := bl.Load(fc.Proxy.Blocklist); err != nil {
			logger.Printf("Reload: blocklist error: %v", err)
			notApplied = append(notApplied, reloadSettingBlocklist)
		} else {
			logger.Printf("Reload: blocklist %d entries", bl.Count())
		}
	}

	// Policy rules
	policyReloaded = hotReloadPolicyFile(fc.Proxy.PolicyFile)
	if !policyReloaded {
		notApplied = append(notApplied, reloadSettingPolicy)
		if fc.DefaultAction != "" {
			notApplied = append(notApplied, reloadSettingDefaultAction)
		}
	}
	// Either may have rebound its store to another file: the durability
	// ledger follows (storage_ledger_targets.go).
	refreshConfigLedgerTargets()

	// Default action. Skipped when the policy file was refused: see
	// hotReloadPolicyFile (POL-005).
	if fc.DefaultAction != "" && policyReloaded {
		setDefaultPolicyAction(fc.DefaultAction)
		logger.Printf("Reload: default action %s", fc.DefaultAction)
	}

	// Rate limit and IP filter mode (hotReloadRateLimit, hotReloadIPFilterMode).
	if !hotReloadRateLimit(fc) {
		notApplied = append(notApplied, reloadSettingRateLimit)
	}
	if !hotReloadIPFilterMode(fc) {
		notApplied = append(notApplied, reloadSettingIPFilterMode)
	}

	// Rewrite rules (hotReloadRewriteRules).
	if !hotReloadRewriteRules(fc) {
		notApplied = append(notApplied, reloadSettingRewrite)
	}
	return policyReloaded, notApplied
}

// hotReloadRewriteRules reloads config.yaml's rewrite rules (a non-empty list
// only, as before), published under the settings writer domain (2D-C §25) so
// a reload cannot interleave with an interactive rewrite mutation's
// read→persist→publish critical section. YAML rules have no stable IDs;
// identities are minted at publication and become durable at the next
// ordinary settings save (the documented YAML-seed posture).
//
// Skipped while the admin settings own the rewrite set (rewrite_rules_saved,
// or a legacy non-empty rewrite_rules): the next start restores the saved set
// over config.yaml, so the reload does not install the YAML set either, and
// the reload's audit entry, version and publish, which record what the reload
// did, name no rewrite change (publishReloadedRewriteRules).
// It reports false only when the file sets rules that were not applied.
func hotReloadRewriteRules(fc *FileConfig) bool {
	if len(fc.Rewrite) == 0 {
		return true
	}
	published, err := publishReloadedRewriteRules(fc.Rewrite)
	switch {
	case err != nil:
		logger.Printf("Reload: rewrite %d rules in config.yaml NOT applied: cannot tell whether the admin settings own them (%q); the running rewrite rules are kept",
			len(fc.Rewrite), sanitizeLog(err.Error()))
	case !published:
		logger.Printf("Reload: rewrite %d rules in config.yaml NOT applied: the rewrite rules were saved through the admin UI; edit them there (rewrite_rules_saved and rewrite_rules in admin_settings.json)",
			len(fc.Rewrite))
	default:
		logger.Printf("Reload: rewrite %d rules", len(fc.Rewrite))
	}
	return err == nil && published
}

// hotReloadRateLimit reloads the rate limit. fc.Security.RateLimit is already
// reconciled (loadFileConfig -> reconcileDeprecatedRateLimitKey), so the
// canonical/deprecated precedence — including an explicit rate_limit_rpm: 0 —
// is already correct here. But a plain "> 0" guard would only ever be able to
// RAISE the limit on reload, never disable it: a reloaded file explicitly
// setting rate_limit_rpm: 0 to turn rate limiting off would silently do
// nothing. RateLimitRPM's pointer survives reconciliation, so its presence
// still distinguishes "the canonical key was explicitly set in this reload"
// from "the reloaded file doesn't mention rate limiting at all" (the latter
// must stay a no-op, same as every other applyHotReload block) — CodeRabbit
// review, PR #1504.
//
// ADR-0066 RC3: once the admin settings own the rate limit (rate_limit_saved,
// or a door's claim not yet saved), the next start restores the saved value
// over config.yaml, so a reload does not install the YAML value either:
// reload and restart agree.
// It reports false only when the file sets a limit that was not applied.
func hotReloadRateLimit(fc *FileConfig) bool {
	if fc.Security.RateLimitRPM == nil && fc.Security.RateLimit <= 0 {
		return true
	}
	if adminSettingsOwn(claimRateLimit) {
		logger.Printf("Reload: rate limit %d req/min in config.yaml NOT applied: the rate limit was saved through the admin UI; edit it there or clear the saved value (rate_limit_saved in admin_settings.json)",
			fc.Security.RateLimit)
		return false
	}
	rl.Configure(fc.Security.RateLimit, time.Minute)
	logger.Printf("Reload: rate limit %d req/min", fc.Security.RateLimit)
	return true
}

// hotReloadIPFilterMode reloads the IP filter mode (a non-empty mode only, as
// before). ADR-0066 RC3: skipped while the admin settings own the IP filter
// (ip_filter_saved, or a door's claim not yet saved), as hotReloadRateLimit.
// It reports false only when the file sets a mode that was not applied.
func hotReloadIPFilterMode(fc *FileConfig) bool {
	if fc.Security.IPFilterMode == "" {
		return true
	}
	if adminSettingsOwn(claimIPFilter) {
		logger.Printf("Reload: IP filter mode %q in config.yaml NOT applied: the IP filter was saved through the admin UI; edit it there or clear the saved value (ip_filter_saved in admin_settings.json)",
			sanitizeLog(fc.Security.IPFilterMode))
		return false
	}
	ipf.SetMode(fc.Security.IPFilterMode)
	logger.Printf("Reload: IP filter mode %s", fc.Security.IPFilterMode)
	return true
}

// applyHotReloadNodeLocal applies the settings that belong to this node alone
// and are never distributed.
// It reports false only when the file sets upstream proxies that were rejected.
func applyHotReloadNodeLocal(fc *FileConfig) bool {
	// Upstream proxy pool. Gated on a non-empty YAML list so a reload with no
	// upstream section does not wipe GUI-configured proxies; resolution is
	// shared with the startup slice (resolveUpstreamPoolStartupConfig).
	applied := true
	if len(fc.Upstream.Proxies) > 0 {
		ucfg := resolveUpstreamPoolStartupConfig(fc)
		if err := upstreamPool.Configure(ucfg.Proxies, ucfg.CBThreshold, ucfg.CBTimeout); err != nil {
			logger.Printf("ERROR: Reload: upstream YAML proxies rejected (pool unchanged): %v", err)
			upstreamNoteYAMLDegraded(err)
			applied = false
		} else {
			upstreamClearYAMLDegraded()
		}
		applyUpstreamProxy()
		logger.Printf("Reload: upstream %s", formatUpstreamSummary(ucfg.Proxies))
	}
	return applied
}
