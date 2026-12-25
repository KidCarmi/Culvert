package main

// cluster_startup.go — loader for the cluster slice. Owns the side effects:
// node identity, cluster-state DB load, the CP/HA-standby/HA-resume boot flow
// (ADR-0004), and the 3-priority Data-Plane wiring. The resolver + DTO live
// in cluster_startup_config.go; the initCluster shim in main.go wires them.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/KidCarmi/Culvert/internal/halease"
)

// Cluster start-up runs in TWO halves, with every configuration store loaded
// in between (main.go runStartupSequence):
//
//	loadClusterIdentity   EARLY — who this node is and what it trusts: node
//	                      identity, the cluster DB, the cluster CA, the HA
//	                      fencing lease, and (a pure data plane) the role claim
//	                      with its epoch floor and node-key checks. A control
//	                      plane also binds its EARLY listener here, which can
//	                      only answer "starting" (cp_starting_listener.go).
//	(*clusterActivation).activate
//	                      LATE — the role starts ACTING: a control plane makes
//	                      its first publish, binds its listener and resumes HA
//	                      leadership; a standby joins its leader; a data plane
//	                      replays its last-good snapshot and starts polling.
//
// They used to be one step that ran before the stores loaded. A control plane
// therefore published — and, once bound, served — a snapshot captured from
// EMPTY stores (no rules, no blocklist, the zero-state default action) and
// nothing republished it; a data plane replayed its last-good snapshot into
// stores that had no file path yet, after which the policy file loaded over
// the replayed rules and the default action was re-derived over the control
// plane's. The order INSIDE the activation is unchanged: publish → bind →
// HA resume (ADR-0005 commit-before-advertise, CHAOS-71 address ownership).

// clusterActivation is the late half loadClusterIdentity leaves to be run once
// the stores have loaded. activate runs at most once.
type clusterActivation struct {
	cfg clusterStartupConfig
	// ctx is the lifecycle context the activation's goroutines are parented
	// to, carried from the early half to the late half of one boot.
	ctx context.Context
	// starting is the control plane's early listener (cp_starting_listener.go),
	// bound by the early half and stopped by activate just before the real
	// listener binds. nil when this node is not a control plane, or the early
	// bind did not succeed.
	starting *cpStartingListener
	// runDP is a pure data plane's late half (prepareDataPlane), nil otherwise.
	runDP func()
	// dp is the data-plane wiring of a node ALSO wired as a control plane or
	// standby. Its role claim is not made early: the control-plane activation
	// goes first and wins the role, exactly as before the split.
	dp dpWiring
}

// legacyClusterDBPath is the cluster state default before it moved under the
// data directory: relative to the process working directory.
const legacyClusterDBPath = "cluster.json"

// resolveClusterDBPathOnDisk returns the cluster state path this boot uses.
// It is cfg.ClusterDBPath unless that is the data-dir default, nothing of
// the cluster state is there yet, and the legacy working-directory location
// already holds some of it: then the legacy path is kept, so the existing
// cluster CA, enrolled nodes and HA configuration are loaded in place rather
// than replaced. Nothing is copied or moved. Any stat error other than
// not-exist counts as present (fail closed toward the data dir when it is in
// doubt there, and toward the legacy state when that is in doubt).
func resolveClusterDBPathOnDisk(cfg clusterStartupConfig) string {
	if cfg.LegacyClusterDB == "" || filepath.Clean(cfg.ClusterDBPath) == filepath.Clean(cfg.LegacyClusterDB) {
		return cfg.ClusterDBPath
	}
	if clusterStatePresent(cfg.ClusterDBPath) || !clusterStatePresent(cfg.LegacyClusterDB) {
		return cfg.ClusterDBPath
	}
	logger.Printf("ClusterDB: no cluster state at %q; keeping the existing state at legacy path %q (stop the process and move cluster.json, cluster-ca.*, %s, %s and %s beside %q to adopt the data-dir location)",
		sanitizeLog(cfg.ClusterDBPath), sanitizeLog(cfg.LegacyClusterDB), haConfigFile, haPromiseFile, provenanceKeyringFile, sanitizeLog(cfg.ClusterDBPath))
	return cfg.LegacyClusterDB
}

// clusterStatePresent reports whether the state file at dbPath, or any file
// stored beside it (cluster CA pair, HA config, a standby's durable HA
// promise, provenance keyring), exists.
func clusterStatePresent(dbPath string) bool {
	dir := filepath.Dir(dbPath)
	for _, p := range []string{
		dbPath,
		filepath.Join(dir, "cluster-ca.crt"),
		filepath.Join(dir, "cluster-ca.key"),
		filepath.Join(dir, haConfigFile),
		filepath.Join(dir, haPromiseFile),
		filepath.Join(dir, provenanceKeyringFile),
	} {
		if _, err := os.Stat(p); err == nil || !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

// loadClusterIdentity is the EARLY half (see above). enrolled is the
// fresh-enrollment result from THIS run (nil when no enrollment happened) —
// a runtime input, deliberately not part of the resolved config.
func loadClusterIdentity(cfg clusterStartupConfig, ctx context.Context, enrolled *dpEnrollmentConfig) *clusterActivation {
	// Node identity: standalone until the activation claims a role.
	host, _ := os.Hostname()
	initStandaloneClusterRole(host)

	// Cluster state persistence.
	cfg.ClusterDBPath = resolveClusterDBPathOnDisk(cfg)
	clusterDBPathGlobal = cfg.ClusterDBPath
	if err := globalClusterStore.Load(cfg.ClusterDBPath); err != nil {
		logger.Printf("ClusterDB: load error: %v — starting fresh", err)
		noteStoreLoadFailed(cfg.ClusterDBPath, err)
	} else if nodes := globalClusterStore.ListNodes(); len(nodes) > 0 {
		logger.Printf("ClusterDB: loaded %d enrolled node(s) from %s", len(nodes), cfg.ClusterDBPath)
	}

	// ADR-0005 S5: arm the etcd fencing lease BEFORE any role branch so
	// every path to leadership is lease-arbitrated. A requested fence that
	// cannot be built is FATAL — silently running legacy when the operator
	// asked for fencing would be an invisible safety downgrade.
	if cfg.HAEtcdEndpoints != "" {
		if err := armHALease(cfg); err != nil {
			logFatalf("HA lease: %v", err)
		}
	}

	act := &clusterActivation{cfg: cfg, ctx: ctx}
	cpClass := cfg.haJoinMode() || cfg.cpMode()
	if cpClass {
		// The cluster CA stays EARLY. The Root-CA slice (initRootCA, the next
		// step but two) starts the CA auto-rotation loop, whose immediate
		// startup round checks the CLUSTER CA as well; a CA initialised only
		// at activation would make that round a no-op and put the check a full
		// rotation interval (24 h) after boot. The activation initialises it
		// again from the same directory — an idempotent reload.
		initClusterCA(cfg.ClusterDBPath)
	}
	if cfg.CPAddr != "" && !cfg.haJoinMode() {
		// Identity and trust are established: answer peers "starting" from
		// here on, instead of leaving the port closed while the stores load.
		act.starting = startCPStartingListener(cpListenerConfig{addr: cfg.CPAddr, certFile: cfg.CPCert, keyFile: cfg.CPKey, caFile: cfg.CPCA})
	}
	dp := resolveDPWiring(cfg, enrolled)
	switch {
	case dp.addr == "":
	case cpClass:
		act.dp = dp
	default:
		// A pure data plane claims its role NOW: the steps between here and
		// the activation classify the node by it (the signed-feed authority,
		// the MCP distribution node id).
		act.runDP = prepareDataPlane(ctx, dp.addr, dp.nodeID, dp.certFile, dp.keyFile, dp.caFile)
	}
	return act
}

// activate is the LATE half (see above). A nil receiver (no cluster wiring at
// all cannot produce one; a test that skipped the early half can) is a no-op.
func (a *clusterActivation) activate() {
	if a == nil {
		return
	}
	cfg, ctx := a.cfg, a.ctx
	// Hand the address over: the early listener stops, then the unchanged
	// activation publishes and binds the real one.
	a.starting.stopEarlyListener()
	a.starting = nil
	switch {
	case cfg.haJoinMode():
		// Fresh HA standby joining a leader (--ha-join from the deploy command).
		startHAStandby(cfg, ctx, cfg.HAJoinAddr, cfg.HAToken, cfg.HAAutoFailover)
	case cfg.cpMode():
		startControlPlaneWithHAResume(cfg, ctx)
	}
	switch {
	case a.runDP != nil:
		run := a.runDP
		a.runDP = nil
		run()
	case a.dp.addr != "":
		// Also wired as a control plane or standby: the claim is made here,
		// after the control-plane activation, which is refused or wins as it
		// always did (cluster_posture).
		dp := a.dp
		a.dp = dpWiring{}
		startDataPlane(ctx, dp.addr, dp.nodeID, dp.certFile, dp.keyFile, dp.caFile)
	}
}

// startHAStandby enters standby mode against leaderAddr. Shared by the fresh
// --ha-join path and the ADR-0004 restart-as-standby path (identical apart
// from where the address/token/preference come from). onPromote enables the
// CP gRPC server when this standby is later promoted.
func startHAStandby(cfg clusterStartupConfig, ctx context.Context, leaderAddr, token string, autoFailover bool) {
	initClusterCA(cfg.ClusterDBPath)
	// ADR-0064 part D: a standby records what it follows beside where its
	// version floor would be, before any bundle is applied.
	globalConfigStore.armAncestry(ancestryPathFor(dataDir))
	// ADR-0005 S4: record the material a later demotion needs to resync
	// (a promoted standby that self-fences re-enters standby mode).
	globalHA.SetResyncMaterial(ctx, cfg.CPAddr, cfg.CPCert, cfg.CPKey, cfg.CPCA)
	// Durability PR7: replay the last bundle this standby applied before it
	// restarted, before it syncs and before any traffic gate opens. It does
	// not mark the node synced (ha_standby_bundle.go).
	replayHAStandbyBundle()
	// ADR-0064 part D: a followed record the replay did not restore trusts
	// nothing until the next sync.
	globalConfigStore.settleStandbyBootAncestry(haStandbyBundleStatusNow())
	globalHA.StartAsStandbyWithUndo(ctx, leaderAddr, token,
		cfg.CPAddr, cfg.CPCert, cfg.CPKey, cfg.CPCA, autoFailover,
		func() error {
			return enableControlPlane(cfg.CPAddr, cfg.CPCert, cfg.CPKey, cfg.CPCA, cfg.ClusterDBPath)
		},
		undoPromoteControlPlane, // a promote that fails after the activation leaves no Control Plane behind
	)
}

// startControlPlaneWithHAResume is the normal CP boot path. Per ADR-0004 the
// persisted HA role is resolved BEFORE asserting leadership: a node persisted
// as standby re-enters standby (never a silent second leader); a persisted
// leader (or a legacy config with no role) resumes leadership — with a
// split-brain-risk warning when auto-failover is enabled, because a restarted
// leader cannot probe its peer (ADR-0004 scope note).
func startControlPlaneWithHAResume(cfg clusterStartupConfig, ctx context.Context) {
	haCfg, haErr := loadHAConfig()
	action, unreadable := haPersistedAction(haCfg, haErr)
	if unreadable != nil {
		// Standby or leader cannot be told apart: never come up as an ungated
		// Control Plane. The node is HA-gated from here, and the deferred
		// resume re-reads (and retries) once the listener binds (ha_intent.go).
		noteHAIntentUnreadable(unreadable)
		logWarnf("HA: %s could not be read at boot (%q) — leader-gated RPCs and CA issuance stay refused until it can be; the read is retried once the Control Plane listener binds",
			haConfigFile, sanitizeLog(unreadable.Error()))
	}
	if action == "standby" {
		startHAStandby(cfg, ctx, haCfg.PeerAddr, haCfg.Token, haCfg.AutoFailover)
		logger.Printf("HA: restarted as standby from %s (leader=%s) — not self-asserting leader (ADR-0004)",
			haConfigFile, sanitizeLog(haCfg.PeerAddr))
		return
	}

	// ADR-0064 part C: a persisted LEGACY leader holds distributed
	// configuration writes from here, before the listener — and, when the
	// first bind fails, the admin API — can take a request, until the
	// authority decision resolves. A change acknowledged while the node turns
	// out to be its promoted peer's standby would be overwritten by the next
	// sync.
	if action == "leader" && !globalHA.leaseConfigured() {
		globalHA.armBootRevalidationHold()
	}

	// ADR-0005 S4: record resync material BEFORE any leadership assertion —
	// an unfenced resume (or a later self-fence) re-enters standby with it.
	// Unconditional, and deliberately ahead of the listener: it only RECORDS
	// where a later demotion would resync from, so a node whose listener is
	// still coming up is better off having it than not.
	globalHA.SetResyncMaterial(ctx, cfg.CPAddr, cfg.CPCert, cfg.CPKey, cfg.CPCA)

	// CHAOS-71 — this used to be:
	//
	//	if err := enableControlPlane(...); err != nil {
	//	        logFatalf("ControlPlane gRPC: %v", err)   // ← os.Exit(1)
	//	}
	//
	// which terminated the whole appliance — proxy, SOCKS5, admin UI, health
	// endpoints, none of which have started yet at this point in main.go — for
	// any reason the CLUSTER plane's listener could not bind. See
	// cp_grpc_bind.go for the finding, the reproduction and why process death
	// is not "fail closed" here.
	//
	// The leadership resume is the onActivated callback rather than a statement
	// after this call, so this node never asserts a term it cannot exercise: a
	// "leader" no Data Plane can reach cannot serve HASync. On the happy path
	// (the listener binds on its first attempt, i.e. every healthy boot) the
	// callback runs synchronously inside this call and the ordering is
	// byte-identical to the code above.
	//
	// The callback deliberately does NOT close over the boot-time haCfg: with
	// the retrying supervisor it can run minutes after boot, and resuming from
	// a config the operator has since disabled or flipped to standby would
	// restore and re-persist a stale leader (CodeRabbit review of #1556).
	resumeLeadership := func() { resumeLeadershipIfStillPersisted() }
	if err := enableControlPlaneResilient(cfg.CPAddr, cfg.CPCert, cfg.CPKey, cfg.CPCA, cfg.ClusterDBPath, resumeLeadership); err != nil {
		// Reached only for a refusal that no retry can fix (an empty address, a
		// listener already starting, or an HA lineage or provenance keyring
		// that could not be written or loaded) — never for a bind or TLS fault, which the supervisor owns. Still not fatal: a misconfigured cluster plane
		// must not cost this node's traffic.
		reportControlPlaneNotEnabled(err)
	}
}

// haBootResumeAsLeader is the boot path's leadership-resume action. A seam so
// the gate for resumeLeadershipIfStillPersisted can observe the decision
// without mutating the process-global HA state.
//
// It resumes through ResumeAsLeaderIfUnclaimed: the lease acquisition can take
// seconds, during which an admin HA enable may claim the node, so the resume
// revalidates the persisted config and applies only while no HA role is held
// (atomic with every HA transition under HAState.mu). Reports whether it was
// applied.
var haBootResumeAsLeader = func(cfg *haConfig) bool {
	// restores role+token+term+auto_failover (no term bump)
	return globalHA.ResumeAsLeaderIfUnclaimed(cfg, func() bool { return haConfigStillResumable(cfg) })
}

// haConfigStillResumable reports whether the persisted HA config still says
// this node leads with the same peer and token as cfg — the config a resume
// started from.
func haConfigStillResumable(cfg *haConfig) bool {
	now, err := loadHAConfig()
	if haRestartAction(now, err) != "leader" {
		return false
	}
	return now.PeerAddr == cfg.PeerAddr && now.Token == cfg.Token && now.Term == cfg.Term
}

// resumeLeadershipIfStillPersisted is the boot path's onActivated callback: it
// resumes HA leadership on the first OBSERVED bind, from the HA config as it is
// persisted NOW.
//
// It re-reads the config rather than using the one loaded at boot because the
// callback runs on the first successful bind, which with the retrying
// supervisor can be long after boot. It resumes only if the CURRENT config
// still says this node leads (haPersistedAction == "leader": decoded, enabled,
// not standby), and never when this process already holds an HA role — an
// operator acting through the live HA API in the meantime has already decided
// it, and ResumeAsLeader would overwrite that and persist the stale leader.
//
// The callback runs ONCE (the supervisor's sync.Once), so it must not spend
// that chance on a read it could not decide (Codex review of #1556): the
// node is then HA-gated (ha_intent.go) and the attempt is re-armed in the
// background with capped backoff until a read decides it.
func resumeLeadershipIfStillPersisted() {
	if resumeLeadershipAttempt() {
		return
	}
	haIntentRetrySpawn(retryLeadershipResume)
}

// crashComponentHALeadershipResume names a contained death of the persisted-HA-
// intent resume retry in the crash plane (CHAOS-119). A node that reaches this
// stays HA-gated until it is restarted, so the record is the operator's only
// durable evidence of why write authority never came back.
const crashComponentHALeadershipResume = "ha_leadership_resume"

// retryLeadershipResume re-runs resumeLeadershipAttempt with capped backoff
// until it decides, or the HA shutdown latch interrupts it (the gate then
// stays set: a node going away serves nothing leader-gated).
func retryLeadershipResume() {
	defer func() {
		if r := recover(); r != nil {
			// CHAOS-119: a worker-level recover whose own log line states the
			// cost — "the node stays HA-gated until restarted". That is the
			// sharpest case in this family: the panic PERMANENTLY ends the
			// only retry of the persisted HA intent, so the node serves with
			// no write authority until an operator restarts it, and before
			// this the only trace was one log line. It now moves a counter,
			// stores a record and writes an audit entry under its own
			// component, so the condition is visible on the surfaces an
			// operator actually watches.
			recordCrash(crashComponentHALeadershipResume, "", r)
			logErrorf("HA: the leadership-resume retry panicked (contained): %v — the node stays HA-gated until restarted", r)
		}
	}()
	backoff := haIntentRetryMin
	for {
		if !haIntentRetrySleep(backoff) {
			return
		}
		if resumeLeadershipAttempt() {
			return
		}
		backoff = min(backoff*2, haIntentRetryMax)
	}
}

// resumeLeadershipAttempt is one decision on the persisted HA intent. It
// reports whether the intent was DECIDED (resumed, or nothing to resume);
// false means it could not be — the node is left HA-gated for a retry.
func resumeLeadershipAttempt() (decided bool) {
	resumeAttemptMu.Lock()
	defer resumeAttemptMu.Unlock()
	noteResumeAttemptStarted() // a standby poll's queued attempt is now running
	defer activeLeadershipAttempt.Store(nil)
	// The attempt captures the role-transition generation it starts from:
	// every commit of its decision re-checks it (ha_leadership_commit.go). A
	// refused commit leaves the node revalidating — it is not re-decided here.
	a := beginLeadershipAttempt()
	activeLeadershipAttempt.Store(a)
	haCfg, done, decided := decideLeadershipResume(a)
	if done {
		return decided
	}
	if haBootResumeAsLeader(haCfg) {
		globalHA.clearIntentUnknown()
		resetLegacyAuthorityEvidence() // the attempt is over: its evidence is spent
		logger.Printf("HA: resumed as leader from %s after restart (peer=%q)", haConfigFile, sanitizeLog(haCfg.PeerAddr))
		return true
	}
	// Lost to shutdown or a live HA transition (decided), or a commit refused
	// the decision / the revalidation after the lease acquisition did not
	// confirm the persisted config: the node stays gated, decide again later.
	if globalHA.shuttingDown() || globalHA.Status().Role != "" {
		return true
	}
	haIntentStillUnknown(errHAIntentNotRevalidated)
	return false
}

// decideLeadershipResume is one decision on the persisted HA intent within
// attempt a. done: the attempt ended here with decided; otherwise haCfg is
// the config to resume leadership under.
func decideLeadershipResume(a *haLeadershipAttempt) (haCfg *haConfig, done, decided bool) {
	haCfg, haErr := loadHAConfig()
	action, err := haPersistedAction(haCfg, haErr)
	if err != nil {
		haIntentStillUnknown(err)
		return nil, true, false
	}
	if action != "leader" {
		return nil, true, haIntentDecidedNotLeader(action)
	}
	if role := globalHA.Status().Role; role != "" {
		logger.Printf("HA: this node already holds HA role %q — not resuming leadership from %s on the "+
			"Control Plane listener's first bind", role, haConfigFile)
		globalHA.clearIntentUnknown()
		return nil, true, true
	}
	// ADR-0064 part C: in legacy mode the persisted role is not authority.
	switch legacyDecide(a, haCfg) {
	case legacyJoined:
		globalHA.clearIntentUnknown()
		resetLegacyAuthorityEvidence() // decided: an assertion that met a leading peer is spent too
		return nil, true, true
	case legacyStopping:
		return nil, true, true // the node is stopping: nothing more to decide
	case legacyStale:
		// The join's commit was refused: a transition claimed the node (a
		// fresh enable during the probe) — decided — or nothing did and the
		// node stays revalidating.
		if globalHA.Status().Role != "" {
			globalHA.clearIntentUnknown()
			return nil, true, true
		}
		globalHA.markIntentLegacy()
		return nil, true, false
	case legacyUndecided, legacyNotStandby, legacyPeerAlive:
		globalHA.markIntentLegacy()
		return nil, true, false
	case legacyAsserted:
		next, ok := persistAssertedScope(a, haCfg)
		if !ok {
			globalHA.markIntentLegacy()
			return nil, true, false
		}
		haCfg = next
	}
	return haCfg, false, false
}

// errHAIntentNotRevalidated: the resume's post-acquisition revalidation did
// not confirm the persisted config, and nothing else decided the intent.
var errHAIntentNotRevalidated = errors.New("the persisted HA config was not confirmed after the fencing-lease acquisition")

// haIntentStillUnknown gates the node on an undecided read, logs it, and
// pages once per episode if it keeps failing.
func haIntentStillUnknown(err error) {
	noteHAIntentUnreadable(err)
	logWarnf("HA: the persisted HA intent in %s could not be decided on the Control Plane listener's bind (%q) — "+
		"leader-gated RPCs and CA issuance stay refused; retrying", haConfigFile, sanitizeLog(err.Error()))
}

// haIntentDecidedNotLeader handles a decided read that is not "leader". A
// standby record that this process could not read earlier (the gate is set,
// no HA role held) means it came up as a plain Control Plane although the node
// is persisted as a standby: it cannot re-enter standby at runtime, so it
// stays HA-gated and asks for a restart. Otherwise the intent is decided.
func haIntentDecidedNotLeader(action string) bool {
	if action == "standby" {
		if globalHA.intentUnknown() && globalHA.Status().Role == "" {
			logErrorf("HA: %s records this node as standby, but it could not be read when this process started, "+
				"so the node came up as a plain Control Plane — it stays HA-gated; restart it to re-enter standby (ADR-0004)", haConfigFile)
			return true
		}
		logger.Printf("HA: %s now records this node as standby — not resuming leadership on the "+
			"Control Plane listener's first bind", haConfigFile)
	}
	globalHA.clearIntentUnknown()
	return true
}

// dpWiring is the resolved Data-Plane connection material.
type dpWiring struct {
	addr, nodeID, certFile, keyFile, caFile string
}

// resolveDPWiring applies the 3-priority DP config resolution (verbatim from
// the pre-slice init): CLI flags win; then a fresh enrollment from THIS run;
// then the saved enrollment config from a previous run. An empty addr means
// "not a Data Plane".
func resolveDPWiring(cfg clusterStartupConfig, enrolled *dpEnrollmentConfig) dpWiring {
	dp := dpWiring{addr: cfg.DPAddr, nodeID: cfg.DPNodeID, certFile: cfg.DPCert, keyFile: cfg.DPKey, caFile: cfg.DPCA}
	// Priority 1: fresh enrollment from this run.
	if enrolled != nil && dp.addr == "" {
		dp = dpWiring{addr: enrolled.CPAddr, nodeID: enrolled.NodeID, certFile: enrolled.CertFile, keyFile: enrolled.KeyFile, caFile: enrolled.CAFile}
	}
	// Priority 2: saved enrollment config from a previous run.
	if dp.addr == "" {
		if ec, err := loadEnrollmentConfig(); err == nil {
			dp = dpWiring{addr: ec.CPAddr, nodeID: ec.NodeID, certFile: ec.CertFile, keyFile: ec.KeyFile, caFile: ec.CAFile}
			logger.Printf("DataPlane: loaded enrollment config from %s", enrollmentConfigFile)
		}
	}
	return dp
}

// haLeaseMinTTLSec is the smallest accepted lease TTL. WriteAllowed trusts
// the confirmed validity window MINUS haLeaseWriteMargin (1s), so a TTL at
// or below the margin would grant a lease that never confers write
// authority; 3s leaves a ≥2s trusted window plus renew headroom
// (keepalive tick = TTL/3).
const haLeaseMinTTLSec = 3

// armHALease builds the etcd-backed fencing lease from the resolved config
// and installs it on globalHA (ADR-0005 S5). The candidate ID is this
// node's cluster identity. etcd client construction is lazy (no connection
// until the first lease operation), so an unreachable etcd surfaces as
// denied leadership (fail-closed) rather than a boot failure — only
// MALFORMED config (bad TLS material, unusable TTL) errors here.
func armHALease(cfg clusterStartupConfig) error {
	if cfg.HALeaseTTLSec < haLeaseMinTTLSec {
		return fmt.Errorf("lease TTL %ds too short: minimum %ds (the %s write margin would leave no trusted write window)",
			cfg.HALeaseTTLSec, haLeaseMinTTLSec, haLeaseWriteMargin)
	}
	endpoints := strings.Split(cfg.HAEtcdEndpoints, ",")
	for i := range endpoints {
		endpoints[i] = strings.TrimSpace(endpoints[i])
	}

	tlsCfg, err := buildEtcdTLSConfig(cfg)
	if err != nil {
		return err
	}

	provider, err := halease.NewEtcd(halease.Config{
		Endpoints: endpoints,
		TLS:       tlsCfg,
		TTL:       time.Duration(cfg.HALeaseTTLSec) * time.Second,
	})
	if err != nil {
		return err
	}
	nodeID := clusterRoleSnapshot().nodeID
	globalHA.SetLeaseProvider(provider, nodeID)
	// CHAOS-55: the recovery loop must look at the fence more often than a
	// holder's key can appear and expire, or a peer's whole tenure can pass
	// between two observations. That bound is the TTL.
	globalHA.SetLeaseTTL(time.Duration(cfg.HALeaseTTLSec) * time.Second)
	logger.Printf("HA: etcd fencing lease ARMED (endpoints=%s, ttl=%ds, candidate=%s) — leadership is lease-arbitrated (ADR-0005)",
		sanitizeLog(cfg.HAEtcdEndpoints), cfg.HALeaseTTLSec, sanitizeLog(nodeID))
	return nil
}

// buildEtcdTLSConfig assembles the etcd client TLS material from the resolved
// config. nil when neither cert nor CA is configured (plaintext — operator's
// call, the compose lab profile uses it).
func buildEtcdTLSConfig(cfg clusterStartupConfig) (*tls.Config, error) {
	if cfg.HAEtcdCert == "" && cfg.HAEtcdCA == "" {
		return nil, nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.HAEtcdCert != "" {
		pair, err := tls.LoadX509KeyPair(cfg.HAEtcdCert, cfg.HAEtcdKey)
		if err != nil {
			return nil, fmt.Errorf("etcd client cert: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
	}
	if cfg.HAEtcdCA != "" {
		caPEM, err := os.ReadFile(cfg.HAEtcdCA) // #nosec G304 -- operator-configured path
		if err != nil {
			return nil, fmt.Errorf("etcd CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("etcd CA: no certificates parsed from %s", cfg.HAEtcdCA)
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}

// reportControlPlaneNotEnabled handles a boot activation refused for good
// (enableControlPlaneResilient returned an error).
func reportControlPlaneNotEnabled(err error) {
	logErrorf("ControlPlane: not enabled: %v — this node continues as a standalone gateway", err)
	if errors.Is(err, errLineageNotPersisted) || errors.Is(err, errKeyringUnavailable) {
		// ADR-0064 part D: an HA-configured node whose lineage could not be
		// written, or whose provenance keyring could not be loaded or
		// persisted, does not lead and does not publish. Without an HA role it
		// would otherwise read as standalone and accept distributed writes:
		// hold it HA-gated, as a node whose HA intent is unknown, until a
		// restart with working storage.
		noteHAIntentUnreadable(err)
	}
	if globalHA.bootRevalidationHeld() {
		// The leadership decision runs on the listener's first bind, which
		// will now never happen: the boot write hold cannot clear. Fail
		// closed and say so — the exit is a restart.
		logErrorf("HA: this node is a persisted HA leader whose authority was never checked (the Control Plane " +
			"listener did not start) — distributed configuration changes stay refused until the node is restarted " +
			"with a working Control Plane listener")
	}
}
