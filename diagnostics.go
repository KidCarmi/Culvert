package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/audit"
	"github.com/KidCarmi/Culvert/internal/session"
	"github.com/KidCarmi/Culvert/internal/upstream"
)

// OperatorContract is the aggregated, operator-visible health verdict for
// the running node. It is a side-effect-free read of process state via the
// safe accessors that already exist on each subsystem; the handler does no
// disk writes. One bounded read of the latest config-version envelope is
// performed per call (see configVersionSummary) so the rollback-readiness
// checks reflect the current on-disk state — that read is read-only and never
// modifies /data/config_versions. checkClamAVScan reads ClamAVStatus: a memory
// read while the cached observation is fresh, otherwise one coalesced daemon
// ping the caller waits on for a bounded time.
//
// The shape is intentionally extensible: future PRs add checks by appending
// to the Checks slice. Field names are stable JSON keys so the SPA and
// downstream tooling can rely on them.
type OperatorContract struct {
	Verdict     string                  `json:"verdict" redact:"internal"` // "ok" | "warn" | "fail"
	GeneratedAt string                  `json:"generated_at" redact:"public"`
	Checks      []OperatorContractCheck `json:"checks" redact:"internal"`

	// rosterViewerRow is the admin_roster_durability row's viewer rendering,
	// derived from the SAME facts (and the same single live probe) as the
	// admin row in Checks, so redactContractForRole never reads them again
	// (Codex P2 4320228851 on PR #1601: a second probe made a viewer request
	// on stalled storage wait twice). Unexported: never serialized, and the
	// support-bundle redactor skips it.
	rosterViewerRow *OperatorContractCheck

	// accessCIDRViewerRow is the access_cidr_lists row's non-admin rendering,
	// built from the SAME read of the rejection state as the admin row in
	// Checks (accessCIDRListsRows, access_cidr_diag.go) so the two can never
	// describe different states. Unexported for the same reason as above:
	// never serialized, and the support-bundle redactor skips it.
	accessCIDRViewerRow *OperatorContractCheck

	// killSwitchViewerRow is the auth_exempt_kill_switch row's below-admin
	// rendering, built from the SAME backend read as the admin row in Checks
	// (authExemptKillSwitchContractRows, auth_killswitch_diag.go). Nil while
	// the switch is clear, when the contract carries no such row. Unexported
	// for the same reason as above.
	killSwitchViewerRow *OperatorContractCheck

	// stateBackupViewerRow is the state_file_outside_backup row's below-admin
	// rendering, built from the SAME read as the admin row in Checks
	// (appendStateFileOutsideBackupRow): it omits the admin roster file.
	// Ok when nothing but that file is outside, and the row is then dropped
	// below admin. Unexported for the same reason as above.
	stateBackupViewerRow *OperatorContractCheck
}

// OperatorContractCheck is one row in the diagnostics report.
//
// Code is a stable identifier (snake_case) used by automation and the SPA.
// Status is one of "ok", "warn", "fail". Message is a short human summary.
// OperatorAction tells the operator what (if anything) to do — required when
// Status is "warn" or "fail" so the GUI can render an actionable hint.
type OperatorContractCheck struct {
	Code           string `json:"code" redact:"public"`
	Status         string `json:"status" redact:"public"`
	Message        string `json:"message" redact:"internal"`
	OperatorAction string `json:"operator_action,omitempty" redact:"internal"`
}

const (
	diagOK   = "ok"
	diagWarn = "warn"
	diagFail = "fail"
)

// storageWritability cached states. The probe runs once at startup
// (probeStorageWritability) and never re-runs — so the diagnostics
// handler stays side-effect-free.
const (
	storageStateUnknown    = "unknown"
	storageStateWritable   = "writable"
	storageStateUnwritable = "unwritable"
)

// storageWritableState holds the result of the one-shot startup probe.
// atomic.Value gives us race-free reads from the diagnostics handler
// without locking; it stores a plain string from the storageState* set.
var storageWritableState atomic.Value

// probeStorageWritability runs ONCE at startup against the configured
// dataDir. It creates a temp file, writes a few bytes, closes, and
// removes it. The outcome is cached in storageWritableState; the
// diagnostics handler reads the cached value and never re-probes.
//
// Contract:
//   - never retries
//   - never blocks startup (cleanup failure is logged but does not
//     downgrade the verdict — the write itself proved writability)
//   - safe to call multiple times (last write wins) but expected to
//     run exactly once from initPersistentAdminState
func probeStorageWritability() {
	if dataDir == "" {
		storageWritableState.Store(storageStateUnknown)
		return
	}
	f, err := os.CreateTemp(dataDir, ".culvert-writability-probe-*")
	if err != nil {
		storageWritableState.Store(storageStateUnwritable)
		return
	}
	name := f.Name()
	if _, werr := f.WriteString("ok"); werr != nil {
		_ = f.Close()
		_ = os.Remove(name)
		storageWritableState.Store(storageStateUnwritable)
		return
	}
	if cerr := f.Close(); cerr != nil {
		_ = os.Remove(name)
		storageWritableState.Store(storageStateUnwritable)
		return
	}
	if rerr := os.Remove(name); rerr != nil {
		// The write itself succeeded — operator intent (durable write)
		// is satisfied. Log the cleanup miss but do not downgrade the
		// verdict; otherwise a transient unlink failure would
		// permanently mark the node unwritable for the rest of this
		// process lifetime.
		logger.Printf("Storage: writability probe cleanup failed: %v", rerr)
	}
	storageWritableState.Store(storageStateWritable)
}

// storageWritability returns the cached probe result, or
// storageStateUnknown if the probe has not yet run.
func storageWritability() string {
	if v := storageWritableState.Load(); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return storageStateUnknown
}

// sessionSecretSet reports whether the admin session HMAC key has been
// initialised. Boolean only — the secret value is never returned or logged.
func sessionSecretSet() bool {
	return len(session.SigningKey()) >= 32
}

// buildOperatorContract assembles the full diagnostics report.
//
// Side-effect contract:
//   - never writes to disk and never mutates configuration or runtime state
//   - reads cached / atomic / RLock-protected state, plus bounded read-only
//     file access: the config-versions directory and latest envelope
//     (summarizeLatestConfigVersion), os.Stat of key-at-rest backups
//     (checkPlaintextKeyBackups) and the shared roster probe
//     (readRosterDurabilityFacts)
//   - checkClamAVScan reads ClamAVStatus, which on a stale cache starts at
//     most one coalesced ClamAV ping and waits a bounded time for it (see
//     diagnostics_clamav_scan.go)
//   - checkRemoteScanService, in sidecar mode only, reads a cached health
//     observation of the scan service: at most one GET /health per 30 s and
//     a bounded wait (see diagnostics_remote_scan.go)
//   - safe to call concurrently from the admin API
func buildOperatorContract() OperatorContract {
	// One read of the roster facts, and so at most one bounded wait on the
	// roster's storage, per contract (Codex P2 4320228851 on PR #1601).
	roster := readRosterDurabilityFacts()
	// One read per call: scan configVersionsDir, parse the latest
	// envelope, run validateConfigBackup on it. Shared across the
	// three config-version checks so they don't each re-read the file.
	cv := summarizeLatestConfigVersion()
	// One read of the access-list rejection state, rendered for admin and
	// non-admin together (SEC-DIAG-ACCESSCIDR-1).
	accessCIDRAdmin, accessCIDRViewer := accessCIDRListsRows()
	checks := []OperatorContractCheck{
		checkStorage(),
		checkPolicyLoaded(),
		checkRootCA(),
		checkSessionSecret(),
		checkOversizeConfiguredUsernames(),
		checkCDR(),
		checkClusterPosture(),
		checkDPLastGoodConfigSnapshot(),
		checkConfigSnapshotApply(),
		checkDPConfigFence(),
		checkSAMLStatePosture(),
		checkSAMLBaseURLPosture(),
		accessCIDRAdmin,
		checkOIDCBaseURLPosture(),
		checkDefaultAuthOpen(),
		checkProxyAuthPosture(),
		checkYARAEnginePosture(),
		checkScanDecompressRatioPosture(),
		checkConfigSourcePrecedence(),
		checkConfigFileReload(),
		checkConfigSnapshotValidator(),
		checkConfigVersionsPresent(cv),
		checkConfigVersionsReadable(cv),
		checkConfigVersionsIntegrity(),
		checkConfigRollbackValidation(cv),
		checkKeyAtRest(),
		checkPlaintextKeyBackups(),
		checkAuditPersistence(),
		roster.adminRow(),
		checkCategoryFeedDB(),
		checkThreatFeed(),
		checkRequestHistory(),
		checkBandwidthQoSEnforcement(),
		checkFileProfileResolution(),
		checkPolicyPriorityTies(),
		checkDefaultActionStoredValue(),
		checkPolicyCategoryResolution(),
		checkSOCKS5Listener(),
		checkAdminUIListener(),
		checkCPGRPCListener(),
		checkScanSvcListener(),
		checkCPAddressList(),
		checkDNSResolution(),
		checkIdPMetadata(),
		checkIdPPersistence(),
		checkGeoResolution(),
		checkRequestLogPersistence(),
		checkIdentityBackend(),
		checkCredentialVerification(),
		checkInteractiveLoginState(),
		checkSessionRevocation(),
		checkAlertWebhookSigning(),
		checkUpstreamCredentials(),
		checkOIDCJWKSTrust(),
		checkSyslogFeed(),
		checkMemoryBackstop(),
		checkRewriteIdentity(),
	}
	// Cluster (enrollment) CA — CHAOS-50. Contributes nothing on a node with no
	// cluster CA, so it never adds a row to a single-node appliance's report.
	checks = append(checks, checkClusterCA()...)
	// SSL inspection CA near expiry that Culvert will not renew (imported or
	// unclassified provenance). Contributes nothing for a managed CA.
	checks = append(checks, checkInspectionCARenewal()...)
	// CULVERT_CA_PROVENANCE set to a value startup rejected while the loaded
	// bundle is unclassified. Contributes nothing otherwise.
	checks = append(checks, checkCAProvenanceEnv()...)
	// security.ip_list entries startup skipped as unparseable.
	checks = append(checks, checkIPFilterStartupRejected()...)
	// Log disk guard: emergency minimal logging or pressure-forced early deletion.
	// Contributes nothing until the guard has intervened.
	checks = append(checks, checkLogDiskProtection()...)
	// Single-writer data-directory lock overridden or not established at boot.
	// Contributes nothing when this process holds the lock.
	checks = append(checks, checkDataDirWriterPosture()...)
	// First-run setup window held CLOSED because the durable roster anchor could
	// not be established (CHAOS-139). Contributes nothing when the roster loaded.
	checks = append(checks, checkBootstrapWindowSealed()...)
	// Break-glass release-catalog signature mode (permissive/disabled).
	// Contributes nothing in enforce mode or when release management is not
	// composed on this node.
	checks = append(checks, checkReleaseVerifyPosture()...)
	// Release Management refused at startup (trust keys, Sigstore, empty ring,
	// deployment binding). Contributes nothing once a serving manager loaded.
	checks = append(checks, checkReleaseManagementDisabled()...)
	// Break-glass admin-route metadata gate in shadow (CULVERT_C2_ENFORCE=false).
	// Contributes nothing in the default enforce mode.
	checks = append(checks, checkAdminRouteEnforcement()...)
	// SOCKS5 listener configured in legacy mode: policy is not enforced on SOCKS5
	// traffic (SWG-901). Report-only; contributes nothing when SOCKS5 is off.
	checks = append(checks, checkSOCKS5PolicyEnforcement()...)
	// CDR fail-open passthroughs (engine error under fail_mode open) in the last 24h.
	// Contributes nothing unless a fail-open passthrough actually happened.
	checks = append(checks, checkCDRFailOpenPassthrough()...)
	// CDR skipped oversize documents (unsanitized, any fail_mode) in the last 24h.
	// Contributes nothing unless an oversize skip actually happened.
	checks = append(checks, checkCDROversizeSkipped()...)
	// Panic recovered and contained (crashguard.go) in the last 24h. Contributes
	// nothing unless a panic was actually contained in that window.
	checks = append(checks, checkContainedPanic()...)
	// Sluice client certificates expired or near expiry (renewal failing).
	// Contributes nothing while CDR is disabled or every certificate is healthy.
	checks = append(checks, checkCDRClientCertExpiry()...)
	// Enabled SSL-inspection rules that skip origin certificate verification,
	// inline or through a decryption profile. Contributes nothing when all verify.
	checks = append(checks, checkInspectUpstreamVerify(policyStore.List())...)
	// CHAOS-05/07 state-file quarantine, authenticated + path-free. Contributes
	// nothing when every state file on this node loaded cleanly.
	checks = append(checks, checkStateFileIntegrity()...)
	checks = append(checks, checkPolicyRulesUnknownAction(policyStore)...)
	checks = append(checks, checkPolicyRulesetRefused(policyStore)...)
	checks = append(checks, checkPolicyInertDestinations(policyStore.List())...)
	checks = append(checks, checkCategoryGroupsLoadFailed()...)
	// Enabled destination-country rules while no GeoIP database is loaded: such
	// rules can never match. Contributes nothing when a database is loaded or no
	// enabled rule uses a country condition.
	checks = append(checks, checkGeoDatabaseForRules(policyStore.List())...)
	// CHAOS-127: the complement of the row above. That one fires when NO
	// database is loaded (the rules cannot match); this one fires when one IS
	// loaded and is too old to be trusted (the rules match the wrong answer).
	checks = append(checks, checkGeoDatabaseAge()...)
	// Signed SaaS feed (stale / degraded / waiting / critical, or an enabled feed
	// that has never activated and is failing). Contributes nothing when the feed
	// is healthy, disabled, or serving the embedded baseline without failures.
	checks = append(checks, checkSaaSFeed()...)
	// OCSP enabled but not consulted on inspected HTTPS origin handshakes.
	// Contributes nothing while revocation checking is off.
	checks = append(checks, checkOCSPCoverage()...)
	// Upstream mTLS client certificate failed to load or is expired/expiring.
	// Contributes nothing when no client certificate is configured.
	checks = append(checks, checkUpstreamMTLSClientCert()...)
	// ClamAV configured but unreachable: content is forwarded without an antivirus
	// verdict (fail-open). Contributes nothing when ClamAV is off or answering.
	// Sidecar mode: bodies the scan sidecar refused as larger than ITS window
	// were forwarded unscanned. Contributes nothing outside sidecar mode or
	// when no refusal happened in the last 24h. One statement with the ClamAV
	// row so this function's statement count does not grow. The same call adds
	// the remote scan service's reachability (sidecar mode only, F-017) and the
	// engine-readiness row (zero YARA rules / no engine active, F-019): see
	// checkBodyScanHealth.
	checks = append(checks, checkBodyScanHealth()...)
	// CHAOS-124: ClamAV reachable and scanning but its virus definitions have
	// stopped being updated by freshclam (or their age cannot be read). A pure
	// memory read of the signature watcher's last observation; never dials.
	// Contributes nothing when ClamAV is off, in sidecar mode, or current.
	checks = append(checks, checkClamAVSignatures()...)
	// MCP gateway enabled but not serving (failed to start, degraded or stopped).
	// Contributes nothing when MCP was never requested or is healthy.
	checks = append(checks, checkMCPGateway()...)
	// PAC profiles last served with compile warnings. Contributes nothing when
	// every served profile compiled cleanly.
	checks = append(checks, checkPACDegraded()...)
	// Legacy PAC file newer than the active store at boot: edits being ignored.
	// Contributes nothing unless startup found that state.
	checks = append(checks, checkPACLegacyNewer()...)
	// PAC DIRECT-exception governance store unreadable/corrupt at boot: started
	// empty. Contributes nothing unless startup failed to load it.
	checks = append(checks, checkPACExceptionsLoadFailed()...)
	// Data epoch marker unreadable, or written by a newer build, at boot.
	// Contributes nothing when startup read a marker this build understands.
	checks = append(checks, checkDataEpochPosture()...)
	// Enabled alert webhooks whose latest delivery failed. Contributes nothing
	// when every enabled webhook's latest recorded attempt succeeded.
	checks = append(checks, checkAlertDelivery()...)
	// Cluster rate-limit broadcast stale: this node enforces only its local limit.
	// Contributes nothing unless cluster rate limiting is armed and stale.
	checks = append(checks, checkClusterRateLimitFreshness(rl)...)
	// Admin UI serving certificate expiring/expired, or an uploaded pair that is
	// corrupt. Contributes nothing for the self-signed fallback or a healthy cert.
	checks = append(checks, checkAdminUITLSCert()...)
	// Remote blocklist feeds whose latest sync failed. Contributes nothing when
	// no feed is configured or every feed's latest attempt succeeded.
	checks = append(checks, checkBlocklistFeeds()...)
	// Configuration changes applied without a rollback point (version capture
	// refused or failed). Contributes nothing when the latest capture succeeded.
	checks = append(checks, checkConfigVersionCapture()...)
	// Configuration-store files whose latest write did not land (or landed
	// unsynced), per file — survives the process-wide storage_path recovery.
	// Contributes nothing while every registered store file is current.
	checks = append(checks, checkConfigStoreDurability()...)
	// Admin-managed state files configured outside the backup artifacts: a
	// restore loses them (ADR-0066). Contributes nothing when every listed
	// store persists to its archived name in the data directory.
	stateBackupViewer := appendStateFileOutsideBackupRow(&checks)
	checks = append(checks, checkConfigRestartTrust()...)
	// OTLP export enabled but its latest push was not delivered. Contributes
	// nothing when export is off or the latest attempt succeeded.
	checks = append(checks, checkOTLPExport()...)
	// Saved auto-exclusion tunables / support retention refused at startup:
	// defaults run instead. Contributes nothing until a load refuses one.
	checks = append(checks, checkAdminSettingsRefusedAtLoad()...)
	// Upstream pool managed document / config.yaml seed refused, or legacy
	// migration abandoned: configured parents unpublished. Contributes nothing
	// when none of the three is latched.
	checks = append(checks, checkUpstreamPoolConfig()...)
	// Configured parent-proxy pool with zero eligible parents: plain-HTTP egress
	// fails open to DIRECT. Contributes nothing with no pool or ≥1 eligible parent.
	checks = append(checks, checkUpstreamEgress()...)
	// Auth Exempt risk diagnostics (Slice 8): WARN-only rows for risky Stage-1
	// exemption postures. Contributes nothing when no exempt rules exist.
	checks = append(checks, authExemptDiagnostics(policyStore.List(), policyActionFromDefault())...)
	// Auth Exempt kill switch: contributes nothing while clear. Rendered for
	// admin and below admin from one backend read (SEC-KSROSTER-1).
	var killSwitchViewer *OperatorContractCheck
	if envKS, runtimeKS := authBypassDisabled(), authExemptDisabledRuntimeState(); envKS || runtimeKS {
		ksAdmin, ksViewer := authExemptKillSwitchContractRows(envKS, runtimeKS)
		checks = append(checks, ksAdmin)
		killSwitchViewer = &ksViewer
	}
	checks = append(checks, authCredentialRequiredDiagnostics(policyStore.List(), hasCredentialCapableProvider())...)
	// LDAP profile hygiene diagnostics (ADR-0027). Report-only; contribute
	// nothing when no LDAP profiles exist.
	checks = append(checks, authLDAPProfileDiagnostics()...)
	// OIDC counterpart of ldap_tls_unverified; nothing when every enabled OIDC
	// profile verifies its IdP's certificate.
	checks = append(checks, authOIDCProfileDiagnostics()...)
	// A live SAML provider whose IdP signing certificate has expired or is about
	// to; nothing while every provider has a certificate valid beyond the window.
	checks = append(checks, checkSAMLIdPSigningCert()...)
	// SSORequired risk diagnostics + auth-rule shadow/overlap diagnostics (Phase 3
	// Slice 5). Report-only; contribute nothing when no SSO/auth rules apply.
	checks = append(checks, authSSORequiredDiagnostics(policyStore.List())...)
	checks = append(checks, authRuleShadowDiagnostics(policyStore.List())...)
	// Slice 3 (S2): scoped CR/SSO rules now ENFORCE under defaultAuthOutcome=Exempt
	// (they were dead under the legacy UnauthMode). Surface that migration risk.
	checks = append(checks, authDefaultExemptMigrationDiagnostics(policyStore.List(),
		cfg != nil && cfg.DefaultAuthOutcome() == OutcomeExempt)...)
	rosterViewer := roster.viewerRow()
	return OperatorContract{
		Verdict:         rollUpVerdict(checks),
		GeneratedAt:     time.Now().UTC().Format(time.RFC3339),
		Checks:          checks,
		rosterViewerRow: &rosterViewer,

		accessCIDRViewerRow:  &accessCIDRViewer,
		killSwitchViewerRow:  killSwitchViewer,
		stateBackupViewerRow: &stateBackupViewer,
	}
}

func checkDPLastGoodConfigSnapshot() OperatorContractCheck {
	if !audit.DPMode() {
		return OperatorContractCheck{
			Code:    "dp_last_known_good_config",
			Status:  diagOK,
			Message: "not running as a data plane",
		}
	}
	if activeDPClient.Load() == nil {
		return OperatorContractCheck{
			Code:           "dp_last_known_good_config",
			Status:         diagWarn,
			Message:        "data plane client is not active",
			OperatorAction: "Check data plane startup logs and enrollment configuration.",
		}
	}
	st, _ := dpLastGoodConfigSnapshotState.Load().(dpLastGoodConfigSnapshotStatus)
	if !dpControlPlanePollFailing.Load() {
		if st.SaveError != "" {
			return OperatorContractCheck{
				Code:           "dp_last_known_good_config",
				Status:         diagWarn,
				Message:        "control plane reachable, but last-known-good snapshot persistence failed",
				OperatorAction: "Fix data directory permissions so this DP can preserve its last successfully applied config for CP outages.",
			}
		}
		return OperatorContractCheck{
			Code:    "dp_last_known_good_config",
			Status:  diagOK,
			Message: "control plane polling healthy",
		}
	}
	if st.Loaded || st.SavedVersion > 0 {
		return OperatorContractCheck{
			Code:           "dp_last_known_good_config",
			Status:         diagWarn,
			Message:        "control plane unreachable; serving last-known-good local config",
			OperatorAction: "Restore control plane connectivity. This DP can continue serving with its cached config, but new policy/auth changes will not arrive until CP polling recovers.",
		}
	}
	return OperatorContractCheck{
		Code:           "dp_last_known_good_config",
		Status:         diagFail,
		Message:        "control plane unreachable and no last-known-good local config is available",
		OperatorAction: "Restore control plane connectivity or re-enroll/restart this DP after it has successfully received a config snapshot.",
	}
}

// checkConfigSnapshotApply covers a failure mode dp_last_known_good_config
// does not: the CONTENT of the last snapshot/delta received from the
// control plane was rejected (malformed payload, over-cap validation
// failure, IdP-profile sync failure, or an
// applyConfigSnapshot/applyBlocklistDeltaSnapshot rejection — see
// configsnapshot_apply_health.go), even though CP polling itself is
// succeeding. Without this check that state reads as a plain "control plane
// polling healthy" ok, even though this node is silently stuck on stale
// policy/auth config. Deliberately silent on CP reachability — that is
// dp_last_known_good_config's claim to make (via dpControlPlanePollFailing),
// and configSnapshotApplyFailing can still be latched from a rejection that
// happened before a later, unrelated poll outage.
func checkConfigSnapshotApply() OperatorContractCheck {
	if !audit.DPMode() {
		return OperatorContractCheck{
			Code:    "dp_config_snapshot_apply",
			Status:  diagOK,
			Message: "not running as a data plane",
		}
	}
	if !lastConfigSnapshotApplyOK() {
		return OperatorContractCheck{
			Code:           "dp_config_snapshot_apply",
			Status:         diagFail,
			Message:        "the last config snapshot/delta received from the control plane was rejected — this node is not applying new policy/auth config",
			OperatorAction: "Check data plane logs for the most recent \"DataPlane: parse config error\", \"DataPlane: rejecting config snapshot\", \"DataPlane: config snapshot ... apply incomplete\", \"DataPlane: config snapshot ... apply rejected\", \"DataPlane: parse delta remainder\", \"DataPlane: rejecting delta remainder\", or \"DataPlane: delta ... apply failed\" line and fix the control-plane-side config that keeps failing validation.",
		}
	}
	return OperatorContractCheck{
		Code:    "dp_config_snapshot_apply",
		Status:  diagOK,
		Message: "last config snapshot/delta applied successfully",
	}
}

// checkDPConfigFence covers the one rejection point the two rows above cannot
// see between them: this node is REFUSING configuration from its control plane
// because that CP's fencing epoch says it lost leadership (dpObserveEpoch,
// ha_fencing.go).
//
// CHAOS-144. Both neighbours report ok in exactly this state, and neither is
// wrong on its own terms:
//
//   - dp_last_known_good_config keys on dpControlPlanePollFailing, which
//     pollConfig clears on every GetConfig that returns BYTES — before the
//     reply is parsed, validated, fenced or applied. A demoted CP that still
//     answers every poll is, as far as that row is concerned, a reachable
//     control plane, and the row says "control plane polling healthy".
//   - dp_config_snapshot_apply keys on configSnapshotApplyFailing, from which
//     the fence is DELIBERATELY excluded (configsnapshot_apply_health.go): a
//     fencing refusal is a leadership/epoch-topology condition, not a verdict
//     on whether the config CONTENT is valid, and folding it in would conflate
//     two failure domains behind one signal. That exclusion stands; this row
//     is the surface its justification assumes exists.
//
// Without this row the compound state reads as a fully healthy node while it
// sits permanently on stale policy and auth — permanently because failover is
// charged only by a TRANSPORT error (pollConfig's c.failCount) and a CP that
// answers healthily never charges one, so nothing moves the node off the
// zombie and nothing times the condition out.
//
// warn immediately, fail past dpConfigFenceGrace: the operator should see a
// refusal on the first poll, but only a SUSTAINED fence is evidence that this
// is a stranded node rather than the handful of polls between a demotion and
// the new CP address list arriving.
func checkDPConfigFence() OperatorContractCheck {
	if !audit.DPMode() {
		return OperatorContractCheck{
			Code:    "dp_config_fenced",
			Status:  diagOK,
			Message: "not running as a data plane",
		}
	}
	fenced, since, refusals, reason := dpConfigFenceState()
	if !fenced {
		if refusals > 0 {
			return OperatorContractCheck{
				Code:    "dp_config_fenced",
				Status:  diagOK,
				Message: "accepting config from the control plane; earlier fencing refusals have stopped",
			}
		}
		return OperatorContractCheck{
			Code:    "dp_config_fenced",
			Status:  diagOK,
			Message: "accepting config from the control plane",
		}
	}
	msg := "this node is REFUSING config from its control plane: the control plane's fencing epoch says it lost leadership (" + reason + ")"
	action := "This DP is still serving its last applied config and is not receiving policy/auth updates, and it will not move off this " +
		"control plane on its own — a control plane that answers polls is never failed over. Confirm which control plane holds the HA " +
		"lease, then point this node at it (or restart it so it re-reads the CP address list). Data plane logs carry the observed and " +
		"expected epochs on every refusal (\"DataPlane: REJECTED config snapshot\")."
	if since >= dpConfigFenceGrace {
		return OperatorContractCheck{
			Code:           "dp_config_fenced",
			Status:         diagFail,
			Message:        msg + " and has been for over " + dpConfigFenceGrace.String(),
			OperatorAction: action,
		}
	}
	return OperatorContractCheck{
		Code:           "dp_config_fenced",
		Status:         diagWarn,
		Message:        msg,
		OperatorAction: action,
	}
}

// rollUpVerdict folds the per-check statuses into a single top-level verdict.
// Any "fail" → "fail"; otherwise any "warn" → "warn"; else "ok".
func rollUpVerdict(checks []OperatorContractCheck) string {
	verdict := diagOK
	for i := range checks {
		switch checks[i].Status {
		case diagFail:
			return diagFail
		case diagWarn:
			verdict = diagWarn
		}
	}
	return verdict
}

// ── individual checks ───────────────────────────────────────────────────────
//
// Each returns a fully populated OperatorContractCheck. Checks may NOT
// perform disk I/O, network probes, or any operation that mutates state.

func checkStorage() OperatorContractCheck {
	// CHAOS-45: runtime durable-write failures outrank the boot probe. The
	// probe runs ONCE and its verdict is cached forever, so a data directory
	// that goes read-only or full after boot would otherwise keep reporting
	// "writable (verified once at startup)" while every save silently failed.
	// Observed failures are authoritative evidence that persistence is broken
	// NOW; the probe is only evidence about the state at boot.
	// Recovery is reported ONLY on evidence — a successful durable write
	// observed after the last failure. Elapsed silence is not recovery: a
	// filesystem that is still read-only or still full looks identical to a
	// healthy one when nothing tries to write.
	if s := storageWriteFailures(); s.Total > 0 {
		last := s.Last.UTC().Format(time.RFC3339)
		if !storageRecoveryObserved() {
			return OperatorContractCheck{
				Code:   "storage_path",
				Status: diagFail,
				Message: fmt.Sprintf("%d durable write(s) to the data directory failed and NO successful write has been observed since — persisted state is being LOST (last: %s at %s: %s)",
					s.Total, s.Path, last, s.Err),
				OperatorAction: "The data directory has become unwritable or full since startup. Check free space and inode count, confirm the volume is still mounted read-write, then re-apply any configuration changed since the first failure — admin-API changes made during this window are live in memory but did NOT reach disk and will be lost on restart.",
			}
		}
		return OperatorContractCheck{
			Code:   "storage_path",
			Status: diagWarn,
			Message: fmt.Sprintf("%d durable write(s) failed earlier in this process; writes have since been observed to succeed (last failure: %s at %s)",
				s.Total, s.Path, last),
			OperatorAction: "Writes are landing again — a later write was observed to succeed. Configuration changed during the failure window may still not have reached disk: re-save anything edited around that time, and check the host for the transient full-disk / read-only-remount event.",
		}
	}

	// No runtime failures observed — report the cached result of the one-shot
	// writability probe that ran at startup (probeStorageWritability). The
	// handler itself does NO disk I/O — repeated calls are free.
	switch storageWritability() {
	case storageStateWritable:
		return OperatorContractCheck{
			Code:    "storage_path",
			Status:  diagOK,
			Message: "data directory writable (verified once at startup)",
		}
	case storageStateUnwritable:
		return OperatorContractCheck{
			Code:           "storage_path",
			Status:         diagFail,
			Message:        "data directory not writable at startup — persistence is broken",
			OperatorAction: "Fix mount/permissions on the data directory (chown to the proxy UID, ensure the volume is mounted read-write), then restart the proxy.",
		}
	default:
		// storageStateUnknown — either dataDir is empty or the startup
		// probe never ran (e.g. unit-test path that bypasses
		// initPersistentAdminState).
		return OperatorContractCheck{
			Code:           "storage_path",
			Status:         diagWarn,
			Message:        "data directory writability unknown — startup probe did not run or path not configured",
			OperatorAction: "Set --data-dir or the data_dir config field and restart the proxy so the startup probe can verify writability.",
		}
	}
}

func checkPolicyLoaded() OperatorContractCheck {
	version, updatedAt := policyStore.policyVersion()
	if updatedAt == "" && version == 0 {
		// Default-deny is already applied when no rules exist; this is a
		// warn (operational hint), not a failure — empty policy is a
		// valid Zero-Trust posture for a brand-new install.
		return OperatorContractCheck{
			Code:           "policy_loaded",
			Status:         diagWarn,
			Message:        "policy ruleset is empty (default-deny in effect)",
			OperatorAction: "Author at least one allow rule under Policy, or confirm default-deny is intended.",
		}
	}
	return OperatorContractCheck{
		Code:    "policy_loaded",
		Status:  diagOK,
		Message: "policy ruleset loaded",
	}
}

// checkPolicyRulesUnknownAction surfaces access rules the running policy RETAINS
// with an action this build does not dispatch (POL-004). Such a rule matches and
// blocks. The log line written when it was loaded is level-gated and scrolls
// away; this row is computed from the live rulebase each time, so it stays for
// as long as the rule does and clears when the rule is edited or removed. Names
// are bounded so a large imported rulebase cannot bloat the report.
func checkPolicyRulesUnknownAction(ps *PolicyStore) []OperatorContractCheck {
	const maxListed = 10
	var listed []string
	total := 0
	rules := ps.List()
	for i := range rules {
		if ruleTypeOf(&rules[i]) != ruleTypeAccess {
			continue
		}
		if _, known := canonicalPolicyAction(rules[i].Action); known {
			continue
		}
		total++
		if len(listed) < maxListed {
			listed = append(listed, fmt.Sprintf("%q (action %q)", sanitizeLog(rules[i].Name), sanitizeLog(string(rules[i].Action))))
		}
	}
	if total == 0 {
		return nil
	}
	more := ""
	if total > len(listed) {
		more = fmt.Sprintf(" and %d more", total-len(listed))
	}
	return []OperatorContractCheck{{
		Code:   "policy_rules_unknown_action",
		Status: diagWarn,
		Message: fmt.Sprintf("%d rule(s) carry an action this version does not recognise; they are kept and BLOCK the traffic they match: %s%s",
			total, strings.Join(listed, ", "), more),
		OperatorAction: "These rules usually come from a newer release (a control-plane snapshot, a restored backup or a policy file). Upgrade this node to the version that wrote them, or edit each rule under Policy and choose a supported action. Deleting a rule removes the restriction it expressed.",
	}}
}

func checkRootCA() OperatorContractCheck {
	if certMgr == nil || !certMgr.Ready() {
		return OperatorContractCheck{
			Code:           "root_ca",
			Status:         diagWarn,
			Message:        "root CA not initialised — SSL inspection unavailable",
			OperatorAction: "Provide CULVERT_CA_PASSPHRASE and a -ca-path bundle location to enable SSL inspection, or ignore if SSL inspection is not used.",
		}
	}
	// CHAOS-28: "initialised" is not the same as "usable". A Root CA outside its
	// own validity window is initialised, signs nothing a client will accept,
	// and used to report diagOK through a total inspected-HTTPS outage. The
	// message carries the impact and a count, never the raw cause — this row is
	// a VIEWER-role surface with a standing no-sensitive-values guardrail, and
	// the cause names the appliance's exact certificate state. Full detail stays
	// in the logs, the alert, and the admin-role CA API.
	if certMgr.Usable() != nil {
		return OperatorContractCheck{
			Code:   "root_ca",
			Status: diagFail,
			Message: fmt.Sprintf("root CA outside its validity window — SSL inspection is BLOCKED (%d connections refused since boot)",
				caUsabilityFailures().Blocks),
			OperatorAction: "Rotate the Root CA (CA Management → Force Rotation) and redistribute the new CA certificate to clients.",
		}
	}
	// Keyed on the CURRENT persistence state, not the cumulative counter: an
	// operator who restores the volume and force-rotates has fixed this, and a
	// row latched on the counter would keep contradicting them until restart.
	if caRotationPersistDegraded() {
		return OperatorContractCheck{
			Code:           "root_ca",
			Status:         diagWarn,
			Message:        "root CA rotated but could not be saved — the replacement exists in memory only and will be lost on restart",
			OperatorAction: "Restore write access to the data directory, then force a Root CA rotation so the new CA is persisted.",
		}
	}
	// ADR-0066 RC7: a bundle persisted without CULVERT_CA_PASSPHRASE (or a
	// legacy plain-PEM bundle loaded after one was set) keeps the inspection CA
	// private key unencrypted on disk. That used to be visible only in the
	// startup line "encrypted=false". Posture only: no path, no key material.
	if certMgr.PersistedPlaintext() {
		return OperatorContractCheck{
			Code:           "root_ca",
			Status:         diagWarn,
			Message:        "root CA initialised, but its private key is stored unencrypted on disk",
			OperatorAction: "Set " + caPassphraseEnv + " and restart. A bundle that is already on disk stays unencrypted until it is next written. If your own PKI issued this CA, upload the same certificate and key again (CA Management → Upload Custom Certificate): it is rewritten encrypted and clients keep trusting it. Otherwise force a Root CA rotation (CA Management → Force Rotation), then redistribute the new CA certificate to clients. Until then, restrict access to the data directory and its backups.",
		}
	}
	return OperatorContractCheck{
		Code:    "root_ca",
		Status:  diagOK,
		Message: "root CA initialised",
	}
}

// checkClusterCA is the cluster (enrollment) CA's operator-contract row —
// CHAOS-50, register row CA-13.
//
// The cluster CA had no row at all, which is why its failure was silent: an
// operator running the diagnostics report on a control plane whose CA had gone
// unrotatable, or expired, got a clean bill of health for the trust root every
// DP in the fleet authenticates with.
//
// Contributes NOTHING when no cluster CA is loaded — the ordinary single-node
// appliance must not carry a permanently-degraded row for a feature it does not
// use.
//
// Like root_ca, the message carries impact and counts, never the raw cause: this
// is a VIEWER-role surface under the standing no-sensitive-values guardrail, and
// the cause names the appliance's exact certificate state. Full detail stays in
// the logs, the alert, and the admin-role GET /api/cluster/ca.
func checkClusterCA() []OperatorContractCheck {
	if globalClusterCA.Expiry().IsZero() {
		return nil
	}
	snap := clusterCAFailures()
	if globalClusterCA.Usable() != nil {
		return []OperatorContractCheck{{
			Code:   "cluster_ca",
			Status: diagFail,
			Message: fmt.Sprintf("cluster CA outside its validity window — node enrollment and certificate renewal are REFUSED "+
				"and enrolled nodes cannot complete mTLS (%d issuances refused since boot)", snap.SignRefusals),
			OperatorAction: "Import a replacement cluster CA (Cluster → Cluster CA → Import Custom Cluster CA). Nodes renew automatically once trust is restored.",
		}}
	}
	// Nodes already locked out outrank a rotation that may fail later.
	if row := clusterCAStrandedRow(); row != nil {
		return row
	}
	// Keyed on the CURRENT rotation state, not the cumulative counter: an
	// operator who restores write access and imports a new CA has fixed this,
	// and a row latched on the counter would keep contradicting them until
	// restart.
	if snap.RotationDegraded {
		return []OperatorContractCheck{{
			Code:   "cluster_ca",
			Status: diagFail,
			Message: fmt.Sprintf("cluster CA auto-rotation is failing (%d failures since boot) — the CA will not be replaced "+
				"and every enrolled node loses mTLS trust at its expiry", snap.RotationFailures),
			OperatorAction: "Restore write access to the cluster CA directory, or import a replacement cluster CA under Cluster → Cluster CA.",
		}}
	}
	// Clamped issuances mean the CA is inside its own final window and has not
	// been replaced — the warning shoulder in front of the two failures above.
	if snap.ClampedIssuances > 0 {
		return []OperatorContractCheck{{
			Code:   "cluster_ca",
			Status: diagWarn,
			Message: fmt.Sprintf("cluster CA is inside its final validity window and has not rotated — %d node certificate(s) "+
				"clamped to the CA's own expiry, and affected nodes will renew repeatedly until it is replaced", snap.ClampedIssuances),
			OperatorAction: "Check the Cluster CA panel for a rotation error, or import a replacement cluster CA.",
		}}
	}
	return []OperatorContractCheck{{
		Code:    "cluster_ca",
		Status:  diagOK,
		Message: "cluster CA initialised and within its validity window",
	}}
}

func checkSessionSecret() OperatorContractCheck {
	if !sessionSecretSet() {
		return OperatorContractCheck{
			Code:           "session_secret",
			Status:         diagFail,
			Message:        "admin session HMAC key not initialised",
			OperatorAction: "Restart the proxy; if the problem persists, set CULVERT_SESSION_SECRET to a 64-hex-char value.",
		}
	}
	return OperatorContractCheck{
		Code:    "session_secret",
		Status:  diagOK,
		Message: "admin session HMAC key initialised",
	}
}

// checkOversizeConfiguredUsernames reports admin accounts whose username
// exceeds the public login endpoint's maxUsernameLen bound (CHAOS-63,
// login_input_bounds.go). Such an account still authenticates normally —
// rejectOversizeLoginUser exempts any already-configured name — so this is a
// warning, never a failure or a block on the config itself.
//
// Before this check existed, the ONLY signal was a one-time log line emitted
// at boot (warnOversizeConfiguredUsernames, auth_startup.go): an operator
// who did not happen to be watching the console at startup — or who is
// running a container fleet where boot logs roll off quickly — had no way
// to discover the condition short of reading the process log, and no way
// to confirm afterward that a rename actually fixed it. This surfaces the
// identical evidence as a standing operator-contract row, visible on every
// GET /api/diagnose call and in the Diagnostics panel, for the life of the
// process rather than scrolling out of a log file. Usernames themselves are
// not included in the message (matching the boot-time warning's own
// discipline of reporting only the length) — Administrators already lists the
// full roster for the operator to identify which account to rename.
//
// The threshold is the 64-byte ACCOUNT limit, not the login endpoint's
// 256-byte bound: every admin-facing sign-in form (static/index.html
// li-user, maxlength=64) and the setup / Administrators creation paths cap at 64, so a
// 65–256-byte name created via -user / --reset-password passes the API
// bound yet cannot be typed into the dashboard login field. Reporting ok for
// it would falsely confirm an account the operator cannot sign in with.
// adminUsernameAccountLimit is the supported admin-account username length:
// the dashboard sign-in field (maxlength=64), setup, and the admin user APIs
// (ui_auth.go) all cap names at 64 bytes.
const adminUsernameAccountLimit = 64

// adminUsernameLengthCode is the operator-contract code for the oversize
// admin-username row. Named so the role redaction below and the check itself
// cannot drift apart on a string literal.
const adminUsernameLengthCode = "admin_username_length"

func checkOversizeConfiguredUsernames() OperatorContractCheck {
	if cfg == nil {
		return OperatorContractCheck{
			Code:    adminUsernameLengthCode,
			Status:  diagOK,
			Message: "no admin accounts configured",
		}
	}
	inv := collectAdminUsernames()
	n, maxLen := 0, 0
	totpOversize := false
	for name := range inv.names {
		if len(name) > adminUsernameAccountLimit {
			n++
			if cfg.UserHasTOTP(name) {
				totpOversize = true
			}
			if len(name) > maxLen {
				maxLen = len(name)
			}
		}
	}
	if n == 0 {
		return OperatorContractCheck{
			Code:    adminUsernameLengthCode,
			Status:  diagOK,
			Message: fmt.Sprintf("all configured admin usernames are within the %d-byte account limit", adminUsernameAccountLimit),
		}
	}
	plural := ""
	if n != 1 {
		plural = "s"
	}
	action := oversizeUsernameAction(inv, totpOversize)
	return OperatorContractCheck{
		Code:   adminUsernameLengthCode,
		Status: diagWarn,
		Message: fmt.Sprintf("%d admin account%s have a username above the %d-byte account limit (longest: %d bytes) — "+
			"the dashboard sign-in form accepts at most %d characters and setup and the Administrators panel cap new names there "+
			"(the -user / auth.user startup credentials and --reset-password do not, which is how such a name is created), "+
			"so the account may be unusable from the admin UI (configured names are exempt from the login API's length bound, "+
			"so the account can still authenticate through the API)",
			n, plural, adminUsernameAccountLimit, maxLen, adminUsernameAccountLimit),
		OperatorAction: action,
	}
}

// diagnosticsRedactedUsernameMessage is the role-safe form of the oversize
// admin-username row. It is a CONSTANT and carries no roster-derived value —
// not the count, not the longest length, not the legacy login's role, not
// whether any affected account has a second factor enrolled.
const diagnosticsRedactedUsernameMessage = "one or more admin accounts have a username above the " +
	"supported account limit; sign in as an admin for the affected count and the remediation steps"

// diagnosticsRedactedAction is the operator_action of every redacted warn/fail
// row. The contract requires an action on any non-ok row so the GUI can
// render a hint, but the real remediation is admin-only, so the redacted row
// carries this FIXED text: it names no account, role, count or second-factor
// posture and only routes the reader to an administrator.
const diagnosticsRedactedAction = "Ask an administrator to review this row in Diagnostics; " +
	"the details and the remediation steps are shown to administrators only."

// redactContractForRole strips admin-roster-derived detail from the operator
// contract for any caller that is not a proven admin.
//
// GET /api/diagnostics is deliberately viewer-readable (a management-plane
// health surface must not need admin), but the roster that
// checkOversizeConfiguredUsernames describes is admin-only: GET
// /api/auth/users is RoleAdmin. Its warn row therefore carried facts a viewer
// or operator cannot otherwise obtain — how many admin accounts exceed the
// account limit, the longest name's byte length, whether a legacy single-user
// login exists and is mirrored into the roster, that login's EFFECTIVE ROLE
// (interpolated verbatim into the remediation text), and whether at least one
// affected account has TOTP enrolled. The last is the one with real attacker
// value: it tells a lower-privileged insider whether a high-value admin
// account is single-factor, which is exactly the input to choosing a
// credential-stuffing or phishing target.
//
// The row stays VISIBLE at every role — status and code are unchanged, so
// monitoring and the SPA still see the warn — and only the roster-derived
// detail is withheld. That matches the operator-contract convention this
// repository already applies to its viewer-role rows: the identity-backend row
// "carries the backend name and counts, never the cause", and /readyz uses
// FIXED detail strings precisely so an unauthenticated or lower-privileged
// reader cannot fingerprint node state.
//
// The admin_roster_durability row (CHAOS-70 counters) is the second classified
// row. Below admin it is REPLACED by rosterDurabilityFacts.viewerRow: whether
// the roster is durable and whether any change was refused are visible as a
// fixed message, while every count, the remedy and the degraded login-write
// posture (a backup code or TOTP replay counter that may not survive a
// restart) are admin-only. Because that last fact can be the row's only reason
// to warn, its STATUS is recomputed too, and so is the verdict.
//
// The auth_exempt_kill_switch row is REPLACED by the rendering built from the
// same backend read (killSwitchRowBelowAdmin): in the roster-without-verifier
// state its admin text states that the roster has accounts but no usable
// administrator, and the restore clamp that produces that state leaves those
// accounts able to sign in as viewers (SEC-KSROSTER-1). The engaged layer and
// the traffic impact stay visible; the cause and the remediation do not.
//
// Fail-closed by construction: the ONLY input that un-redacts is a proven
// admin, so a future role added below admin, or a caller whose role cannot be
// resolved, gets the redacted form without this function being revisited.
func redactContractForRole(c OperatorContract, isAdmin bool) OperatorContract {
	if isAdmin {
		return c
	}
	// Copy the slice before mutating: the caller's OperatorContract must not be
	// altered in place, so a redacted render can never leak back into a
	// subsequent unredacted one through a shared backing array.
	checks := make([]OperatorContractCheck, len(c.Checks))
	copy(checks, c.Checks)
	statusChanged := false
	for i := range checks {
		switch checks[i].Code {
		case adminUsernameLengthCode:
			// An ok row names nothing about the roster, so leave it exactly as
			// it is — redacting a healthy row would report a condition that
			// does not exist and send an operator looking for an account that
			// is fine.
			if checks[i].Status == diagOK {
				continue
			}
			checks[i].Message = diagnosticsRedactedUsernameMessage
			checks[i].OperatorAction = diagnosticsRedactedAction
		case adminRosterDurabilityCode:
			// Replaced by the viewer rendering of the same facts rather than
			// edited: the admin row's STATUS may itself be admin-only (a
			// degraded login-path write), so the whole row, and the verdict it
			// rolls into, is recomputed below admin. The facts are NOT read
			// again here (one probe per contract); a contract built without
			// them gets a fixed row that says nothing.
			prev := checks[i].Status
			if c.rosterViewerRow != nil {
				checks[i] = *c.rosterViewerRow
			} else {
				checks[i] = OperatorContractCheck{Code: adminRosterDurabilityCode, Status: diagWarn,
					Message: rosterDurabilityViewerUnavailable, OperatorAction: diagnosticsRedactedAction}
			}
			statusChanged = statusChanged || checks[i].Status != prev
		case accessCIDRListsCode:
			// SEC-DIAG-ACCESSCIDR-1. Replaced by the rendering built from the
			// same read of the rejection state, rather than edited here: the
			// admin-only half is the UI allowlist (its rejected entry and
			// whether the list in force is empty), while the trusted-proxy half
			// is already viewer-readable through GET /api/settings/network and
			// is carried through verbatim. The status is warn in both
			// renderings, so no verdict recomputation is needed; an ok row has
			// nothing admin-only in it and is returned identical by the
			// builder.
			if checks[i].Status == diagOK {
				continue
			}
			if c.accessCIDRViewerRow != nil {
				checks[i] = *c.accessCIDRViewerRow
			} else {
				// A contract built without the pair (a hand-assembled
				// OperatorContract in a caller or a test) must not fall
				// through to the admin text.
				checks[i] = OperatorContractCheck{Code: accessCIDRListsCode, Status: checks[i].Status,
					Message: accessCIDRUIAllowRedacted, OperatorAction: diagnosticsRedactedAction}
			}
		case authExemptKillSwitchCode:
			checks[i] = killSwitchRowBelowAdmin(c.killSwitchViewerRow, checks[i].Status)
		case stateFileOutsideBackupCode:
			// Replaced by the rendering from the same read without the admin
			// roster file (whether the roster survives a restore is roster
			// posture). With nothing else outside it is DROPPED below, not
			// left ok or empty: its presence, like a count, would disclose
			// that the roster file is outside the backup. The admin row is
			// warn, so a viewer rendering is warn or dropped: the verdict is
			// recomputed only when a row was dropped.
			checks[i] = stateBackupRowBelowAdmin(c.stateBackupViewerRow)
		}
	}
	kept := slices.DeleteFunc(checks, droppedBelowAdmin)
	statusChanged = statusChanged || len(kept) != len(c.Checks)
	c.Checks = kept
	if statusChanged {
		c.Verdict = rollUpVerdict(kept)
	}
	return c
}

// killSwitchRowBelowAdmin is the auth_exempt_kill_switch row a non-admin
// receives (SEC-KSROSTER-1). Replaced by the rendering built from the same
// backend read, rather than edited here: in the roster-without-verifier state
// the admin row says the roster holds accounts but no usable administrator and
// what effective role they carry — roster posture, and the clamped accounts it
// describes can sign in at RoleViewer. The status is warn in both renderings,
// so no verdict recomputation is needed. A contract built without the viewer
// rendering (a hand-assembled OperatorContract in a caller or a test) gets a
// fixed row rather than falling through to the admin text.
func killSwitchRowBelowAdmin(viewer *OperatorContractCheck, status string) OperatorContractCheck {
	if viewer != nil {
		return *viewer
	}
	return OperatorContractCheck{Code: authExemptKillSwitchCode, Status: status,
		Message: "Auth Exempt kill switch is ENGAGED; its detail is shown to administrators only", OperatorAction: diagnosticsRedactedAction}
}

// adminUsernameInventory is the de-duplicated set of configured login names
// (roster + legacy single user) plus the legacy-login facts the remediation
// text depends on.
type adminUsernameInventory struct {
	names          map[string]struct{}
	legacyOversize bool
	legacyMirrored bool
	// legacyRole is the mirrored roster row's role (the role VerifyUIUser
	// actually grants the legacy name); empty when there is no mirror.
	legacyRole     UIRole
	rosterOversize bool
}

func collectAdminUsernames() adminUsernameInventory {
	// The legacy single user (cfg.GetUser) is included and deduplicated:
	// LoginNameConfigured/VerifyUIUser fall back to it, and DeleteUIUser
	// removes only the roster entry, so an oversize legacy name can remain
	// able to log in with no roster row — reporting ok then would falsely
	// confirm a remediation that did not happen.
	names := map[string]struct{}{}
	roles := map[string]UIRole{}
	for _, u := range cfg.ListUIUsers() {
		names[u.Username] = struct{}{}
		roles[u.Username] = u.Role
	}
	inv := adminUsernameInventory{names: names}
	legacy := cfg.GetUser()
	if legacy != "" {
		_, inv.legacyMirrored = names[legacy]
		inv.legacyRole = roles[legacy]
		names[legacy] = struct{}{}
		inv.legacyOversize = len(legacy) > adminUsernameAccountLimit
	}
	// rosterOversize counts oversize Administrators rows OTHER than the legacy
	// login: those are the only accounts the Administrators create/delete
	// workflow applies to (a mirrored legacy name is retired via Settings).
	for name := range names {
		if name != legacy && len(name) > adminUsernameAccountLimit {
			inv.rosterOversize = true
			break
		}
	}
	return inv
}

// oversizeUsernameAction builds the operator_action for a warn row.
func oversizeUsernameAction(inv adminUsernameInventory, totpOversize bool) string {
	// A username cannot be renamed in place (the edit dialog locks it and the
	// API has no rename), so the remediation is create → switch → delete.
	// The roster holds every role, so the replacement keeps the affected
	// account's role (an oversize operator/viewer must not become an admin).
	action := ""
	if inv.rosterOversize {
		action = "Usernames cannot be renamed in place: from the Administrators panel, create a replacement account with the same role " +
			"and a name of at most 64 bytes, confirm it can sign in, then delete the old account. "
	}
	if inv.legacyOversize {
		// The legacy single-user login (cfg.user) is not an Administrators row
		// and deleting its roster entry leaves it in place, so Administrators
		// cannot clear it. It is replaced by Settings (POST /api/settings,
		// cfg.SetAuth) — and -user / auth.user re-apply it on every boot, so
		// the startup source must change too.
		// SetAuth mirrors the NEW name into the roster without removing the
		// old key, so the old name keeps authenticating (and this row keeps
		// counting it) until its roster entry is deleted as well.
		// Settings hashes the password field as given (a blank one included),
		// so the step must require a new password, not just a new name.
		// SetAuth also OVERWRITES any existing roster entry of the chosen
		// name (new hash, RoleAdmin), so the name must be unused — reusing
		// one would reset that account's password and could elevate it.
		action += "The oversize name includes the legacy single-user login, which the Administrators panel alone cannot change: " +
			"set a login of at most 64 bytes that no existing administrator account already uses " +
			"(Settings overwrites an existing account of that name, resetting its password and making it an admin) " +
			"under Settings (POST /api/settings) together with a new strong password in the same save " +
			"(Settings sets the password it is given — never leave the password blank), "
		if inv.legacyMirrored && inv.legacyRole != "" && inv.legacyRole != RoleAdmin {
			// VerifyUIUser grants the roster role first, so this login is
			// effectively a non-admin; SetAuth always creates the new name
			// as RoleAdmin, which would silently elevate it. The role must be
			// restored BEFORE the first sign-in: a role change does not
			// revoke sessions and the session cookie carries the role it was
			// issued with, so signing in first leaves an admin session alive.
			action += fmt.Sprintf("then, before anyone signs in with the new login, set its role back to %s in the Administrators panel "+
				"(Settings always creates it as admin, but the old login's effective role is %s, and a role change does not "+
				"revoke a session already issued), ", inv.legacyRole, inv.legacyRole)
		}
		action += "sign in with it, "
		if inv.legacyMirrored {
			// Only a mirrored legacy name has a roster entry to remove; a
			// legacy-only name is retired by overwriting cfg.user alone.
			action += "then delete the old name's remaining entry in the Administrators panel (Settings adds the new name but does not remove the old one), "
		} else {
			// POST /api/settings never writes ui_users.json, and with no
			// mirrored row there is no roster delete to persist it either;
			// a self-service password change (SaveUIUsersFile) does.
			action += "then, signed in as the new login, change its password once (POST /api/auth/change-password) — " +
				"Settings does not write the account store, so without that saved change the new login is lost on restart, "
		}
		// loadAuth re-applies BOTH startup values via SetAuth on every boot,
		// so changing only the name would let the old startup password
		// replace the one just chosen in Settings.
		action += "and if the login is set at startup, update -user / auth.user AND the matching -pass / auth.pass to the new " +
			"credentials (both are re-applied on every boot, so an unchanged startup password would replace the new one)."
	}
	action = strings.TrimSpace(action)
	if totpOversize {
		// TOTP enrollment is keyed by username and never carried to a new
		// name, so a replacement signs in with a password only — deleting
		// the old account first would silently drop the second factor.
		// There is no in-product TOTP enrollment path (the secret is only
		// ever loaded from the persisted user store), so the action must not
		// promise one — it tells the operator what is lost and forbids the
		// silent downgrade instead.
		action += " At least one affected account has two-factor (TOTP) enrolled: TOTP does not carry over to the replacement " +
			"name and the admin UI has no TOTP enrollment path, so the replacement would sign in with a password only — " +
			"provision and verify TOTP for the replacement before deleting the old account, or explicitly accept that downgrade first."
	}
	return action
}

// checkAuditPersistence reports whether the operator-configured audit log file
// (audit_log_file / -audit-log) is actually persisting entries to disk. A
// silent failure here (bad path, permissions, unmounted volume) degrades the
// compliance audit trail to the volatile 500-entry in-memory ring with only a
// startup log line as signal. GET /api/stats already exposes the configured
// path (auditLogConfiguredPath) as a raw field; this surfaces it as an explicit
// operator-contract VERDICT (fail + remediation) alongside the other health
// rows. auditLogConfiguredPath records operator intent regardless of Init's
// outcome, so it distinguishes "not configured" from "configured but degraded".
func checkAuditPersistence() OperatorContractCheck {
	if auditLogConfiguredPath == "" {
		return OperatorContractCheck{
			Code:    "audit_log_persistence",
			Status:  diagOK,
			Message: "not configured — audit trail is in-memory only (last 500 events, lost on restart)",
		}
	}
	if !audit.PersistActive() {
		return OperatorContractCheck{
			Code:           "audit_log_persistence",
			Status:         diagFail,
			Message:        "configured but failed to open — audit trail has silently fallen back to the in-memory ring (last 500 events, lost on restart)",
			OperatorAction: "Fix permissions/mount on the configured audit log path. No restart is needed: Culvert re-attempts the path automatically (at least every 2 minutes) and writes the entries recorded meanwhile (up to the newest 500) once it opens.",
		}
	}
	return OperatorContractCheck{
		Code:    "audit_log_persistence",
		Status:  diagOK,
		Message: "audit trail is persisting to the configured log file",
	}
}

// adminRosterDurabilityCode is the operator-contract code for the admin-roster
// durability row. Named so redactContractForRole and the check cannot drift
// apart on a string literal.
const adminRosterDurabilityCode = "admin_roster_durability"

// rosterDurabilityLandedOK is the admin row's ok message once a save has
// landed. It states EVIDENCE — what Culvert's own last write did and that the
// file is still that write — and never a capability ("persisting", "can
// save"): no read-only probe can authorise the next save (Codex P2 4326010251
// on PR #1601: an SELinux add_name/remove_name denial, an NFSv4 or
// server-side ACL or a quota can refuse it while every check passes). A save
// that is refused is reported at once by the refused/degraded counters.
// Pinned by TestWall_RosterOKMessagesStateEvidenceNotCapability.
const rosterDurabilityLandedOK = "the last admin roster save was written to disk and the file is unchanged since"

// rosterDurabilitySetupIncomplete is the row's message, admin and viewer
// alike, before initial setup: it names no roster fact.
const rosterDurabilitySetupIncomplete = "initial setup is not complete; there are no admin credentials to persist yet"

// Fixed viewer/operator renderings of the admin-roster durability row
// (SEC-DIAG-ROSTER-1 policy, PR #1545). They are CONSTANTS carrying no count
// and no second-factor or single-use-credential posture.
const (
	rosterDurabilityViewerNotDurable = "the admin roster is not being persisted to disk, so admin account changes " +
		"can be lost on restart; sign in as an admin for the remediation steps"
	rosterDurabilityViewerRefused = "one or more admin account changes were refused because the admin roster " +
		"could not be written to disk; sign in as an admin for the details"
	// rosterDurabilityViewerConfigured is the viewer rendering of EVERY state
	// in which a roster file is configured and no change was refused —
	// healthy AND degraded-login-write alike. Degraded login-path writes (a
	// consumed backup code or TOTP replay counter that may not survive a
	// restart) are admin-only under the policy: telling a lower-privileged
	// reader that a replay window may be open is an oracle, so the two states
	// must render identically below admin.
	//
	// Like rosterDurabilityLandedOK it states evidence, never capability: the
	// file on disk is what Culvert last wrote to it. That holds in the
	// degraded state too, since a failed write leaves the target as it was.
	rosterDurabilityViewerConfigured = "an admin roster file is configured; the file on disk is the last one " +
		"Culvert wrote, unchanged since"
	// rosterDurabilityViewerNotYetVerified is the viewer rendering of the boot
	// state (rosterTargetNotYetVerified): pending, not a fault.
	rosterDurabilityViewerNotYetVerified = "an admin roster file is configured; its persistence is verified by " +
		"the next admin account change"
	// rosterDurabilityViewerUnavailable stands in when a contract reaches the
	// redactor without its viewer row (not built by buildOperatorContract).
	rosterDurabilityViewerUnavailable = "the admin roster's persistence state is shown to admins only"
)

// rosterDurabilityFacts is one read of the state the durability row reports.
// configured is the setup-complete gate (cfg.IsConfigured), NOT a roster read:
// before setup there is no credential to lose.
//
// Every field is an INDEPENDENT fact. Which one the row shows is decided in
// exactly one place, rosterRowPrecedence, walked by both the admin and the
// viewer rendering (Codex P2 4326470080 on PR #1601: a refused save after a
// restart was hidden behind "not verified yet" by a pairwise ordering in each
// renderer). Nothing here pre-ranks one fact over another.
type rosterDurabilityFacts struct {
	configured bool
	persisted  bool // a roster file (-ui-users-file) is configured
	localAdmin bool // a local account can sign in as admin without the IdP
	notDurable int64

	notResponding     bool   // the live probe did not answer within rosterProbeWait
	unusable          string // why the configured target is unusable ("" when usable): load, stat or identity read
	missing           bool   // the configured file does not exist
	landed            bool   // a roster write has landed at the path in this process
	dirUnsynced       bool   // the last landed write's directory could not be synced
	blocked           bool   // no save can replace the file (immutable, append-only, a mount point)
	parentNotWritable bool   // the advisory directory checks see a problem
	replaced          bool   // the file's content is not what Culvert last wrote
	ownerRefusing     bool   // an identical file now owned by another account the next rename may be refused over
	changedExternally bool   // not the untouched inode Culvert last landed

	// refused and degraded count failures since the last landed write (since
	// startup before the first one): a refused admin change, a failed
	// login-path write. refusedTotal and degradedTotal are since startup.
	refused, degraded           int64
	refusedTotal, degradedTotal int64
}

// rosterTargetFirstWritePending is the admin message of a configured roster
// file that does not exist yet and has not been written since startup: no
// write has proven the path, and its accounts live only in memory. Named so
// adminRow can give it its own remedy (restarting does not create the file).
const rosterTargetFirstWritePending = "the configured roster file does not exist yet and no roster write has " +
	"landed since startup, so it is not proven that admin account changes can be saved"

// rosterTargetNotYetVerified is the boot state: the configured roster file
// exists and the live probe found nothing wrong with it, but no roster write
// has landed in this process yet, so persistence is not verified. Culvert
// does not write the roster at startup (the boot rewrite that used to prove
// it is deferred to its own PR), so this is the ordinary state after every
// restart until the first admin account change, not a fault.
const rosterTargetNotYetVerified = "the admin roster has not been written since startup; the next admin " +
	"account change verifies that it persists"

// rosterTargetDisappeared is the admin message when a write to the configured
// roster file landed earlier (a save) but the file no
// longer exists (Codex P2 4317024199 on PR #1601): it was deleted or moved
// away externally. The recorded write evidence is stale; the roster in use is
// now only in memory, so accounts that exist only in it are lost on restart.
const rosterTargetDisappeared = "the configured roster file no longer exists: it was removed from disk after it " +
	"was last written, so the roster in use is held only in memory and accounts that exist only in it are LOST " +
	"on restart"

// rosterTargetReplaced is the admin message when the configured roster file no
// longer holds the bytes Culvert last wrote to it (Codex P2 4317365500 on PR
// #1601): it was replaced or edited outside Culvert, so the write evidence is
// stale and a restart would load a roster other than the one in use.
const rosterTargetReplaced = "the configured roster file on disk no longer matches the roster in use: it was " +
	"replaced or edited outside Culvert after Culvert last wrote it, and a restart loads the file as it is now, " +
	"which may restore revoked accounts or credentials, or drop changes made since"

// rosterTargetNotResponding is the admin message when the row's live probe of
// the roster's storage did not answer within rosterProbeWait (Codex P2
// 4319224642 on PR #1601): a stalled NFS or FUSE mount. Persistence is not
// verified, so the row is not ok; the request returns without starting
// another probe.
const rosterTargetNotResponding = "the storage holding the configured roster file is not responding (a " +
	"filesystem check of it did not complete), so it is not verified that admin account changes can be saved"

// rosterParentNotWritable is the admin message when the directory holding the
// roster no longer lets this process create and rename the save's temp file
// (Codex P2 4319224648 on PR #1601): its mode bits or ACL changed, or the
// volume was remounted read-only, after the last landed write.
const rosterParentNotWritable = "the directory holding the configured roster file does not currently let this " +
	"process create and replace files in it (its permissions or ACL, or a read-only mount), so the next admin " +
	"account change will be refused when it is saved"

// rosterTargetDirNotSynced is the admin message when the last roster write
// landed but its directory could not be synced afterwards — for example a
// write+search-only (0300) directory that cannot be opened for the fsync
// (Codex P1 4319946917 on PR #1601): the write may not survive a power loss.
const rosterTargetDirNotSynced = "the last write to the configured roster file landed, but its directory could " +
	"not be synced to disk afterwards, so that write may not survive a power loss"

// rosterTargetImmutable is the admin message when rename(2) would refuse to
// replace the roster file itself — immutable or append-only, a mount point,
// or in an immutable or append-only directory (fileutil.ReplacementBlocked;
// Codex P2 4319694761 on PR #1601) — so no save can land, whatever was
// written before.
const rosterTargetImmutable = "the configured roster file cannot be replaced by any save: it is immutable or " +
	"append-only (chattr +i/+a), a mount point, or in an immutable or append-only directory, so every admin " +
	"account change will be refused when it is saved"

// rosterTargetChangedExternally is the admin message when the roster file
// still holds exactly what Culvert last saved, with the same owner, but is no
// longer the untouched inode that save landed: a new inode (an identical
// re-copy) or a changed ctime (a touch, chmod, ACL, security label or xattr
// change). Any of those can change whether the next save may replace it, so
// the save's evidence no longer stands (Codex P2 4325019932 on PR #1601).
const rosterTargetChangedExternally = "the roster file was changed or replaced outside Culvert since its last " +
	"save; persistence is not re-verified until the next admin account change"

// rosterTargetOwnerChanged is the admin message when the roster file still
// holds exactly what Culvert last wrote, but now belongs to another account in
// a way that makes the next save's rename be refused (Codex P2 4317730264 on
// PR #1601): an identical copy installed by someone else, for example
// root-owned in a sticky directory while Culvert is unprivileged.
const rosterTargetOwnerChanged = "the configured roster file was replaced by an identical copy owned by another " +
	"account, so the next admin account change may be refused when it is saved"

// rosterRowState is one state the admin_roster_durability row can show.
type rosterRowState int

const (
	rosterStateSetupIncomplete rosterRowState = iota + 1
	rosterStateNoRosterFile
	rosterStateNotResponding
	rosterStateRefused
	rosterStateLoginWritesFailed
	rosterStateTargetUnusable
	rosterStateTargetMissing
	rosterStateReplaced
	rosterStateOwnerChanged
	rosterStateImmutable
	rosterStateParentNotWritable
	rosterStateChangedExternally
	rosterStateDirNotSynced
	rosterStateNotYetVerified
	rosterStateOK
)

// rosterRowRank is one entry of rosterRowPrecedence.
type rosterRowRank struct {
	state rosterRowState
	name  string
	// viewer is the fixed message a caller below admin sees in this state;
	// "" marks an admin-only state, which the viewer walk skips (the next
	// active state is what a viewer sees), so it is not an oracle.
	viewer   string
	viewerOK bool
}

// rosterRowPrecedence is THE ordering of every state the row can show, most
// severe and most actionable first. adminRow and viewerRow both select by
// walking it (selectRosterRowRank); neither renderer orders states itself,
// and TestRosterRowPrecedence_EveryPairShowsTheHigherState checks every pair
// of states, for both renderings, against this list.
//
//   - setup incomplete: nothing exists to persist yet.
//   - no roster file: nothing is persisted at all; every later state
//     presupposes a configured file.
//   - storage not responding: no other filesystem fact is known.
//   - refused saves: a change the operator made did NOT take effect, and
//     nothing retries it. A fact, not a prediction, so it outranks every
//     probe finding (whose cause the admin remedy names as well).
//   - failed login-time writes: a consumed backup code or replay counter may
//     not survive a restart. Admin-only (SEC-DIAG-ROSTER-1).
//   - target unusable, then missing: the file cannot hold the roster, or is
//     gone (accounts only in memory).
//   - replaced, then owner changed: a restart loads something else, or the
//     next save may be refused over an identical copy.
//   - immutable, then directory not writable: problems the live checks see
//     with the next save (advisory: a pass is no claim).
//   - changed externally: the last write's evidence no longer stands.
//   - directory not synced: the weakest gap (the write landed; only a power
//     loss threatens it), and moot when the file has since changed or gone,
//     so it ranks below all of those.
//   - not yet verified: the ordinary boot state, nothing wrong seen.
//   - ok: the last landed write is on disk, unchanged; always active.
var rosterRowPrecedence = []rosterRowRank{
	{rosterStateSetupIncomplete, "setup incomplete", rosterDurabilitySetupIncomplete, true},
	{rosterStateNoRosterFile, "no roster file", rosterDurabilityViewerNotDurable, false},
	{rosterStateNotResponding, "storage not responding", rosterDurabilityViewerNotDurable, false},
	{rosterStateRefused, "refused saves", rosterDurabilityViewerRefused, false},
	{rosterStateLoginWritesFailed, "failed login-time writes", "", false},
	{rosterStateTargetUnusable, "target unusable", rosterDurabilityViewerNotDurable, false},
	{rosterStateTargetMissing, "target missing", rosterDurabilityViewerNotDurable, false},
	{rosterStateReplaced, "replaced", rosterDurabilityViewerNotDurable, false},
	{rosterStateOwnerChanged, "owner changed", rosterDurabilityViewerNotDurable, false},
	{rosterStateImmutable, "immutable", rosterDurabilityViewerNotDurable, false},
	{rosterStateParentNotWritable, "parent not writable", rosterDurabilityViewerNotDurable, false},
	{rosterStateChangedExternally, "changed externally", rosterDurabilityViewerNotDurable, false},
	{rosterStateDirNotSynced, "directory not synced", rosterDurabilityViewerNotDurable, false},
	{rosterStateNotYetVerified, "not yet verified", rosterDurabilityViewerNotYetVerified, false},
	{rosterStateOK, "ok", rosterDurabilityViewerConfigured, true},
}

// stateActive reports whether the facts put the row in state s. Each case
// reads its own fact only: ranking is rosterRowPrecedence's job.
func (f rosterDurabilityFacts) stateActive(s rosterRowState) bool {
	switch s {
	case rosterStateSetupIncomplete:
		return !f.configured
	case rosterStateNoRosterFile:
		return !f.persisted
	case rosterStateNotResponding:
		return f.notResponding
	case rosterStateRefused:
		return f.refused > 0
	case rosterStateLoginWritesFailed:
		return f.degraded > 0
	case rosterStateNotYetVerified:
		return !f.landed
	case rosterStateOK:
		return true
	}
	return f.targetStateActive(s)
}

// targetStateActive is stateActive for the states about the roster file and
// its directory.
func (f rosterDurabilityFacts) targetStateActive(s rosterRowState) bool {
	switch s {
	case rosterStateTargetUnusable:
		return f.unusable != ""
	case rosterStateTargetMissing:
		return f.missing
	case rosterStateReplaced:
		return f.replaced
	case rosterStateOwnerChanged:
		return f.ownerRefusing
	case rosterStateImmutable:
		return f.blocked
	case rosterStateParentNotWritable:
		return f.parentNotWritable
	case rosterStateChangedExternally:
		return f.changedExternally
	case rosterStateDirNotSynced:
		return f.dirUnsynced
	}
	return false
}

// selectRosterRowRank walks rosterRowPrecedence from index from and returns
// the first active state (for a viewer, the first active state that has a
// viewer rendering), and its index.
func (f rosterDurabilityFacts) selectRosterRowRank(viewer bool, from int) (rank rosterRowRank, index int) {
	for i := from; i < len(rosterRowPrecedence); i++ {
		r := rosterRowPrecedence[i]
		if viewer && r.viewer == "" {
			continue
		}
		if f.stateActive(r.state) {
			return r, i
		}
	}
	last := len(rosterRowPrecedence) - 1
	return rosterRowPrecedence[last], last
}

func readRosterDurabilityFacts() rosterDurabilityFacts {
	if cfg == nil || !cfg.IsConfigured() {
		return rosterDurabilityFacts{}
	}
	path, loadErr := cfg.rosterPersistTarget()
	landed, synced := cfg.rosterWriteLanded(), cfg.rosterWriteSynced()
	refusedBase, degradedBase := cfg.rosterCounterBase()
	f := rosterDurabilityFacts{
		configured:    true,
		persisted:     path != "",
		localAdmin:    cfg.hasLocalAdministrator(),
		notDurable:    rosterNotDurable.Load(),
		landed:        landed,
		dirUnsynced:   landed && !synced,
		refusedTotal:  rosterPersistRefused.Load(),
		degradedTotal: rosterPersistBestEffort.Load(),
	}
	f.refused = sinceBase(f.refusedTotal, refusedBase)
	f.degraded = sinceBase(f.degradedTotal, degradedBase)
	if path == "" {
		return f
	}
	if loadErr != nil {
		// Until a write lands at this path (which clears loadErr).
		f.unusable = "the configured roster file could not be loaded at startup"
	}
	// The probe runs either way: each of its findings is an independent fact,
	// and rosterRowPrecedence alone decides what the row shows.
	pr, responded := cfg.sharedRosterProbe(path) // the row's only filesystem access
	f.notResponding = !responded
	f.applyProbe(pr)
	return f
}

// sinceBase is a counter's growth since base (the whole count when the
// counter was reset below base).
func sinceBase(total, base int64) int64 {
	if total < base {
		return total
	}
	return total - base
}

// applyProbe copies the live probe's findings into the facts, one fact each.
func (f *rosterDurabilityFacts) applyProbe(pr rosterProbeResult) {
	switch {
	case f.unusable != "":
		// The startup load failure is kept: it is the more specific reason.
	case pr.statProblem != "":
		f.unusable = pr.statProblem
	case pr.diskErr != nil:
		f.unusable = "the configured roster path cannot be inspected"
	}
	f.missing = pr.missing
	f.blocked = pr.blocked
	f.parentNotWritable = pr.parentProblem != ""
	f.replaced = pr.disk.replaced
	f.ownerRefusing = pr.disk.ownerRefusing
	f.changedExternally = pr.disk.changedExternally
}

// adminRow is the admin_roster_durability row: the evidence on whether
// admin-roster changes reached disk (CHAOS-70, roster_persist_durability.go) —
// Culvert's own landed writes, the file still being that write, and the
// problems the probe can see; never a prediction that the next save will be
// authorised (rosterDurabilityLandedOK). Before this row
// the evidence lived only in a boot log line (warnRosterNotDurable), a
// rate-limited per-change line, and the
// culvert_admin_roster_persist_{failures,degraded}_total counters — none
// visible to an operator working from the GUI. It renders facts read once per
// contract by readRosterDurabilityFacts (atomics, config fields and the row's
// one live, bounded probe of the roster target); nothing writes. This is the
// ADMIN rendering; redactContractForRole replaces it with viewerRow, rendered
// from the same facts, below admin. The state is rosterRowPrecedence's.
func (f rosterDurabilityFacts) adminRow() OperatorContractCheck {
	_, i := f.selectRosterRowRank(false, 0)
	return f.adminRowAt(i)
}

// adminRowAt renders the state at rosterRowPrecedence[i] for an admin.
func (f rosterDurabilityFacts) adminRowAt(i int) OperatorContractCheck {
	switch rosterRowPrecedence[i].state {
	case rosterStateSetupIncomplete:
		return OperatorContractCheck{Code: adminRosterDurabilityCode, Status: diagOK, Message: rosterDurabilitySetupIncomplete}
	case rosterStateNoRosterFile:
		return f.notDurableAdminRow()
	case rosterStateNotResponding:
		return targetProblemAdminRow(rosterTargetNotResponding)
	case rosterStateRefused, rosterStateLoginWritesFailed:
		return f.writeFailuresAdminRow(i)
	case rosterStateTargetUnusable:
		return targetProblemAdminRow(f.unusable)
	case rosterStateTargetMissing:
		if f.landed {
			// A write landed, but the file is gone now.
			return targetProblemAdminRow(rosterTargetDisappeared)
		}
		return targetProblemAdminRow(rosterTargetFirstWritePending)
	case rosterStateReplaced:
		return targetProblemAdminRow(rosterTargetReplaced)
	case rosterStateOwnerChanged:
		return targetProblemAdminRow(rosterTargetOwnerChanged)
	case rosterStateImmutable:
		return targetProblemAdminRow(rosterTargetImmutable)
	case rosterStateParentNotWritable:
		return targetProblemAdminRow(rosterParentNotWritable)
	case rosterStateChangedExternally:
		return targetProblemAdminRow(rosterTargetChangedExternally)
	case rosterStateDirNotSynced:
		return targetProblemAdminRow(rosterTargetDirNotSynced)
	case rosterStateNotYetVerified:
		return targetProblemAdminRow(rosterTargetNotYetVerified)
	}
	return OperatorContractCheck{Code: adminRosterDurabilityCode, Status: diagOK, Message: rosterDurabilityLandedOK}
}

// writeFailuresAdminRow is the admin rendering of refused saves
// (rosterStateRefused) or failed login-time writes
// (rosterStateLoginWritesFailed) since the last landed write; i is the
// state's index. It also names the highest-ranked problem below it, so
// ranking a refusal first does not hide its likely cause.
func (f rosterDurabilityFacts) writeFailuresAdminRow(i int) OperatorContractCheck {
	row := OperatorContractCheck{Code: adminRosterDurabilityCode, Status: diagWarn}
	if rosterRowPrecedence[i].state == rosterStateRefused {
		row.Message = fmt.Sprintf("%d admin account change(s) were refused since the last admin roster save that "+
			"landed (or since startup, before the first) because the roster could not be written (nothing was "+
			"changed), and %d login-time write(s) failed in that time (a consumed backup code or TOTP replay "+
			"counter may not survive a restart); since startup: %d refused, %d failed",
			f.refused, f.degraded, f.refusedTotal, f.degradedTotal)
		row.OperatorAction = "Fix free space or permissions on the data volume (see the storage_write_failed " +
			"alert), then re-apply the refused change from Administrators — nothing retries it automatically. If " +
			"login-time writes failed, rotate the affected administrator's TOTP backup codes once the volume is " +
			"healthy. The next admin account change that is saved clears this; the since-startup counts clear on " +
			"restart."
	} else {
		row.Message = fmt.Sprintf("%d login-time write(s) failed since the last admin roster save that landed (or "+
			"since startup, before the first): a consumed backup code or TOTP replay counter may not survive a "+
			"restart; since startup: %d failed", f.degraded, f.degradedTotal)
		row.OperatorAction = "Fix free space or permissions on the data volume (see the storage_write_failed " +
			"alert), then rotate the affected administrator's TOTP backup codes. The next admin account change " +
			"that is saved writes the roster in use, including those changes, and clears this; the since-startup " +
			"count clears on restart."
	}
	if _, j := f.selectRosterRowRank(false, i+1); j > i {
		switch rosterRowPrecedence[j].state {
		case rosterStateRefused, rosterStateLoginWritesFailed, rosterStateNotYetVerified, rosterStateOK:
		default:
			row.OperatorAction += " The live check also reports: " + f.adminRowAt(j).Message + "."
		}
	}
	return row
}

// targetProblemAdminRow is the admin rendering of a configured roster file
// that is unusable or unproven, with the remedy that fits the reason.
func targetProblemAdminRow(problem string) OperatorContractCheck {
	row := OperatorContractCheck{Code: adminRosterDurabilityCode, Status: diagWarn, Message: problem}
	switch problem {
	case rosterTargetFirstWritePending:
		row.OperatorAction = "The first admin account change that is saved proves the file and clears this " +
			"warning. If that change is refused, fix the admin roster file (-ui-users-file) path or its permissions " +
			"so it names a writable regular file on a persistent volume, restart, and re-apply the change."
	case rosterTargetNotYetVerified:
		row.OperatorAction = "No action is needed now: the next admin account change that is saved verifies " +
			"persistence and clears this. If that change is refused, fix the admin roster file (-ui-users-file) " +
			"path or its permissions so it names a writable regular file on a persistent volume, and restart."
	case rosterTargetReplaced:
		row.OperatorAction = "Reconcile first: compare the admin roster file (-ui-users-file) on disk with " +
			"Administrators and find what changed it. Then either save an admin account change, which writes the " +
			"roster in use back over the file, or restart to adopt the file as it is now. Until then, a restart " +
			"silently switches to the file's accounts and credentials."
	case rosterTargetDirNotSynced:
		row.OperatorAction = "Give the account Culvert runs as read permission on the directory holding the admin " +
			"roster file (-ui-users-file) so it can be synced, or check the volume. The next admin account change " +
			"that is saved and synced clears this; no restart is needed."
	case rosterTargetImmutable:
		row.OperatorAction = "Clear the flag on the admin roster file (-ui-users-file) or its directory (chattr -i, " +
			"chattr -a; lsattr shows it), or point -ui-users-file at a file that is not a bind mount. The row " +
			"re-checks live, so no restart is needed; re-apply any admin change refused meanwhile."
	case rosterTargetNotResponding:
		row.OperatorAction = "Check the volume holding the admin roster file (-ui-users-file): a stalled NFS or FUSE " +
			"mount, or a hung storage backend. Admin account changes and TOTP logins may hang or fail until it " +
			"responds; the row re-checks on its own once it does, with no restart needed."
	case rosterParentNotWritable:
		row.OperatorAction = "Restore write and search permission (mode bits and ACL) on the directory holding the " +
			"admin roster file (-ui-users-file) for the account Culvert runs as, or remount the volume read-write. " +
			"The row re-checks live, so no restart is needed; re-apply any admin change refused meanwhile."
	case rosterTargetChangedExternally:
		row.OperatorAction = "None needed if the change to the admin roster file (-ui-users-file) was intentional: " +
			"the next admin account change that is saved re-verifies persistence and clears this, with no restart. " +
			"If it was not, find what touched the file, and check its permissions, ACL and labels still let Culvert " +
			"replace it."
	case rosterTargetOwnerChanged:
		row.OperatorAction = "Give the admin roster file (-ui-users-file) back to the account Culvert runs as " +
			"(chown), or run Culvert as the file's owner and restart. Until then an admin account change may be " +
			"refused, and nothing it would have changed is saved."
	case rosterTargetDisappeared:
		row.OperatorAction = "Before the next restart, either save an admin account change (any change from " +
			"Administrators writes the roster in use back and recreates the file) or restore the admin roster file " +
			"(-ui-users-file) from backup and restart to load it. Find out what removed it: a configuration " +
			"manager or cleanup job that deletes it will do so again."
	default:
		row.Message = problem + " — admin account deletes, role changes and password rotations " +
			"may not be saved and can be LOST on restart"
		row.OperatorAction = "Fix the admin roster file (-ui-users-file) path or its permissions so it names a " +
			"writable regular file on a persistent volume, then restart and re-apply any account changes made since boot."
	}
	return row
}

// notDurableAdminRow is the admin rendering when no roster file is configured.
//
// A set-up node with NO local administrator (e.g. a deployment that signs in
// only through an identity provider) still warns here, deliberately (owner
// decision, PR #1601): with no local admin, an identity-provider outage locks
// everyone out of the console, and a local break-glass administrator is
// standard practice. So that case names the break-glass gap rather than only
// the durability gap — and the remedy orders the roster file first, because a
// break-glass account created without it is itself lost on restart.
func (f rosterDurabilityFacts) notDurableAdminRow() OperatorContractCheck {
	row := OperatorContractCheck{Code: adminRosterDurabilityCode, Status: diagWarn}
	if f.localAdmin {
		row.Message = "no admin roster file is configured — admin account deletes, role changes and password " +
			"rotations apply in memory only and are LOST on restart (a rotated password reverts to the " +
			"-user/auth.user credential)"
		row.OperatorAction = "Set the admin roster file (-ui-users-file) to a path on a persistent volume and restart, " +
			"then re-apply any account changes made since the last restart."
	} else {
		row.Message = "No local administrator account: if the identity provider is unavailable, nobody can sign in. " +
			"No admin roster file is configured either, so any account created now is LOST on restart"
		row.OperatorAction = "Create a local break-glass administrator in Administrators. First set the admin roster file " +
			"(-ui-users-file) to a path on a persistent volume and restart, so the account survives a restart."
	}
	if f.notDurable > 0 {
		row.Message += fmt.Sprintf(" — %d in-memory-only account change(s) since this process started", f.notDurable)
	}
	return row
}

// viewerRow is the rendering for every caller below admin: the first state
// in rosterRowPrecedence that is active and has a viewer rendering (an
// admin-only state is skipped, so it renders like the state below it), its
// fixed message, no count, and on a warn row the fixed
// diagnosticsRedactedAction (the contract requires an action on every non-ok
// row; the real remedy is admin-only).
func (f rosterDurabilityFacts) viewerRow() OperatorContractCheck {
	r, _ := f.selectRosterRowRank(true, 0)
	row := OperatorContractCheck{Code: adminRosterDurabilityCode, Status: diagWarn, Message: r.viewer,
		OperatorAction: diagnosticsRedactedAction}
	if r.viewerOK {
		row.Status, row.OperatorAction = diagOK, ""
	}
	return row
}

// checkRequestLogPersistence reports whether the operator-configured request
// log file (request_log_file / -request-log) is actually persisting entries
// to disk. A silent failure here (bad path, permissions, unmounted volume)
// degrades the traffic log — frequently the artifact pulled for incident
// investigation — to the volatile in-memory ring with only a startup log
// line as signal. GET /api/stats already exposes the configured path
// (requestLogConfiguredPath) as a raw field; this surfaces it as an explicit
// operator-contract VERDICT (fail + remediation) alongside the other health
// rows. requestLogConfiguredPath records operator intent regardless of
// initRequestLog's outcome, so it distinguishes "not configured" from
// "configured but degraded". Mirrors checkAuditPersistence.
func checkRequestLogPersistence() OperatorContractCheck {
	if requestLogConfiguredPath == "" {
		return OperatorContractCheck{
			Code:    "request_log_persistence",
			Status:  diagOK,
			Message: "not configured — request log is in-memory only, lost on restart",
		}
	}
	if !requestLogPersistActive() {
		return OperatorContractCheck{
			Code:           "request_log_persistence",
			Status:         diagFail,
			Message:        "configured but failed to open — request log has silently fallen back to the in-memory ring, lost on restart",
			OperatorAction: "Fix permissions/mount on the configured request log path. Culvert retries the open automatically (at least every 2.5 minutes) and resumes durable request-log persistence without a restart; entries recorded before it opens stay in the in-memory ring only.",
		}
	}
	return OperatorContractCheck{
		Code:    "request_log_persistence",
		Status:  diagOK,
		Message: "request log is persisting to the configured log file",
	}
}

// checkCredentialVerification reports whether the credential-verification cost
// governor (CHAOS-57, internal/authcost) is refusing authentication attempts.
//
// It exists because a refusal DENIES a request whose credential was never
// checked, and on every other surface that is indistinguishable from a user
// typing the wrong password. Without this row the operator-visible symptom of
// a credential flood is "intermittent 407s" against a healthy directory and a
// healthy proxy, with nothing anywhere saying why.
//
// Read the two states as different incidents:
//
//   - refusing/degraded NOW — either a flood is in progress or the ceiling is
//     genuinely undersized for this deployment's login volume. The reason
//     breakdown separates them: `per_client` means ONE source is asking for
//     more concurrent verifications than it should ever need, while
//     queue_full/timeout means aggregate demand exceeded the whole ceiling.
//   - refused earlier, fine now — a burst that the queue could not absorb.
//     Some users saw a 407 and will have retried successfully.
//
// Counts and bounds only. The client key that triggered a per-client refusal
// is deliberately NOT reproduced here: this contract is a VIEWER-role surface
// with a standing no-sensitive-values guardrail, and a per-client identifier
// on it would expose who is authenticating from where. It goes to the
// admin-scoped sinks — the rate-limited log line and the alert.
func checkCredentialVerification() OperatorContractCheck {
	s := authCostHealthStatus()
	if s.Refused == 0 {
		return OperatorContractCheck{
			Code:    "credential_verification",
			Status:  diagOK,
			Message: fmt.Sprintf("no credential verification refused since startup (ceiling %d concurrent, %d per client; peak %d in flight)", s.MaxConcurrent, s.MaxPerClient, s.PeakInFlight),
		}
	}
	breakdown := fmt.Sprintf("%d per-client, %d queue-full, %d timeout", s.RefusedPerClient, s.RefusedQueueFull, s.RefusedTimeout)
	if s.Refusing {
		status := diagWarn
		if s.Degraded {
			status = diagFail
		}
		return OperatorContractCheck{
			Code:   "credential_verification",
			Status: status,
			Message: fmt.Sprintf("credential verification has been refusing for %s — proxy authentication is failing closed for affected clients (%d refused since boot: %s; ceiling %d concurrent, %d queued now)",
				s.RefusingFor.Round(time.Second), s.Refused, breakdown, s.MaxConcurrent, s.Queued),
			OperatorAction: "Valid credentials may be denied while this persists. A high `per-client` share points at ONE source flooding the proxy-auth path — identify it from the access log and block it at the IP filter or the per-IP connection limiter, both of which ship disabled. A high `queue-full`/`timeout` share instead means aggregate login demand exceeds what this node's CPU can verify; add cores or spread load. Verification is bounded on purpose: bcrypt costs ~80 ms of a core, so an unbounded path lets ~13 KB/s of traffic saturate the whole gateway.",
		}
	}
	return OperatorContractCheck{
		Code:   "credential_verification",
		Status: diagWarn,
		Message: fmt.Sprintf("credential verification refused %d authentication attempt(s) earlier in this process and has spare capacity again (%s; %d episode(s), last at %s)",
			s.Refused, breakdown, s.Episodes, s.Last.UTC().Format(time.RFC3339)),
		OperatorAction: "Authentication has recovered; affected users saw a 407 and will have retried successfully. Investigate the burst — a synchronised cache expiry across a client fleet is benign, a sustained one from a single source is not.",
	}
}

// checkIdentityBackend reports external identity-backend (LDAP / OIDC)
// reachability (CHAOS-47).
//
// This row exists because the only prior signal for "the directory is down"
// was a rise in authentication failures — indistinguishable from a
// brute-force spike, and the response to those two situations is opposite.
// Like the storage row, recovery is reported on EVIDENCE only: the degraded
// state clears when a backend is observed to answer, never on elapsed time.
// Memory-only read; no probe is issued from the diagnostics path. The cause
// text is deliberately NOT reproduced here: it names the configured endpoint
// (an LDAP URL, an OIDC introspection host), and this contract is a VIEWER-role surface with a
// standing no-sensitive-values guardrail. The cause goes to the admin-scoped
// sinks — the log line and the identity_backend_unreachable alert.
func checkIdentityBackend() OperatorContractCheck {
	s := authBackendHealthStatus()
	if s.Unavailable == 0 {
		return OperatorContractCheck{
			Code:    "identity_backend",
			Status:  diagOK,
			Message: "no external identity-backend outage observed since startup",
		}
	}
	last := s.Last.UTC().Format(time.RFC3339)
	if s.Degraded {
		return OperatorContractCheck{
			Code:   "identity_backend",
			Status: diagFail,
			Message: fmt.Sprintf("identity backend %q is UNREACHABLE — proxy authentication is failing closed (%d outage(s) since boot, %d request(s) denied without reaching it; last at %s)",
				s.Backend, s.Unavailable, s.GatedDenials, last),
			OperatorAction: "Users cannot authenticate until the directory/IdP answers again. Check reachability from this node (DNS, route, firewall, TLS) and the service account's credentials. No operator action is needed here once it recovers: the denials are not cached, so authentication resumes on the first successful reach.",
		}
	}
	return OperatorContractCheck{
		Code:   "identity_backend",
		Status: diagWarn,
		Message: fmt.Sprintf("identity backend %q was unreachable earlier in this process and has since answered (%d outage(s), %d request(s) denied during them; last at %s)",
			s.Backend, s.Unavailable, s.GatedDenials, last),
		OperatorAction: "Authentication has recovered. Users who authenticated during the window saw 407s; investigate the transient directory/IdP outage on the host or the identity service itself.",
	}
}

// checkInteractiveLoginState reports whether the OIDC PKCE / SAML AuthnRequest
// callback-state stores (internal/authstate) have evicted any in-flight login
// before it could be redeemed.
//
// Both stores are populated by UNAUTHENTICATED requests — every captive/SSO
// portal resolution mints an entry — so a non-zero eviction count is the
// operator's ONLY signal that some in-flight logins were displaced before
// their browser could redeem them: either the fixed 1000-entry cap is
// undersized for real login volume, or an anonymous client is flooding the
// login path. An evicted entry does not prove a user actually hit "invalid or
// expired state" — that requires the browser to attempt the callback after
// its state was dropped, which this store does not observe — so the message
// says "may have", not "did".
//
// Evictions() is cumulative for the process lifetime; Len()/Clients() are a
// snapshot of right now. They can describe different points in time: a burst
// that has long since drained (every entry redeemed or expired) still shows a
// non-zero eviction count next to a near-empty, low-client store, which looks
// identical to a resolved incident and MUST NOT be read as "one small active
// flooding source" from this snapshot alone. Distinguishing an active flood
// from a historical one needs a trend (is the counter still climbing?), which
// the operator_action below asks for explicitly instead of inferring it here.
//
// Prior to this check the only place these counters were visible was the raw
// /metrics text (culvert_login_state_*) — an operator had no reason to look
// there for the cause of a wave of "please try logging in again" tickets.
// Memory-only read; no probe is issued from the diagnostics path.
func checkInteractiveLoginState() OperatorContractCheck {
	pkceEvictions := globalPKCEStore.Evictions()
	samlEvictions := globalSAMLStateStore.Evictions()
	if pkceEvictions == 0 && samlEvictions == 0 {
		return OperatorContractCheck{
			Code:   "interactive_login_state",
			Status: diagOK,
			Message: fmt.Sprintf("no interactive-login (OIDC PKCE / SAML) callback state has been evicted since boot (%d OIDC PKCE, %d SAML entr(ies) currently in flight)",
				globalPKCEStore.Len(), globalSAMLStateStore.Len()),
		}
	}
	return OperatorContractCheck{
		Code:   "interactive_login_state",
		Status: diagWarn,
		Message: fmt.Sprintf("interactive-login callback state has been evicted at the cap since boot — some evicted logins may have failed their SSO callback with \"invalid or expired state\" (OIDC PKCE: %d evicted since boot, %d currently in flight across %d client(s) right now; SAML: %d evicted since boot, %d currently in flight across %d client(s) right now)",
			pkceEvictions, globalPKCEStore.Len(), globalPKCEStore.Clients(),
			samlEvictions, globalSAMLStateStore.Len(), globalSAMLStateStore.Clients()),
		OperatorAction: "The eviction count is cumulative since boot while the in-flight/client counts are a snapshot of right now, so a store that has since drained can show this warning long after the cause resolved — do not read the current client count as the size of the event that caused the evictions. Re-check this endpoint (or culvert_login_state_evictions_total on /metrics) over time: if the eviction count is still climbing alongside a small, steady set of clients, that is an active flooding source hitting the captive-portal/SSO-portal resolution path worth rate-limiting or blocking; if it has stopped climbing, the store already recovered and no action is needed.",
	}
}

// checkAlertWebhookSigning reports webhooks whose configured HMAC signing
// secret could not be decrypted at load, so their deliveries go out UNSIGNED
// (SEC-WHSIGN-1, internal/alerts).
//
// Webhook secrets are encrypted at rest (RISK-003) under a NODE-LOCAL key file
// that is deliberately never archived — putting it in the same tarball as the
// ciphertext it unwraps would defeat encryption at rest, the same rule that
// excludes .kek files. alert_webhooks.json IS archived, so the reachable way to
// land here is restoring a backup onto a fresh volume; an unreadable key file
// (permissions, a descriptor exhaustion window at boot) gets there too.
//
// It needs a row of its own because the failure is INVISIBLE everywhere else an
// operator looks: GET /api/alerts/webhooks redacts the secret, so a webhook
// whose signing is dead renders exactly like one that never had a secret, and
// the alerting plane cannot page about its own signing being off. A receiver
// that verifies X-Culvert-Signature silently stops accepting this node's
// security alerts — a monitoring blind spot that looks like quiet.
//
// Counts only; no webhook name, URL or secret material reaches this VIEWER-role
// surface.
func checkAlertWebhookSigning() OperatorContractCheck {
	degraded := alertStore().SigningDegradedCount()
	if degraded == 0 {
		return OperatorContractCheck{
			Code:    "alert_webhook_signing",
			Status:  diagOK,
			Message: "no alert webhook has an unusable signing secret",
		}
	}
	return OperatorContractCheck{
		Code:   "alert_webhook_signing",
		Status: diagWarn,
		Message: fmt.Sprintf("%d alert webhook(s) were configured with an HMAC signing secret this node cannot decrypt — their deliveries are going out UNSIGNED",
			degraded),
		OperatorAction: "Two remedies, and the ORDER matters. If you still have this node's original .alert_webhook_key (never included in a backup, by design), restore it and restart FIRST — the stored ciphertext is preserved, so every affected webhook recovers with no re-entry. Only if that key is gone, re-enter each affected signing secret in Settings → Alert Webhooks. Do not restore the key file AFTER re-entering secrets: the re-entered ones are sealed under this node's new key and putting the old key back would make them unusable in turn. Until one remedy is applied, a receiver that verifies X-Culvert-Signature will reject this node's alerts.",
	}
}

// checkUpstreamCredentials (2F-D, C12) reports parent-proxy entries whose
// credential must be set again: a sanitized backup restore (or an import
// whose export declared a credential this node never held) boots such an
// entry into the DISTINCT requiresReplacement state — ineligible, never sent
// unauthenticated — and the warning stays until each one is replaced (T2)
// or cleared (T3). Counts only on this viewer-role surface: no id,
// authority, username or credential. Contributes an ok row otherwise.
func checkUpstreamCredentials() OperatorContractCheck {
	requiring := 0
	list := upstreamPool.List()
	for i := range list {
		if list[i].CredentialState == upstream.CredentialRequiresReplacement {
			requiring++
		}
	}
	if requiring == 0 {
		return OperatorContractCheck{
			Code:    "upstream_credentials",
			Status:  diagOK,
			Message: "no parent proxy is waiting for a credential to be set again",
		}
	}
	return OperatorContractCheck{
		Code:   "upstream_credentials",
		Status: diagWarn,
		Message: fmt.Sprintf("%d parent prox(y/ies) require a credential to be set again (requiresReplacement) — restored from a backup that omits credentials by design; each stays ineligible and is never sent unauthenticated",
			requiring),
		OperatorAction: "For each affected entry in Network → Upstream Proxies, set the credential again (Replace credential, Tier-2) or clear it deliberately (Clear credential, Tier-3). Until then the effective mode is no_eligible_parent when no other parent is eligible — plain-HTTP egress is NOT chained. Backups never carry parent-proxy credentials and the node-local .upstream_cred_key is never restored.",
	}
}

// checkRewriteIdentity reports whether the v2 rewrite-rule MANAGEMENT
// identity is durable on this node (rewrite_identity.go). A corrupt
// settings-owned rewrite slice, or a failed identity-migration/ledger write
// at boot, latches rewriteIdentityDegradedState for the rest of the process
// lifetime: traffic rewrite enforcement keeps running unchanged, but
// /api/rewrite/state and every StableID-addressed mutation fail closed with
// a structured 503 until the node is restarted with the underlying
// persistence issue fixed.
//
// Before this check, the ONLY place that degradation surfaced was a WARN log
// line at boot and the 503 an admin would hit by opening the Rewrite Rules
// panel — every general-purpose status surface (dashboard, /healthz,
// /readyz) reported green regardless. Memory-only read of the existing
// atomic latch; issues no probe and triggers no retry.
func checkRewriteIdentity() OperatorContractCheck {
	d := rewriteIdentityDegraded()
	if d == nil {
		return OperatorContractCheck{
			Code:    "rewrite_identity",
			Status:  diagOK,
			Message: "rewrite management identity is durable",
		}
	}
	return OperatorContractCheck{
		Code:   "rewrite_identity",
		Status: diagWarn,
		Message: fmt.Sprintf("rewrite-rule management identity is not durable on this node — %s (traffic rewrite enforcement is unaffected; Rewrite Rules management is refused until this is fixed; the full cause is in the process log)",
			rewriteIdentityReasonClass(d.reason)),
		OperatorAction: "Fix the underlying settings-file/volume persistence issue and restart this node to re-establish durable rewrite-rule identity. There is no in-process retry: the Rewrite Rules panel (and its API) stays read-only-refused until then.",
	}
}

// rewriteIdentityReasonClass reduces a latched rewrite-identity reason to its
// code-controlled prefix. Every setRewriteIdentityDegraded caller formats the
// reason as "<fixed description>: <wrapped error>", and the wrapped error can
// carry raw filesystem paths (fileutil.AtomicWrite embeds the settings path
// and its temp-file path). /api/diagnostics is viewer-reachable and walled
// against raw paths (TestApiDiagnostics_NoSensitiveValues), so only the
// fixed description is surfaced here; the full cause stays in the WARN log
// line setRewriteIdentityDegraded already emits.
func rewriteIdentityReasonClass(reason string) string {
	if i := strings.Index(reason, ": "); i > 0 {
		reason = reason[:i]
	}
	if reason == "" || strings.ContainsAny(reason, "/\\") {
		return "identity could not be established"
	}
	return reason
}

// checkOIDCJWKSTrust reports whether any live OIDC provider's JWKS key set is
// past the stale-trust ceiling (SEC-JWKS-1, auth_oidc_flow.go). The engine
// keeps authenticating with a stale-but-still-trusted key set for up to
// jwksStaleMaxAge while the IdP's JWKS endpoint stays unreachable — a
// deliberate availability trade — but past that ceiling ID-token validation
// starts failing CLOSED for that provider, and the only prior signal was a
// rate-limited log line: "the transition from degraded but working to
// authentication is failing must not be silent" (see logStaleRefusal).
// Memory-only read; issues no fetch. Contributes nothing when no configured
// OIDC provider has ever breached the ceiling.
func checkOIDCJWKSTrust() OperatorContractCheck {
	stale := jwksStaleProviders()
	if len(stale) == 0 {
		return OperatorContractCheck{
			Code:    "oidc_jwks_trust",
			Status:  diagOK,
			Message: "no OIDC provider's JWKS key set is past the stale-trust ceiling",
		}
	}
	return OperatorContractCheck{
		Code:   "oidc_jwks_trust",
		Status: diagFail,
		Message: fmt.Sprintf("OIDC provider(s) %s cannot refresh their JWKS key set and are past the stale-trust ceiling — ID-token validation is FAILING CLOSED for them (a signing key withdrawn at the IdP would otherwise keep authenticating indefinitely)",
			strings.Join(stale, ", ")),
		OperatorAction: "Restore reachability to the provider's JWKS endpoint (DNS, route, firewall, TLS). Logins via this provider will keep failing until one refresh succeeds; no operator action is needed once it does — recovery is automatic on the next successful fetch.",
	}
}

// checkSyslogFeed reports whether the operator-configured syslog/SIEM feed is
// actually delivering. A silent connect failure at startup (unreachable
// collector, bad host/port, TCP refused) leaves globalSyslogHandle nil while the
// /api/syslog readback reports the feed as "not configured" — indistinguishable
// from an intentional no-op — so a compliance/SIEM feed can be down with only a
// single startup log line ("Syslog: connect failed …") as signal. This surfaces
// that state as an explicit operator-contract verdict. syslogConfiguredAddr
// records operator intent regardless of InitSyslog's outcome, so it
// distinguishes "not configured" from "configured but silently down". Mirrors
// checkAuditPersistence. Side-effect-free: reads process state only, never
// dials the collector (use POST /api/syslog/test for an active probe).
func checkSyslogFeed() OperatorContractCheck {
	connectedTarget, intendedTarget, serving := syslogConfiguredSnapshot()
	if intendedTarget == "" {
		return OperatorContractCheck{
			Code:    "syslog_feed",
			Status:  diagOK,
			Message: "not configured — no remote syslog/SIEM forwarding",
		}
	}
	// Healthy only when the target we actually connected to (syslogConfigured,
	// set SOLELY on a successful InitSyslog) matches the operator's current
	// intent (syslogConfiguredAddr, recorded regardless of outcome). A bare
	// globalSyslogHandle != nil check is not enough: observability inits from
	// YAML/flags BEFORE admin settings apply a persisted override, so if the
	// first target connects and a later re-init to a new target fails,
	// globalSyslogHandle stays non-nil pointing at the PREVIOUS collector while intent
	// has moved on — the persisted SIEM target is silently down but a nil-check
	// would still report OK.
	if serving == nil || connectedTarget != intendedTarget {
		// Name the MAGNITUDE, not just the state. "Events are not reaching
		// the collector" is the diagnosis; "how much have I lost?" is the
		// question an operator asks next, and until CHAOS-81's round 7 the
		// answer was structurally zero on every surface — the loss happens
		// because there is no Writer, so no Writer's counters could hold it.
		lost := ""
		if n := syslogFeedState().Drops; n > 0 {
			lost = fmt.Sprintf(" (%d event(s) lost so far)", n)
		}
		return OperatorContractCheck{
			Code:           "syslog_feed",
			Status:         diagFail,
			Message:        "configured but failed to connect — remote syslog/SIEM forwarding is silently down, events are not reaching the collector" + lost,
			OperatorAction: "Verify the collector host/port and network path. A collector that was unreachable at startup is retried automatically and forwarding starts on its own once it accepts a connection — no re-save or restart is needed for that. If the address itself is wrong, re-save the syslog target (POST /api/syslog); use the Send test event button (Settings → Syslog / SIEM Forwarding; POST /api/syslog/test for automation) to confirm connectivity. Events lost while the collector was unreachable are not replayed.",
		}
	}
	// CHAOS-81: everything above decides on state fixed at INIT time, and was
	// the whole row. It answers "did we connect once?" and then reports
	// "forwarding is active" for the rest of the process lifetime — including
	// for a collector that died an hour later and has been swallowing every
	// audit event since. Measured against the pre-fix tree: 49 of 49 audit
	// lines dropped, this row still ok, still "active".
	//
	// The init-time branches stay FIRST and are unchanged: they catch the case
	// where no Writer exists at all, which the delivery view cannot see because
	// there is nothing to read stats from.
	if row, ok := checkSyslogFeedDelivery(); ok {
		return row
	}
	return OperatorContractCheck{
		Code:    "syslog_feed",
		Status:  diagOK,
		Message: "remote syslog/SIEM forwarding is active",
	}
}

// checkCDR summarises Content-Disarm-and-Reconstruction state without
// pinging the Sluice service or the ClamAV daemon. We use only the cached
// config snapshot (cdrActiveConfig — RLock-protected), the live pool
// length (cdrPool.Len — RLock-protected) and the non-reserving breaker
// availability read (cdrAnyInstanceAvailable — it never takes a half-open
// probe, so this row cannot strand the probe the next document needs).
func checkCDR() OperatorContractCheck {
	cfg := cdrActiveConfig()
	if !cfg.Enabled {
		// CHAOS-143: "disabled" is an ASSERTION, and this plane may only
		// make it when the node actually knows. When the runtime-enable
		// sentinel could not be read this boot, CDR is off because the
		// node could not tell — not because an operator chose it — and
		// the operator's fail_mode cannot engage either. Reporting diagOK
		// there told an admin checking the CDR row that nothing was wrong
		// while sanitization was off. Path-free, like every other row on
		// this viewer-role surface; the log line and the
		// state_file_cdr_enabled row carry the path.
		if cdrEnablementUndetermined() {
			return OperatorContractCheck{
				Code:           "cdr",
				Status:         diagFail,
				Message:        "enablement-undetermined: the CDR runtime-enable marker could not be read this boot, so this node cannot tell whether CDR was enabled; it is running with CDR OFF, documents are not sanitized and cdr.fail_mode has no effect",
				OperatorAction: "Fix the permissions or the volume error on this node's data volume (the marker was not changed), then restart. Until then treat this node as not sanitizing documents.",
			}
		}
		return OperatorContractCheck{
			Code:    "cdr",
			Status:  diagOK,
			Message: "disabled",
		}
	}
	poolSize := cdrPool.Len()
	switch {
	case poolSize == 0:
		if row, ok := checkCDRNoPoolMember(); ok {
			return row
		}
		return OperatorContractCheck{
			Code:           "cdr",
			Status:         diagFail,
			Message:        "enabled-broken: CDR is enabled but no Sluice instance is connected",
			OperatorAction: "Enroll at least one Sluice instance under CDR, or disable CDR if not in use.",
		}
	case !cdrAnyInstanceAvailable():
		// Keyed on AVAILABILITY, not pool length: an enrolled instance whose
		// breaker is open cannot scan anything, and that is the state the
		// request path consults (runCDRStage, cdrUnavailableOutcome). Keying
		// on length alone reported enabled-healthy while every inspected
		// document was being handled per fail_mode unscanned.
		return OperatorContractCheck{
			Code:           "cdr",
			Status:         diagFail,
			Message:        "enabled-dark: CDR is enabled and instances are enrolled, but none can currently scan a document",
			OperatorAction: "Check Sluice reachability and the per-instance circuit-breaker state under CDR → Instances. Until an instance recovers, documents are refused (fail_mode closed) or delivered unsanitized (fail_mode open).",
		}
	case cfg.FailMode == "" || cfg.DefaultProfile == "":
		return OperatorContractCheck{
			Code:           "cdr",
			Status:         diagWarn,
			Message:        "enabled-degraded: CDR is connected but missing fail-mode or default profile",
			OperatorAction: "Set a fail-mode and default profile under CDR → Configuration.",
		}
	}
	return withCDRUnpooled(checkCDRCapacity())
}

// checkCDRCapacity reports an enabled, configured, available CDR pool. The
// availability gate above only asks "can ANY instance scan?", so a pool with
// some breakers tripped used to read enabled-healthy. Read-only: breaker
// state is loaded, never reserved or advanced.
func checkCDRCapacity() OperatorContractCheck {
	tripped, total := cdrPool.trippedCount()
	switch {
	case tripped == 0:
		return OperatorContractCheck{Code: "cdr", Status: diagOK, Message: "enabled-healthy"}
	case tripped >= total:
		// Every breaker is open-past-timeout or half-open: only recovery
		// probes reach Sluice; the remaining documents get fail_mode.
		return OperatorContractCheck{
			Code:           "cdr",
			Status:         diagWarn,
			Message:        fmt.Sprintf("enabled-recovering: all %d Sluice instances have a tripped circuit breaker and are being probed for recovery", total),
			OperatorAction: "Check Sluice reachability under CDR → Instances. Until a probe succeeds, documents beyond the probe budget are refused (fail_mode closed) or delivered unsanitized (fail_mode open).",
		}
	default:
		// Some, but not all, instances are out of rotation. Documents are
		// still sanitized by the rest, so this is a capacity and redundancy
		// warning, not an outage: one more failure makes it enabled-dark.
		return OperatorContractCheck{
			Code:           "cdr",
			Status:         diagWarn,
			Message:        fmt.Sprintf("enabled-reduced: %d of %d Sluice instances are out of rotation (circuit breaker open or recovering); the rest are scanning", tripped, total),
			OperatorAction: "Open CDR → Instances to see which instance is tripped and its last health result, then restore its reachability. Scanning continues on the remaining instances with reduced capacity and no redundancy margin.",
		}
	}
}

// checkClusterPosture reports the cluster TLS posture. clusterInsecure=true
// is intentionally a WARN, not a FAIL — operators are explicitly allowed to
// run insecure clusters for development. The warning surfaces the risk.
func checkClusterPosture() OperatorContractCheck {
	if set, held, refused := clusterRoleConflictState(); set {
		// CHAOS-71: a refused role claim (cluster_role_arbiter.go). Outranks
		// the TLS posture: the node is not running the role it was told to.
		return OperatorContractCheck{
			Code:    "cluster_posture",
			Status:  diagFail,
			Message: fmt.Sprintf("cluster role conflict: the %s role was refused because this node already holds the %s role", refused, held),
			OperatorAction: "Both Control Plane and Data Plane wiring are configured on this node, and the role claimed first won. " +
				"Remove the configuration for the role this node should NOT have (-cp-grpc-addr / cluster CP settings, or the " +
				"-dp-* flags / saved enrollment) and restart the node.",
		}
	}
	role := clusterRoleSnapshot().role

	switch role {
	case "", "standalone":
		return OperatorContractCheck{
			Code:    "cluster_posture",
			Status:  diagOK,
			Message: "standalone (clustering disabled)",
		}
	}
	if clusterInsecure {
		return OperatorContractCheck{
			Code:           "cluster_posture",
			Status:         diagWarn,
			Message:        "cluster running in explicitly-insecure mode — gRPC traffic is not encrypted",
			OperatorAction: "Provide TLS certificates via -cp-grpc-cert/-cp-grpc-key/-cp-grpc-ca (Control Plane) and -dp-cert/-dp-key/-dp-ca (Data Plane), then remove --cluster-insecure to harden the cluster.",
		}
	}
	return OperatorContractCheck{
		Code:    "cluster_posture",
		Status:  diagOK,
		Message: "cluster running with mTLS",
	}
}

func checkSAMLStatePosture() OperatorContractCheck {
	role := clusterRoleSnapshot().role
	if role == "" || role == "standalone" || !hasLiveSAMLProvider() {
		return OperatorContractCheck{
			Code:    "saml_state_posture",
			Status:  diagOK,
			Message: "SAML callback state is local to this node (no clustered SAML IdP warning)",
		}
	}
	return OperatorContractCheck{
		Code:           "saml_state_posture",
		Status:         diagWarn,
		Message:        "SAML callback state is node-local while clustering is enabled",
		OperatorAction: "Configure load-balancer affinity for SAML browser flows, especially /auth/saml/callback, so each response returns to the node that created the AuthnRequest.",
	}
}

func hasLiveSAMLProvider() bool {
	for _, prov := range idpRegistry.EnabledProviders() {
		if _, ok := prov.(*SAMLProvider); ok {
			return true
		}
	}
	return false
}

func checkSAMLBaseURLPosture() OperatorContractCheck {
	if !hasEnabledSAMLProfile() {
		return OperatorContractCheck{
			Code:    "saml_base_url",
			Status:  diagOK,
			Message: "no enabled SAML IdP requires SP callback base URL validation",
		}
	}
	baseURL := ""
	if cfg != nil {
		baseURL = strings.TrimSpace(cfg.ProxyBaseURL())
	}
	if baseURL == "" {
		return OperatorContractCheck{
			Code:           "saml_base_url",
			Status:         diagWarn,
			Message:        "SAML IdP enabled but proxy.base_url is unset",
			OperatorAction: "Set proxy.base_url to the externally reachable UI origin, configure the IdP SP Entity ID to that exact value, and configure ACS as proxy.base_url + /auth/saml/callback. trust_forwarded_headers is not a substitute for SAML SP metadata built at startup.",
		}
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return OperatorContractCheck{
			Code:           "saml_base_url",
			Status:         diagFail,
			Message:        "SAML IdP enabled but proxy.base_url is not a valid absolute URL",
			OperatorAction: "Set proxy.base_url to a full external URL such as https://proxy.example.com or https://proxy.example.com/culvert, then update the IdP Entity ID and ACS URL to match.",
		}
	}
	// proxy.base_url must be a clean base origin (+optional path prefix) only.
	// OIDC callbacks are built by string concatenation and SAML metadata/ACS
	// construction drops RawQuery/Fragment, so a query, fragment, or userinfo
	// component would silently produce wrong/inconsistent Entity ID and ACS
	// values. Reject them as malformed rather than reporting a clean bill.
	if hasNonBaseURLComponents(u) {
		return OperatorContractCheck{
			Code:           "saml_base_url",
			Status:         diagFail,
			Message:        "SAML IdP enabled but proxy.base_url contains query, fragment, or userinfo components",
			OperatorAction: "Set proxy.base_url to a bare external origin (optionally with a path prefix) such as https://proxy.example.com or https://proxy.example.com/culvert. Remove any \"?query\", \"#fragment\", or \"user:pass@\" parts, then update the IdP Entity ID and ACS URL to match.",
		}
	}
	if isLocalhostBaseURL(u) {
		return OperatorContractCheck{
			Code:           "saml_base_url",
			Status:         diagWarn,
			Message:        "SAML IdP enabled but proxy.base_url points at localhost",
			OperatorAction: "Use the externally reachable DNS name that browsers and the IdP can reach. Localhost is only safe for single-node local development.",
		}
	}
	if u.Scheme != "https" {
		return OperatorContractCheck{
			Code:           "saml_base_url",
			Status:         diagWarn,
			Message:        "SAML IdP enabled but proxy.base_url is not HTTPS",
			OperatorAction: "Use an HTTPS external URL for production SAML. Most IdPs require HTTPS ACS URLs, and browser SSO cookies are safest behind TLS.",
		}
	}
	return OperatorContractCheck{
		Code:    "saml_base_url",
		Status:  diagOK,
		Message: "SAML SP Entity ID, metadata URL, and ACS URL have an explicit external base URL",
	}
}

// checkOIDCBaseURLPosture is the OIDC sibling of checkSAMLBaseURLPosture.
// resolveByIntrospection's redirect_uri is built by string concatenation —
// proxyBaseURL(r) + "/auth/oidc/callback" — and proxyBaseURL falls back to
// the REQUEST Host header whenever proxy.base_url is unset (auth_oidc_flow.go
// proxyBaseURL). Most OIDC providers pin the client's redirect URI to one
// exact registered value, so a Host-derived redirect_uri is a login that
// works from whichever hostname the operator happened to test with and
// silently breaks (or, behind a misconfigured trust_forwarded_headers, can
// be steered) from any other — previously visible only as a one-line startup
// log ("base_url not set") that a browser-side login failure never surfaces
// to the operator.
//
// The parallel shape with checkSAMLBaseURLPosture is intentional, not an
// accidental copy: the two ask the same five questions of the same value and
// differ only in what the operator must go and change — Entity ID + ACS URL for
// SAML, the registered redirect URI for OIDC. Factoring the ladder would couple
// two protocols' operator guidance together, so a wording or threshold change
// for one silently rewrote the other's; the mcp/limits Gateway-vs-Management
// precedent keeps independent tunables independent for the same reason.
//
//nolint:dupl // intentional parallel shape across IdP protocols (see above)
func checkOIDCBaseURLPosture() OperatorContractCheck {
	if !hasEnabledOIDCProfile() {
		return OperatorContractCheck{
			Code:    "oidc_base_url",
			Status:  diagOK,
			Message: "no enabled OIDC IdP requires SP callback base URL validation",
		}
	}
	baseURL := ""
	if cfg != nil {
		baseURL = strings.TrimSpace(cfg.ProxyBaseURL())
	}
	if baseURL == "" {
		return OperatorContractCheck{
			Code:           "oidc_base_url",
			Status:         diagWarn,
			Message:        "OIDC IdP enabled but proxy.base_url is unset",
			OperatorAction: "Set proxy.base_url to the externally reachable UI origin, and register proxy.base_url + /auth/oidc/callback as the IdP client's redirect URI. Without it, redirect_uri is derived from the request Host header and can vary per request or load-balancer hop.",
		}
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return OperatorContractCheck{
			Code:           "oidc_base_url",
			Status:         diagFail,
			Message:        "OIDC IdP enabled but proxy.base_url is not a valid absolute URL",
			OperatorAction: "Set proxy.base_url to a full external URL such as https://proxy.example.com or https://proxy.example.com/culvert, then update the IdP client's redirect URI to match.",
		}
	}
	// redirect_uri is built by string concatenation from proxy.base_url, so a
	// query, fragment, or userinfo component would silently produce a wrong
	// redirect_uri — same rationale as checkSAMLBaseURLPosture.
	if hasNonBaseURLComponents(u) {
		return OperatorContractCheck{
			Code:           "oidc_base_url",
			Status:         diagFail,
			Message:        "OIDC IdP enabled but proxy.base_url contains query, fragment, or userinfo components",
			OperatorAction: "Set proxy.base_url to a bare external origin (optionally with a path prefix) such as https://proxy.example.com or https://proxy.example.com/culvert. Remove any \"?query\", \"#fragment\", or \"user:pass@\" parts, then update the IdP client's redirect URI to match.",
		}
	}
	if isLocalhostBaseURL(u) {
		return OperatorContractCheck{
			Code:           "oidc_base_url",
			Status:         diagWarn,
			Message:        "OIDC IdP enabled but proxy.base_url points at localhost",
			OperatorAction: "Use the externally reachable DNS name that browsers and the IdP can reach. Localhost is only safe for single-node local development.",
		}
	}
	if u.Scheme != "https" {
		return OperatorContractCheck{
			Code:           "oidc_base_url",
			Status:         diagWarn,
			Message:        "OIDC IdP enabled but proxy.base_url is not HTTPS",
			OperatorAction: "Use an HTTPS external URL for production OIDC. Most identity providers require HTTPS redirect URIs, and browser SSO cookies are safest behind TLS.",
		}
	}
	return OperatorContractCheck{
		Code:    "oidc_base_url",
		Status:  diagOK,
		Message: "OIDC redirect_uri has an explicit external base URL",
	}
}

func hasEnabledOIDCProfile() bool {
	return idpRegistry != nil && idpRegistry.HasEnabledOIDC()
}

func hasEnabledSAMLProfile() bool {
	if idpRegistry == nil {
		return false
	}
	for _, p := range idpRegistry.All() {
		if p != nil && p.Enabled && p.Type == IdPTypeSAML {
			return true
		}
	}
	return false
}

func isLocalhostBaseURL(u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// hasNonBaseURLComponents reports whether u carries any component that a usable
// SAML/OIDC base URL must not have: a query string, a fragment, or userinfo.
// These are dropped or string-concatenated downstream, so their presence makes
// the registered callback/EntityID values wrong or inconsistent.
func hasNonBaseURLComponents(u *url.URL) bool {
	return u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil
}

// checkDefaultAuthOpen is a visible WARN when the global default authentication
// is Open unmatched traffic (defaultAuthOutcome=Exempt). Report-only — we never
// remove the operator's freedom to run this way.
func checkDefaultAuthOpen() OperatorContractCheck {
	if cfg != nil && cfg.DefaultAuthOutcome() == OutcomeExempt {
		return OperatorContractCheck{
			Code:           "default_auth_open",
			Status:         diagWarn,
			Message:        "default authentication is Open unmatched traffic — traffic that matches no auth rule is admitted without credentials (not Allow; Stage-2 policy still governs)",
			OperatorAction: "Set default authentication to Require under Settings if unmatched traffic should authenticate; otherwise rely on policy rules to gate access.",
		}
	}
	return OperatorContractCheck{
		Code:    "default_auth_open",
		Status:  diagOK,
		Message: "default authentication requires credentials for unmatched traffic (or no IdP configured)",
	}
}

// checkYARAEnginePosture warns when either on_timeout or on_saturation is set
// to fail_open_with_alert, or when YARA scanning has been disabled by admin
// override. Both are valid operator choices, but require explicit visibility.
// A persisted value the last load REFUSED (out of the admin API's range — see
// applyAdminYARA) also warns, mirroring checkScanDecompressRatioPosture: the
// node is not running the posture the settings file records.
func checkYARAEnginePosture() OperatorContractCheck {
	c := checkYARAEngineLivePosture()
	if refused := yaraRefusedPersisted.Load(); refused != nil {
		c.Status = diagWarn
		c.Message = "Saved YARA engine setting(s) " + *refused + " were outside the allowed range and were REFUSED at startup — the previous/default value is in effect instead. " + c.Message
		c.OperatorAction = "Save valid values under Security Scanning → YARA Engine Settings (saving clears this warning)."
	}
	return c
}

// checkYARAEngineLivePosture is the live-posture half of checkYARAEnginePosture.
func checkYARAEngineLivePosture() OperatorContractCheck {
	if !yaraGetEnabled() {
		return OperatorContractCheck{
			Code:           "yara_engine_posture",
			Status:         diagWarn,
			Message:        "YARA scanning is disabled by admin override",
			OperatorAction: "Re-enable YARA under Security Scanning → YARA Engine Settings if content scanning is required.",
		}
	}
	timeout := yaraGetOnTimeout()
	sat := yaraGetOnSaturation()
	if timeout == yaraFailOpenWithAlert || sat == yaraFailOpenWithAlert {
		parts := []string{}
		if timeout == yaraFailOpenWithAlert {
			parts = append(parts, "on_timeout=fail_open_with_alert")
		}
		if sat == yaraFailOpenWithAlert {
			parts = append(parts, "on_saturation=fail_open_with_alert")
		}
		return OperatorContractCheck{
			Code:           "yara_engine_posture",
			Status:         diagWarn,
			Message:        "YARA engine posture: " + strings.Join(parts, ", ") + " — unscanned content may pass through on engine stress",
			OperatorAction: "Review YARA Engine Settings under Security Scanning; set both policies to fail_closed to restore Zero Trust posture.",
		}
	}
	return OperatorContractCheck{
		Code:    "yara_engine_posture",
		Status:  diagOK,
		Message: "YARA engine posture: fail-closed on timeout and saturation",
	}
}

// checkConfigSourcePrecedence surfaces the DEBT-009 residual gap: config.yaml
// and CLI flags for a specific group of settings (log retention, log-store
// enable, trusted-proxy CIDRs, blocklist feeds, upstream proxy pool, YARA
// engine settings, decryption auto-exclusion tunables, support-bundle
// retention) are silently superseded the moment ANY admin GUI/API mutation
// is saved — saveAdminSettingsWithOverrides always snapshots the full set
// together, so an operator who only meant to change an unrelated setting
// (e.g. the session timeout) unknowingly pins all of these to their current
// values, and a later config.yaml edit for any of them has no effect after
// restart. The trusted-proxy CIDRs and the ADR-0066 RC3 settings (rate
// limit, IP filter, connection limit, network settings, UI SANs, admin-UI
// allow-list, OTLP, metrics token) are the exception: their sentinels are stamped only
// when that setting is saved (admin_settings_saved_claims.go), so they are
// listed only after their own door, a rollback, an import or an HA promotion
// saved them. This is intended persistence behavior, not a fault, so it always
// reports "ok" — the point is visibility, not a warning.
func checkConfigSourcePrecedence() OperatorContractCheck {
	overridden := AdminSettingsOverriddenSurfaces()
	if len(overridden) == 0 {
		return OperatorContractCheck{
			Code:   "config_source_precedence",
			Status: diagOK,
			Message: "No admin settings saved yet — log retention, log-store enable, trusted-proxy CIDRs, " +
				"rate limit, IP filter, connection limit, network settings, UI SANs, admin-UI IP allow-list, OTLP export, " +
				"metrics token, blocklist feeds, upstream proxy pool, YARA engine settings, decryption " +
				"auto-exclusion tunables, and support-bundle retention are all sourced from config.yaml/CLI flags.",
		}
	}
	// Per-sentinel, not all-or-nothing: an admin_settings.json written by an
	// older build carries only the sentinels that existed then, and any
	// surface without its sentinel still follows config.yaml/CLI.
	return OperatorContractCheck{
		Code:   "config_source_precedence",
		Status: diagOK,
		Message: "Durable admin overrides are active for: " + strings.Join(overridden, ", ") + ". " +
			"config.yaml/CLI edits for these settings are ignored on restart; any sentinel-gated " +
			"setting not listed still follows config.yaml/CLI.",
		OperatorAction: "Manage the listed settings from the admin GUI or REST API. To return one to " +
			"config.yaml/CLI ownership, stop the node and remove its *_saved sentinel (or the whole " +
			"admin_settings.json) from the data directory — GUI/API edits always re-save the sentinel, " +
			"so YAML never silently regains precedence.",
	}
}

// checkConfigSnapshotValidator confirms the validator function is wired and
// returns nil on the empty snapshot (its baseline contract). Pure function;
// no I/O.
func checkConfigSnapshotValidator() OperatorContractCheck {
	if err := validateConfigSnapshot(ConfigSnapshot{}); err != nil {
		return OperatorContractCheck{
			Code:           "config_snapshot_validator",
			Status:         diagFail,
			Message:        "config snapshot validator rejected the empty baseline",
			OperatorAction: "File a bug — this should never happen; restart the proxy and review startup logs.",
		}
	}
	return OperatorContractCheck{
		Code:    "config_snapshot_validator",
		Status:  diagOK,
		Message: "config snapshot validator available",
	}
}

// ── config-version checks ────────────────────────────────────────────────
//
// These three checks expose the existing config-versioning subsystem
// (configversion.go) as diagnostics. They reuse the canonical numeric
// version-selection logic and the existing validateConfigBackup helper —
// no new backup/restore primitives are introduced here.

// configVersionSummary aggregates one read of the latest config version
// envelope. Built once per /api/diagnostics call so the three
// config-version checks share I/O. Read-only — no files are created,
// modified, or removed by populating this struct.
type configVersionSummary struct {
	Count         int           // count of v{N}.json files on disk
	LatestVersion int           // highest numeric N found; 0 when none
	Found         bool          // true when at least one valid v{N}.json exists
	DirAccessible bool          // true when configVersionsDir could be opened
	LoadErr       error         // non-nil when the latest envelope failed to read or parse
	BadShape      bool          // envelope parsed but meta is missing or has zero version
	Backup        *configBackup // parsed config (only when LoadErr/BadShape are nil)
	Warnings      []string      // validateConfigBackup result on Backup
}

// summarizeLatestConfigVersion is the production entry point used by
// the diagnostics handler. It scans configVersionsDir.
func summarizeLatestConfigVersion() configVersionSummary {
	return summarizeLatestConfigVersionAt(configVersions.Dir())
}

// summarizeLatestConfigVersionAt is the dir-parameterised inner form.
// Tests pass a tempdir to exercise present / readable / validation
// paths without touching the production path constant.
//
// Latest version is selected strictly by numeric version parsed from
// the v{N}.json filename — never by file modified time. This matches
// the semantics of initConfigVersioning, pruneConfigVersions, and
// listConfigVersions.
func summarizeLatestConfigVersionAt(dir string) configVersionSummary {
	var sum configVersionSummary
	entries, err := os.ReadDir(dir)
	if err != nil {
		return sum
	}
	sum.DirAccessible = true
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "v") || !strings.HasSuffix(name, ".json") {
			continue
		}
		numStr := strings.TrimSuffix(strings.TrimPrefix(name, "v"), ".json")
		n, perr := strconv.Atoi(numStr)
		if perr != nil || n <= 0 {
			continue
		}
		sum.Count++
		if !sum.Found || n > sum.LatestVersion {
			sum.LatestVersion = n
			sum.Found = true
		}
	}
	if !sum.Found {
		return sum
	}
	// loadConfigVersion intentionally ignores meta, so we cannot reuse
	// it for envelope-shape checks. Read the file and parse both halves
	// here. This is the only read this function performs — and it is
	// strictly read-only.
	path := filepath.Join(dir, fmt.Sprintf("v%d.json", sum.LatestVersion))
	data, rerr := os.ReadFile(path) // #nosec G304 -- path built from dir + validated v{N}.json
	if rerr != nil {
		sum.LoadErr = rerr
		return sum
	}
	var env struct {
		Meta   ConfigVersion `json:"meta"`
		Config configBackup  `json:"config"`
	}
	if uerr := json.Unmarshal(data, &env); uerr != nil {
		sum.LoadErr = uerr
		return sum
	}
	// Confirm envelope structure: a valid envelope has a populated meta
	// block with a positive version number. A missing or zeroed meta
	// means the file is not a usable rollback target.
	if env.Meta.Version <= 0 {
		sum.BadShape = true
		return sum
	}
	sum.Backup = &env.Config
	sum.Warnings = validateConfigBackup(&env.Config)
	return sum
}

func checkConfigVersionsPresent(s configVersionSummary) OperatorContractCheck {
	if s.Found {
		return OperatorContractCheck{
			Code:    "config_versions_present",
			Status:  diagOK,
			Message: fmt.Sprintf("%d config version(s) on disk; latest is v%d", s.Count, s.LatestVersion),
		}
	}
	return OperatorContractCheck{
		Code:           "config_versions_present",
		Status:         diagWarn,
		Message:        "no config versions found — automatic rollback is unavailable until a config change is made",
		OperatorAction: "Make any config change in the admin UI to seed an initial v1 snapshot, or restore the config_versions directory from a /data backup.",
	}
}

func checkConfigVersionsReadable(s configVersionSummary) OperatorContractCheck {
	if !s.Found {
		// No version on disk: the previous check already flags this.
		// This row stays informational so a single root cause does not
		// cascade into multiple operator alerts.
		return OperatorContractCheck{
			Code:    "config_versions_readable",
			Status:  diagOK,
			Message: "no version file to read",
		}
	}
	if s.LoadErr != nil {
		return OperatorContractCheck{
			Code:           "config_versions_readable",
			Status:         diagFail,
			Message:        fmt.Sprintf("latest config version v%d is unreadable or corrupt", s.LatestVersion),
			OperatorAction: "Inspect the latest v{N}.json under the config versions directory; if it is truncated or invalid JSON, remove it (a prior intact version remains usable) or restore the directory from a /data backup, then restart the proxy.",
		}
	}
	if s.BadShape {
		return OperatorContractCheck{
			Code:           "config_versions_readable",
			Status:         diagFail,
			Message:        fmt.Sprintf("latest config version v%d has a malformed envelope (missing meta block)", s.LatestVersion),
			OperatorAction: "The file does not match the {meta, config} envelope shape Culvert writes. Remove it (a prior intact version remains usable) or restore the directory from a /data backup, then restart the proxy.",
		}
	}
	return OperatorContractCheck{
		Code:    "config_versions_readable",
		Status:  diagOK,
		Message: fmt.Sprintf("latest config version v%d parses cleanly", s.LatestVersion),
	}
}

// checkConfigVersionsIntegrity scans the FULL version history, not just the
// latest snapshot: checkConfigVersionsReadable only inspects the most recent
// v{N}.json, so a corrupt file anywhere else in the retained window (disk
// fault, external tampering, an older-build bug) is silently dropped by
// List/ListMeta and never appears in this check — the rollback list just
// looks shorter, indistinguishable from normal retention pruning.
func checkConfigVersionsIntegrity() OperatorContractCheck {
	present, readable := configVersions.Integrity()
	if present == 0 {
		return OperatorContractCheck{
			Code:    "config_versions_integrity",
			Status:  diagOK,
			Message: "no version history to check",
		}
	}
	if readable < present {
		return OperatorContractCheck{
			Code:           "config_versions_integrity",
			Status:         diagWarn,
			Message:        fmt.Sprintf("%d of %d config version file(s) on disk are corrupt or unreadable and are hidden from the rollback list", present-readable, present),
			OperatorAction: "Inspect the config versions directory for truncated or invalid v{N}.json files; remove any that are unusable (other intact versions remain usable) or restore the directory from a /data backup.",
		}
	}
	return OperatorContractCheck{
		Code:    "config_versions_integrity",
		Status:  diagOK,
		Message: fmt.Sprintf("all %d config version file(s) on disk parse cleanly", present),
	}
}

func checkConfigRollbackValidation(s configVersionSummary) OperatorContractCheck {
	if !s.Found {
		return OperatorContractCheck{
			Code:    "config_rollback_validation",
			Status:  diagOK,
			Message: "no version to validate",
		}
	}
	// Per spec: fail only when parse/load failed.
	if s.LoadErr != nil || s.BadShape {
		return OperatorContractCheck{
			Code:           "config_rollback_validation",
			Status:         diagFail,
			Message:        fmt.Sprintf("cannot validate latest config version v%d — file failed to parse", s.LatestVersion),
			OperatorAction: "Resolve the parse error reported by config_versions_readable, then re-check diagnostics.",
		}
	}
	if n := len(s.Warnings); n > 0 {
		// We deliberately do NOT echo the raw validateConfigBackup
		// warning strings here — they include actual config field
		// values from the backup. Operators can pull the specifics via
		// POST /api/config/versions { "version": N, "dry_run": true }
		// which is the existing, role-gated path.
		return OperatorContractCheck{
			Code:           "config_rollback_validation",
			Status:         diagWarn,
			Message:        fmt.Sprintf("latest config version v%d would roll back with %d validation warning(s)", s.LatestVersion, n),
			OperatorAction: "Run a dry-run rollback via POST /api/config/versions {\"version\":N,\"dry_run\":true} to inspect the warnings, then either roll back to an earlier version or accept the warnings.",
		}
	}
	return OperatorContractCheck{
		Code:    "config_rollback_validation",
		Status:  diagOK,
		Message: fmt.Sprintf("latest config version v%d passes pre-flight validation", s.LatestVersion),
	}
}

// ── Auth Exempt risk diagnostics (Phase 1 Slice 6; wired in Slice 8) ─────────
//
// authExemptDiagnostics inspects auth/exempt (Stage-1) rules for risky postures
// and returns WARN checks. It NEVER mutates, enables, or disables a rule — it
// only reports. Pure over an explicit ruleset + default action, so it is testable
// without globals. Served via the operator contract (buildOperatorContract →
// /api/diagnostics) since Slice 8.

// policyActionFromDefault maps the runtime default policy action string
// ("allow"/"deny") to a PolicyAction for the auth-exempt diagnostics; only
// Allow is significant there.
func policyActionFromDefault() PolicyAction {
	if defaultPolicyAction() == "allow" {
		return ActionAllow
	}
	return ActionDrop
}
func authExemptDiagnostics(rules []PolicyRule, defaultAction PolicyAction) []OperatorContractCheck {
	var exempt []*PolicyRule
	for i := range rules {
		r := &rules[i]
		if ruleTypeOf(r) == ruleTypeAuth && r.Auth != nil && r.Auth.Outcome == OutcomeExempt {
			exempt = append(exempt, r)
		}
	}
	if len(exempt) == 0 {
		return nil
	}

	b := classifyExemptRisks(exempt)

	var checks []OperatorContractCheck
	warn := func(code, msg, action string, names []string) {
		if len(names) == 0 {
			return
		}
		checks = append(checks, OperatorContractCheck{
			Code:           code,
			Status:         diagWarn,
			Message:        msg + ": " + strings.Join(names, ", "),
			OperatorAction: action,
		})
	}
	warn("auth_exempt_broad_exemption",
		"exempt rules waive authentication for ALL destinations (broadExemption=true)",
		"Scope each rule to a destination (destFQDN/category/group) unless a blanket waiver is truly required.",
		b.broadExempt)
	warn("auth_exempt_any_source",
		"exempt rules match ALL source addresses (0.0.0.0/0 or ::/0)",
		"Restrict subjectMatch to the specific client CIDRs that need the exemption.",
		b.anySource)
	warn("auth_exempt_wide_source",
		"exempt rules use a source prefix broader than /24",
		"Tighten the subjectMatch CIDR to the smallest range that covers the exempt clients.",
		b.wideSource)
	warn("auth_exempt_no_expiry",
		"exempt rules have no expiry and will never auto-retire",
		"Set an expiresAt (RFC3339) so each exemption is reviewed and removed on schedule.",
		b.noExpiry)
	warn("auth_exempt_broad_destination",
		"exempt rules match all destinations (no destFQDN/category/group, or destCategory=Any)",
		"Add a destination selector so the exemption is least-privilege.",
		b.broadDest)
	warn("auth_exempt_expired",
		"exempt rules are already expired (they will not match, but remain configured)",
		"Remove the expired exempt rules to keep the ruleset clean.",
		b.expired)

	if defaultAction == ActionAllow {
		checks = append(checks, OperatorContractCheck{
			Code:           "auth_exempt_default_allow",
			Status:         diagWarn,
			Message:        fmt.Sprintf("default policy action is Allow while %d exempt rule(s) exist — exemptions add little over an allow-all default", len(exempt)),
			OperatorAction: "Set the default policy action to deny (Zero Trust) so exempt rules are meaningful and unmatched traffic is not allowed by default.",
		})
	}
	return checks
}

// authCredentialRequiredDiagnostics reports operator risks for CredentialRequired
// (CR) Stage-1 rules. It NEVER mutates rules — report only. Pure over an explicit
// ruleset plus the two environmental facts it needs, so it is testable without
// globals (buildOperatorContract supplies the live values):
//
//   - hasCredProvider: whether any credential-capable validator is configured. CR
//     rules with no such validator would challenge (407) covered requests forever
//     → FAIL. SAML alone does NOT count (it cannot validate a presented in-band
//     credential — see hasCredentialCapableProvider).
//
// Slice 3 (S2): the legacy "dead under UnauthMode" WARN is removed — CR rules now
// ENFORCE under defaultAuthOutcome=Exempt. The migration risk is surfaced by
// authDefaultExemptMigrationDiagnostics instead.
func authCredentialRequiredDiagnostics(rules []PolicyRule, hasCredProvider bool) []OperatorContractCheck {
	var names []string
	for i := range rules {
		r := &rules[i]
		if ruleTypeOf(r) != ruleTypeAuth || r.Auth == nil || r.Auth.Outcome != OutcomeCredentialRequired {
			continue
		}
		// Disabled or already-expired rules cannot fire (authRuleMatches checks
		// ruleIsEnabled + authRuleNotExpired), so they must not produce findings —
		// otherwise an inert rule could falsely FAIL the operator contract.
		if !ruleIsEnabled(r) || !authRuleNotExpired(r.Auth) {
			continue
		}
		names = append(names, r.Name)
	}
	if len(names) == 0 {
		return nil
	}
	var checks []OperatorContractCheck
	if !hasCredProvider {
		checks = append(checks, OperatorContractCheck{
			Code:           "auth_cr_no_credential_provider",
			Status:         diagFail,
			Message:        "CredentialRequired rules exist but no credential-capable validator is configured — covered requests would be challenged (407) indefinitely: " + strings.Join(names, ", "),
			OperatorAction: "Configure a proxy identity provider — an LDAP or OIDC IdP profile, or a legacy LDAP/OIDC provider — or remove the CredentialRequired rules. Admin-console accounts do not authenticate proxy traffic, and SAML alone cannot validate presented credentials.",
		})
	}
	return checks
}

// authDefaultExemptMigrationDiagnostics warns that scoped CredentialRequired /
// SSORequired rules — which were DEAD under the legacy UnauthMode — now ENFORCE
// for matching traffic under defaultAuthOutcome=Exempt (Slice 3 / S2). Report-
// only; fires only when the global default is Exempt and ≥1 enabled, non-expired
// CR/SSO rule exists. Pure over an explicit ruleset + the one environmental fact.
func authDefaultExemptMigrationDiagnostics(rules []PolicyRule, defaultExempt bool) []OperatorContractCheck {
	if !defaultExempt {
		return nil
	}
	var names []string
	for i := range rules {
		r := &rules[i]
		if ruleTypeOf(r) != ruleTypeAuth || r.Auth == nil {
			continue
		}
		if r.Auth.Outcome != OutcomeCredentialRequired && r.Auth.Outcome != OutcomeSSORequired {
			continue
		}
		// Disabled / expired rules cannot fire — never surface them.
		if !ruleIsEnabled(r) || !authRuleNotExpired(r.Auth) {
			continue
		}
		names = append(names, r.Name)
	}
	if len(names) == 0 {
		return nil
	}
	return []OperatorContractCheck{{
		Code:           "auth_default_exempt_rules_now_enforce",
		Status:         diagWarn,
		Message:        "The global default authentication is Open unmatched traffic (defaultAuthOutcome=Exempt). Scoped CredentialRequired/SSORequired rules still ENFORCE for matching traffic — auth rules evaluate first; the global default applies only on no-match: " + strings.Join(names, ", "),
		OperatorAction: "Confirm these rules should enforce. To restore fully-open behavior remove them; to require authentication globally, set the default authentication to Required.",
	}}
}

// hasCredentialCapableProvider reports whether any PROXY validator that can
// verify a PRESENTED in-band credential is configured: the legacy auth provider
// (LDAP or OIDC) or an enabled credential-capable IdP profile (OIDC or LDAP).
// SAML profiles are excluded — SAMLProvider.Verify always returns false
// (interactive browser SSO only), so a SAML-only deployment cannot satisfy a
// CredentialRequired rule.
//
// The local admin-console account is NOT a term (owner Decision 2,
// 2026-11-23): management and data-plane identities are distinct, and the
// shared resolver never consults it (proxy_credential.go legacyCredentialFor).
// Counting it here would arm arm 2 of resolveRequestAuth for a credential
// nothing on the data plane can accept. A gateway whose only accounts are
// admin-console accounts is instead the requiredWithoutVerifier state there:
// authentication is required (cfg.AuthEnabled) and nothing can verify a
// presented credential, so it is refused — never waved through.
func hasCredentialCapableProvider() bool {
	if cfg != nil && cfg.ProviderEnabled() {
		return true
	}
	// HasEnabledCredentialProvider reads the profiles in place (OIDC or LDAP —
	// the CREDENTIAL-capable types, ADR-0027). This probe runs on EVERY
	// proxied request (resolveRequestAuth's credCapable), and the previous
	// idpRegistry.All() loop deep-cloned every profile per call just to
	// answer this boolean — pure per-request allocation on the hot path.
	return idpRegistry != nil && idpRegistry.HasEnabledCredentialProvider()
}

// exemptRiskBuckets collects offending exempt-rule names per risk category.
type exemptRiskBuckets struct {
	broadExempt, anySource, wideSource, noExpiry, broadDest, expired []string
}

// classifyExemptRisks buckets each exempt rule into the risk categories it
// triggers. Pure; never mutates the rules.
func classifyExemptRisks(exempt []*PolicyRule) exemptRiskBuckets {
	var b exemptRiskBuckets
	for _, r := range exempt {
		if r.Auth.BroadExemption {
			b.broadExempt = append(b.broadExempt, r.Name)
		}
		if anySrc, wide := subjectSourceBreadth(r.SubjectMatch); anySrc || wide {
			if anySrc {
				b.anySource = append(b.anySource, r.Name)
			}
			if wide {
				b.wideSource = append(b.wideSource, r.Name)
			}
		}
		if r.Auth.ExpiresAt == "" {
			b.noExpiry = append(b.noExpiry, r.Name)
		}
		if !authRuleHasDestination(*r) {
			b.broadDest = append(b.broadDest, r.Name)
		}
		if authExemptExpired(r.Auth) {
			b.expired = append(b.expired, r.Name)
		}
	}
	return b
}

// apiDiagnostics serves the operator contract as JSON.
//
// Auth: viewer role is sufficient — the report intentionally omits secrets,
// raw URLs, file paths and fingerprints. Any field added in the future that
// could leak sensitive data must be redacted to admin-only at the API layer
// before being returned here.
//
// "and IdP details" used to be in that list and no longer is. The IdP
// persistence row (idp_persistence_health.go) reports whether the registry is
// persisted and HOW MANY profiles it holds — viewer-level posture, already
// readable at GET /api/idp (MinRole: RoleViewer), so there is no disclosure
// delta — but it is an IdP detail, and leaving the blanket claim here would
// make the next reviewer trust a guarantee the code stopped making. No
// fingerprint is emitted, and it is worth naming the invariant that actually
// holds rather than the one this comment used to claim: the field
// dpLastGoodConfigSnapshotStatus.IdPProfilesFingerprint is EXPORTED (an
// exported field on an unexported struct type), so being unexported is not
// what protects it. What protects it is that no value of that struct is ever
// marshaled — every reader takes individual fields
// (idp_persistence_health.go compares the fingerprint, diagnostics.go reads
// SaveError/Loaded/SavedVersion) and the struct carries no JSON tags at all.
// Serializing that struct whole would therefore emit the fingerprint as a
// 32-element array under its Go field name, and no gate would catch it.
// Keep reading it field by field.
func apiDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleViewer) {
		return
	}
	// The contract is viewer-readable, but one row is derived from the
	// admin-only roster (GET /api/auth/users is RoleAdmin). Redact that row's
	// detail for anything below admin — see writeOperatorContract.
	writeOperatorContract(w, r, buildOperatorContract())
}

// writeOperatorContract is the ONLY place an OperatorContract is role-redacted
// and serialized onto an HTTP response (SEC-DIAG-ROSTER-1). A renderer hands
// it the FULL contract and never touches the redaction itself, so it cannot
// compute the redacted value and then send the full one by mistake.
// TestWall_EveryOperatorContractRendererIsClassified enforces this
// structurally: buildOperatorContract() may only appear as this helper's
// argument (or in the stated support-bundle exception), and no other
// production code may pass an OperatorContract to jsonOK or a JSON encoder.
func writeOperatorContract(w http.ResponseWriter, r *http.Request, full OperatorContract) {
	jsonOK(w, redactContractForRole(full, uiRole(r).HasRole(RoleAdmin)))
}

// registerObservabilityRoutes wires the operator-facing observability
// endpoints. /healthz is intentionally unauthenticated (LB probe);
// uiAuthMiddleware does NOT gate it because it is on the public-route
// allowlist by absolute path. /api/diagnostics requires viewer role.
// The apiHealthz handler lives in ha.go; the apiDiagnostics handler
// lives in this file.
func registerObservabilityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/diagnostics", apiDiagnostics) // GET — aggregated operator contract (viewer)
	mux.HandleFunc("/healthz", apiHealthz)             // GET unauthenticated health check (LB probe)
}
