package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	_ "google.golang.org/grpc/encoding/gzip" // registers the gzip compressor for the config stream
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// ─── Control Plane gRPC server ────────────────────────────────────────────────

type controlPlaneServer struct{}

// verifyNode extracts the peer TLS certificate from the gRPC context,
// matches it to an enrolled node by cert serial, verifies the self-reported
// nodeID matches the certificate identity, and checks revocation status.
// Returns the verified node ID or an error.
func verifyNode(ctx context.Context, claimedNodeID string) error {
	if claimedNodeID == "" {
		return status.Errorf(codes.InvalidArgument, "node_id required")
	}

	// In mTLS mode, verify cert serial matches enrolled node.
	if err := verifyNodeCert(ctx, claimedNodeID); err != nil {
		return err
	}

	// Check revocation regardless of TLS mode.
	node, exists := globalClusterStore.GetNode(claimedNodeID)
	if exists && globalClusterStore.IsRevoked(node.CertSerial) {
		return status.Errorf(codes.PermissionDenied, "node %q is revoked", claimedNodeID)
	}
	return nil
}

// verifyNodeCert extracts the peer TLS cert serial and matches it to the enrolled node.
// Fails closed when no TLS peer certificate is present, unless the
// --cluster-insecure flag has been set explicitly (dev-mode opt-in). The
// previous implicit "no peer info ⇒ skip cert pinning" fall-through was a
// footgun: if the CP's gRPC listener was ever started without TLS by
// mistake, every RPC would auth as any claimed node. (H3 fix.)
func verifyNodeCert(ctx context.Context, claimedNodeID string) error {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		if clusterInsecure {
			return nil // explicit dev-mode opt-in via --cluster-insecure
		}
		return status.Errorf(codes.Unauthenticated, "mTLS required: no peer info")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.PeerCertificates) == 0 {
		if clusterInsecure {
			return nil
		}
		return status.Errorf(codes.Unauthenticated, "mTLS required: no peer certificate")
	}
	peerSerial := tlsInfo.State.PeerCertificates[0].SerialNumber.Text(16)
	node, exists := globalClusterStore.GetNode(claimedNodeID)
	if !exists {
		return status.Errorf(codes.NotFound, "node %q not enrolled", claimedNodeID)
	}
	if node.CertSerial != peerSerial {
		return status.Errorf(codes.PermissionDenied,
			"cert serial mismatch: node %q expects %s, peer presented %s",
			claimedNodeID, node.CertSerial, peerSerial)
	}
	return nil
}

func (s *controlPlaneServer) GetConfig(ctx context.Context, req json.RawMessage) (json.RawMessage, error) {
	// P0-3 version-conditional fast path: the DP sends the version it already
	// holds. If it is current, return a tiny "unchanged" sentinel instead of
	// re-marshaling and re-sending the whole (~60 MiB at 2 M hosts) snapshot on
	// every poll — the dominant steady-state CP CPU/egress cost the 10x cap
	// raise amplified. This preserves the DP's existing semantics exactly: the
	// DP already returns before applyConfigSnapshot when snap.Version <=
	// lastVersion, so nothing (incl. CA-rotation detection, which lives in
	// apply) fires on an unchanged version today either. An old DP omits the
	// field (KnownVersion 0) and always gets the full snapshot, and an old CP
	// ignores the request body and always returns full — so this is
	// backward-compatible in both rollout directions.
	// Refuse to distribute an empty config when the initial publish was rejected
	// (nothing valid was ever published) — a fresh DP must not be handed a zero
	// snapshot. The DP treats Unavailable as a poll failure and keeps its
	// last-good; the operator sees the reason and trims the oversized config.
	if ok, reason := globalConfigStore.ServableConfig(); !ok {
		return nil, status.Errorf(codes.Unavailable, "control plane has no valid config to distribute: %s", reason)
	}
	var greq getConfigRequest
	_ = json.Unmarshal(req, &greq) // tolerate empty/"{}"/garbage → KnownVersion 0
	// ADR-0064 D5a: classify and record what the caller states. Fast-path
	// polls count too. It decides nothing about the reply.
	noteDataPlaneReport(ctx, "", dpReport{Version: greq.KnownVersion, knownProvenance: greq.knownProvenance})
	if greq.KnownVersion > 0 && greq.KnownVersion >= globalConfigStore.Version() {
		cv, cl := globalConfigStore.committedSnapshotVersionLineage()
		return json.Marshal(configUnchangedReply{ConfigUnchanged: true, Version: greq.KnownVersion,
			CommittedVersion: cv, CommittedLineage: cl})
	}

	// GetConfig is called during initial poll before enrollment completes, so
	// it must remain reachable without a full node-identity check. However,
	// the snapshot carries secrets (SessionHMAC) that must NOT leak to
	// unenrolled callers. We redact those fields unless the peer's TLS cert
	// serial matches an enrolled, non-revoked node. (C1 fix.)
	fp := globalClusterCA.CACertFingerprint()

	// T2 CP-side marshal cache: on a config change every enrolled DP polls once
	// for the new version and the CP re-marshaled the full (~60 MiB at 2 M hosts)
	// snapshot PER DP. The cache marshals it ONCE per (version, CA-fingerprint)
	// and serves all enrolled pollers from the shared bytes. Only the ENROLLED
	// (full) variant is cached; the rare unenrolled bootstrap path is never
	// cached, so the redacted-response path can never serve a secret-bearing
	// cached blob (defense-in-depth over the redaction below).
	if callerIsEnrolledNode(ctx) {
		return gcMarshalCache.serve(fp)
	}

	// T2 exfil hardening: the config is non-secret but reveals the org's
	// blocklist, policy rules, and threat-intel sources. The design serves it to
	// UNENROLLED callers (the bootstrap contract — C1: redacted, no SessionHMAC),
	// and the cheap version-conditional poll made bulk pulls low-cost. Throttle
	// the unenrolled FULL-snapshot pull per peer IP: a legitimate node pulls the
	// config a handful of times before enrolling, then polls as an enrolled peer;
	// an exfil loop is rate-limited. Enrolled peers (above) are never throttled.
	if ip := peerSourceIP(ctx); ip != "" && !unenrolledConfigPullAllow(ip) {
		return nil, status.Errorf(codes.ResourceExhausted, "unenrolled config-pull rate exceeded; enroll to poll without limit")
	}

	snap := globalConfigStore.servedSnapshot()
	if fp != "" {
		snap.CAFingerprint = fp
	}
	// Redact secrets from unenrolled callers. We are already in the unenrolled
	// branch (the enrolled case returned above), so this guard is always true
	// here — it is kept as an explicit !callerIsEnrolledNode block as
	// defense-in-depth. The actual field zeroing lives in redactUnenrolledSnapshot
	// (shared with GetConfigDelta) so the redaction-parity test
	// (config_surfaces_test.go: TestConfigSurfaces_SnapshotRedaction) pins ONE
	// place both unenrolled-reachable surfaces route through.
	if !callerIsEnrolledNode(ctx) {
		redactUnenrolledSnapshot(&snap)
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal: %v", err)
	}
	return b, nil
}

// redactUnenrolledSnapshot zeroes every Sensitive ConfigSnapshot field before the
// snapshot is served to an UNENROLLED caller. It is the single source of truth for
// unenrolled redaction, shared by GetConfig and GetConfigDelta so the redaction-
// parity test (config_surfaces_test.go: TestConfigSurfaces_SnapshotRedaction) pins
// one place and every unenrolled-reachable surface stays covered. When a new
// Sensitive synced field is added, zero it HERE and both surfaces are protected.
func redactUnenrolledSnapshot(snap *ConfigSnapshot) {
	snap.SessionHMAC = ""
	snap.IdPProfiles = nil
}

// peerSourceIP returns the client IP of the gRPC peer, or "" when unavailable.
func peerSourceIP(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(p.Addr.String()); err == nil {
		return host
	}
	return ""
}

// unenrolledConfigPull throttles unenrolled full-snapshot pulls per peer IP.
var unenrolledConfigPull = struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
}{attempts: map[string][]time.Time{}}

// unenrolledConfigPullWindow is the sliding window over which unenrolled pull
// attempts accumulate. Shared by unenrolledConfigPullAllow and the cleanup
// sweep so the two agree on staleness — the same arrangement
// enrollRateLimitWindow has.
const unenrolledConfigPullWindow = time.Minute

// unenrolledConfigPullAllow reports whether ip may pull the full unenrolled
// config now, sliding-window rate-limited. Generous enough for a bootstrapping
// node's retries, tight enough to make bulk exfiltration slow.
func unenrolledConfigPullAllow(ip string) bool {
	const maxPulls = 10
	unenrolledConfigPull.mu.Lock()
	defer unenrolledConfigPull.mu.Unlock()
	now := time.Now()
	recent := unenrolledConfigPull.attempts[ip][:0]
	for _, t := range unenrolledConfigPull.attempts[ip] {
		if now.Sub(t) < unenrolledConfigPullWindow {
			recent = append(recent, t)
		}
	}
	unenrolledConfigPull.attempts[ip] = recent
	if len(recent) >= maxPulls {
		return false
	}
	unenrolledConfigPull.attempts[ip] = append(unenrolledConfigPull.attempts[ip], now)
	return true
}

// unenrolledConfigPullCleanup drops per-IP entries whose every timestamp has
// aged out of the window (CHAOS-90).
//
// This is the sweep enrollRateLimitCleanup has had since the growth hazard was
// first recognised, carried across to its twin. The reasoning transfers
// verbatim and the comment there already states it: unenrolledConfigPullAllow
// prunes a slice only on that same IP's NEXT pull, so an address that pulls
// once and never returns leaves a permanent entry — unbounded growth keyed by
// a value the peer chooses. One request per address is enough to grow it, and
// on a control plane the gRPC port is reachable by any peer that can route to
// it, so an IPv6 source sweep costs the attacker almost nothing.
//
// Note the asymmetry with the entry it guards: the empty slice left behind by
// the prune above still costs a map entry and the IP string, so pruning
// timestamps is NOT the same as reclaiming the key. Only deleting the key is.
//
// Called periodically by the shared security-limiter janitor; a no-op on
// non-control-plane nodes, where the map is empty.
func unenrolledConfigPullCleanup() {
	unenrolledConfigPull.mu.Lock()
	defer unenrolledConfigPull.mu.Unlock()
	now := time.Now()
	for ip, times := range unenrolledConfigPull.attempts {
		fresh := times[:0]
		for _, t := range times {
			if now.Sub(t) < unenrolledConfigPullWindow {
				fresh = append(fresh, t)
			}
		}
		if len(fresh) == 0 {
			delete(unenrolledConfigPull.attempts, ip)
		} else {
			unenrolledConfigPull.attempts[ip] = fresh
		}
	}
}

// gcMarshalCache caches the marshaled FULL (enrolled) config snapshot keyed on
// (version, CA-fingerprint) so N enrolled DPs polling the same config change
// share ONE marshal instead of forcing N. It never holds a redacted variant, so
// it cannot leak a secret-bearing blob to an unenrolled caller.
var gcMarshalCache configMarshalCache

type configMarshalCache struct {
	mu sync.Mutex
	// store is the ConfigStore the cached bytes were marshaled from. A version
	// number identifies one snapshot only within one store: a different store
	// (a test swapping globalConfigStore; any future code that replaces it)
	// restarts its versions, and a cache keyed on the number alone then served
	// the PREVIOUS store's bytes to every enrolled poller as the new store's
	// snapshot at that version.
	store   *ConfigStore
	version int64
	caFP    string
	// digest and tag are part of the key: the served bytes carry them, and
	// a snapshot that is not this node's commit (seeded) serves without.
	digest, tag string
	bytes       json.RawMessage
}

// serve returns the marshaled full snapshot for the current published version
// and CA fingerprint, marshaling (and caching) exactly once per change. The
// marshal runs under the lock so concurrent first-pollers on a fresh version
// produce ONE marshal (bounding transient memory to a single copy) rather than
// N; subsequent pollers return the cached bytes. Lock order is cache→store
// (Get takes the store RLock); nothing takes the store lock then this one.
func (c *configMarshalCache) serve(fp string) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	store := globalConfigStore
	snap := store.servedSnapshot()
	if fp != "" {
		snap.CAFingerprint = fp
	}
	if c.bytes != nil && c.store == store && c.version == snap.Version && c.caFP == fp &&
		c.digest == snap.Digest && c.tag == snap.ProvenanceTag {
		return c.bytes, nil
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal: %v", err)
	}
	c.store, c.version, c.caFP, c.bytes = store, snap.Version, fp, b
	c.digest, c.tag = snap.Digest, snap.ProvenanceTag
	return b, nil
}

// reset clears the cache. Production never needs it (globalConfigStore is a
// version-monotonic singleton); tests that swap globalConfigStore call it so a
// version number reused by a fresh store cannot serve a prior store's bytes.
func (c *configMarshalCache) reset() {
	c.mu.Lock()
	c.store, c.version, c.caFP, c.bytes = nil, 0, "", nil
	c.digest, c.tag = "", ""
	c.mu.Unlock()
}

// callerIsEnrolledNode returns true when the gRPC peer presented a TLS
// certificate whose serial matches an enrolled, non-revoked cluster node.
// Used by GetConfig to decide whether to redact cluster secrets from the
// response.
//
// Unlike verifyNodeCert this is a POSITIVE check (caller must prove
// enrollment) — a missing peer cert or missing TLS info yields false, so
// unauthenticated bootstrap callers are correctly treated as unenrolled.
func callerIsEnrolledNode(ctx context.Context) bool {
	_, ok := enrolledCallerNodeID(ctx)
	return ok
}

// enrolledCallerNodeID is the enrolled node whose current, non-revoked
// certificate authenticated the request, or false (no TLS peer certificate,
// a revoked serial, or one no enrolled node holds).
func enrolledCallerNodeID(ctx context.Context) (string, bool) {
	serial, ok := peerCertSerial(ctx)
	if !ok {
		return "", false
	}
	return globalClusterStore.EnrolledNodeForSerial(serial)
}

// peerCertSerial is the serial (hex) of the request's TLS peer certificate.
func peerCertSerial(ctx context.Context) (string, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return "", false
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.PeerCertificates) == 0 {
		return "", false
	}
	return tlsInfo.State.PeerCertificates[0].SerialNumber.Text(16), true
}

func (s *controlPlaneServer) PushMetrics(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var report MetricsReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "unmarshal: %v", err)
	}

	// Verify node identity (cert pinning) and check revocation.
	if err := verifyNode(ctx, report.NodeID); err != nil {
		return nil, err
	}

	nodeMetricsMu.Lock()
	nodeMetrics[report.NodeID] = report
	nodeMetricsMu.Unlock()
	noteDataPlaneReport(ctx, report.NodeID, dpReport{Version: report.ConfigVersion, knownProvenance: report.knownProvenance})

	// Update heartbeat. M5 PR-B: carry the DP's reported build version so the
	// cluster node list shows which culvert version each node is actually on.
	globalClusterStore.UpdateNodeSeen(report.NodeID, "", report.CulvertVersion)

	logger.Printf("ControlPlane: metrics from node %s (total=%d)", report.NodeID, report.Total)
	// ADR-0005 S3: piggyback the fencing epoch on every heartbeat reply so
	// DPs track leadership changes between config polls.
	reply, _ := json.Marshal(dpHeartbeatReply{OK: true, Epoch: globalHA.CurrentEpoch()})
	return reply, nil
}

// SyncRateLimits receives hot-IP deltas from a DP node and returns cluster-wide
// totals (excluding the requesting node) for distributed rate limiting.
func (s *controlPlaneServer) SyncRateLimits(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var gossip RateLimitGossip
	if err := json.Unmarshal(raw, &gossip); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "unmarshal: %v", err)
	}
	if err := verifyNode(ctx, gossip.NodeID); err != nil {
		return nil, err
	}

	// Store this node's hot-IP counts, bounded (CHAOS-111). What a peer sends
	// is not what this Control Plane has to retain.
	ingestOmitted := globalRLAggregator.Update(gossip.NodeID, gossip.Deltas)
	noteRateLimitHotIPsOmitted(&rlIngestOmittedTotal, &rlIngestOmittedNow,
		"ingest", gossip.NodeID, ingestOmitted, maxGossipHotIPsPerNode)

	// Return cluster totals minus this node's own counts, bounded, and served
	// from a cached generation rather than rebuilt inside this call.
	remote, broadcastOmitted := globalRLAggregator.ClusterTotalsExcluding(gossip.NodeID)
	noteRateLimitHotIPsOmitted(&rlBroadcastOmittedTotal, &rlBroadcastOmittedNow,
		"broadcast", gossip.NodeID, broadcastOmitted, maxBroadcastHotIPs)
	broadcast := RateLimitBroadcast{RemoteCounts: remote}
	b, err := json.Marshal(broadcast)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal: %v", err)
	}
	return b, nil
}

// SyncRevocations receives revoked session tokens from a DP node and returns
// the merged list from all other nodes, enabling cluster-wide session invalidation.
func (s *controlPlaneServer) SyncRevocations(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	// ADR-0005 S3: revocation merge is a cluster-state write — fenced.
	if ok, reason := haIssuanceAllowed(); !ok {
		return nil, status.Errorf(codes.FailedPrecondition, "revocation sync fenced: %s", reason)
	}
	var req struct {
		NodeID  string            `json:"node_id"`
		Entries []RevocationEntry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "unmarshal: %v", err)
	}
	if err := verifyNode(ctx, req.NodeID); err != nil {
		return nil, err
	}
	// kept is the per-node-BOUNDED set (maxRevocationsPerNode, plus the
	// field-length bounds and Prov clearing). Both consumers below take it
	// rather than req.Entries: the fan-out slot and the CP's own
	// sessionRevoked are governed by one cap. See revocationAggregator.Update.
	kept := globalRevAggregator.Update(req.NodeID, req.Entries)

	// CHAOS-68: the CP is a session-bearing node like any other, and it is the
	// node the admin UI runs on — so it is where a logout and an account
	// deletion actually happen. Before this, the aggregator had exactly ONE
	// writer (the line above) and the CP's own list was neither contributed nor
	// consumed: an admin revoking a session on the Control Plane revoked it on
	// the Control Plane alone, while every Data Plane node kept honouring the
	// cookie for the rest of its TTL (up to 7 days). The direction that
	// propagated was DP→fleet; the direction an operator uses did not.
	//
	// Both halves are closed here, in the one handler that runs on every sync
	// tick, so no new loop or cadence is introduced and a node with no enrolled
	// DPs pays nothing (the handler is never reached).
	//
	//  1. CONTRIBUTE — refresh the CP's own slot from its live list. The slot is
	//     a dedicated field, not a reserved map key, so no enrolled node can
	//     overwrite it or cause it to be excluded from its own merge.
	//  2. CONSUME — apply what this DP reported to the CP's own list, so a
	//     logout performed on a DP is enforced on the CP too.
	globalRevAggregator.UpdateLocal(sessionRevoked.ExportRevocations())
	mergeAndPersistRevocations(kept, "ControlPlane")

	// AU-71: the reply is budgeted against the frame the DP receives with,
	// exactly as the request is budgeted against the CP's inbound bound
	// (AU-50). MergedExcluding is the CP's whole list plus every other node's
	// slot, so it grows with the fleet; an over-budget reply is rotated across
	// ticks per requesting node rather than failing that node's sync outright.
	remote := globalRevAggregator.MergedExcluding(req.NodeID)
	cur := globalRevAggregator.responseCursor(req.NodeID)
	b, deferred, err := buildRevocationSyncResponse(remote, revocationSyncResponseBudget, &cur)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal: %v", err)
	}
	globalRevAggregator.setResponseCursor(req.NodeID, cur)
	noteRevocationSyncDeferred(&revocationSyncResponseDeferred, "ControlPlane", "reply", req.NodeID, deferred, revocationSyncResponseBudget)
	return b, nil
}

// PushAuditEvents receives audit events from a DP node for centralized logging.
func (s *controlPlaneServer) PushAuditEvents(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var req struct {
		NodeID string       `json:"node_id"`
		Events []AuditEntry `json:"events"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "unmarshal: %v", err)
	}
	if err := verifyNode(ctx, req.NodeID); err != nil {
		return nil, err
	}
	if len(req.Events) > 0 {
		globalClusterAudit.Append(req.NodeID, req.Events)
	}
	return json.RawMessage(`{"ok":true}`), nil
}

// Enroll handles node enrollment: validates token, signs CSR, registers node.
func (s *controlPlaneServer) Enroll(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	// ADR-0005 S3: CA issuance is fenced — a zombie leader must not sign.
	if ok, reason := haIssuanceAllowed(); !ok {
		return nil, status.Errorf(codes.FailedPrecondition, "enrollment fenced: %s", reason)
	}
	req, tokInfo, priorNode, err := admitEnrollment(ctx, raw)
	if err != nil {
		return nil, err
	}
	if err := validateEnrollCSR(req.CSR, req.NodeID); err != nil {
		return nil, err
	}

	// Sign the CSR.
	if !globalClusterCA.Ready() {
		return nil, status.Errorf(codes.FailedPrecondition, "cluster CA not initialized")
	}
	certPEM, serial, expiry, err := globalClusterCA.SignCSR([]byte(req.CSR), req.NodeID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "sign CSR: %v", err)
	}

	// Register the node (persists to disk).
	node := &EnrolledNode{
		NodeID:     req.NodeID,
		CertSerial: serial,
		CertExpiry: expiry,
		EnrolledAt: time.Now(),
		LastSeen:   time.Now(),
		Status:     "connected",
		EnrolledBy: tokInfo.CreatedBy,
	}
	if priorNode != nil {
		// Expired-node re-enrollment: admin-assigned labels are config, not
		// enrollment state — dropping them would silently detach the node
		// from its node groups (and their bandwidth/QoS policies).
		node.Labels = priorNode.Labels
		// Preserve an operator-set maintenance (draining) state across
		// re-enrollment. If the node was put into maintenance with
		// SetNodeDraining before its cert expired, a recovery-token
		// re-enrollment must not silently return it to active service —
		// carry the draining status forward so an explicit undrain is still
		// required. A normal (connected) prior record stays connected.
		if priorNode.Status == "draining" {
			node.Status = "draining"
		}
	}
	// CHAOS-117 follow-up: this node ID had a record until a null one was
	// dropped at an ingestion boundary, so admitEnrollment found nothing to
	// supersede and this enrollment would otherwise be indistinguishable from a
	// first one. Only reachable after the token was consumed (an
	// unauthenticated prober cannot drive it) and RECORDED only once the node
	// is registered, like the expired-node case below: a request that then
	// fails CSR validation or signing must not claim a replacement happened.
	// The decision is not changed — the token was valid and the enrollment
	// proceeded.
	droppedReenroll := priorNode == nil && globalClusterStore.NodeRecordWasDropped(req.NodeID)
	// CHAOS-131b: an enrollment the store cannot record must not be handed a
	// certificate. The token is already consumed at this point (that write is
	// the one ValidateAndConsumeToken fails closed on), so the cost of the
	// refusal is one spent token rather than a node identity that exists only
	// in this process's memory.
	if err := globalClusterStore.RegisterNode(node); err != nil {
		logger.Printf("Enrollment: node %q NOT enrolled — the registration could not be persisted: %v",
			sanitizeLog(req.NodeID), err)
		return nil, status.Errorf(codes.Unavailable,
			"enrollment could not be recorded durably; the token was consumed — issue a new one and retry once storage is healthy: %v", err)
	}

	if priorNode != nil {
		recordExpiredNodeReenrollment(ctx, priorNode, node)
	}
	if droppedReenroll {
		recordDroppedNodeReenrollment(req.NodeID, enrollPeerHost(ctx))
	}

	logger.Printf("Enrollment: node %q enrolled (serial=%s, expires=%s)", req.NodeID, serial, expiry.Format("2006-01-02"))

	resp := EnrollResponse{
		CertPEM: string(certPEM),
		CAPEM:   string(globalClusterCA.CACertPEM()),
		NodeID:  req.NodeID,
		CPAddr:  clusterRoleSnapshot().grpcAddr,
		Epoch:   globalHA.CurrentEpoch(), // ADR-0005 S3: seed the DP's epoch ratchet
	}
	b, _ := json.Marshal(resp)
	return b, nil
}

// admitEnrollment parses and admission-checks an Enroll request: shape,
// required fields, per-IP rate limit, duplicate-node check, and atomic
// token consumption (persisted). Returns the parsed request, the consumed
// token's metadata, and — for an expired-node re-enrollment — a snapshot of
// the registration being superseded. Extracted from Enroll (cyclop).
func admitEnrollment(ctx context.Context, raw json.RawMessage) (EnrollRequest, TokenInfo, *EnrolledNode, error) {
	var req EnrollRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return req, TokenInfo{}, nil, status.Errorf(codes.InvalidArgument, "unmarshal: %v", err)
	}
	if req.Token == "" || req.CSR == "" || req.NodeID == "" {
		return req, TokenInfo{}, nil, status.Errorf(codes.InvalidArgument, "token, csr, and node_id are required")
	}

	// Rate limit enrollment attempts per IP.
	sourceIP := ""
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		sourceIP, _, _ = net.SplitHostPort(p.Addr.String())
	}
	if sourceIP != "" && !enrollRateLimitAllow(sourceIP) {
		return req, TokenInfo{}, nil, status.Errorf(codes.ResourceExhausted, "enrollment rate limited — try again later")
	}

	// Check if node ID is already registered and not revoked.
	// Use a generic error message to avoid leaking enrolled node names.
	//
	// CHAOS-12 remainder: a registered node whose cert has EXPIRED cannot
	// present it (the TLS handshake rejects expired certs) and cannot renew
	// (RenewCert requires that handshake) — a blanket denial here left the
	// node permanently bricked with no recovery short of the revoke +
	// re-enroll dance. An expired cert is exactly as unusable as a revoked
	// one, so it is re-admitted on the same terms as a revoked node: a
	// fresh, admin-issued enrollment token. The gate opens only once the
	// mTLS path is provably dead per the CP clock — the same clock the CP's
	// handshake uses — so at no moment can both a live cert and a token
	// claim the same node ID. The denial stays byte-identical and the token
	// stays unconsumed on the deny path.
	var priorNode *EnrolledNode
	if existing, ok := globalClusterStore.GetNode(req.NodeID); ok && existing.Status != "revoked" {
		if !nodeCertExpired(existing) {
			return req, TokenInfo{}, nil, status.Errorf(codes.PermissionDenied, "enrollment denied")
		}
		snapshot := *existing
		priorNode = &snapshot
	}

	// CHAOS-50: refuse an unusable cluster CA BEFORE the one-time token is spent.
	//
	// Enrollment tokens are single-use and their consumption is persisted, so a
	// precondition failure AFTER this point costs the caller their credential
	// permanently: once the CA is repaired the node retries with a token the CP
	// has already marked used, and an admin has to mint and distribute a
	// replacement. A failure that is not the caller's fault must not spend the
	// caller's credential — the same applies to the pre-existing "not
	// initialized" check further down in Enroll, which had the same shape.
	// Deliberately placed AFTER the per-IP rate limiter, so an unauthenticated
	// flood cannot drive the refusal counter or the alert gate. (Ported from
	// the competing CHAOS-50 implementation on PR #1179.)
	if err := clusterCAIssuancePrecondition(); err != nil {
		return req, TokenInfo{}, nil, err
	}

	// Validate and consume the enrollment token atomically (persisted to disk).
	// Returns token metadata so we don't need to re-access the map.
	tokInfo, err := globalClusterStore.ValidateAndConsumeToken(req.Token, req.NodeID, sourceIP)
	if err != nil {
		logger.Printf("Enrollment: rejected node %q: %v", sanitizeLog(req.NodeID), err)
		return req, TokenInfo{}, nil, status.Errorf(codes.PermissionDenied, "enrollment denied: %v", err)
	}
	// CHAOS-117 follow-up: a re-enrollment over a DROPPED record is recorded by
	// Enroll, after the node is registered, not here: the CSR has not been
	// validated or signed yet, and a failure past this point must not leave a
	// "completed identity replacement" audit entry and alert behind.
	return req, tokInfo, priorNode, nil
}

// recordDroppedNodeReenrollment audits and alerts an enrollment under a node ID
// whose record was dropped as unusable earlier in this process (CHAOS-117).
//
// It cannot do what recordExpiredNodeReenrollment does for an EXPIRED node —
// add the superseded certificate to the CRL — because the dropped record was
// the only thing that named that serial. The predecessor certificate therefore
// stays valid until its own expiry and cannot be revoked by node ID. That is
// irreversible, so the one thing that can still be done is to say so, loudly
// and once per enrollment, instead of letting the identity swap pass silently.
// sourceIP is the caller's peer address (enrollPeerHost); "" is logged as
// "unknown".
//
// The detail NAMES THE NODE, and that is load-bearing rather than cosmetic:
// internal/alerts.Store.Dispatch suppresses a duplicate on `event + ":" +
// Detail` within dedupTTL, so a CONSTANT detail gives every node's replacement
// ONE dedup key and delivers only the first of a batch. The batch is the normal
// shape — a single corrupt cluster.json drops every null record it holds in one
// normalizeClusterState pass, and the remediation is to re-issue tokens and let
// those nodes re-enroll together — so "once per enrollment" was in practice
// once per 30 s across the whole fleet, with the un-revocable predecessor
// certificates of the rest never reported. recordExpiredNodeReenrollment
// escapes the same trap only incidentally, by embedding per-node serials.
// Pinned by TestEnroll_DroppedRecordAlertsAreDistinctPerNode.
//
// nodeID is CLIENT-SUPPLIED (EnrollRequest.NodeID), so it is sanitized BEFORE
// it enters the detail: the detail reaches logger.Printf, an audit record and a
// webhook body, and a raw CR/LF in any of those is CWE-117.
func recordDroppedNodeReenrollment(nodeID, sourceIP string) {
	if sourceIP == "" {
		sourceIP = "unknown"
	}
	safeNodeID := sanitizeLog(nodeID)
	detail := fmt.Sprintf("node %q enrolled under a node ID whose stored record was earlier dropped as an unusable "+
		"null entry; the predecessor certificate's serial was lost with that record, so it could NOT be added to the "+
		"CRL and stays valid until it expires — confirm this enrollment was expected, and verify the control plane's "+
		"cluster.json", safeNodeID)
	logger.Printf("Enrollment: RE-ENROLLED over a DROPPED record from %q — %s",
		sanitizeLog(sourceIP), detail)
	now := time.Now()
	auditAdd(AuditEntry{
		TS:     now.UnixMilli(),
		Time:   now.Format("2006-01-02 15:04:05"),
		Actor:  strings.ReplaceAll(sourceIP, `"`, ""),
		Action: "cluster.node.reenroll-dropped",
		Object: strings.ReplaceAll(nodeID, `"`, ""),
		Detail: detail,
	})
	enrollAlertFire("cluster_node_reenrolled", AlertPayload{
		Actor:  sourceIP,
		Host:   nodeID,
		Detail: detail,
		Source: "cluster",
	})
}

// enrollPeerHost returns the gRPC peer's host for an enrollment, or "" when the
// context carries no usable peer address.
func enrollPeerHost(ctx context.Context) string {
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		if host, _, err := net.SplitHostPort(p.Addr.String()); err == nil {
			return host
		}
	}
	return ""
}

// clusterCAIssuancePrecondition reports whether the cluster CA can issue a
// certificate right now, as a gRPC status error ready to return.
//
// It is the token-preserving front half of the CHAOS-50 fail-closed contract:
// the authoritative guard still lives in SignCSR (which RenewCert also reaches,
// and which no caller can bypass), but running the same check here — before the
// token is spent — means a refusal costs the operator a retry rather than a
// credential. A refusal is counted exactly once because this path returns
// before SignCSR is reached.
func clusterCAIssuancePrecondition() error {
	if !globalClusterCA.Ready() {
		return status.Errorf(codes.FailedPrecondition, "cluster CA not initialized")
	}
	if err := globalClusterCA.Usable(); err != nil {
		noteClusterCASignRefused(err.Error())
		return status.Errorf(codes.FailedPrecondition, "cluster CA cannot issue certificates: %v — %s",
			err, clusterCAUnusableRemediation(clusterCAUnusableKind(err)))
	}
	return nil
}

// nodeCertExpired reports whether an enrolled node's certificate is past its
// expiry per the CP clock. A zero CertExpiry (unknown — e.g. a legacy or
// hand-edited registration) is treated as NOT expired: fail closed on
// missing data, keeping the blanket enrollment denial for such nodes.
func nodeCertExpired(n *EnrolledNode) bool {
	return !n.CertExpiry.IsZero() && time.Now().After(n.CertExpiry)
}

// enrollAlertFire is the alert seam for enrollment-path alerts (test hook,
// mirroring releaseAlertFire in release_alerts.go).
var enrollAlertFire = fireAlert

// recordExpiredNodeReenrollment leaves the evidence trail for an
// expired-node re-enrollment (the CHAOS-12 recovery path): the superseded
// serial goes on the CRL (cert-serial pinning in verifyNodeCert already
// excludes it — the CRL entry is defense-in-depth and the durable record
// that the old identity was retired), and the identity swap is logged,
// audited, and alerted so a token-holder replacing a bricked node is never
// invisible to the operator.
func recordExpiredNodeReenrollment(ctx context.Context, prior, replacement *EnrolledNode) {
	sourceIP := "unknown"
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		if host, _, err := net.SplitHostPort(p.Addr.String()); err == nil && host != "" {
			sourceIP = host
		}
	}
	// CHAOS-131c: the CRL outcome is REPORTED, not assumed. RevokeSerial
	// appends in memory and then persists, so a failed write leaves the running
	// process treating the serial as revoked while the file does not — the
	// entry is gone at the next restart. The audit Detail used to assert "old
	// serial added to CRL" on that branch too, which is the CHAOS-128 shape: a
	// record claiming durable state that does not exist, on the evidence trail
	// for a token-driven identity swap.
	crlNote := "; old serial added to CRL"
	if prior.CertSerial != "" && !globalClusterStore.IsRevoked(prior.CertSerial) {
		if err := globalClusterStore.RevokeSerial(prior.CertSerial, prior.NodeID, "system", "superseded by expired-node re-enrollment"); err != nil && !errors.Is(err, fileutil.ErrReplacedNotSynced) {
			logger.Printf("Enrollment: failed to add superseded serial %s to CRL for node %q: %v",
				prior.CertSerial, sanitizeLog(prior.NodeID), err)
			crlNote = "; CRL write FAILED — the superseded serial is revoked in memory but NOT durable and will be " +
				"forgotten at the next restart: re-revoke it once storage is healthy"
		}
	}
	detail := fmt.Sprintf("expired cert (serial=%s, expired %s) superseded by token re-enrollment (new serial=%s)%s",
		prior.CertSerial, prior.CertExpiry.Format("2006-01-02"), replacement.CertSerial, crlNote)
	logger.Printf("Enrollment: node %q RE-ENROLLED after cert expiry from %q — %s",
		sanitizeLog(prior.NodeID), sanitizeLog(sourceIP), detail)
	now := time.Now()
	auditAdd(AuditEntry{
		TS:     now.UnixMilli(),
		Time:   now.Format("2006-01-02 15:04:05"),
		Actor:  strings.ReplaceAll(sourceIP, `"`, ""),
		Action: "cluster.node.reenroll-expired",
		Object: strings.ReplaceAll(prior.NodeID, `"`, ""),
		Detail: detail,
	})
	enrollAlertFire("cluster_node_reenrolled", AlertPayload{
		Actor:  sourceIP,
		Host:   prior.NodeID,
		Detail: detail,
		Source: "cluster",
	})
}

// validateEnrollCSR checks the CSR parses and that its CommonName matches
// the claimed node ID (identity-spoofing guard). Extracted from Enroll
// (cyclop).
func validateEnrollCSR(csrPEM, nodeID string) error {
	csrBlock, _ := pem.Decode([]byte(csrPEM))
	if csrBlock == nil {
		return status.Errorf(codes.InvalidArgument, "invalid CSR: no PEM block found")
	}
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid CSR: %v", err)
	}
	if csr.Subject.CommonName != nodeID {
		return status.Errorf(codes.InvalidArgument,
			"CSR CommonName %q does not match claimed node_id %q", csr.Subject.CommonName, nodeID)
	}
	return nil
}

// RenewCert handles certificate renewal requests from enrolled DP nodes.
// The node must be enrolled and not revoked. A new cert is signed from the CSR.
func (s *controlPlaneServer) RenewCert(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	// ADR-0005 S3: CA issuance is fenced — a zombie leader must not sign.
	if ok, reason := haIssuanceAllowed(); !ok {
		return nil, status.Errorf(codes.FailedPrecondition, "cert renewal fenced: %s", reason)
	}
	var req struct {
		NodeID string `json:"node_id"`
		CSR    string `json:"csr"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}
	if req.NodeID == "" || req.CSR == "" {
		return nil, fmt.Errorf("node_id and csr are required")
	}

	// Verify the caller is the enrolled node (cert pinning).
	if err := verifyNode(ctx, req.NodeID); err != nil {
		return nil, fmt.Errorf("RenewCert: %w", err)
	}

	// Sign the new CSR.
	certPEM, serial, expiry, err := globalClusterCA.SignCSR([]byte(req.CSR), req.NodeID)
	if err != nil {
		return nil, fmt.Errorf("sign CSR: %w", err)
	}

	// Update the enrolled node's cert serial and expiry.
	// Hold lock through saveLocked() to prevent race with concurrent mutations (B14).
	//
	// CHAOS-131a: the persist failure is TERMINAL, and the record is rolled
	// back to the identity the node still holds. It used to be log-only, which
	// made this the one path that could leave "new PEMs on disk + an old
	// durable fingerprint" — the exact state cdr_lineage.go engineered the
	// sibling credential domain against. renewDPCert installs the response
	// DESTRUCTIVELY (atomicWriteFile over certFile, and keyFile rewritten from
	// the fresh CSR keypair), so the node's only copy of the credential this
	// store still pins is gone the moment the response is honoured. Nothing
	// looks wrong until the next CP restart reloads the old serial, after which
	// verifyNodeCert refuses the node, RenewCert is unreachable (it verifies
	// first), heartbeats stop, and re-enrollment is denied while the STORED
	// expiry is in the future — all while the node keeps proxying on its
	// last-good config. Refusing costs the node one renewal attempt against a
	// credential that is still valid and still pinned.
	globalClusterStore.mu.Lock()
	node, nodeKnown := globalClusterStore.st.Nodes[req.NodeID]
	var priorSerial string
	var priorExpiry time.Time
	if nodeKnown {
		priorSerial, priorExpiry = node.CertSerial, node.CertExpiry
		node.CertSerial = serial
		node.CertExpiry = expiry
		globalClusterStore.st.Nodes[req.NodeID] = node
		globalClusterStore.markChangedLocked()
	}
	persistErr := globalClusterStore.saveIdentityLocked(req.NodeID)
	if persistErr != nil && nodeKnown {
		node.CertSerial, node.CertExpiry = priorSerial, priorExpiry
		globalClusterStore.st.Nodes[req.NodeID] = node
	}
	globalClusterStore.mu.Unlock()
	if persistErr != nil {
		// The signed certificate is orphaned: issued, never recorded, and so
		// not revocable by a serial anyone can look up. Log it at issuance so
		// the operator has the one copy that exists. The durable-write failure
		// itself already reaches them through fileutil's write-failure
		// observer (the storage_write_failed alert and storageDegraded()).
		logger.Printf("RenewCert: REFUSED renewal for node %q — the new serial %s could not be persisted (%v). "+
			"The node keeps serial %s, which this store still pins. The orphaned certificate %s was signed and "+
			"never recorded; revoke it explicitly once storage is healthy.",
			sanitizeLog(req.NodeID), serial, persistErr, priorSerial, serial)
		return nil, status.Errorf(codes.Unavailable,
			"certificate renewal could not be recorded durably; the existing certificate remains valid: %v", persistErr)
	}

	logger.Printf("RenewCert: renewed cert for node %q (serial=%s, expires=%s)", req.NodeID, serial, expiry.Format("2006-01-02"))

	// Track renewal progress if a CA rotation is active.
	globalClusterStore.RecordNodeRenewed(req.NodeID)

	resp, _ := json.Marshal(map[string]any{
		"cert_pem": string(certPEM),
		"ca_pem":   string(globalClusterCA.AllCACertsPEM()),
		"epoch":    globalHA.CurrentEpoch(), // ADR-0005 S3: DP rejects below-ratchet issuance
	})
	return resp, nil
}

// HAStateBundle is the full state package sent from leader to standby CP.
// Contains everything the standby needs to promote to leader if needed.
// The CA private key is encrypted with AES-256-GCM using the HA token as
// passphrase (1.6 fix: never transmit CA key in plaintext).
//
// CA-3 PR5: the deprecated plaintext CAKeyPEM field has been removed. The CA
// key is carried ONLY as CAKeyEncrypted (HA-token-wrapped, in transit); the
// standby fails closed if it is missing/invalid rather than accepting plaintext.
type HAStateBundle struct {
	ClusterState   json.RawMessage `json:"cluster_state"`
	CACertPEM      string          `json:"ca_cert_pem"`
	CAKeyEncrypted string          `json:"ca_key_encrypted,omitempty"` // base64(salt + nonce + ciphertext)
	Config         ConfigSnapshot  `json:"config"`
	Version        int64           `json:"version"`
	// PromoteRequested signals the standby to perform a COORDINATED planned
	// promotion (ADR-0004 Slice 1e) — e.g. before a CP rolling update takes the
	// leader down. Honored even when auto-failover is OFF, because it is an
	// explicit leader-initiated handoff, not an unattended auto-failover.
	PromoteRequested bool `json:"promote_requested,omitempty"`
	// LeaderTerm carries the leader's current epoch so the standby can seed its
	// own term (ADR-0004 Slice 1c, Codex P2) and a promotion yields a strictly
	// higher epoch — making the /healthz split-brain signal meaningful.
	LeaderTerm uint64 `json:"leader_term,omitempty"`
	// Epoch is the leader's fencing epoch (ADR-0005 S3; 0 = legacy mode).
	// The PULLER verifies it against its own lease backend before importing
	// (Finding 7 — a zombie leader serving stale state cannot be imported).
	Epoch int64 `json:"epoch,omitempty"`
	// Revocations is the leader's live session-revocation set (CHAOS-68).
	//
	// Without it the standby was the one CP-class node with NO route into the
	// revocation plane, and the consequence is specific rather than
	// theoretical: `Config` above carries SessionHMAC, so the standby verifies
	// the very same cookies the leader does, while `SyncRevocations` — the only
	// other path that carries revocations — is fenced on a standby by
	// haIssuanceAllowed. So a session revoked on the leader authenticated
	// against the standby, and kept full authority across a promotion until
	// some Data Plane happened to push the entry back, or forever if none
	// reconnected (Codex P1, PR #1437).
	//
	// omitempty keeps the bundle byte-identical when there is nothing to
	// replicate, and a standby predating this field simply ignores it — the
	// pre-existing behaviour, never worse.
	Revocations []RevocationEntry `json:"revocations,omitempty"`
	// Lineage and Ancestry are the leader's activation lineage the Config was
	// committed on and its ancestry record (ADR-0064 part D), captured with
	// Config in one critical section. Omitted when the leader holds no
	// lineage; an older standby ignores them, and a standby receiving none
	// keeps its record resyncing (trusts nothing).
	Lineage  string          `json:"lineage,omitempty"`
	Ancestry json.RawMessage `json:"ancestry,omitempty"`
	// ProvenanceKeysEncrypted is the leader's provenance keyring, sealed like
	// CAKeyEncrypted with associated data binding it to this field and the HA
	// token's scope (ADR-0064 part D3c-2b). Omitted when the leader holds no
	// ring; an older standby ignores it, and a standby receiving none keeps
	// its own ring.
	ProvenanceKeysEncrypted string `json:"provenance_keys_encrypted,omitempty"`
	// PreservedAck acknowledges the standby's preserved-snapshot statement
	// once this leader has decided on it durably (ADR-0064 part D7b).
	// Omitted when there is nothing to acknowledge; an older standby ignores
	// it, and an older leader never sends it, so the standby keeps stating.
	PreservedAck *haPreservedAck `json:"preserved_ack,omitempty"`
}

// fitRevocationsToBudget returns the highest-value prefix of entries whose
// marshaled JSON array fits budget bytes, plus the number dropped.
//
// CHAOS-68 / AU-40. The HA bundle carries a published config (up to
// maxSnapshotWireBytes) inside a frame capped at maxClusterGRPCMsgSize, so the
// headroom for everything else is ~8 MiB — and this sweep put an UNBOUNDED list
// in there. `Revoke` has no cap, the CP aggregates the whole fleet's
// revocations, and entries live until their session expiry (up to maxTTL, 7
// days), so a large estate accumulates tens of thousands. At the enterprise
// scale where the config is near its own cap, that is exactly the estate whose
// logout volume fills the remaining 8 MiB.
//
// The failure it prevents is not a lost revocation but a lost PLANE: gRPC
// rejects the whole over-size message, so the standby's HASync fails with an
// opaque ResourceExhausted and stops refreshing config, CA material, cluster
// state AND revocations — failover readiness gone until enough entries expire,
// with no signal naming the cause. Trimming degrades one member; not trimming
// loses all of them, including the same revocations, so this is the fail-SAFER
// of the two available answers and the "prefer graceful degradation" one.
//
// Priority, applied as a strict prefix rather than a best-fit pack so the kept
// set is predictable and testable:
//
//  1. ACCOUNT revocations before token revocations. One account entry withdraws
//     every session that identity holds; a token entry withdraws one.
//  2. Then latest expiry first. A revocation expiring in a minute protects
//     almost nothing; one expiring in days protects for days. This also makes
//     the perpetually-dropped tail SELF-CLEARING — the shortest-lived entries
//     age out and a fresh logout sorts high — so no revocation is excluded
//     forever while it still matters.
//  3. Then token, so the order never depends on Go's map iteration.
//
// The standby MERGES additively and persists, so an entry carried by any
// earlier sync is retained even once it falls below the cut.
func fitRevocationsToBudget(entries []RevocationEntry, budget int) (kept []RevocationEntry, dropped int) {
	if len(entries) == 0 {
		return entries, 0
	}
	if budget < len("[]") {
		return nil, len(entries)
	}
	sorted := make([]RevocationEntry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if (a.User != "") != (b.User != "") {
			return a.User != ""
		}
		if a.Expiry != b.Expiry {
			return a.Expiry > b.Expiry
		}
		return a.Token < b.Token
	})
	used, n := len("[]"), 0
	for i := range sorted {
		b, err := json.Marshal(sorted[i])
		if err != nil {
			break
		}
		cost := len(b)
		if n > 0 {
			cost++ // the separating comma
		}
		if used+cost > budget {
			break
		}
		used += cost
		n++
	}
	return sorted[:n], len(sorted) - n
}

// normalizeAdvertisedAddr turns a standby's advertised address into one the
// leader can actually dial (ADR-0005 S0; PR #529 review). The standby commonly
// advertises its BIND address — ":50051" or "0.0.0.0:50051" — because the HA
// deploy command reuses --cp-grpc-addr, and a bind address is not reachable
// from the leader. When the advertised host is empty or a wildcard, substitute
// the peer IP observed on this gRPC connection, keeping the advertised port.
// A concrete host:port passes through verbatim (explicit operator intent);
// non-host:port values also pass through verbatim (pre-existing behavior for
// custom inputs). Returns "" (record nothing) when a wildcard cannot be
// resolved against an observed peer — a knowingly-undialable target is worse
// than none.
func normalizeAdvertisedAddr(ctx context.Context, adv string) string {
	if adv == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(adv)
	if err != nil {
		return adv
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		return adv
	}
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	peerHost, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil {
		return ""
	}
	return net.JoinHostPort(peerHost, port)
}

// haEncryptKey encrypts data with AES-256-GCM using a key derived from the
// HA token via PBKDF2-SHA256. Returns base64(salt + nonce + ciphertext).
func haEncryptKey(plaintext []byte, token string) (string, error) {
	return haSeal(plaintext, token, nil)
}

// haSeal is haEncryptKey with associated data, which the blob is bound to:
// it opens only with the same aad (ADR-0064 part D: the provenance keyring's
// field name and token scope). A nil aad is the original format.
func haSeal(plaintext []byte, token string, aad []byte) (string, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	aesKey := pbkdf2.Key([]byte(token), salt, 100_000, 32, sha256.New)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	out := make([]byte, 0, len(salt)+len(nonce)+len(ct))
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return base64.StdEncoding.EncodeToString(out), nil
}

// haDecryptKey decrypts a base64-encoded (salt + nonce + ciphertext) blob
// using the HA token as passphrase.
func haDecryptKey(encoded string, token string) ([]byte, error) {
	return haOpen(encoded, token, nil)
}

// haOpen opens a blob haSeal sealed with the same associated data.
func haOpen(encoded string, token string, aad []byte) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if len(data) < 32+12 {
		return nil, errors.New("ha decrypt: data too short")
	}
	salt := data[:32]
	nonce := data[32:44]
	ct := data[44:]
	aesKey := pbkdf2.Key([]byte(token), salt, 100_000, 32, sha256.New)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, aad)
}

// HASync returns the full state bundle for HA standby replication.
// Authenticated via a shared HA token (not node cert pinning).
func (s *controlPlaneServer) HASync(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var req struct {
		Token       string `json:"token"`
		StandbyAddr string `json:"standby_addr"`
		Role        string `json:"role"`
		// ADR-0064 part D7b: the standby's preserved-snapshot statement,
		// read apart so a malformed one never fails the request.
		Preserved json.RawMessage `json:"preserved"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	// Verify HA token.
	if !globalHA.VerifyToken(req.Token) {
		return nil, status.Errorf(codes.PermissionDenied, "invalid HA token")
	}
	// ADR-0064 part C: a restarting legacy leader asks whether this node
	// leads. It is answered with the term alone — no state bundle to export
	// (the probe must not need a bundle-sized deadline), and nothing about the
	// prober is recorded: it is not a standby.
	if req.Role == haRoleRevalidating {
		return haRevalidationProbeReply()
	}

	// Refuse to replicate an empty config to a standby when the leader's initial
	// publish was rejected (nothing valid ever published) — applyHABundle would
	// otherwise apply the zero snapshot and wipe the standby's config.
	if ok, reason := globalConfigStore.ServableConfig(); !ok {
		return nil, status.Errorf(codes.Unavailable, "leader has no valid config to replicate: %s", reason)
	}

	// ADR-0005 S0: record the standby's advertised address as the failback
	// target (only after the token check, so an unauthenticated caller cannot
	// poison it). The advertised value is normalised against the OBSERVED peer
	// of this connection (PR #529 review): the standby commonly advertises its
	// BIND address (":50051" / "0.0.0.0:50051", copied from --cp-grpc-addr by
	// the deploy command), which the leader cannot dial — substitute the peer
	// IP, keep the advertised port. No-op unless we are the leader and the
	// address changed.
	// ADR-0064 part C: persist-before-answer. That a standby has synced from
	// this leader must be durable before the first bundle leaves; otherwise a
	// restart could conclude that nothing else holds this cluster's state.
	if err := globalHA.recordStandbySynced(); err != nil {
		// Marked, so the standby reads it for what it is: a LIVE leader that
		// answered and declined — not a leader that is gone. An unmarked
		// Unavailable counts toward the standby's failover threshold, and a
		// disk fault on a healthy leader would then promote its standby.
		return nil, cpLeaderRefusedStatus("HASync", "the standby sync could not be recorded durably ("+err.Error()+"); no bundle served")
	}
	globalHA.RecordStandbyAddrFrom(normalizeAdvertisedAddr(ctx, req.StandbyAddr), observedPeerIP(ctx))
	// ADR-0064 part D7b: decided (and any arming written) before the bundle
	// is built, so the bundle carries the lineage the arming opened.
	preservedAck := answerPreservedStatement(req.Preserved)

	// Build state bundle.
	stateJSON, err := globalClusterStore.ExportState()
	if err != nil {
		return nil, fmt.Errorf("export cluster state: %w", err)
	}

	// 1.6 fix: encrypt CA private key with HA token before transmission.
	var caKeyEncrypted string
	if keyPEM := globalClusterCA.CAKeyPEM(); len(keyPEM) > 0 {
		enc, encErr := haEncryptKey(keyPEM, req.Token)
		if encErr != nil {
			return nil, fmt.Errorf("encrypt CA key for HA sync: %w", encErr)
		}
		caKeyEncrypted = enc
	}

	// Replicate the PUBLISHED snapshot (globalConfigStore.Get()), NOT a fresh
	// CurrentConfigSnapshot(): the published snapshot is the one commit-time
	// validation already accepted, so the standby always receives a
	// within-cap, version-CONSISTENT config. A fresh rebuild could be over-cap
	// (rejected at publish, so never distributed to DPs) yet get stamped with
	// the old published Version — the standby would then hold config the fleet
	// never had, mismatched to its version floor.
	// AU-41: the leader's own repair tick. A missing or unwritable revocations
	// file is repaired by mergeAndPersistRevocations, and all three of its call
	// sites are RECEIVERS — the CP's SyncRevocations handler (a Data Plane must
	// call in), the DP sync loop, and the standby applying this bundle. A CP
	// leader with an HA standby and no connected Data Planes receives nothing,
	// so it was the one clustered node no sync repaired: its file could vanish
	// and its revocations would stay memory-only until the next logout, and a
	// restart before that accepted the sessions again.
	//
	// Nothing to merge — the leader is the source here — so this is purely the
	// "durability is in doubt" retry. It self-limits exactly as the other call
	// sites do: the forced save recreates the file, so the next poll finds it
	// present and returns before writing anything.
	mergeAndPersistRevocations(nil, "HA leader")

	// ADR-0064 part D3c-2b: the keyring, sealed once per ring and token. A
	// seal failure omits it (the standby keeps its own ring) rather than
	// failing the sync, which a standby would count toward failover.
	provenanceKeys, sealErr := globalProvenanceKeyring.sealedForBundle(req.Token)
	if sealErr != nil {
		logger.Printf("HA: provenance keyring not sent: %v", sealErr)
	}

	published, lineage, ancestryRec := globalConfigStore.leaderAncestryForBundle()
	bundle := HAStateBundle{
		ClusterState:     stateJSON,
		CACertPEM:        string(globalClusterCA.CACertPEM()),
		CAKeyEncrypted:   caKeyEncrypted,
		Config:           published,
		Version:          published.Version,
		PromoteRequested: globalHA.plannedPromotion.Load(),   // ADR-0004 Slice 1e: coordinated handoff
		LeaderTerm:       globalHA.Status().Term,             // ADR-0004 Slice 1c/P2: seed standby epoch
		Epoch:            globalHA.CurrentEpoch(),            // ADR-0005 S3: puller-side fence input
		Revocations:      sessionRevoked.ExportRevocations(), // CHAOS-68: the standby verifies the same cookies
		Lineage:          lineage,                            // ADR-0064 part D: what the standby follows
		Ancestry:         ancestryRec,
		// ADR-0064 part D3c-2b
		ProvenanceKeysEncrypted: provenanceKeys,
		PreservedAck:            preservedAck, // ADR-0064 part D7b
	}

	return marshalHABundleWithinFrame(bundle, maxHABundleWireBytes)
}

// marshalHABundleWithinFrame marshals the bundle and, when it exceeds budget,
// brings it back inside by trimming its revocation set (AU-40).
//
// The trim runs ONLY on the over-budget path, so an ordinary bundle pays
// exactly the one marshal it always did — measure first, repair second.
//
// The revocation set is the member that gets trimmed because it is the only
// UNBOUNDED one: the config was gated at publish (maxSnapshotWireBytes), the
// cluster state is bounded by the enrolled-node count, and the CA material is
// a few KiB.
//
// When the bundle is over budget with NO revocations to give back, the overflow
// is not this member's and no trim here can repair it. That case is logged and
// the bundle is sent anyway: gRPC rejects it, which is the pre-existing
// behaviour, and refusing here would replace one failed sync with another while
// losing the line that says which member is actually too big.
//
// budget is a parameter rather than a direct read of maxHABundleWireBytes so
// the over-budget path is reachable from a test without a 120 MiB fixture.
func marshalHABundleWithinFrame(bundle HAStateBundle, budget int) ([]byte, error) {
	resp, err := json.Marshal(bundle)
	if err != nil {
		// Previously discarded, which returned a nil body with a nil error: the
		// standby applied an EMPTY bundle and recorded the sync as successful.
		return nil, fmt.Errorf("marshal HA state bundle: %w", err)
	}
	if len(resp) <= budget {
		// The complete set went out. Recorded on the HEALTHY path too, and not
		// only on the trim, because this is what clears the current-state
		// surfaces: a field that only ever moves in one direction cannot say
		// whether the standby is holding a subset NOW (AU-43).
		noteHABundleRevocations(0)
		return resp, nil
	}
	revJSON, err := json.Marshal(bundle.Revocations)
	if err != nil {
		return nil, fmt.Errorf("measure HA bundle revocations: %w", err)
	}
	// Everything except the array's own bytes — its key and comma included — so
	// the remainder is exactly what the array may occupy.
	kept, dropped := fitRevocationsToBudget(bundle.Revocations, budget-(len(resp)-len(revJSON)))
	if dropped > 0 {
		bundle.Revocations = kept
		if resp, err = json.Marshal(bundle); err != nil {
			return nil, fmt.Errorf("marshal trimmed HA state bundle: %w", err)
		}
	}
	// STILL over budget means the overflow was never the revocations' to give
	// back — either there were none, or the trim surrendered every one and the
	// config and cluster state alone exceed the frame. Both cases are the same
	// operator question ("which member is too big?") and the same answer, so
	// they share one line, checked AFTER the trim rather than instead of it.
	// Reporting only the no-revocations case would leave the worse of the two —
	// every revocation dropped AND the sync still rejected — counted but never
	// explained.
	if len(resp) > budget {
		logHABundleOverBudget(len(resp), len(bundle.Revocations), budget)
	}
	// Charged before the bytes are handed back, on every path that produces a
	// bundle and on none that does not — the CHAOS-69 rule that the accounting
	// lands ahead of what the peer observes.
	noteHABundleRevocations(dropped)
	return resp, nil
}

// StartControlPlaneGRPC starts the gRPC server for the Control Plane.
// addr example: ":50051"
// certFile/keyFile: mTLS certificate paths.  Pass empty strings for insecure
// (development only — never in production).
// clusterInsecure controls whether the CP allows insecure (non-TLS) gRPC.
// Set via --cluster-insecure flag. When false (default), CP startup fails
// without TLS certificates to prevent accidental production exposure.
var clusterInsecure bool

// cpServerOption returns the gRPC server option for the Control Plane based on
// available TLS certs or the --cluster-insecure flag.
//
// CHAOS-71 made this function SILENT and it must stay that way. It used to
// emit "ControlPlane: gRPC %s (mTLS)" (or the insecure WARN) itself, which was
// correct while it was called exactly once per process and became a log flood
// the moment the listener acquired a rebind loop — one line per attempt,
// forever, defeating the rate-limited failure line beside it. The transport
// mode is returned instead and logged ONCE per OBSERVED bind by
// logControlPlaneTransport. Same rule as everywhere else in this sweep: the log
// carries the signal, the counter carries the magnitude, and a mitigation for a
// crash loop must not itself be one.
//
// It is also called on EVERY attempt rather than once, which is deliberate and
// load-bearing: re-reading the operator-supplied mTLS pair from disk each time
// is what lets a cert-manager/certbot rotation that briefly truncated the files
// self-heal with no restart (§33 rule 4).
func cpServerOption(certFile, keyFile, caFile string) (grpc.ServerOption, error) {
	opt, _, err := cpServerOptionMode(certFile, keyFile, caFile)
	return opt, err
}

// cpServerOptionMode is cpServerOption plus the BOUNDED transport-mode label
// ("mtls" or "insecure") for the once-per-bind log line.
//
// It deliberately does NOT take the listen address. It used to, only to log it,
// and once CHAOS-71 moved that line out to logControlPlaneTransport (so the
// rebind loop does not emit one per attempt) the parameter had no reader —
// caught by `unparam`. The address belongs to the supervisor, which owns the
// once-per-observed-bind log line.
func cpServerOptionMode(certFile, keyFile, caFile string) (grpc.ServerOption, string, error) {
	switch {
	case certFile != "" && keyFile != "":
		creds, err := buildServerTLS(certFile, keyFile, caFile)
		if err != nil {
			return nil, "", fmt.Errorf("gRPC TLS: %w", err)
		}
		return grpc.Creds(creds), "mtls", nil
	case clusterInsecure:
		return grpc.EmptyServerOption{}, "insecure", nil
	default:
		return nil, "", fmt.Errorf("TLS certificates required for Control Plane (use --cluster-insecure to override for development)")
	}
}

// logControlPlaneTransport emits the once-per-bind transport line that
// cpServerOption used to emit per attempt.
func logControlPlaneTransport(addr, mode string) {
	if mode == "insecure" {
		logWarnf("ControlPlane: gRPC %s (insecure — all cluster data unencrypted!)", strings.ReplaceAll(addr, "\n", ""))
		return
	}
	logger.Printf("ControlPlane: gRPC %s (mTLS)", strings.ReplaceAll(addr, "\n", ""))
}

// newControlPlaneGRPCServer constructs the Control Plane gRPC server with the
// cluster frame budgets. Split out of the old StartControlPlaneGRPC by
// CHAOS-71 so the bind can be retried without re-deriving the options, and so
// the construction carries no globals and no goroutine (cp_grpc_bind.go owns
// the lifecycle; the caller registers the service and serves).
//
// The frame-budget reasoning below is unchanged from the original and is load-
// bearing for enterprise-scale snapshots.
func newControlPlaneGRPCServer(serverOpt grpc.ServerOption) *grpc.Server {
	return grpc.NewServer(
		serverOpt,
		// Match the DP client's frame budget so an enterprise-scale
		// ConfigSnapshot (2 M blocked hosts + IP list + URL categories) fits
		// uncompressed. gRPC's 4 MiB default receive limit is what capped the
		// old snapshot at ~200 k hosts. Importing
		// google.golang.org/grpc/encoding/gzip (blank import above) registers
		// the codec so the server ALWAYS accepts gzip requests and echoes gzip
		// on those responses — but never REQUIRES it. This is what makes the
		// DP's opt-in compression (CULVERT_CLUSTER_GRPC_COMPRESSION) a safe,
		// CP-first migration: an upgraded CP handles both compressed and
		// uncompressed DPs, so enabling compression never depends on rollout
		// order the way an unconditional client-side compressor would.
		// Asymmetric by direction: the big config snapshot only flows OUTBOUND
		// (GetConfig / HASync responses), so the server SENDS large but RECEIVES
		// tight — every inbound RPC is small, so a 16 MiB recv cap shrinks the
		// CP's inbound allocation surface instead of inheriting the 128 MiB frame.
		grpc.MaxRecvMsgSize(maxClusterInboundMsgSize),
		grpc.MaxSendMsgSize(maxClusterGRPCMsgSize),
	)
}

// registerConfigService registers the hand-rolled ConfigService (JSON over
// gRPC, no protoc) on srv. Shared by StartControlPlaneGRPC and the bufconn
// round-trip test so the test exercises the EXACT production registration —
// the registration that used to panic at startup (see the nil impl below).
//
// The impl argument to RegisterService is nil, NOT a *controlPlaneServer: every
// handler is bound via wrapUnary(svc.Method) and closes over svc, so the impl
// is unused at dispatch. grpc.RegisterService reflect-checks a NON-nil impl
// against HandlerType, and HandlerType here is a concrete struct
// (*controlPlaneServer) rather than an interface, so a non-nil impl panics with
// "reflect: non-interface type passed to Type.Implements". Passing nil takes
// grpc's legacy no-typecheck path and lets the server actually start.
func registerConfigService(srv grpc.ServiceRegistrar) {
	svc := &controlPlaneServer{}
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: configServiceName,
		HandlerType: (*controlPlaneServer)(nil),
		Methods: []grpc.MethodDesc{
			{MethodName: "GetConfig", Handler: gatedUnary("GetConfig", svc.GetConfig)},
			{MethodName: "GetConfigDelta", Handler: gatedUnary("GetConfigDelta", svc.GetConfigDelta)},
			{MethodName: "PushMetrics", Handler: gatedUnary("PushMetrics", svc.PushMetrics)},
			{MethodName: "Enroll", Handler: gatedUnary("Enroll", svc.Enroll)},
			{MethodName: "SyncRateLimits", Handler: gatedUnary("SyncRateLimits", svc.SyncRateLimits)},
			{MethodName: "SyncRevocations", Handler: gatedUnary("SyncRevocations", svc.SyncRevocations)},
			{MethodName: "PushAuditEvents", Handler: gatedUnary("PushAuditEvents", svc.PushAuditEvents)},
			{MethodName: "RenewCert", Handler: gatedUnary("RenewCert", svc.RenewCert)},
			{MethodName: "HASync", Handler: gatedUnary("HASync", svc.HASync)},
		},
		Streams: []grpc.StreamDesc{},
	}, nil)
}

// cpGRPCGracefulStopBudget bounds the graceful half of the gRPC shutdown.
// Every method on ConfigService is UNARY (see registerConfigService — Streams
// is empty), so against a live peer the drain is sub-second: the longest RPC
// is a GetConfig writing one ConfigSnapshot, and a DP that loses it re-fetches
// on its next sync tick. Sized above grpc-go's own 5s GOAWAY ping-ack timer
// (measured 6.0s end to end on v1.83.1) so a peer that is merely unresponsive
// still completes the graceful path. CHAOS-56.
const cpGRPCGracefulStopBudget = 8 * time.Second

// cpGRPCStopBudget is the drain budget stopControlPlaneServer applies:
// cpGRPCGracefulStopBudget in production. A package-level seam so a gate can
// hold a drain past a caller's wait without an 8 s test. A caller that waits
// on a supervisor stop derives its bound from it (cpListenerStopWait).
var cpGRPCStopBudget = cpGRPCGracefulStopBudget

// stopControlPlaneServer stops one gRPC server instance, draining in-flight
// RPCs, and force-closes anything still holding a transport once the graceful
// budget is spent.
//
// One caller, teardownCPGRPCServer (cp_grpc_bind.go), reached only by the
// side that holds the server's teardown claim: the SIGTERM/SIGINT shutdown
// hook through the supervisor's Stop, or the supervisor itself when shutdown
// arrived after a serve ended but before Stop could claim it. Never both for
// one server — a second, concurrent stop of a server whose GracefulStop is
// parked in handlersWG.Wait() blocks on grpc-go's server mutex for as long as
// the handler is wedged (hazard 2 below). CHAOS-71 removed the previous entry point, `StopControlPlaneGRPC`,
// which read `clusterRole.grpcSrv` with NO lock — latent while that field was
// written exactly once per process, a REAL data race the moment the listener
// acquired a rebind loop. Do not reintroduce a global-handle variant: the
// supervisor owns the handle under its own mutex and is the only thing that
// knows which generation is current.
//
// CHAOS-56 — GracefulStop used to be called bare, from the early shutdown
// phase, which ran under context.Background() and was documented as "not
// subject to any shutdown timeout". GracefulStop blocks in
// `for len(s.conns) != 0 { s.cv.Wait() }` (grpc-go server.go), and a transport
// leaves that map only once its ACTIVE STREAMS are done: grpc-go's
// outgoingGoAwayHandler bounds the idle case at a 5s ping-ack timer — measured
// at 6.0s against a silent HTTP/2 peer on v1.83.1 — but when the second GOAWAY
// finds `len(t.activeStreams) != 0` it deliberately leaves the connection open
// with no timer at all. Two ordinary faults produce a stream that never
// finishes, and neither surfaces an error to abort it:
//
//   - A handler that does not return. Enroll and RenewCert sign a CSR and
//     write it out. On a wedged volume — the hung NFS mount and
//     slow-filesystem cases the rest of this review's storage work is built
//     around — the handler blocks in a write(2) that never completes.
//
//     CHAOS-101 CORRECTION: this list previously also named PushAuditEvents,
//     "appends to a fileutil.RotatingFile". It does not, and never did:
//     PushAuditEvents calls globalClusterAudit.Append, which is a mutex and an
//     in-memory slice trimmed to 5000 entries (controlplane.go:279-299) with no
//     file writer anywhere on the path. So that handler cannot block on a
//     volume and is NOT an instance of this hang case — but the reason is far
//     worse than the claim: the centralized audit trail is not durable at all,
//     the trim is uncounted, and the handler still answers {"ok":true}, after
//     which the DP clears its queue permanently (controlplane_client.go:724).
//     Recorded with evidence as an open row of the 2026-10-24 sweep; the
//     durable sink it implies is an owner decision, not a sweep's to invent.
//
//   - A response the peer stops reading. GetConfig returns up to a 128 MiB
//     ConfigSnapshot; a DP that freezes mid-read leaves the server blocked on
//     HTTP/2 flow control over a TCP zero-window, and the kernel's persist
//     timer retries that indefinitely rather than ever erroring out.
//
// So one wedged DP held the CP's SIGTERM open with no bound whatsoever, until
// the container's 60s stop_grace_period ran out and SIGKILL skipped every hook
// behind it — the cluster-store flush, the request-log queue drain, a clean
// badger close, and the log-sink flush that would have said why.
//
// The bounded pattern is the canonical one: run GracefulStop on its own
// goroutine, wait out the budget, then Stop() to force-close. Force-closing is
// safe by construction here — an interrupted unary RPC is retried by the
// caller's own sync loop, which is the same recovery path a mid-flight CP
// restart already exercises. The budget is above the 6s idle-drain figure so a
// fleet of merely-unresponsive peers still drains gracefully; it is the
// unbounded active-stream case the force-close exists for.
func stopControlPlaneServer(srv *grpc.Server) {
	logger.Printf("ControlPlane: graceful gRPC shutdown...")
	budget := cpGRPCStopBudget
	if gracefulStopBounded(srv, budget) {
		logger.Printf("ControlPlane: gRPC stopped")
		return
	}
	logger.Printf("ControlPlane: gRPC drain exceeded %s — force-closed connections", budget)
}

// gracefulStopBounded runs srv.GracefulStop under a budget and falls back to
// srv.Stop when it expires. Reports whether the graceful drain completed
// within the budget. Split out from stopControlPlaneServer so the bound is
// testable against a real wedged stream without touching the clusterRole
// global. CHAOS-56.
//
// The force path NEITHER joins the GracefulStop goroutine NOR waits on Stop,
// and both halves of that are load-bearing. grpc-go gives no way to cancel an
// in-flight GracefulStop, and its `stop(graceful bool)` — the shared body
// behind both entry points — is hostile to being raced in two distinct ways:
//
//  1. It ends with `if graceful || waitForHandlers { s.handlersWG.Wait() }`,
//     so GracefulStop does not return until every HANDLER has returned — and
//     the handler that has not returned is exactly the fault being escaped.
//     Joining it reintroduces the unbounded wait one level down. (First draft
//     did this; TestChaos56_GracefulStopIsBoundedAgainstAWedgedStream caught it.)
//  2. That handlersWG.Wait() runs while HOLDING `s.mu` — `stop` takes the lock
//     with `defer s.mu.Unlock()` before the conns wait, and `s.cv.Wait()` only
//     releases it for the duration of the wait. So when the last connection is
//     removed, both stops wake and contend: if the GRACEFUL one wins it takes
//     `s.mu`, parks forever in handlersWG.Wait(), and a synchronous
//     `srv.Stop()` on this goroutine then blocks on that mutex — with no
//     bound, which is the whole fault again. Which one wins is a timing race,
//     so the synchronous form passes at speed and hangs under -race. (Second
//     draft did this; the same gate caught it under the race detector.)
//
// So the force-close is issued on its own goroutine and this function returns.
// What that guarantees is honest and worth stating exactly: the LISTENERS are
// already closed — `stop` runs closeListenersLocked() before the conns wait,
// so GracefulStop shut the door before it parked — and the force-close of the
// remaining transports is best-effort and asynchronous. In a process that is
// exiting, two parked goroutines cost two stacks.
//
// This is precisely why the hook-level watchdog in shutdownRegistry.RunAll is
// NOT redundant with this bound: it is the only HARD bound on this hook. This
// function guarantees the shutdown sequence keeps moving; the watchdog
// guarantees the phase does.
func gracefulStopBounded(srv *grpc.Server, budget time.Duration) bool {
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		srv.GracefulStop()
	}()
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case <-drained:
		return true
	case <-timer.C:
		go srv.Stop()
		return false
	}
}

// wrapUnary adapts our JSON handler signature to grpc.methodHandler.
// cpRPCPolicy is one ConfigService method's HA serving policy.
type cpRPCPolicy struct {
	leaderGated bool
	why         string
}

// cpRPCPolicies classifies EVERY ConfigService method (CHAOS-71, Codex review
// of #1556). TestChaos71_Wall_EveryCPRPCHasAnHAServingPolicy pins that each
// registered method has an entry and is registered through gatedUnary.
//
// Why leader-gating is needed at all: ADR-0005 keeps a demoted leader's CP
// gRPC server running (enterStandbyResync: "a demoted leader's CP gRPC server
// never stopped") and fences its WRITES with role-gated issuance (S3). But its
// READS were ungated: after a self-fence (now including the CHAOS-71 dark-
// listener withholding) the supervisor can rebind, and a standby answering
// GetConfig/GetConfigDelta keeps Data Planes on it — standby resync replaces
// the snapshot WITHOUT advancing ConfigStore.version, so a DP at the old
// version gets "unchanged" forever and never fails over to the new leader.
// Every DP-facing method therefore refuses on a non-leader with a RETRIABLE
// Unavailable, which the DP counts as a poll failure, so its address failover
// runs. The ADR's choice — keep the server, fence the plane — is preserved.
var cpRPCPolicies = map[string]cpRPCPolicy{
	"GetConfig":       {true, "config served by a standby would pin DPs to a non-advancing version"},
	"GetConfigDelta":  {true, "a delta success resets the DP failure streak exactly like GetConfig"},
	"PushMetrics":     {true, "a standby accepting heartbeats would report DPs connected to a node that cannot manage them"},
	"SyncRateLimits":  {true, "cluster rate-limit state must converge on the leader, not a standby"},
	"PushAuditEvents": {true, "audit events accepted by a standby are not on the leader's record"},
	"HASync":          {true, "only the leader may serve replication bundles (the puller's epoch check is lease-mode only)"},
	"Enroll":          {true, "issuance — additionally haIssuanceAllowed inside the handler (ADR-0005 S3)"},
	"RenewCert":       {true, "issuance — additionally haIssuanceAllowed inside the handler (ADR-0005 S3)"},
	"SyncRevocations": {true, "cluster-state write — additionally haIssuanceAllowed inside the handler (ADR-0005 S3)"},
}

// haServingAllowed is the leader gate for ConfigService reads and writes:
// standalone (HA off) serves; with HA on only the leader does. A node whose
// persisted HA intent could not be read is not "HA off": it serves nothing
// leader-gated until a read decides it (ha_intent.go).
func haServingAllowed() (ok bool, reason string) {
	if reason, gated := globalHA.intentGate(); gated {
		return false, reason
	}
	st := globalHA.Status()
	if !st.Enabled || st.Role == "leader" {
		return true, ""
	}
	return false, fmt.Sprintf("this node is not the HA leader (role %q) — fail over to the leader", st.Role)
}

// gatedUnary wraps a ConfigService handler with its HA serving policy. An
// unclassified method fails CLOSED (gated): a new RPC is never served by a
// standby by omission.
func gatedUnary(method string, fn func(context.Context, json.RawMessage) (json.RawMessage, error)) func(any, context.Context, func(any) error, grpc.UnaryServerInterceptor) (any, error) {
	inner := wrapUnary(fn)
	p, classified := cpRPCPolicies[method]
	leaderGated := !classified || p.leaderGated
	if method == "HASync" {
		return haSyncGatedUnary(fn)
	}
	return func(srv any, ctx context.Context, dec func(any) error, ic grpc.UnaryServerInterceptor) (any, error) {
		// Lifecycle first, for EVERY method: a node that has not finished
		// starting answers CULVERT_NODE_STARTING and nothing else, and a
		// snapshot is served only with publication authorization
		// (node_lifecycle.go). Nothing here infers readiness from the listener
		// being bound.
		if refusal := nodeServingRefusal(method); refusal != nil {
			return nil, refusal
		}
		if !leaderGated {
			return inner(srv, ctx, dec, ic)
		}
		if ok, reason := haServingAllowed(); !ok {
			return nil, status.Errorf(codes.Unavailable, "%s refused: %s", method, reason)
		}
		return inner(srv, ctx, dec, ic)
	}
}

// haSyncGatedUnary is HASync's gated handler. It differs from the generic one
// in ORDER only: the request is decoded first and shown to the legacy restart
// revalidation (ADR-0064 part C), which may establish this node's leadership
// from the standby's own poll, and only then is the leader gate evaluated — so
// the poll that proves authority is itself answered.
func haSyncGatedUnary(fn func(context.Context, json.RawMessage) (json.RawMessage, error)) func(any, context.Context, func(any) error, grpc.UnaryServerInterceptor) (any, error) {
	return func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
		// Lifecycle first, as for every method (gatedUnary): a starting node
		// answers CULVERT_NODE_STARTING and nothing else.
		if refusal := nodeServingRefusal("HASync"); refusal != nil {
			return nil, refusal
		}
		var raw json.RawMessage
		if err := dec(&raw); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			// The poller gave up: a poll delivered late is not evidence.
			return nil, status.FromContextError(err).Err()
		}
		if answer := noteStandbyPollWhileRevalidating(ctx, raw); answer != nil {
			return nil, answer
		}
		if ok, reason := haServingAllowed(); !ok {
			return nil, status.Errorf(codes.Unavailable, "HASync refused: %s", reason)
		}
		return fn(ctx, raw)
	}
}

func wrapUnary(fn func(context.Context, json.RawMessage) (json.RawMessage, error)) func(any, context.Context, func(any) error, grpc.UnaryServerInterceptor) (any, error) {
	return func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
		var raw json.RawMessage
		if err := dec(&raw); err != nil {
			return nil, err
		}
		return fn(ctx, raw)
	}
}
