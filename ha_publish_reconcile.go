package main

// ha_publish_reconcile.go — ADR-0064 part D: automatic reconciliation of a
// publication hold with the PREVIOUS LEADER's state.
//
// A hold means a data plane runs configuration the promoted node never
// replicated. The node that committed it is the previous leader. Two halves:
//
//  1. PRESERVE BEFORE OVERWRITE (the demoted side). A leader that becomes a
//     standby is about to replace its state with the new leader's bundle. Before
//     it enters standby it writes its committed snapshot — version, term, epoch
//     — to ha_preserved_snapshot.json, atomically. A resync never deletes it.
//
//  2. FETCH AND ADOPT (the promoted side). While held, the new leader fetches
//     that file over the cluster channel (HAPeerSnapshot: HA-token
//     authenticated like HASync, answered only by a Control Plane, never by a
//     data plane) and adopts it only when ALL of these hold:
//       - its version lies inside the one gap holding all the evidence, at or
//         above every reported version (the blocklist fingerprint the data
//         planes report is only a veto, never a substitute);
//       - this node committed no configuration of its own since the promotion
//         (its distributed content is still what the promotion published);
//       - its term is below ours and, with a fencing lease, its epoch too;
//       - it passes the same validation as every other snapshot door
//         (applyConfigSnapshot → validateConfigSnapshot, the ruleset gate).
//     Adoption applies it through applyConfigSnapshot, publishes it as a NEW
//     version above every reported and every known version, releases the hold
//     and writes a cluster.ha-auto-reconcile audit entry with the diff.
//
// Anything else — own writes since the promotion, peer unreachable or an older
// build, snapshot invalid or too old, lineage mismatch — keeps the hold, with
// the reason on the status, for the operator's release.
//
// Idempotent: the gate file records phase "reconciling" before anything is
// applied. A crash at any point leaves a held gate; the next attempt (after a
// restart too) fetches the same snapshot, applies the same content and
// publishes it, so every path converges on the same configuration. A data
// plane's reported version is only ever EVIDENCE; nothing is adopted from one.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const haPreservedSnapshotFile = "ha_preserved_snapshot.json"

// haReconcileInterval is the retry cadence of the automatic reconciliation.
const haReconcileInterval = 15 * time.Second

var methodHAPeerSnapshot = fmt.Sprintf("/%s/HAPeerSnapshot", configServiceName)

// haPreservedSnapshot is what a demoted leader keeps of its own leadership.
type haPreservedSnapshot struct {
	Version  int64          `json:"version"`
	Term     uint64         `json:"term"`
	Epoch    int64          `json:"epoch,omitempty"`
	SavedAt  string         `json:"saved_at"`
	Reason   string         `json:"reason"`
	Snapshot ConfigSnapshot `json:"snapshot"`
}

func haPreservedSnapshotPath() string {
	return filepath.Join(filepath.Dir(haConfigPath()), haPreservedSnapshotFile)
}

// preserveLedSnapshot durably records this node's committed snapshot as the
// last act of its leadership. Called before the node enters standby after a
// demotion (self-fence, a foreign lease holder, a restart that finds the peer
// leading). A node that has published nothing has nothing to preserve.
func (h *HAState) preserveLedSnapshot(reason string) {
	if h != haTopologySource() {
		return
	}
	snap, ok := ledSnapshotToPreserve()
	if !ok {
		return
	}
	h.mu.RLock()
	term := h.term
	h.mu.RUnlock()
	if term == 0 {
		if cfg, err := loadHAConfig(); err == nil && cfg != nil {
			term = cfg.Term // a restarted leader that never resumed: the term it led
		}
	}
	rec := haPreservedSnapshot{
		Version: snap.Version, Term: term, Epoch: snap.Epoch,
		SavedAt: time.Now().UTC().Format(time.RFC3339), Reason: reason, Snapshot: snap,
	}
	data, err := json.Marshal(rec)
	if err == nil {
		err = atomicWriteFile(haPreservedSnapshotPath(), data, 0o600)
	}
	if err != nil {
		logger.Printf("HA: PRESERVING this node's committed configuration (v%d) before it re-enters standby FAILED: %v — "+
			"if the new leader lacks it, it cannot be adopted automatically", snap.Version, err)
		return
	}
	logger.Printf("HA: preserved this node's committed configuration v%d (term %d) before re-entering standby (%s)",
		snap.Version, term, sanitizeLog(reason))
}

// ledSnapshotToPreserve is what this node distributed as leader. Normally that
// is the committed snapshot. A leader that RESTARTED has not committed under
// its own leadership in this process:
//
//   - legacy mode: it has published nothing (publishing needs leadership), so
//     what it led with is in its loaded stores, at the version its durable
//     version floor records;
//   - lease mode: its boot publish carries NO fencing epoch (no grant is
//     installed before the resume), and a snapshot without an epoch can never
//     pass the lineage check. What it led with is the same content, at the
//     version and epoch of its last commit under a grant — recorded durably
//     beside the version floor.
func ledSnapshotToPreserve() (ConfigSnapshot, bool) {
	floor := bootVersionFloor()
	if ok, _ := globalConfigStore.ServableConfig(); ok {
		snap := globalConfigStore.Get()
		if snap.Epoch == 0 && haTopologySource().leaseConfigured() && floor.EpochVersion > 0 && floor.Epoch > 0 {
			snap.Version, snap.Epoch = floor.EpochVersion, floor.Epoch
		}
		return snap, true
	}
	if floor.Version == 0 {
		return ConfigSnapshot{}, false // never published anything, in any process
	}
	snap := CurrentConfigSnapshot()
	snap.Version = floor.Version
	return snap, true
}

// bootVersionFloor is the durable version record as this process found it at
// start (before its own commits moved it), or as it is on disk when the store
// never armed persistence.
func bootVersionFloor() cpConfigVersionState {
	if st, ok := globalConfigStore.bootFloor(); ok {
		return st
	}
	return cpConfigVersionState{Version: persistedConfigVersionFloor()}
}

// persistedConfigVersionFloor reads the durable version floor (0: none).
func persistedConfigVersionFloor() int64 {
	data, err := os.ReadFile(filepath.Join(dataDir, cpConfigVersionFile))
	if err != nil {
		return 0
	}
	var st cpConfigVersionState
	if json.Unmarshal(data, &st) != nil {
		return 0
	}
	return st.Version
}

func loadPreservedSnapshot() (*haPreservedSnapshot, error) {
	data, err := os.ReadFile(haPreservedSnapshotPath())
	if err != nil {
		return nil, err
	}
	var rec haPreservedSnapshot
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("preserved snapshot unreadable: %w", err)
	}
	return &rec, nil
}

// HAPeerSnapshot serves this node's preserved snapshot to the leader that
// replaced it. Authenticated by the HA token, exactly like HASync; answered by
// any Control Plane that holds one (it is not leader-gated: the node that
// answers is, by construction, no longer the leader).
func (s *controlPlaneServer) HAPeerSnapshot(_ context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var req struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid request: %v", err)
	}
	if !globalHA.VerifyToken(req.Token) {
		return nil, status.Errorf(codes.PermissionDenied, "invalid HA token")
	}
	rec, err := loadPreservedSnapshot()
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "no preserved snapshot on this node")
	}
	return json.Marshal(rec)
}

// haFetchPeerSnapshot fetches the previous leader's preserved snapshot. Test
// seam; production dials the peer's cluster address with this node's cluster
// credentials.
var haFetchPeerSnapshot = func(ctx context.Context) (*haPreservedSnapshot, error) {
	h := haTopologySource()
	h.mu.RLock()
	token, rc := h.token, h.resync
	addrs := []string{h.standbyAddr, h.peerAddr}
	h.mu.RUnlock()
	lastErr := fmt.Errorf("no previous-leader address is known")
	for _, addr := range addrs {
		if addr == "" {
			continue
		}
		rec, err := fetchPeerSnapshotFrom(ctx, addr, token, rc)
		if err == nil {
			return rec, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func fetchPeerSnapshotFrom(ctx context.Context, addr, token string, rc haResyncContext) (*haPreservedSnapshot, error) {
	client, err := NewDataPlaneClient("ha-reconcile", addr, rc.certFile, rc.keyFile, rc.caFile)
	if err != nil {
		return nil, fmt.Errorf("dial previous leader: %w", err)
	}
	defer func() {
		client.mu.Lock()
		if client.conn != nil {
			_ = client.conn.Close()
		}
		client.mu.Unlock()
	}()
	req, _ := json.Marshal(map[string]string{"token": token})
	raw, err := client.call(ctx, methodHAPeerSnapshot, json.RawMessage(req))
	if err != nil {
		return nil, fmt.Errorf("fetch preserved snapshot: %w", err)
	}
	var rec haPreservedSnapshot
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("decode preserved snapshot: %w", err)
	}
	return &rec, nil
}

// contentFingerprint identifies a snapshot's distributed CONTENT, ignoring the
// fields a leadership change or a re-commit alone moves. It works on the
// encoded form so it never writes a snapshot field.
func contentFingerprint(snap ConfigSnapshot) string {
	b, err := json.Marshal(snap)
	if err != nil {
		return ""
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil {
		return ""
	}
	for _, k := range []string{"version", "epoch", "cp_addresses", "ca_fingerprint", "updated_at"} {
		delete(fields, k)
	}
	canon, err := json.Marshal(fields) // map keys are emitted sorted
	if err != nil {
		return ""
	}
	return sha256Hex(canon)
}

// reconcileCandidates are the preserved snapshots that may hold what this node
// lacks: its OWN (a node that led, was demoted and is leader again holds its
// earlier leadership's state in its own file) and the peer's.
func reconcileCandidates(ctx context.Context) (cands []*haPreservedSnapshot, fetchErr error) {
	if own, err := loadPreservedSnapshot(); err == nil {
		cands = append(cands, own)
	}
	peer, err := haFetchPeerSnapshot(ctx)
	if err != nil {
		return cands, err
	}
	return append(cands, peer), nil
}

// evidenceGap returns the index of the single gap that contains ALL held
// evidence, and the highest reported version; ok is false when the evidence
// spans several gaps or none (nothing one snapshot could explain).
func evidenceGap(st *publishGateState) (gap int, maxK int64, ok bool) {
	gap = -1
	for i := range st.Evidence {
		k := st.Evidence[i].Version
		maxK = max(maxK, k)
		found := -1
		for g := range st.Gaps {
			if k > st.Gaps[g].Above && k < st.Gaps[g].Below {
				found = g
			}
		}
		if found < 0 || (gap >= 0 && found != gap) {
			return -1, maxK, false
		}
		gap = found
	}
	return gap, maxK, gap >= 0
}

// reconcileRefusal explains why a candidate is not adopted ("" = adopt).
//
// The candidate must be bound to the LINEAGE THAT ISSUED THE EVIDENCE. Being
// numerically newer proves nothing: a later leader's snapshot has a higher
// version and none of the missing state. So the candidate must carry a version
// inside the very gap the evidence lies in, at or above every reported version
// (see candidateInEvidenceLineage for why a fingerprint cannot replace it). And
// it must differ from what this node already distributes — a snapshot with
// this node's own content cannot be what the data planes are ahead with.
func reconcileRefusal(st *publishGateState, rec *haPreservedSnapshot, ourTerm uint64, ourEpoch int64, currentFP string) string {
	gap, maxK, ok := evidenceGap(st)
	resuming := st.Phase == "reconciling" && st.AdoptingVersion == rec.Version
	switch {
	case st.Unreadable:
		return "the publication gate state is unreadable: the bounds needed to verify any snapshot are gone"
	case publishGateConflict(st.Evidence) != "":
		return "the fleet reports conflicting generations: " + publishGateConflict(st.Evidence)
	case !ok:
		return "the reported versions do not lie in one unaccounted range: no single snapshot can explain them"
	case rec.Term >= ourTerm:
		return fmt.Sprintf("lineage: the preserved configuration is from term %d, not below this leader's term %d", rec.Term, ourTerm)
	case ourEpoch != 0 && (rec.Epoch <= 0 || rec.Epoch >= ourEpoch):
		return fmt.Sprintf("lineage: the preserved configuration carries fencing epoch %d, not below this leader's epoch %d", rec.Epoch, ourEpoch)
	case !resuming && contentFingerprint(rec.Snapshot) == st.ContentFP:
		return "the preserved configuration has the content this leader already distributes: it is not the state the data planes are ahead with"
	case !candidateInEvidenceLineage(st, rec, gap, maxK):
		return fmt.Sprintf("the preserved configuration (v%d) is not from the lineage that issued the reported versions (up to v%d): "+
			"its version is not inside their unaccounted range at or above each of them, or a node at that version states a different blocklist fingerprint", rec.Version, maxK)
	case !resuming && currentFP != st.ContentFP:
		// Not checked when resuming an interrupted adoption of this very
		// snapshot: the committed content may already be the adopted one, and
		// nothing else can have changed it — operator mutations are refused for
		// the whole of a hold.
		return "this leader has committed configuration of its own since the promotion: both sides hold changes the other lacks"
	}
	return ""
}

// candidateInEvidenceLineage is the lineage binding of reconcileRefusal.
//
// The version binding is required. The data planes' reported fingerprint
// covers only the blocklist, so a matching fingerprint cannot stand in for it:
// an older snapshot with the same blocklist but older policy would pass, and
// adopting it would roll the ahead nodes back. The fingerprint is only a
// further veto: where a node states one, the candidate must carry it.
func candidateInEvidenceLineage(st *publishGateState, rec *haPreservedSnapshot, gap int, maxK int64) bool {
	g := st.Gaps[gap]
	if rec.Version <= g.Above || rec.Version >= g.Below || rec.Version < maxK {
		return false
	}
	fp := blocklistSyncedFingerprint(rec.Snapshot.BlockedHosts)
	for i := range st.Evidence {
		if st.Evidence[i].SyncedFP != "" && st.Evidence[i].Version == rec.Version && st.Evidence[i].SyncedFP != fp {
			return false
		}
	}
	return true
}

// reconcilePublishHoldOnce makes one reconciliation attempt. It reports
// whether the hold was released.
//
// The candidates are fetched over the network, which takes time during which
// data planes keep reporting. So the decision is made against the LIVE gate,
// re-read after the fetch — never against the copy taken before it — and under
// publishResolveMu, which the operator's release also takes.
func reconcilePublishHoldOnce(ctx context.Context) bool {
	if st := publishGateSnapshot(); !st.Armed || !st.Held || !publishGateApplies() || !haLeadershipHeld() {
		return false
	}
	// The fetch is a network call with a deadline that scales with the
	// snapshot: it runs WITHOUT the resolve mutex, so an operator's release is
	// never stuck behind an unreachable peer. Everything after it is decided
	// under the mutex, on the gate as it is then.
	cands, fetchErr := reconcileCandidates(ctx)
	publishResolveMu.Lock()
	defer publishResolveMu.Unlock()
	st := publishGateSnapshot() // the live gate, AFTER the fetch
	if !st.Held {
		return false
	}
	hs := globalHA.Status()
	currentFP := contentFingerprint(globalConfigStore.Get())
	why := ""
	for _, rec := range cands {
		if why = reconcileRefusal(&st, rec, hs.Term, globalHA.CurrentEpoch(), currentFP); why == "" {
			return adoptPreservedSnapshot(st, rec)
		}
	}
	if fetchErr != nil {
		why = "the previous leader's configuration could not be fetched: " + fetchErr.Error()
	}
	notePublishReconcile(why)
	return false
}

// evidenceExplainedBy reports whether an adopted snapshot accounts for one
// report: the report lies in the adopted gap at or below the adopted version,
// and — when it states a blocklist fingerprint for that exact version — the
// fingerprint is the adopted snapshot's.
func evidenceExplainedBy(ev *publishGateEvidence, gap publishGateGap, rec *haPreservedSnapshot, recFP string) bool {
	if ev.Version <= gap.Above || ev.Version >= gap.Below || ev.Version > rec.Version {
		return false
	}
	return ev.SyncedFP == "" || ev.Version != rec.Version || ev.SyncedFP == recFP
}

// resolveAdoptionLocked settles the gate after an adopted snapshot has been
// published. Evidence is resolved against the LIVE list: a report that arrived
// while the snapshot was being applied, and that the snapshot does not
// explain, stays recorded and keeps the hold. Only what the adopted lineage
// PROVES it contains is accounted for: the evidence's own gap, up to the
// adopted version — and never past a report it does not explain. Every other
// gap, and the rest of this one, stays open. Caller holds publishGate.mu.
func resolveAdoptionLocked(gap int, rec *haPreservedSnapshot, recFP string, curBefore, published int64) (explained []publishGateEvidence) {
	g := &publishGate.st
	var adoptedGap publishGateGap
	inRange := gap >= 0 && gap < len(g.Gaps)
	if inRange {
		adoptedGap = g.Gaps[gap]
	}
	var left []publishGateEvidence
	blocked := false
	for i := range g.Evidence {
		if evidenceExplainedBy(&g.Evidence[i], adoptedGap, rec, recFP) {
			explained = append(explained, g.Evidence[i])
			continue
		}
		left = append(left, g.Evidence[i])
		blocked = blocked || (g.Evidence[i].Version > adoptedGap.Above && g.Evidence[i].Version <= rec.Version)
	}
	if !blocked && inRange && rec.Version > adoptedGap.Above && rec.Version < adoptedGap.Below {
		g.Gaps[gap].Above = rec.Version
	}
	// The explained reports are covered explicitly, so they are served even
	// where the bound could not move; and the versions the publish jumped over
	// were never issued here.
	g.Released = append(withoutNodes(g.Released, explained), explained...)
	if published > curBefore+1 {
		g.ForeignRanges = append(g.ForeignRanges, publishGateGap{Above: curBefore, Below: published, Term: g.Term})
	}
	g.Evidence = left
	g.Phase, g.AdoptingVersion, g.ReconcileNote = "", 0, ""
	g.Reconciled = rec.Version
	g.ContentFP = contentFingerprint(globalConfigStore.Get())
	if len(left) == 0 {
		g.Held, g.HoldReason, g.HeldSince = false, "", ""
		publishGate.alerted = false
	} else {
		g.HoldReason = publishHoldReasonLocked()
	}
	return explained
}

// adoptPreservedSnapshot applies, publishes and releases. Each step is safe to
// repeat; the journal phase makes a crash resume here. Caller holds
// publishResolveMu.
func adoptPreservedSnapshot(before publishGateState, rec *haPreservedSnapshot) bool {
	setPublishGatePhase("reconciling", rec.Version)
	snap := rec.Snapshot
	if err := applyConfigSnapshot(snap); err != nil {
		notePublishReconcile("the previous leader's configuration was refused by validation: " + err.Error())
		return false
	}
	gap, maxK, _ := evidenceGap(&before)
	maxV := max(rec.Version, maxK)
	// CLU-002: strictly above every reported and known version — and one more,
	// so the commit's delta base is a version no node holds (releasePublishHold).
	curBefore := globalConfigStore.Version()
	globalConfigStore.raiseVersionAtLeast(maxV + 1)
	if err := publishCurrentConfigSnapshot(); err != nil {
		notePublishReconcile("publishing the adopted configuration failed: " + err.Error())
		return false
	}
	published := globalConfigStore.Version()
	recFP := blocklistSyncedFingerprint(rec.Snapshot.BlockedHosts)

	publishGate.mu.Lock()
	explained := resolveAdoptionLocked(gap, rec, recFP, curBefore, published)
	released := !publishGate.st.Held
	savePublishGateLocked()
	publishGate.mu.Unlock()

	diff, _ := json.Marshal(explained)
	logger.Printf("HA: adopted the previous leader's configuration v%d (term %d) and published it as v%d; hold released: %v",
		rec.Version, rec.Term, published, released)
	auditSystem("cluster.ha-auto-reconcile", "self", fmt.Sprintf(
		"ha_auto_reconcile: adopted the previous leader's preserved configuration v%d (term %d, epoch %d) and published it as v%d; "+
			"hold released: %v; nodes it accounts for: %s", rec.Version, rec.Term, rec.Epoch, published, released, auditCutString(string(diff), 1500)))
	return released
}

// setPublishGatePhase journals an adoption before anything is applied.
func setPublishGatePhase(phase string, adopting int64) {
	publishGate.mu.Lock()
	loadPublishGateLocked()
	if publishGate.st.Phase != phase || publishGate.st.AdoptingVersion != adopting {
		publishGate.st.Phase, publishGate.st.AdoptingVersion = phase, adopting
		savePublishGateLocked()
	}
	publishGate.mu.Unlock()
}

// notePublishReconcile records why the last attempt did not reconcile (status).
func notePublishReconcile(why string) {
	publishGate.mu.Lock()
	loadPublishGateLocked()
	if publishGate.st.ReconcileNote != why {
		publishGate.st.ReconcileNote = why
		savePublishGateLocked()
		logger.Printf("HA: publication hold not reconciled automatically: %q", sanitizeLog(why))
	}
	publishGate.mu.Unlock()
}

// publishReconcileRunning is the single-flight latch of the retry loop.
var publishReconcileRunning atomic.Bool

// publishReconcileSpawn starts the retry loop. Test seam.
var publishReconcileSpawn = func(loop func()) { go loop() }

// ensurePublishReconcileLoop starts the retry loop for a held gate, once.
func ensurePublishReconcileLoop() {
	if !publishReconcileRunning.CompareAndSwap(false, true) {
		return
	}
	publishReconcileSpawn(func() {
		defer publishReconcileRunning.Store(false)
		runGuarded("ha-publish-reconcile", publishReconcileLoop)
	})
}

func publishReconcileLoop() {
	for publishHoldInForce() && publishGateApplies() {
		ctx, cancel := context.WithTimeout(context.Background(), scaledConfigDeadline(dpLastFullSnapshotBytes.Load()))
		done := reconcilePublishHoldOnce(ctx)
		cancel()
		if done || !globalHA.sleepUnlessShutdown(haReconcileInterval) {
			return
		}
	}
}
