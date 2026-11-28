package main

// ha_review2_fixes_test.go — regressions for the second review round of
// ADR-0064. Each test names the defect it pins.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	"github.com/KidCarmi/Culvert/internal/halease"
)

// standbyRestart forgets everything a standby process holds in memory about
// the lineage it replicated; the files stay.
func standbyRestart() {
	appliedLeaderConfigVersion.Store(0)
	appliedLineageWritten.Store(nil)
	setInheritedPublishGate(nil)
}

// bundleWithGate is the good bundle as a PROMOTED leader would serve it: at
// one of its own versions, carrying its publication gate.
func bundleWithGate(t *testing.T, p *eligPair, version int64, gate *publishGateState) []byte {
	t.Helper()
	var b HAStateBundle
	if err := json.Unmarshal(p.good, &b); err != nil {
		t.Fatal(err)
	}
	b.Version, b.PublishGate = version, gate
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// HIGH 1 — the inherited gate lived in memory while the watermark was durable.
// A leads at v4245 and crashes; B promotes (gap 4242..Pb) and holds the node
// at v4245; A rejoins as B's standby and inherits B's gate; A RESTARTS; B
// dies; A is promoted. With only the watermark surviving the restart, A's one
// gap started at B's version and the node at v4245 was served B's content.
func TestReview2_StandbyRestartKeepsTheInheritedGate(t *testing.T) {
	p := newEligPair(t)
	const pb = int64(5_000_000)
	leaderGate := &publishGateState{
		Armed: true, Watermark: gateWatermark, FirstOwn: pb, Term: 7,
		Gaps: []publishGateGap{{Above: gateWatermark, Below: pb, Term: 7}},
		Held: true, HeldSince: time.Now().UTC().Format(time.RFC3339),
		Evidence: []publishGateEvidence{{Node: "ip:test-data-plane", Version: gateWatermark + 3, Source: "get_config"}},
	}
	p.leader.serve(bundleWithGate(t, p, pb+10, leaderGate))
	p.s.guardedSyncOnce()
	if w, in, known := appliedLeaderLineage(); w != pb+10 || in == nil || !known {
		t.Fatalf("setup: applied lineage = v%d gate=%v known=%v", w, in != nil, known)
	}

	standbyRestart()

	if !p.outage(haStandbyMaxFail) || !p.h.IsLeader() {
		t.Fatal("setup: promote")
	}
	st := publishGateSnapshot()
	if !st.Held || len(st.Gaps) < 2 || st.Gaps[0].Above != gateWatermark || st.Gaps[0].Below != pb {
		t.Fatalf("after a standby restart the promoted node must still carry the previous leader's gap and hold; got %+v", st)
	}
	if unchanged, snap, _ := dpGetConfig(t, gateWatermark+3); !unchanged {
		t.Fatalf("ROLLBACK: the node at v%d, which the previous leader was holding, was handed v%d", gateWatermark+3, snap.Version)
	}
}

// HIGH 1 — a durable watermark with no lineage record behind it is an unknown
// lineage: fail closed, the gate opens from version 0.
func TestReview2_WatermarkWithoutALineageRecordFailsClosed(t *testing.T) {
	p := newEligPair(t)
	if err := os.WriteFile(haAppliedVersionPath(), []byte(`{"applied_leader_version": 9000000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.h.PromoteManually(); err != nil {
		t.Fatalf("promote: %v", err)
	}
	st := publishGateSnapshot()
	if st.Watermark != 0 || len(st.Gaps) != 1 || st.Gaps[0].Above != 0 {
		t.Fatalf("an unbacked watermark was trusted: %+v", st)
	}
	if unchanged, _, _ := dpGetConfig(t, gateWatermark+3); !unchanged {
		t.Fatal("a node below the unbacked watermark was served")
	}
}

// HIGH 2 — a leader that cannot persist the standby-sync record answered a
// plain Unavailable, which the standby counted toward failover: a disk fault
// on a LIVE leader promoted its standby. The refusal is now marked and counts
// as an answer, with no bound.
func TestReview2_LeaderThatCannotRecordTheSyncIsNotTakenForDead(t *testing.T) {
	// The leader side: what it answers.
	tempHADir(t)
	restore := swapGlobalHA(t)
	origStore := globalConfigStore
	globalConfigStore = &ConfigStore{}
	gcMarshalCache.reset()
	gcDeltaRemainderCache.reset()
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"review2.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := globalHA.EnableAsLeader("cp-leader.example:50051", true); err != nil {
		t.Fatal(err)
	}
	token := globalHA.token
	good := clusterDBPathGlobal
	clusterDBPathGlobal = filepath.Join(t.TempDir(), "missing-dir", "cluster.json") // the disk fault
	_, refusal := standbyPoll(t, map[string]any{"token": token, "role": "standby"})
	clusterDBPathGlobal = good
	globalHA.Stop()
	restore()
	globalConfigStore = origStore
	gcMarshalCache.reset()
	gcDeltaRemainderCache.reset()
	if !isCPLeaderRefusedStatus(refusal) || haLeaderAnswerOf(refusal) != haAnsweredReply {
		t.Fatalf("the refusal must be a marked answer from a live leader; got %v (%v)", refusal, haLeaderAnswerOf(refusal))
	}

	// The standby side: that answer, for far longer than the starting grace.
	p := newEligPair(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	p.s.client = &DataPlaneClient{callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
		return nil, refusal
	}}
	p.s.startingSince = time.Now().Add(-haStartingGrace * 4) // no grace bounds this answer
	for i := 0; i < haStandbyMaxFail*4; i++ {
		if p.s.guardedTick() || p.h.IsLeader() {
			t.Fatalf("round %d: the standby promoted against a live leader with a disk fault (split brain)", i)
		}
	}
	if got := p.h.Status().SyncFailCount; got != 0 {
		t.Errorf("sync_fail_count = %d, want 0", got)
	}
}

// HIGH 2 — the sync record and the standby address have separate outcomes:
// once the record is durable, a failed address save never refuses a bundle.
func TestReview2_FailedAddressSaveNeverRefusesHASync(t *testing.T) {
	tempHADir(t)
	restore := swapGlobalHA(t)
	t.Cleanup(func() { globalHA.Stop(); restore() })
	origStore := globalConfigStore
	t.Cleanup(func() { globalConfigStore = origStore; gcMarshalCache.reset(); gcDeltaRemainderCache.reset() })
	globalConfigStore = &ConfigStore{}
	gcMarshalCache.reset()
	gcDeltaRemainderCache.reset()
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"review2.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := globalHA.EnableAsLeader("cp-leader.example:50051", true); err != nil {
		t.Fatal(err)
	}
	token := globalHA.token
	if _, err := standbyPoll(t, map[string]any{"token": token, "role": "standby", "standby_addr": "10.0.0.2:50051"}); err != nil {
		t.Fatalf("first poll: %v", err)
	}
	good := clusterDBPathGlobal
	clusterDBPathGlobal = filepath.Join(t.TempDir(), "missing-dir", "cluster.json")
	t.Cleanup(func() { clusterDBPathGlobal = good })
	for i := 0; i < 3; i++ { // a NEW address each time: every address save fails
		addr := "10.0.0." + string(rune('3'+i)) + ":50051"
		if _, err := standbyPoll(t, map[string]any{"token": token, "role": "standby", "standby_addr": addr}); err != nil {
			t.Fatalf("poll %d: a failed standby_addr save refused the bundle: %v", i, err)
		}
	}
}

// MEDIUM 3 — with --cluster-insecure set beside configured certificates the
// listener runs TLS, yet every caller was treated as authenticated. A
// certificate-less caller could then record durable evidence under an "ip:"
// label that is never pruned.
func TestReview2_ClusterInsecureDoesNotAuthenticateACertificatelessTLSCaller(t *testing.T) {
	origInsecure, origStore := clusterInsecure, globalClusterStore
	t.Cleanup(func() { clusterInsecure, globalClusterStore = origInsecure, origStore })
	globalClusterStore = newTestClusterStore(t)
	clusterInsecure = true

	tlsNoCert := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{}}})
	if node, ok := gateCallerIdentity(tlsNoCert); ok {
		t.Fatalf("a certificate-less caller on a TLS connection was authenticated as %q", node)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(0xabc)}
	globalClusterStore.RegisterNode(&EnrolledNode{NodeID: "dp-tls", Status: "connected", CertSerial: cert.SerialNumber.Text(16)})
	if node, ok := gateCallerIdentity(ctxWithPeerCert(cert)); !ok || node != "dp-tls" {
		t.Fatalf("an enrolled certificate must identify its node; got %q %v", node, ok)
	}
	// No TLS at all (a genuinely insecure listener): the peer address is the label.
	if node, ok := gateCallerIdentity(context.Background()); !ok || !strings.HasPrefix(node, "ip:") {
		t.Fatalf("without TLS, --cluster-insecure labels the caller by address; got %q %v", node, ok)
	}
	clusterInsecure = false
	if _, ok := gateCallerIdentity(context.Background()); ok {
		t.Fatal("without TLS and without --cluster-insecure nobody is authenticated")
	}
}

// MEDIUM 4 — an other-lineage report decided the verdict only while it was
// above this node's counter. Once the counter passed it, that node was
// silently served; and with no hold, the operator could not resolve it.
func TestReview2_OtherLineageEvidenceIsStickyAndReleasable(t *testing.T) {
	promotedPair(t)
	far := globalConfigStore.Version() + 500
	if unchanged, _, _ := dpGetConfig(t, far); !unchanged {
		t.Fatal("setup: a node above the current version keeps its configuration")
	}
	if st := publishGateSnapshot(); st.Held || len(st.Foreign) != 1 {
		t.Fatalf("setup: not a hold, one other-lineage node; got %+v", st)
	}
	// This node's counter passes the reported version.
	globalConfigStore.raiseVersionAtLeast(far + 100)
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatal(err)
	}
	if unchanged, snap, _ := dpGetConfig(t, far); !unchanged {
		t.Fatalf("OVERWRITE: once the counter passed v%d, the other-lineage node was silently handed v%d", far, snap.Version)
	}
	// Still not a cluster-wide hold.
	if ok, _ := haPublishAuthorized(); !ok {
		t.Fatal("an other-lineage node must not hold publication")
	}
	// The operator can resolve it, audited.
	code, resp := postPublishRelease(t, `{}`)
	if code != http.StatusOK || resp["released"] != true {
		t.Fatalf("release of a gate whose only evidence is another lineage = %d %v", code, resp)
	}
	if d := findAuditEntry(t, "cluster.ha-publish-release", "self").Detail; !strings.Contains(d, `"version":`) {
		t.Errorf("the resolution must be audited with the node; got %q", d)
	}
	if unchanged, snap, err := dpGetConfig(t, far); err != nil || unchanged || snap.Version <= far {
		t.Fatalf("after the release the node must be served above its version (unchanged=%v v%d err=%v)", unchanged, snap.Version, err)
	}
}

// MEDIUM 5 — in lease mode a leader that restarted preserved its boot
// publish, which carries no fencing epoch, and the lineage check refused it
// for ever. It now states the version and epoch of its last commit under a
// grant, recorded beside the version floor.
func TestReview2_LeaseRestartPreservesTheCommittedEpoch(t *testing.T) {
	isolateEligGlobals(t)
	restore := swapGlobalHA(t)
	t.Cleanup(func() { globalHA.Stop(); restore() })
	origDataDir := dataDir
	dataDir = t.TempDir()
	t.Cleanup(func() { dataDir = origDataDir })
	floor := filepath.Join(dataDir, cpConfigVersionFile)
	// What the previous process left: last commit under a grant was v4245 at epoch 5.
	if err := os.WriteFile(floor, []byte(`{"version":4245,"epoch":5,"epoch_version":4245}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// The restart: persistence armed, the boot publish (no grant: epoch 0).
	globalHA.SetLeaseProvider(halease.NewFake(time.Minute), "cp-restarted")
	globalConfigStore.armVersionPersistence(floor)
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"lease-restart.example"}}); err != nil {
		t.Fatal(err)
	}
	if got := globalConfigStore.Get(); got.Epoch != 0 || got.Version == 4245 {
		t.Fatalf("setup: the boot publish must carry no epoch and a new version; got v%d epoch %d", got.Version, got.Epoch)
	}

	snap, ok := ledSnapshotToPreserve()
	if !ok || snap.Version != 4245 || snap.Epoch != 5 || len(snap.BlockedHosts) != 1 {
		t.Fatalf("preserved v%d epoch %d (ok=%v); want the last commit under a grant: v4245 epoch 5", snap.Version, snap.Epoch, ok)
	}
	// And the new leader (epoch 6) can adopt it: the epoch check is NOT relaxed.
	st := &publishGateState{
		Armed: true, Held: true, ContentFP: "the-new-leader's-content",
		Gaps:     []publishGateGap{{Above: 4242, Below: 9_000_000}},
		Evidence: []publishGateEvidence{{Node: "ip:dp", Version: 4245}},
	}
	rec := &haPreservedSnapshot{Version: snap.Version, Term: 5, Epoch: snap.Epoch, Snapshot: snap}
	if why := reconcileRefusal(st, rec, 6, 6, "the-new-leader's-content"); why != "" {
		t.Fatalf("a lease-mode restarted leader's preserved configuration was refused: %s", why)
	}
	rec.Epoch = 0
	if why := reconcileRefusal(st, rec, 6, 6, "the-new-leader's-content"); !strings.Contains(why, "fencing epoch 0") {
		t.Fatalf("control: an epoch-less snapshot must still be refused in lease mode; got %q", why)
	}
	// The record survives the boot publish.
	data, _ := os.ReadFile(floor)
	if !strings.Contains(string(data), `"epoch":5`) || !strings.Contains(string(data), `"epoch_version":4245`) {
		t.Fatalf("the boot publish overwrote the committed-epoch record: %s", data)
	}
}

// Codex P1 — adoption validated a gate copy taken BEFORE the network fetch and
// then cleared the live evidence. A conflicting report that arrived during the
// fetch was wiped and that node served the candidate.
func TestReview2_EvidenceRecordedDuringTheFetchIsNotWiped(t *testing.T) {
	_, rec := heldPair(t)
	enrollGateNodes("dp-late")
	haFetchPeerSnapshot = func(context.Context) (*haPreservedSnapshot, error) {
		// While the candidate is in flight, a node reports the SAME version
		// with a blocklist fingerprint the candidate does not have.
		publishGateDecide("dp-late", "heartbeat", reconAhead, 0, "a-different-blocklist", true)
		return rec, nil
	}
	if reconcilePublishHoldOnce(context.Background()) {
		t.Fatal("adopted although a conflicting report arrived during the fetch")
	}
	st := publishGateSnapshot()
	if !st.Held {
		t.Fatal("the hold was released")
	}
	found := false
	for i := range st.Evidence {
		found = found || st.Evidence[i].Node == "dp-late"
	}
	if !found {
		t.Fatalf("the report recorded during the fetch was wiped: %+v", st.Evidence)
	}
	if got := ruleNamesOf(policyStore.List()); strings.Contains(got, reconNewerRule) {
		t.Fatalf("the candidate was applied: [%s]", got)
	}
}

// Codex P2 — IdP profile mutations are in the "auth" domain, which the write
// hold does not cover, but IdP profiles are distributed configuration and
// their handlers publish. They are gated; the login flows are not.
func TestReview2_IdPProfileMutationsObeyTheWriteHold(t *testing.T) {
	promotedPair(t)
	if unchanged, _, _ := dpGetConfig(t, gateWatermark+1); !unchanged {
		t.Fatal("setup: hold")
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/idp"},
		{http.MethodPut, "/api/idp/some-profile"},
		{http.MethodDelete, "/api/idp/some-profile"},
		{http.MethodPost, "/api/idp/legacy-ldap/import"},
	} {
		if w := haGateRequest(c.method, c.path); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "ha_write_hold") {
			t.Errorf("%s %s during a hold = %d, want 503 ha_write_hold (it publishes IdP profiles)", c.method, c.path, w.Code)
		}
	}
	// Independent services stay available.
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/auth/login"},
		{http.MethodPost, "/api/auth/logout"},
		{http.MethodPost, "/api/auth/change-password"},
		{http.MethodPost, "/api/idp/test"},
		{http.MethodPost, "/api/idp/discover"},
		{http.MethodGet, "/api/idp"},
	} {
		if w := haGateRequest(c.method, c.path); w.Code != http.StatusTeapot {
			t.Errorf("%s %s during a hold = %d, want it to reach its handler", c.method, c.path, w.Code)
		}
	}
}

// LOW — a hold released because its evidence is gone leaves an audit entry;
// an unreadable gate is released without a force flag and without a claim that
// it "can still be adopted automatically"; and the in-memory standby-synced
// record follows the persisted one across a promotion and a demotion.
func TestReview2_LowFindings(t *testing.T) {
	t.Run("a pruned release is audited", func(t *testing.T) {
		promotedPair(t)
		enrollGateNodes("dp-gone")
		publishGateDecide("dp-gone", "heartbeat", gateWatermark+1, 0, "", true)
		if err := globalClusterStore.RevokeNode("dp-gone", "test", "decommissioned"); err != nil {
			t.Fatal(err)
		}
		marker := time.Now().UnixMilli()
		publishGateDecide("ip:test-data-plane", "get_config", gateWatermark, 0, "", true)
		if publishGateSnapshot().Held {
			t.Fatal("setup: the hold must be released")
		}
		found := false
		entries := auditGet()
		for i := range entries {
			found = found || (entries[i].Action == "cluster.ha-publish-release" && entries[i].TS >= marker &&
				strings.Contains(entries[i].Detail, "released automatically"))
		}
		if !found {
			t.Fatal("a hold released by pruning left no audit entry")
		}
	})
	t.Run("an unreadable gate is released without force and without a false promise", func(t *testing.T) {
		promotedPair(t)
		if err := os.WriteFile(haPublishGatePath(), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		publishGate.mu.Lock()
		publishGate.st, publishGate.loadedFrom, publishGate.alerted = publishGateState{}, "", false
		publishGate.mu.Unlock()
		haPreviousLeaderReachable = func() bool { return true }
		code, resp := postPublishRelease(t, `{}`)
		if code != http.StatusOK || resp["released"] != true {
			t.Fatalf("release of an unreadable gate = %d %v; nothing can be adopted automatically, so no force is needed", code, resp)
		}
	})
	t.Run("standby_synced in memory follows the persisted value", func(t *testing.T) {
		p := newEligPair(t)
		p.h.mu.Lock()
		p.h.standbySynced = true // a leftover from an earlier leadership of this process
		p.h.mu.Unlock()
		if err := p.h.PromoteManually(); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadHAConfig()
		p.h.mu.RLock()
		mem := p.h.standbySynced
		p.h.mu.RUnlock()
		if err != nil || mem != cfg.StandbySynced {
			t.Fatalf("after a promotion memory says standby_synced=%v, the file says %v (err=%v)", mem, cfg.StandbySynced, err)
		}
	})
}
