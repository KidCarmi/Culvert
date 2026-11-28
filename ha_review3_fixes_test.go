package main

// ha_review3_fixes_test.go — regressions for the third review round of
// ADR-0064. The shared root cause: the gate decided from version ranges that
// releases and adoptions keep moving, and never consulted what it had
// recorded. The rule now: a recorded, unresolved report decides first.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// HIGH (the reviewer's TestZZ_ForeignOnlyReleaseWipesGaps) — releasing a gate
// whose only evidence was a node on ANOTHER lineage ran the full hold-release
// epilogue: every gap was wiped, with no force flag. A node on the previous
// leader's unreplicated version was then served this node's content.
func TestReview3_ForeignOnlyReleaseKeepsTheGaps(t *testing.T) {
	promotedPair(t)
	haPreviousLeaderReachable = func() bool { return true }
	before := publishGateSnapshot()
	far := globalConfigStore.Version() + 500
	if unchanged, _, _ := dpGetConfig(t, far); !unchanged {
		t.Fatal("setup: the other-lineage node keeps its configuration")
	}
	code, resp := postPublishRelease(t, `{}`)
	if code != http.StatusOK || resp["released"] != true {
		t.Fatalf("release = %d %v", code, resp)
	}
	// It resolves exactly the other-lineage node, and says so.
	nodes, _ := resp["rolled_back_nodes"].([]any)
	if len(nodes) != 1 || int64(nodes[0].(map[string]any)["version"].(float64)) != far {
		t.Fatalf("the release must report exactly what it resolved; got %v", resp["rolled_back_nodes"])
	}
	after := publishGateSnapshot()
	if len(after.Gaps) != len(before.Gaps) || after.Gaps[0] != before.Gaps[0] || after.Watermark != before.Watermark || after.FirstOwn != before.FirstOwn {
		t.Fatalf("a release that only resolved another lineage changed the bounds: before %+v / after %+v", before, after)
	}
	if unchanged, snap, _ := dpGetConfig(t, gateWatermark+1); !unchanged {
		t.Fatalf("ROLLBACK: a node on the previous leader's unreplicated version was served v%d after a release that only "+
			"resolved another-lineage node", snap.Version)
	}
	// The resolved node is served, above its version.
	if unchanged, snap, err := dpGetConfig(t, far); err != nil || unchanged || snap.Version <= far {
		t.Fatalf("the resolved node must be served above its version (unchanged=%v v%d err=%v)", unchanged, snap.Version, err)
	}
}

// The rule, for a hold release too: it covers exactly the reports recorded at
// that moment. A node that reports a gap version LATER was not covered.
func TestReview3_ReleaseCoversOnlyTheRecordedReports(t *testing.T) {
	promotedPair(t)
	dpGetConfig(t, gateWatermark+3) // recorded: the hold
	if code, resp := postPublishRelease(t, `{"force":true}`); code != http.StatusOK || resp["released"] != true {
		t.Fatalf("release = %d %v", code, resp)
	}
	if unchanged, _, err := dpGetConfig(t, gateWatermark+3); err != nil || unchanged {
		t.Fatalf("the covered node must be served (unchanged=%v err=%v)", unchanged, err)
	}
	if unchanged, snap, _ := dpGetConfig(t, gateWatermark+2); !unchanged {
		t.Fatalf("ROLLBACK: a node the release never listed (v%d) was served v%d", gateWatermark+2, snap.Version)
	}
	if !publishGateSnapshot().Held {
		t.Fatal("a new report from the unaccounted range must hold again")
	}
}

// Codex P1 / L2 — a report that arrives WHILE a snapshot is being adopted, at
// exactly the adopted version with a different fingerprint, is not explained
// by it. It stayed listed, but the gap bound moved past it and the node was
// served anyway.
func TestReview3_AdoptionNeverServesAnUnexplainedReport(t *testing.T) {
	heldPair(t)
	enrollGateNodes("dp-late")
	prev := configPublishBeforeCommit
	recorded := false
	configPublishBeforeCommit = func() { // during the adoption's publish
		if !recorded {
			recorded = true
			publishGateDecide("dp-late", "heartbeat", reconAhead, 0, "a-different-blocklist", true)
		}
	}
	t.Cleanup(func() { configPublishBeforeCommit = prev })

	reconcilePublishHoldOnce(context.Background())
	configPublishBeforeCommit = prev
	st := publishGateSnapshot()
	if !st.Held || len(st.Evidence) != 1 || st.Evidence[0].Node != "dp-late" {
		t.Fatalf("the unexplained report must stay recorded and keep the hold; got %+v", st)
	}
	if st.Gaps[0].Above >= reconAhead {
		t.Fatalf("the gap bound moved to %d, past the unexplained report at v%d", st.Gaps[0].Above, reconAhead)
	}
	if v := publishGateDecide("dp-late", "heartbeat", reconAhead, 0, "a-different-blocklist", true); v != gateKeepCurrent {
		t.Fatalf("the node is still listed as ahead yet was served (verdict %v)", v)
	}
	// The node the adoption DID explain is served.
	if v, names := servedRuleNames(t, reconAhead); v <= reconAhead || !strings.Contains(names, reconNewerRule) {
		t.Fatalf("the explained node must be served the adopted configuration; got v%d [%s]", v, names)
	}
}

// MEDIUM M1 (the reviewer's TestZZ_IdPReadsDuringHold) — the IdP router is
// registered for every method under one "mutating" entry, so the write hold
// refused IdP READS.
func TestReview3_IdPReadsAreNotRefusedDuringAHold(t *testing.T) {
	promotedPair(t)
	dpGetConfig(t, gateWatermark+1) // hold
	for _, path := range []string{"/api/idp/some-profile", "/api/idp/some-profile/groups", "/api/idp"} {
		if w := haGateRequest(http.MethodGet, path); w.Code != http.StatusTeapot {
			t.Errorf("GET %s during a hold = %d, want it to reach its handler", path, w.Code)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if w := haGateRequest(m, "/api/idp/some-profile"); w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s /api/idp/some-profile during a hold = %d, want 503", m, w.Code)
		}
	}
}

// MEDIUM M2 — an other-lineage entry was dropped when its node reported a
// different version, and the node was then overwritten once this node's
// counter had passed it. It is updated in place and stays sticky. And a
// promotion's version floor takes inherited other-lineage versions too.
func TestReview3_OtherLineageNodeStaysStickyAcrossVersions(t *testing.T) {
	promotedPair(t)
	enrollGateNodes("dp-far")
	far := globalConfigStore.Version() + 500
	if v := publishGateDecide("dp-far", "heartbeat", far, 0, "", true); v != gateKeepCurrent {
		t.Fatalf("setup: verdict %v", v)
	}
	globalConfigStore.raiseVersionAtLeast(far + 1000)
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatal(err)
	}
	// The node moved to another version of ITS lineage, now below our counter.
	if v := publishGateDecide("dp-far", "heartbeat", far+7, 0, "", true); v != gateKeepCurrent {
		t.Fatalf("OVERWRITE: an other-lineage node that reported a different version was served (verdict %v)", v)
	}
	st := publishGateSnapshot()
	if len(st.Foreign) != 1 || st.Foreign[0].Version != far+7 {
		t.Fatalf("the entry must be updated in place; got %+v", st.Foreign)
	}

	// The arming floor: a promotion that inherits this gate numbers its first
	// own version above the other-lineage version too.
	resetPublishGateForTest()
	huge := globalConfigStore.Version() + 50_000_000
	setInheritedPublishGate(&publishGateState{Armed: true, Foreign: []publishGateEvidence{{Node: "ip:x", Version: huge}}})
	a := haTopologySource().beginPublishGateArming()
	if a.raised <= huge {
		t.Fatalf("the promotion's version floor (%d) ignores an inherited other-lineage version (%d)", a.raised, huge)
	}
	globalConfigStore.markedCommitVersion()
	globalConfigStore.revertVersionRaise(a.prev, a.raised)
}

// LOW L1 — a heartbeat's version report is evidence only when the sender is
// identified as that node, by the same TLS-first rule as a config request.
func TestReview3_HeartbeatEvidenceNeedsTheNodesOwnIdentity(t *testing.T) {
	origInsecure, origStore := clusterInsecure, globalClusterStore
	t.Cleanup(func() { clusterInsecure, globalClusterStore = origInsecure, origStore })
	globalClusterStore = newTestClusterStore(t)
	clusterInsecure = true // set beside configured certificates: the listener still runs TLS

	tlsNoCert := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{}}})
	if node, ok := heartbeatGateIdentity(tlsNoCert, "dp-victim"); ok {
		t.Fatalf("a certificate-less TLS caller claiming to be dp-victim was accepted as %q", node)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(0xdef)}
	globalClusterStore.RegisterNode(&EnrolledNode{NodeID: "dp-a", Status: "connected", CertSerial: cert.SerialNumber.Text(16)})
	if _, ok := heartbeatGateIdentity(ctxWithPeerCert(cert), "dp-victim"); ok {
		t.Fatal("dp-a's certificate was accepted for a report that claims to be dp-victim")
	}
	if node, ok := heartbeatGateIdentity(ctxWithPeerCert(cert), "dp-a"); !ok || node != "dp-a" {
		t.Fatalf("a node's own certificate must identify its report; got %q %v", node, ok)
	}
}

// LOW L4 — the reconcile attempt held the resolve mutex across the network
// fetch, so an operator's release waited behind an unreachable peer.
func TestReview3_ReconcileFetchDoesNotHoldTheResolveMutex(t *testing.T) {
	_, rec := heldPair(t)
	free := false
	haFetchPeerSnapshot = func(context.Context) (*haPreservedSnapshot, error) {
		if publishResolveMu.TryLock() {
			free = true
			publishResolveMu.Unlock()
		}
		return rec, nil
	}
	reconcilePublishHoldOnce(context.Background())
	if !free {
		t.Fatal("the resolve mutex was held during the network fetch")
	}
}

// LOW L5 — the gate snapshot shared its Foreign and Gaps slices with the live
// state, which is edited in place under the lock.
func TestReview3_GateSnapshotSharesNothingWithTheLiveState(t *testing.T) {
	promotedPair(t)
	dpGetConfig(t, globalConfigStore.Version()+500) // an other-lineage entry
	snap := publishGateSnapshot()
	snap.Foreign[0].Version = -1
	snap.Gaps[0].Above = -1
	live := publishGateSnapshot()
	if live.Foreign[0].Version == -1 || live.Gaps[0].Above == -1 {
		t.Fatalf("editing a snapshot changed the live gate: %+v", live)
	}
}
