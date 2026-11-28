package main

// ha_review4_fixes_test.go — regressions for the fourth review round of
// ADR-0064. The principle: this node never issues a version number another
// lineage has used, and a reservation is on disk BEFORE the counter moves,
// bounded by the counter's own previous value.

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

// reloadPublishGateForTest makes the next gate access re-read the file, as a
// restarted process does.
func reloadPublishGateForTest() {
	publishGate.mu.Lock()
	publishGate.loadedFrom = ""
	publishGate.mu.Unlock()
}

// M1 (the reviewer's TestZZR4_ReleaseCrashLosesForeignRange) — the release
// raised the counter and committed before it recorded the range it skipped. A
// crash between the two left the jump durable and the range lost: another
// node of that lineage was then served.
func TestReview4_ReleaseCrashKeepsTheReservedRange(t *testing.T) {
	promotedPair(t)
	cur := globalConfigStore.Version()
	far := cur + 500
	if unchanged, _, _ := dpGetConfig(t, far); !unchanged {
		t.Fatal("setup: the other-lineage node must be kept")
	}
	prevW := haWritePublishGate
	prevHook := configPublishBeforeCommit
	t.Cleanup(func() { haWritePublishGate = prevW; configPublishBeforeCommit = prevHook })
	configPublishBeforeCommit = func() {
		// "crash": nothing the release saves after its commit reaches disk
		haWritePublishGate = func(string, []byte) error { return errors.New("crash") }
	}
	postPublishRelease(t, `{}`)
	configPublishBeforeCommit = prevHook
	haWritePublishGate = prevW
	reloadPublishGateForTest() // restart
	st := publishGateSnapshot()
	if !inRanges(st.ForeignRanges, far-10) {
		t.Fatalf("the skipped range was not durable before the counter moved: ranges=%+v", st.ForeignRanges)
	}
	// Another node of that lineage, a little behind the first, reports for the first time.
	if unchanged, snap, err := dpGetConfig(t, far-10); err != nil || !unchanged {
		t.Fatalf("OVERWRITE: an unrecorded other-lineage node at v%d was served v%d (err=%v)", far-10, snap.Version, err)
	}
}

// M1 — the other half of "before the counter moves": a reservation that could
// not be saved moves nothing, and the release publishes nothing.
func TestReview4_UnsavedReservationMovesNoCounter(t *testing.T) {
	promotedPair(t)
	enrollGateNodes("dp-far")
	cur := globalConfigStore.Version()
	prevW := haWritePublishGate
	t.Cleanup(func() { haWritePublishGate = prevW })
	haWritePublishGate = func(string, []byte) error { return errors.New("disk full") }
	if v := publishGateDecide("dp-far", "heartbeat", cur+500, 0, "", true); v != gateKeepCurrent {
		t.Fatalf("verdict %v", v)
	}
	if got := globalConfigStore.Version(); got != cur {
		t.Fatalf("the counter moved to v%d with no durable reservation behind it", got)
	}
	if code, resp := postPublishRelease(t, `{}`); code == http.StatusOK || globalConfigStore.Version() != cur {
		t.Fatalf("a release whose reservation is not durable must publish nothing; got %d %v, counter v%d",
			code, resp, globalConfigStore.Version())
	}
	// The disk is back: the next report from that node reserves.
	haWritePublishGate = prevW
	publishGateDecide("dp-far", "heartbeat", cur+500, 0, "", true)
	if got := globalConfigStore.Version(); got <= cur+500 {
		t.Fatalf("the reservation must be retried once it can be saved; counter still v%d", got)
	}
}

// M1 — a reservation is durable the moment it is made, the counter only with
// the next commit: a restart in between must not issue a reserved number.
func TestReview4_RestartHonoursReservationsBeforeTheFirstCommit(t *testing.T) {
	promotedPair(t)
	cur := globalConfigStore.Version()
	far := cur + 500
	dpGetConfig(t, far)
	// "restart" before any commit persisted the raised counter
	globalConfigStore.mu.Lock()
	globalConfigStore.version = cur
	globalConfigStore.mu.Unlock()
	reloadPublishGateForTest()
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatal(err)
	}
	if got := globalConfigStore.Version(); got <= far || inRanges(publishGateSnapshot().ForeignRanges, got) {
		t.Fatalf("after a restart this node issued v%d, a number reserved for another lineage (reported v%d)", got, far)
	}
}

// M4 (the reviewer's TestZZR4_ForeignLineageOvertakenByOrdinaryCommits) — an
// other-lineage report is not a hold, so ordinary commits went on one by one,
// straight through that lineage's numbers; an unrecorded node of that lineage
// was then served.
func TestReview4_OrdinaryCommitsNeverWalkThroughAnotherLineage(t *testing.T) {
	promotedPair(t)
	cur := globalConfigStore.Version()
	far := cur + 20
	if unchanged, _, _ := dpGetConfig(t, far); !unchanged {
		t.Fatal("setup: the other-lineage node must be kept")
	}
	if ok, why := haPublishAuthorized(); !ok {
		t.Fatalf("setup: writes refused: %s", why)
	}
	if got := globalConfigStore.Version(); got <= far {
		t.Fatalf("the counter (v%d) must be raised above the other lineage's version (v%d)", got, far)
	}
	for i := 0; i < 30; i++ {
		if err := publishCurrentConfigSnapshot(); err != nil {
			t.Fatal(err)
		}
	}
	if unchanged, snap, err := dpGetConfig(t, far-5); err != nil || !unchanged {
		t.Fatalf("OVERWRITE: an unrecorded other-lineage node at v%d was served v%d (err=%v)", far-5, snap.Version, err)
	}
	// A consistent node on a version this node issued is still served.
	if unchanged, _, err := dpGetConfig(t, cur); err != nil || unchanged {
		t.Fatalf("a node on this node's own v%d must be served (unchanged=%v err=%v)", cur, unchanged, err)
	}
}

// M4 — the recorded lineage moves on, beyond what was reserved: reserve again.
func TestReview4_OtherLineageMovingOnIsReservedAgain(t *testing.T) {
	promotedPair(t)
	enrollGateNodes("dp-far")
	far := globalConfigStore.Version() + 500
	publishGateDecide("dp-far", "heartbeat", far, 0, "", true)
	further := globalConfigStore.Version() + 7*haPromotionVersionJump
	if v := publishGateDecide("dp-far", "heartbeat", further, 0, "", true); v != gateKeepCurrent {
		t.Fatalf("verdict %v", v)
	}
	if got := globalConfigStore.Version(); got <= further {
		t.Fatalf("the counter (v%d) is not above the lineage's new version (v%d)", got, further)
	}
	if unchanged, snap, err := dpGetConfig(t, further-5); err != nil || !unchanged {
		t.Fatalf("OVERWRITE: an unrecorded other-lineage node at v%d was served v%d (err=%v)", further-5, snap.Version, err)
	}
}

// M3 (the reviewer's TestZZR4_UnreadableReleaseDropsKnownGaps) — releasing an
// unreadable gate dropped EVERY gap, this promotion's own included. Only the
// synthetic "everything is unaccounted for" gap goes.
func TestReview4_UnreadableReleaseDropsOnlyTheSyntheticGap(t *testing.T) {
	promotedPair(t)
	cur := globalConfigStore.Version()
	resetPublishGateForTest()
	setInheritedPublishGate(&publishGateState{Armed: true, Held: true, Unreadable: true,
		Gaps: []publishGateGap{{Above: 0, Below: gateWatermark + 1, Synthetic: true}}})
	if !armPublishGate(cur, cur+1000, 99, 0) {
		t.Fatal("arm")
	}
	globalConfigStore.raiseVersionAtLeast(cur + 1000) // as a real promotion's jump does
	if code, resp := postPublishRelease(t, `{"force":true}`); code != http.StatusOK {
		t.Fatalf("release = %d %v", code, resp)
	}
	st := publishGateSnapshot()
	if len(st.Gaps) != 1 || st.Gaps[0].Synthetic || st.Gaps[0].Above != cur || st.Unreadable {
		t.Fatalf("the release must drop the synthetic gap and only that one; got %+v (unreadable=%v)", st.Gaps, st.Unreadable)
	}
	// A node on the previous leader's unreplicated version (inside THIS promotion's gap).
	if unchanged, snap, err := dpGetConfig(t, cur+5); err != nil || !unchanged {
		t.Fatalf("ROLLBACK: a node at v%d inside this promotion's own gap was served v%d after an unreadable release", cur+5, snap.Version)
	}
	// What the operator accepted — the versions the lost bounds covered — is served.
	if unchanged, _, err := dpGetConfig(t, 100); err != nil || unchanged {
		t.Fatalf("a node inside the released synthetic gap must be served (unchanged=%v err=%v)", unchanged, err)
	}
}

// M2 (the reviewer's TestZZR4_ConcurrentCommitPoisonsForeignRange) — the range
// was bounded by Version() read AFTER the publish, which can include a commit
// that landed concurrently: a version this node issued and served was then
// classified as another lineage's.
func TestReview4_ConcurrentCommitIsNotReservedAsAnotherLineage(t *testing.T) {
	promotedPair(t)
	cur := globalConfigStore.Version()
	far := cur + 500
	if unchanged, _, _ := dpGetConfig(t, far); !unchanged {
		t.Fatal("setup")
	}
	prevHook := configPublishBeforeCommit
	t.Cleanup(func() { configPublishBeforeCommit = prevHook })
	var inner int64
	configPublishBeforeCommit = func() {
		if inner == 0 {
			inner = -1
			configPublishBeforeCommit = prevHook
			if err := globalConfigStore.UpdateFrom(CurrentConfigSnapshot); err != nil {
				t.Fatal(err)
			}
			inner = globalConfigStore.Version()
		}
	}
	if code, resp := postPublishRelease(t, `{}`); code != http.StatusOK {
		t.Fatalf("release = %d %v", code, resp)
	}
	st := publishGateSnapshot()
	if inner <= 0 || inRanges(st.ForeignRanges, inner) {
		t.Fatalf("v%d, a version this node issued, is inside a range reserved for another lineage: %+v", inner, st.ForeignRanges)
	}
	// A consistent node that fetched the concurrent commit.
	if unchanged, _, err := dpGetConfig(t, inner); err != nil || unchanged {
		t.Fatalf("MISCLASSIFIED: a node at v%d, a version this control plane issued and served, is kept as another lineage", inner)
	}
}

// Codex P1 — HASync read the committed configuration and the gate separately.
// An adoption between the two reads paired the pre-adoption configuration
// with the post-adoption gate, and the standby recorded that pair as its
// lineage.
func TestReview4_HASyncBundleIsAConsistentConfigAndGatePair(t *testing.T) {
	p, _ := heldPair(t)
	before := globalConfigStore.Version()
	done := make(chan struct{})
	ranBetween := false
	haBundleBetweenReads = func() {
		haBundleBetweenReads = nil
		go func() {
			reconcilePublishHoldOnce(context.Background()) // the adoption
			close(done)
		}()
		select {
		case <-done:
			ranBetween = true
		case <-time.After(300 * time.Millisecond): // it waits for the pair to be captured
		}
	}
	t.Cleanup(func() { haBundleBetweenReads = nil })
	p.h.mu.RLock()
	token := p.h.token
	p.h.mu.RUnlock()
	raw, err := standbyPoll(t, map[string]any{"token": token, "role": "standby"})
	if err != nil {
		t.Fatalf("HASync: %v", err)
	}
	<-done
	var bundle HAStateBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	if ranBetween {
		t.Error("an adoption ran between the bundle's configuration read and its gate read")
	}
	if bundle.Config.Version != before || bundle.PublishGate == nil || !bundle.PublishGate.Held || len(bundle.PublishGate.Evidence) != 1 {
		t.Fatalf("the bundle is not a consistent pair: configuration v%d (pre-adoption is v%d) with gate %+v",
			bundle.Config.Version, before, bundle.PublishGate)
	}
	if st := publishGateSnapshot(); st.Held || globalConfigStore.Version() <= before {
		t.Fatalf("setup: the adoption must complete once the pair is captured; got held=%v v%d", st.Held, globalConfigStore.Version())
	}
}

// Codex P2 — recordStandbySynced set the in-memory flag BEFORE its save, so a
// second HASync overlapping the first save skipped the save and was answered
// with a bundle while the record was not yet on disk.
func TestReview4_NoBundleLeavesBeforeTheSyncRecordIsDurable(t *testing.T) {
	tempHADir(t)
	restore := swapGlobalHA(t)
	t.Cleanup(func() { globalHA.Stop(); restore() })
	origStore := globalConfigStore
	t.Cleanup(func() { globalConfigStore = origStore; gcMarshalCache.reset(); gcDeltaRemainderCache.reset() })
	globalConfigStore = &ConfigStore{}
	gcMarshalCache.reset()
	gcDeltaRemainderCache.reset()
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"review4.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := globalHA.EnableAsLeader("cp-leader.example:50051", true); err != nil {
		t.Fatal(err)
	}
	token := globalHA.token

	entered, release := make(chan struct{}), make(chan struct{})
	saves := 0
	prevSave := haSaveStandbySynced
	t.Cleanup(func() { haSaveStandbySynced = prevSave })
	haSaveStandbySynced = func(cfg *haConfig) error {
		saves++ // serialized by the mutex under test; -race reports it otherwise
		if saves == 1 {
			close(entered)
			<-release
		}
		return prevSave(cfg)
	}
	poll := func(out chan<- error) {
		_, err := standbyPoll(t, map[string]any{"token": token, "role": "standby"})
		out <- err
	}
	first, second := make(chan error, 1), make(chan error, 1)
	go poll(first)
	<-entered // the first save is in progress and not durable
	go poll(second)
	select {
	case err := <-second:
		t.Fatalf("a second HASync was answered (err=%v) while the standby-sync record was not yet durable", err)
	case <-time.After(300 * time.Millisecond):
	}
	if cfg, err := loadHAConfig(); err == nil && cfg != nil && cfg.StandbySynced {
		t.Fatal("setup: the record must not be on disk yet")
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first HASync: %v", err)
	}
	if err := <-second; err != nil {
		t.Fatalf("second HASync: %v", err)
	}
	if cfg, err := loadHAConfig(); err != nil || cfg == nil || !cfg.StandbySynced {
		t.Fatalf("the record must be durable once a bundle has left; got %+v (err=%v)", cfg, err)
	}
	if saves != 1 {
		t.Errorf("the record was saved %d times, want once", saves)
	}
}

// LOW L1 — released reports of a node that is no longer enrolled, or is
// revoked, stayed in the gate for ever.
func TestReview4_ReleasedReportsOfRemovedNodesArePruned(t *testing.T) {
	promotedPair(t)
	enrollGateNodes("dp-kept", "dp-gone")
	far := globalConfigStore.Version() + 500
	publishGateDecide("dp-kept", "heartbeat", far, 0, "", true)
	publishGateDecide("dp-gone", "heartbeat", far+1, 0, "", true)
	if code, resp := postPublishRelease(t, `{}`); code != http.StatusOK {
		t.Fatalf("release = %d %v", code, resp)
	}
	if st := publishGateSnapshot(); len(st.Released) != 2 {
		t.Fatalf("setup: both reports must be recorded as released; got %+v", st.Released)
	}
	if err := globalClusterStore.RevokeNode("dp-gone", "test", "decommissioned"); err != nil {
		t.Fatal(err)
	}
	publishGateDecide("dp-kept", "heartbeat", far, 0, "", true) // any decision prunes
	st := publishGateSnapshot()
	if len(st.Released) != 1 || st.Released[0].Node != "dp-kept" {
		t.Fatalf("a revoked node's released report must be pruned; got %+v", st.Released)
	}
}

// LOW L2 — reserved ranges that touch or overlap are one range, and the list
// is bounded; joining never un-reserves a version.
func TestReview4_ReservedRangesAreMergedAndBounded(t *testing.T) {
	got := mergeRanges([]publishGateGap{{Above: 50, Below: 60}, {Above: 10, Below: 20}, {Above: 15, Below: 30}, {Above: 29, Below: 40}})
	if len(got) != 2 || got[0].Above != 10 || got[0].Below != 40 || got[1].Above != 50 || got[1].Below != 60 {
		t.Fatalf("overlapping and touching ranges must merge; got %+v", got)
	}
	var many []publishGateGap
	for i := int64(0); i < 3*maxForeignRanges; i++ {
		many = append(many, publishGateGap{Above: i * 100, Below: i*100 + 10})
	}
	bounded := mergeRanges(append([]publishGateGap(nil), many...))
	if len(bounded) > maxForeignRanges {
		t.Fatalf("the list is unbounded: %d ranges (max %d)", len(bounded), maxForeignRanges)
	}
	for i := range many {
		if !inRanges(bounded, many[i].Above+5) {
			t.Fatalf("bounding the list un-reserved v%d", many[i].Above+5)
		}
	}

	// Through the gate: two nodes of one other lineage make ONE range.
	promotedPair(t)
	enrollGateNodes("dp-a", "dp-b")
	far := globalConfigStore.Version() + 500
	publishGateDecide("dp-a", "heartbeat", far, 0, "", true)
	publishGateDecide("dp-b", "heartbeat", globalConfigStore.Version()+900, 0, "", true)
	if st := publishGateSnapshot(); len(st.ForeignRanges) != 1 {
		t.Fatalf("adjacent reservations must be one range; got %+v", st.ForeignRanges)
	}
}

// LOW L3 — the HA status showed neither the released reports nor the ranges
// reserved for another lineage, so an operator could not see why a node is
// served or kept.
func TestReview4_StatusShowsReleasedReportsAndReservedRanges(t *testing.T) {
	promotedPair(t)
	enrollGateNodes("dp-far")
	publishGateDecide("dp-far", "heartbeat", globalConfigStore.Version()+500, 0, "", true)
	gate, _ := haStatusJSON(t)["publish_gate"].(map[string]any)
	if ranges, _ := gate["other_lineage_ranges"].([]any); len(ranges) != 1 {
		t.Fatalf("the reserved range must be shown; got %v", gate["other_lineage_ranges"])
	}
	if code, resp := postPublishRelease(t, `{}`); code != http.StatusOK {
		t.Fatalf("release = %d %v", code, resp)
	}
	gate, _ = haStatusJSON(t)["publish_gate"].(map[string]any)
	if rel, _ := gate["released_reports"].([]any); len(rel) != 1 {
		t.Fatalf("the released report must be shown; got %v", gate["released_reports"])
	}
}

// LOW L4 — the state releasePublishHold returns shared slices with the live
// gate, on the early return as well.
func TestReview4_ReleaseReturnsACopyOfTheGate(t *testing.T) {
	promotedPair(t)
	_, st, err := releasePublishHold("test") // nothing to release: the early return
	if err != nil || len(st.Gaps) == 0 {
		t.Fatalf("setup: %v %+v", err, st)
	}
	st.Gaps[0].Above = -1
	if live := publishGateSnapshot(); live.Gaps[0].Above == -1 {
		t.Fatal("the early return shares its gaps with the live gate")
	}

	enrollGateNodes("dp-far")
	publishGateDecide("dp-far", "heartbeat", globalConfigStore.Version()+500, 0, "", true)
	_, st, err = releasePublishHold("test")
	if err != nil || len(st.Released) != 1 || len(st.ForeignRanges) == 0 {
		t.Fatalf("release: %v %+v", err, st)
	}
	st.Released[0].Node, st.ForeignRanges[0].Below, st.Gaps[0].Above = "edited", -1, -1
	live := publishGateSnapshot()
	if live.Released[0].Node == "edited" || live.ForeignRanges[0].Below == -1 || live.Gaps[0].Above == -1 {
		t.Fatalf("the returned state shares slices with the live gate: %+v", live)
	}
}

// The arming floor: a promotion that inherits reserved ranges numbers its
// first own version above them.
func TestReview4_PromotionFloorClearsInheritedReservedRanges(t *testing.T) {
	promotedPair(t)
	resetPublishGateForTest()
	top := globalConfigStore.Version() + 50_000_000
	setInheritedPublishGate(&publishGateState{Armed: true, ForeignRanges: []publishGateGap{{Above: 10, Below: top}}})
	a := haTopologySource().beginPublishGateArming()
	if a.raised < top {
		t.Fatalf("the promotion's version floor (%d) is inside an inherited reserved range (below %d)", a.raised, top)
	}
	globalConfigStore.markedCommitVersion()
	globalConfigStore.revertVersionRaise(a.prev, a.raised)
}

// Follow-up — a version a data plane reports must not move this node's
// counter without bound: one compromised enrolled node reporting a version
// near MaxInt64 would push the counter to the top (or wrap it), and the fleet
// would stop taking configuration.
func TestReview4_ImplausibleReportMovesNoCounter(t *testing.T) {
	promotedPair(t)
	enrollGateNodes("dp-evil")
	cur := globalConfigStore.Version()
	huge := int64(math.MaxInt64 - 10)
	v, page, _ := publishGateDecideLocked("dp-evil", "heartbeat", huge, 0, "", true)
	if v != gateKeepCurrent {
		t.Fatalf("the node must be kept on its configuration; verdict %v", v)
	}
	if got := globalConfigStore.Version(); got != cur {
		t.Fatalf("a data plane's report of v%d moved the version counter from v%d to v%d", huge, cur, got)
	}
	st := publishGateSnapshot()
	if len(st.Foreign) != 1 || st.Foreign[0].Node != "dp-evil" || !st.Foreign[0].Implausible || st.Held || len(st.ForeignRanges) != 0 {
		t.Fatalf("the node must be recorded as implausible, with no hold and no reservation; got %+v", st)
	}
	if !strings.Contains(page, "dp-evil") || !strings.Contains(page, "implausibly") {
		t.Fatalf("the implausible report must be paged with the node; got %q", page)
	}
	// Ordinary commits go on, at sane numbers, and consistent nodes are served.
	if err := publishCurrentConfigSnapshot(); err != nil || globalConfigStore.Version() != cur+1 {
		t.Fatalf("the next commit must be v%d; got v%d (err=%v)", cur+1, globalConfigStore.Version(), err)
	}
	if unchanged, _, err := dpGetConfig(t, cur); err != nil || unchanged {
		t.Fatalf("a consistent node must still be served (unchanged=%v err=%v)", unchanged, err)
	}
}

// Follow-up — the budget is cumulative: neither one node's repeated,
// increasing reports nor many nodes can walk the counter past it.
func TestReview4_RepeatedReportsCannotWalkTheCounter(t *testing.T) {
	promotedPair(t)
	enrollGateNodes("dp-walk", "dp-walk-2")
	start := globalConfigStore.Version()
	for i := 0; i < 200; i++ {
		node := "dp-walk"
		if i%2 == 1 {
			node = "dp-walk-2"
		}
		k := globalConfigStore.Version() + haPromotionVersionJump/2 // always a little above the counter
		if v := publishGateDecide(node, "heartbeat", k, 0, "", true); v != gateKeepCurrent {
			t.Fatalf("report %d: verdict %v", i, v)
		}
	}
	if moved := globalConfigStore.Version() - start; moved <= 0 || moved > maxForeignReservationSpan {
		t.Fatalf("data-plane reports moved the counter by %d (budget %d)", moved, maxForeignReservationSpan)
	}
	if st := publishGateSnapshot(); st.ForeignRaised > maxForeignReservationSpan || !st.Foreign[0].Implausible {
		t.Fatalf("the budget must be spent and the nodes marked implausible; got raised=%d %+v", st.ForeignRaised, st.Foreign)
	}
}

// Follow-up — a release is never stuck on an implausible entry: it resolves
// it, audited, and publishes at a sane version.
func TestReview4_ReleaseWithAnImplausibleEntryPublishesAtASaneVersion(t *testing.T) {
	promotedPair(t)
	enrollGateNodes("dp-evil", "dp-far")
	cur := globalConfigStore.Version()
	publishGateDecide("dp-far", "heartbeat", cur+500, 0, "", true)
	publishGateDecide("dp-evil", "heartbeat", math.MaxInt64-10, 0, "", true)
	before := globalConfigStore.Version()
	code, resp := postPublishRelease(t, `{}`)
	if code != http.StatusOK || resp["released"] != true {
		t.Fatalf("release = %d %v", code, resp)
	}
	if got := globalConfigStore.Version(); got != before+1 {
		t.Fatalf("the release published v%d, want v%d (the counter was v%d)", got, before+1, before)
	}
	if nodes, _ := resp["implausible_nodes"].([]any); len(nodes) != 1 || nodes[0] != "dp-evil" {
		t.Fatalf("the response must name the implausible node; got %v", resp["implausible_nodes"])
	}
	st := publishGateSnapshot()
	if len(st.Foreign) != 0 || len(st.Released) != 2 {
		t.Fatalf("both entries must be resolved; got foreign=%+v released=%+v", st.Foreign, st.Released)
	}
	if d := findAuditEntry(t, "cluster.ha-publish-release", "self").Detail; !strings.Contains(d, "dp-evil") ||
		!strings.Contains(d, "re-enrolment or a wipe") {
		t.Fatalf("the audit entry must record the implausible node and its remedy; got %q", d)
	}
}

// Follow-up — version arithmetic refuses instead of wrapping, for the jump
// and the reservation alike.
func TestReview4_VersionArithmeticNeverWraps(t *testing.T) {
	for _, c := range []struct {
		a, b int64
		ok   bool
	}{
		{10, 5, true}, {math.MaxInt64 - 10, haPromotionVersionJump, false}, {math.MaxInt64 - 2, 1, true},
		{math.MaxInt64 - 1, 1, false}, {math.MaxInt64, 0, false}, {-1, 1, false}, {1, -1, false},
	} {
		if sum, ok := versionPlus(c.a, c.b); ok != c.ok || (ok && sum != c.a+c.b) || (!ok && sum != 0) {
			t.Errorf("versionPlus(%d, %d) = %d, %v; want ok=%v", c.a, c.b, sum, ok, c.ok)
		}
	}
	promotedPair(t)
	cur := globalConfigStore.Version()
	publishGate.mu.Lock()
	for _, target := range []int64{math.MaxInt64, math.MaxInt64 - 1, -5} {
		if reserveVersionsLocked(target) {
			t.Errorf("a reservation up to v%d was accepted", target)
		}
	}
	publishGate.mu.Unlock()
	if got := globalConfigStore.Version(); got != cur {
		t.Fatalf("the counter moved from v%d to v%d", cur, got)
	}
	// The promotion floor: inherited values near the top bound nothing, and
	// the jump itself never wraps.
	resetPublishGateForTest()
	setInheritedPublishGate(&publishGateState{Armed: true,
		Foreign:       []publishGateEvidence{{Node: "dp-evil", Version: math.MaxInt64 - 10, Implausible: true}, {Node: "ip:x", Version: math.MaxInt64 - 3}},
		ForeignRanges: []publishGateGap{{Above: 10, Below: math.MaxInt64 - 5}}})
	a := haTopologySource().beginPublishGateArming()
	if a.raised <= 0 || a.raised > cur+2*haPromotionVersionJump {
		t.Fatalf("the promotion's version floor is v%d (the counter was v%d)", a.raised, cur)
	}
	globalConfigStore.markedCommitVersion()
	globalConfigStore.revertVersionRaise(a.prev, a.raised)
}
