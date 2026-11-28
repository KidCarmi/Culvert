package main

// ha_review_fixes_test.go — regressions for the review of ADR-0064's first
// implementation. Each test names the defect it pins.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writePreservedForTest(t *testing.T, rec *haPreservedSnapshot) {
	t.Helper()
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(haPreservedSnapshotPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// BLOCKER — reconciliation adopted the STALE side on a double failover.
//
// A commits v4245 (data planes apply it) and crashes; B promotes with
// watermark 4242 and holds on the node at v4245. A returns, PRESERVES v4245,
// syncs from B and inherits the hold. B crashes; A promotes and inherits hold
// and evidence. B rejoins and offers ITS preserved snapshot: a far higher
// version, an older term, and exactly the content A already distributes. It
// used to be adopted — numerically newer, lineage "older" — and the node at
// v4245 was rolled back. The right answer is A's OWN preserved v4245.
func TestReview_DoubleFailoverAdoptsOnlyTheLineageThatIssuedTheEvidence(t *testing.T) {
	p := promotedPair(t) // stands in for B's leadership: W=4242, hold below
	if unchanged, _, _ := dpGetConfig(t, reconAhead); !unchanged {
		t.Fatal("setup: hold")
	}
	inherited := publishGateForBundle()
	firstGap := inherited.Gaps[0]
	own := previousLeaderPreserved(t) // what this node committed in its EARLIER leadership: v4245, term 7

	// The second failover: this node (now "A") promotes at term 9, having
	// replicated everything the previous leader had.
	cur := globalConfigStore.Version()
	p.h.mu.Lock()
	p.h.term = 9
	p.h.mu.Unlock()
	resetPublishGateForTest()
	setInheritedPublishGate(inherited)
	if !armPublishGate(cur, cur+haPromotionVersionJump, 9, 0) {
		t.Fatal("setup: arm")
	}
	if st := publishGateSnapshot(); !st.Held || len(st.Gaps) != 2 {
		t.Fatalf("setup: the second leader must inherit the hold and both gaps; got %+v", st)
	}

	// The previous leader rejoins and offers its preserved snapshot: this
	// node's own content, at a much higher version, from an older term.
	stale := &haPreservedSnapshot{Version: cur, Term: 8, Snapshot: globalConfigStore.Get()}
	haFetchPeerSnapshot = func(context.Context) (*haPreservedSnapshot, error) { return stale, nil }

	// Without this node's own preserved state there is nothing verifiable.
	if reconcilePublishHoldOnce(context.Background()) {
		_, names := servedRuleNames(t, reconAhead)
		t.Fatalf("adopted the STALE side: the node at v%d was rolled back to rules [%s]", reconAhead, names)
	}
	if note := publishGateSnapshot().ReconcileNote; !strings.Contains(note, "already distributes") && !strings.Contains(note, "not from the lineage") {
		t.Errorf("the refusal must say why; got %q", note)
	}
	if unchanged, _, _ := dpGetConfig(t, reconAhead); !unchanged {
		t.Fatal("the node that is ahead was rolled back")
	}

	// With it, the hold reconciles — from the lineage that issued v4245.
	writePreservedForTest(t, own)
	if !reconcilePublishHoldOnce(context.Background()) {
		t.Fatalf("this node's own preserved v%d must be adopted; note=%q", reconAhead, publishGateSnapshot().ReconcileNote)
	}
	if v, names := servedRuleNames(t, reconAhead); v <= reconAhead || !strings.Contains(names, reconNewerRule) {
		t.Fatalf("served v%d [%s]; want the adopted configuration with %q", v, names, reconNewerRule)
	}
	// Inherited gaps are kept: only what the adopted lineage proves is closed.
	st := publishGateSnapshot()
	if len(st.Gaps) != 2 || st.Gaps[0].Above != reconAhead || st.Gaps[0].Below != firstGap.Below {
		t.Fatalf("gaps after adoption = %+v; want the first shrunk to (%d, %d) and the second kept", st.Gaps, reconAhead, firstGap.Below)
	}
	if unchanged, _, _ := dpGetConfig(t, reconAhead+1); !unchanged {
		t.Fatal("a straggler above the adopted version, inside the same gap, was rolled back")
	}
}

// HIGH — the gate was armed in a deferred call AFTER the leader role became
// visible, so a data plane polling in that window was served unarmed. It is
// now armed and persisted before the role is taken.
func TestReview_GateIsArmedAndDurableBeforeTheLeaderRoleIsVisible(t *testing.T) {
	p := newEligPair(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()

	// When the gate FIRST reached the disk (the racing data plane below makes
	// it be saved again later, so the file's own mtime says nothing).
	var firstGateWrite atomic.Int64
	prevWrite := haWritePublishGate
	haWritePublishGate = func(path string, data []byte) error {
		err := prevWrite(path, data)
		if info, serr := os.Stat(path); err == nil && serr == nil {
			// The file's own mtime, not time.Now(): file times come from the
			// kernel's coarse clock, and the comparison below is with one.
			firstGateWrite.CompareAndSwap(0, info.ModTime().UnixNano())
		}
		return err
	}
	t.Cleanup(func() { haWritePublishGate = prevWrite })

	// A data plane ahead of the standby polls continuously across the promotion.
	var served atomic.Int32
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if !p.h.IsLeader() {
				continue
			}
			if publishGateDecide("ip:racing-data-plane", "get_config", gateWatermark+1, 0, "", true) == gateServe {
				served.Add(1)
			}
		}
	}()
	promoted := p.outage(haStandbyMaxFail)
	time.Sleep(50 * time.Millisecond)
	close(stop)
	<-done
	if !promoted {
		t.Fatal("setup: promote")
	}
	if n := served.Load(); n != 0 {
		t.Fatalf("a data plane ahead of the promoted node was served %d time(s) in the window before the gate was armed", n)
	}
	// Durable before visible: the gate was on disk before the HA config that
	// records the leader role was written, and that config records the gate.
	cfgInfo, cerr := os.Stat(haConfigPath())
	if cerr != nil {
		t.Fatalf("stat: %v", cerr)
	}
	if first := firstGateWrite.Load(); first == 0 || first > cfgInfo.ModTime().UnixNano() {
		t.Errorf("the gate was first persisted at %d, after the leader role was recorded (%d)", first, cfgInfo.ModTime().UnixNano())
	}
	if cfg, err := loadHAConfig(); err != nil || !cfg.PublishGateArmed {
		t.Errorf("the HA config must record the armed gate; got %+v err=%v", cfg, err)
	}
}

// MEDIUM a — gate persistence failed open: an unreadable or missing gate
// file on a promoted node must hold publication.
func TestReview_GatePersistenceFailsClosed(t *testing.T) {
	for _, damage := range []string{"corrupt", "missing"} {
		promotedPair(t)
		if damage == "corrupt" {
			if err := os.WriteFile(haPublishGatePath(), []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Remove(haPublishGatePath()); err != nil {
			t.Fatal(err)
		}
		publishGate.mu.Lock() // the restart
		publishGate.st, publishGate.loadedFrom, publishGate.alerted = publishGateState{}, "", false
		publishGate.mu.Unlock()

		st := publishGateSnapshot()
		if !st.Armed || !st.Held || !st.Unreadable {
			t.Fatalf("%s gate file on a promoted node: got %+v, want armed + held (fail closed)", damage, st)
		}
		if ok, why := haPublishAuthorized(); ok || !strings.Contains(why, "missing or unreadable") {
			t.Fatalf("%s: publishing must not be authorized; ok=%v why=%q", damage, ok, why)
		}
		if unchanged, _, _ := dpGetConfig(t, gateWatermark+1); !unchanged {
			t.Fatalf("%s: a data plane was served with no bounds to check it against", damage)
		}
		if gate, _ := haStatusJSON(t)["publish_gate"].(map[string]any); gate["state_unreadable"] != true {
			t.Errorf("%s: the status must say the gate state is unreadable; got %v", damage, gate)
		}
		// The operator's release is the way out.
		if code, resp := postPublishRelease(t, `{"force":true}`); code != http.StatusOK || resp["released"] != true {
			t.Fatalf("%s: release = %d %v", damage, code, resp)
		}
	}
}

// MEDIUM a — a missing gate file on a node that was never promoted is no gate.
func TestReview_NoGateOnANeverPromotedNode(t *testing.T) {
	isolateEligGlobals(t)
	if st := publishGateSnapshot(); st.Armed {
		t.Fatalf("a node that was never promoted has no gate; got %+v", st)
	}
}

// MEDIUM a / HIGH — a promotion whose gate cannot be persisted does not proceed.
func TestReview_PromotionDoesNotProceedOnANonDurableGate(t *testing.T) {
	p := newEligPair(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	prev := haWritePublishGate
	haWritePublishGate = func(string, []byte) error { return errors.New("disk full") }
	t.Cleanup(func() { haWritePublishGate = prev })
	if p.outage(haStandbyMaxFail) || p.h.IsLeader() {
		t.Fatal("the node took the leader role on a gate that is not durable")
	}
	haWritePublishGate = prev
	if !p.outage(1) || !p.h.IsLeader() {
		t.Fatal("the promotion must succeed once the gate can be persisted")
	}
}

// MEDIUM a — a hold that cannot be saved stays in force, is retried and is reported.
func TestReview_HoldThatCannotBeSavedIsKeptRetriedAndReported(t *testing.T) {
	promotedPair(t)
	prev := haWritePublishGate
	haWritePublishGate = func(string, []byte) error { return errors.New("disk full") }
	t.Cleanup(func() { haWritePublishGate = prev })
	if unchanged, _, _ := dpGetConfig(t, gateWatermark+1); !unchanged {
		t.Fatal("the hold must take effect in memory")
	}
	if gate, _ := haStatusJSON(t)["publish_gate"].(map[string]any); gate["held"] != true || gate["durable"] != false {
		t.Fatalf("status must report the hold as not durable; got %v", gate)
	}
	haWritePublishGate = prev
	dpGetConfig(t, gateWatermark+1) // any later use retries the save
	if gate, _ := haStatusJSON(t)["publish_gate"].(map[string]any); gate["durable"] != true {
		t.Fatalf("the save must be retried; got %v", gate)
	}
	data, err := os.ReadFile(haPublishGatePath())
	if err != nil || !strings.Contains(string(data), `"held": true`) {
		t.Fatalf("the hold is not on disk after the retry (err=%v)", err)
	}
}

// Codex P1-1 — the watermark was the highest version SEEN in a bundle, which
// is advanced before the apply. A bundle that failed to apply left the content
// one version behind the counter, and a data plane on that version was treated
// as consistent and rolled back.
func TestReview_WatermarkIsTheAppliedVersionNotTheSeenOne(t *testing.T) {
	p := promotedPairWith(t, func(p *eligPair) {
		// After the good sync (v4242): a v4243 bundle that this standby REFUSES.
		refused := eligBundleVersion(t, []PolicyRule{subjectMatchRule("ha-review-unenforceable")}, gateWatermark+1)
		p.leader.serve(refused)
		p.s.guardedTick()
		if got := replicatedLeaderConfigVersion.Load(); got != gateWatermark+1 {
			t.Fatalf("setup: the seen-version floor must have advanced to %d, got %d", gateWatermark+1, got)
		}
	})
	_ = p
	st := publishGateSnapshot()
	if st.Watermark != gateWatermark {
		t.Fatalf("watermark = v%d, want the last APPLIED version v%d", st.Watermark, gateWatermark)
	}
	if unchanged, snap, _ := dpGetConfig(t, gateWatermark+1); !unchanged {
		t.Fatalf("ROLLBACK: a data plane at v%d (which this node only saw, never applied) was handed v%d", gateWatermark+1, snap.Version)
	}
}

// Codex P1-2 — an unauthenticated caller could force a durable hold with a
// version claim. Evidence is taken only from an authenticated enrolled node;
// the bootstrap read path keeps working and its claim is ignored.
func TestReview_UnauthenticatedVersionClaimCannotHoldPublication(t *testing.T) {
	promotedPair(t)
	gateCallerIdentity = func(context.Context) (string, bool) { return "", false } // no client certificate
	unchanged, snap, err := dpGetConfig(t, gateWatermark+1)
	if err != nil || unchanged || snap.Version == 0 {
		t.Fatalf("the bootstrap read path must keep working (unchanged=%v err=%v)", unchanged, err)
	}
	if reply := dpGetConfigDelta(t, gateWatermark+2); reply.Mode == "unchanged" && reply.TargetVersion == gateWatermark+2 {
		t.Fatal("an unauthenticated claim was honoured on the delta path")
	}
	st := publishGateSnapshot()
	if st.Held || len(st.Evidence) != 0 || len(st.Foreign) != 0 {
		t.Fatalf("an unauthenticated version claim was recorded as evidence: %+v", st)
	}
	if w := haGateRequest(http.MethodPost, "/api/policy"); w.Code != http.StatusTeapot {
		t.Fatalf("an unauthenticated caller blocked admin writes: %d", w.Code)
	}
}

// LOW — a promotion that fails before it commits anything leaves the version
// counter where it was.
func TestReview_FailedPromotionLeavesNoVersionJump(t *testing.T) {
	p := newEligPair(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	p.h.mu.Lock()
	p.h.pc.onPromote = func() error { return errors.New("listener: address in use") } // fails before any publish
	p.h.mu.Unlock()
	before := globalConfigStore.Version()
	if p.outage(haStandbyMaxFail) {
		t.Fatal("setup: the promotion must fail")
	}
	if got := globalConfigStore.Version(); got != before {
		t.Fatalf("a failed promotion moved the version counter from v%d to v%d", before, got)
	}
	if publishGateSnapshot().Armed {
		t.Fatal("a failed promotion left a gate armed")
	}
}

// LOW — a standby's poll is evidence only while it is fresh.
func TestReview_StaleStandbyPollIsNotEvidence(t *testing.T) {
	newRevalFixture(t, revalStandby)
	legacyAuthority.mu.Lock()
	legacyAuthority.standbyPollAt = time.Now().Add(-haStandbyPollFreshness - time.Second)
	legacyAuthority.mu.Unlock()
	if resumeLeadershipAttempt() || globalHA.IsLeader() {
		t.Fatal("a poll from before the freshness window established authority")
	}
	// A fresh one does, and the evidence is spent once the resume ends.
	legacyAuthority.mu.Lock()
	legacyAuthority.standbyPollAt = time.Now()
	legacyAuthority.mu.Unlock()
	if !resumeLeadershipAttempt() || !globalHA.IsLeader() {
		t.Fatal("control: a fresh poll must establish authority")
	}
	legacyAuthority.mu.Lock()
	spent := legacyAuthority.standbyPollAt.IsZero()
	legacyAuthority.mu.Unlock()
	if !spent {
		t.Error("the evidence must be reset when the resume attempt ends")
	}
}

// LOW — a SIGHUP reload changes distributed configuration and obeys the same
// hold as an admin write. The reload callback is an inline closure, so this
// pins the wiring at the source.
func TestReview_SighupReloadConsultsTheWriteHold(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	at := strings.Index(body, "newSighupReloader(sighup, func() {")
	if at < 0 {
		t.Fatal("the SIGHUP reload callback moved: update this wall")
	}
	end := strings.Index(body[at:], "applyHotReload(")
	if end < 0 || !strings.Contains(body[at:at+end], "haWriteHold()") {
		t.Fatal("the SIGHUP reload applies configuration without consulting haWriteHold")
	}
}

// A blocklist fingerprint match is not lineage. The data planes' reported
// fingerprint covers only the blocklist, so a candidate OUTSIDE the evidence's
// gap whose blocklist matches the ahead node's — but whose policy is older —
// must not be adopted: that would roll the ahead node back.
func TestReview_BlocklistFingerprintAloneDoesNotBindACandidateToTheLineage(t *testing.T) {
	heldPair(t)
	st := publishGateSnapshot()
	if len(st.Gaps) == 0 {
		t.Fatal("setup: a gap")
	}
	older := previousLeaderPreserved(t)
	older.Snapshot.PolicyRules = older.Snapshot.PolicyRules[:len(older.Snapshot.PolicyRules)-1] // no newer rule
	older.Snapshot.PolicyRules = append(older.Snapshot.PolicyRules,
		PolicyRule{Priority: 3, Name: "ha-recon-older-only", DestFQDN: "older.ha-recon.example", Action: ActionBlockPage})
	older.Version = st.Gaps[0].Above // below the gap: not from the lineage that issued v4245
	older.Snapshot.Version = older.Version
	fp := blocklistSyncedFingerprint(older.Snapshot.BlockedHosts)
	publishGate.mu.Lock()
	for i := range publishGate.st.Evidence {
		publishGate.st.Evidence[i].SyncedFP = fp // the ahead node states the very same blocklist
	}
	publishGate.mu.Unlock()
	haFetchPeerSnapshot = func(context.Context) (*haPreservedSnapshot, error) { return older, nil }

	if reconcilePublishHoldOnce(context.Background()) {
		_, names := servedRuleNames(t, reconAhead)
		t.Fatalf("adopted an older snapshot on a blocklist fingerprint match: the node at v%d was rolled back to rules [%s]", reconAhead, names)
	}
	if note := publishGateSnapshot().ReconcileNote; !strings.Contains(note, "not from the lineage") {
		t.Errorf("the refusal must name the lineage; got %q", note)
	}
	if unchanged, _, _ := dpGetConfig(t, reconAhead); !unchanged {
		t.Fatal("the node that is ahead was rolled back")
	}
}
