package main

// ADR-0064 part D6b: the publication gate's armed state, triggers and disarm.

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/pubgate"
)

// freshPublicationGate gives the test a fresh live store, and so its own gate.
func freshPublicationGate(t *testing.T) *publicationGate {
	t.Helper()
	orig := globalConfigStore
	globalConfigStore = &ConfigStore{}
	t.Cleanup(func() { globalConfigStore = orig })
	return livePublicationGate()
}

// gateLeader fixes whether this node is the HA leader for the gate.
func gateLeader(t *testing.T, leader bool) {
	t.Helper()
	orig := publicationGateLeader
	publicationGateLeader = func() bool { return leader }
	t.Cleanup(func() { publicationGateLeader = orig })
}

// gateEnrolled fixes the enrolled node IDs.
func gateEnrolled(t *testing.T, ids ...string) {
	t.Helper()
	orig := enrolledNodeIDs
	enrolledNodeIDs = func() []string { return ids }
	t.Cleanup(func() { enrolledNodeIDs = orig })
}

func readGate(t *testing.T, dir string) pubgate.State {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, haPublishGateFile))
	if err != nil {
		t.Fatal(err)
	}
	st, err := pubgate.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// Every promotion arms the gate, durably before its first commit: onPromote
// runs after the epoch commit and already finds it armed on disk, for the
// promotion's own lineage, audited.
func TestPublishGate_PromotionArmsDurablyBeforeItsFirstCommit(t *testing.T) {
	promotionFixture(t)
	var during pubgate.State
	var lineage ancestry.Lineage
	h := standbyWith(func() error {
		during, lineage = readGate(t, dataDir), globalConfigStore.lineage
		return nil
	})
	if err := h.promote("test"); err != nil || !h.IsLeader() {
		t.Fatalf("not promoted: %v", err)
	}
	if !during.Armed || during.Lineage != lineage || during.Reason != "promotion" {
		t.Fatalf("gate on disk when the promotion activated: %+v (lineage %s)", during, lineage)
	}
	if during.Source != nil {
		t.Fatalf("a promotion that followed no leader recorded a source: %+v", during.Source)
	}
	if _, ok := findAuditByActionObject(t, "ha.publication_gate.arm", lineage.String()); !ok {
		t.Fatal("the arming is not audited")
	}
}

// A promotion from a followed record records the segment it came from: the
// followed lineage capped at the version applied, and the window above it.
func TestPublishGate_PromotionRecordsWhereItCameFrom(t *testing.T) {
	tempHADir(t)
	dir, capped, restarted := followedStandby(t)
	origDir, origStore := dataDir, globalConfigStore
	t.Cleanup(func() { dataDir, globalConfigStore = origDir, origStore })
	dataDir, globalConfigStore = dir, restarted
	followed := restarted.ancestry.Segments[len(restarted.ancestry.Segments)-1].Lineage
	h := standbyWith(func() error { return nil })
	if err := h.promote("test"); err != nil || !h.IsLeader() {
		t.Fatalf("not promoted: %v", err)
	}
	st := readGate(t, dir)
	if st.Source == nil || st.Source.Lineage != followed || st.Source.Cap != capped {
		t.Fatalf("source %+v, want lineage %s capped at %d", st.Source, followed, capped)
	}
	gateLeader(t, true)
	out := dpClassStatus{}
	addPublicationGateState(&out, livePublicationGate(), &dpClassTable{entries: map[string]dpClassEntry{}})
	if out.PromotedFrom == nil || out.PromotedFrom.Cap != capped || out.PromotedFrom.WindowHigh != capped+pubgate.Jump ||
		out.PromotedFrom.Lineage != followed.String() {
		t.Fatalf("status promoted_from %+v", out.PromotedFrom)
	}
}

// A promotion whose gate cannot be written does not promote: no lease, no
// onPromote, no leader; the lineage it opened is ended.
func TestPublishGate_PromotionRefusedWhenTheGateCannotBeWritten(t *testing.T) {
	promotionFixture(t)
	g := livePublicationGate()
	orig := publishGateWriteFile
	t.Cleanup(func() { publishGateWriteFile = orig })
	publishGateWriteFile = func(string, []byte, os.FileMode) error { return errors.New("disk refused") }
	ran := false
	h := standbyWith(func() error { ran = true; return nil })
	_ = h.promote("test")
	if h.IsLeader() || ran {
		t.Fatalf("promoted (leader=%v, onPromote ran=%v) without a durable gate", h.IsLeader(), ran)
	}
	if st, _ := g.snapshot(); st.Armed {
		t.Fatal("a refused promotion armed the gate in memory")
	}
	if !globalConfigStore.lineage.IsZero() {
		t.Fatal("a refused promotion left its lineage open")
	}
	publishGateWriteFile = orig
	if err := h.promote("retry"); err != nil || !h.IsLeader() {
		t.Fatalf("the promotion is not retryable: %v", err)
	}
}

// A promotion that does not complete disarms the gate it armed, on disk too.
func TestPublishGate_FailedPromotionDisarms(t *testing.T) {
	promotionFixture(t)
	g := livePublicationGate()
	var armed ancestry.Lineage
	h := standbyWith(func() error {
		armed = globalConfigStore.lineage
		return errors.New("listener refused")
	})
	_ = h.promote("test")
	if h.IsLeader() {
		t.Fatal("promoted despite onPromote failing")
	}
	if st, _ := g.snapshot(); st.Armed {
		t.Fatal("a failed promotion left the gate armed in memory")
	}
	if st := readGate(t, dataDir); st.Armed {
		t.Fatalf("a failed promotion left the gate armed on disk: %+v", st)
	}
	if _, ok := findAuditByActionObject(t, "ha.publication_gate.disarm", armed.String()); !ok {
		t.Fatal("the undo is not audited")
	}
}

// Leaving the leader role disarms in memory, under the HA lock, writing
// nothing; the gate is in effect only on the leader.
func TestPublishGate_DemotionDisarmsAndOnlyTheLeaderIsArmed(t *testing.T) {
	promotionFixture(t)
	g := livePublicationGate()
	h := standbyWith(func() error { return nil })
	if err := h.promote("test"); err != nil || !h.IsLeader() {
		t.Fatalf("not promoted: %v", err)
	}
	gateLeader(t, false)
	if st, _ := g.effective(publicationGateLeader); st.Armed {
		t.Fatal("the gate is in effect on a node that does not lead")
	}
	writes := 0
	orig := publishGateWriteFile
	t.Cleanup(func() { publishGateWriteFile = orig })
	publishGateWriteFile = func(p string, d []byte, m os.FileMode) error { writes++; return orig(p, d, m) }
	prev := haTopologyOverride.Load()
	haTopologyOverride.Store(h)
	t.Cleanup(func() { haTopologyOverride.Store(prev) })
	h.mu.Lock()
	h.setTopologyLocked("standby", "peer:1", haTransitionPromote)
	h.mu.Unlock()
	if st, _ := g.snapshot(); st.Armed || st.Reason != "demotion" {
		t.Fatalf("demotion did not disarm in memory: %+v", st)
	}
	if writes != 0 {
		t.Fatalf("demotion wrote the gate %d times under the HA lock", writes)
	}
}

// A restart keeps the armed state it had: the gate loads from disk.
func TestPublishGate_ARestartKeepsTheArmedState(t *testing.T) {
	promotionFixture(t)
	h := standbyWith(func() error { return nil })
	if err := h.promote("test"); err != nil || !h.IsLeader() {
		t.Fatalf("not promoted: %v", err)
	}
	want, _ := livePublicationGate().snapshot()
	restarted := armedAncestryStore(t, dataDir, true) // the next boot loads the record, and the gate beside it
	got, err := restarted.gate.snapshot()
	if err != nil || !got.Armed || got.Lineage != want.Lineage || !got.At.Equal(want.At) {
		t.Fatalf("after restart: %+v (%v), want %+v", got, err, want)
	}
}

// HA genesis is not a promotion: it disarms a stored armed state.
func TestPublishGate_GenesisStartsUnarmed(t *testing.T) {
	g := freshPublicationGate(t)
	dir := t.TempDir()
	g.load(filepath.Join(dir, haPublishGateFile))
	if err := g.arm(ancestry.Lineage{9}, nil, publishGateArmPromotion); err != nil {
		t.Fatal(err)
	}
	tempHADir(t)
	origDir, origStore := dataDir, globalConfigStore
	t.Cleanup(func() { dataDir, globalConfigStore = origDir, origStore })
	dataDir = dir
	globalConfigStore = armedAncestryStore(t, dir, true) // its load reads the armed state beside the record
	if st, _ := livePublicationGate().snapshot(); !st.Armed {
		t.Fatal("fixture: the armed state did not load")
	}
	h := &HAState{}
	if _, err := h.EnableAsLeader("cp1:50051", false); err != nil {
		t.Fatal(err)
	}
	if st := readGate(t, dir); st.Armed {
		t.Fatalf("HA genesis kept an armed gate: %+v", st)
	}
}

// A zero lineage (no ancestry persistence) arms nothing.
func TestPublishGate_NoPersistenceArmsNothing(t *testing.T) {
	g := freshPublicationGate(t)
	if err := g.arm(ancestry.Lineage{}, nil, publishGateArmPromotion); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.snapshot(); st.Armed {
		t.Fatal("a zero lineage armed the gate")
	}
}

// The gate disarms, audited, once every enrolled node has been classified
// trusted since the arming; a classification before the arming, another
// class, or a missing node keeps it armed. A decision about an older arming
// never disarms a newer one.
func TestPublishGate_DisarmsWhenEveryEnrolledNodeIsTrustedSinceArming(t *testing.T) {
	g := freshPublicationGate(t)
	gateLeader(t, true)
	gateEnrolled(t, "a", "b", "c")
	dir := t.TempDir()
	g.load(filepath.Join(dir, haPublishGateFile))
	l := ancestry.Lineage{0xd6, 0xb}
	if err := g.arm(l, nil, publishGateArmPromotion); err != nil {
		t.Fatal(err)
	}
	st, _ := g.snapshot()
	after := st.At.Add(time.Second)
	tab := &dpClassTable{entries: map[string]dpClassEntry{
		"a": {Class: classTrusted, Seen: after},
		"b": {Class: classTrusted, Seen: st.At.Add(-time.Second)}, // before the arming
		"c": {Class: classUnknown, Seen: after},
	}}
	g.maybeDisarm(tab, livePublishGateSeams())
	if got, _ := g.snapshot(); !got.Armed {
		t.Fatal("disarmed with b classified before the arming and c unknown")
	}
	out := dpClassStatus{}
	addPublicationGateState(&out, g, tab)
	if !out.Armed || out.DisarmEnrolled != 3 || out.DisarmPending != 2 || out.ArmedLineage != l.String() ||
		len(out.Lines) == 0 || !strings.Contains(out.Lines[0], "1 of 3 enrolled data planes") {
		t.Fatalf("status %+v", out)
	}
	tab.entries["b"] = dpClassEntry{Class: classTrusted, Seen: after}
	g.maybeDisarm(tab, livePublishGateSeams())
	if got, _ := g.snapshot(); !got.Armed {
		t.Fatal("disarmed with c still unknown")
	}
	// A decision about this arming does not disarm a newer one.
	if g.disarmIf(l, st.At.Add(-time.Hour), "stale") {
		t.Fatal("a decision about another arming disarmed the gate")
	}
	tab.entries["c"] = dpClassEntry{Class: classTrusted, Seen: after}
	g.maybeDisarm(tab, livePublishGateSeams())
	if got, _ := g.snapshot(); got.Armed {
		t.Fatal("not disarmed with every enrolled node trusted since the arming")
	}
	if on := readGate(t, dir); on.Armed {
		t.Fatalf("the disarm was not written: %+v", on)
	}
	e, ok := findAuditByActionObject(t, "ha.publication_gate.disarm", l.String())
	if !ok || e.Actor != "system" || !strings.Contains(e.Detail, "(3)") {
		t.Fatalf("disarm audit %+v %v", e, ok)
	}
}

// With no enrolled node nothing is pending: the gate disarms at the next
// evaluation. Off the leader it is not in effect, so nothing disarms there.
func TestPublishGate_NoEnrolledNodeDisarmsAndOnlyOnTheLeader(t *testing.T) {
	g := freshPublicationGate(t)
	gateEnrolled(t)
	g.load(filepath.Join(t.TempDir(), haPublishGateFile))
	if err := g.arm(ancestry.Lineage{0xd6, 0xc}, nil, publishGateArmPromotion); err != nil {
		t.Fatal(err)
	}
	tab := &dpClassTable{entries: map[string]dpClassEntry{}}
	gateLeader(t, false)
	g.maybeDisarm(tab, livePublishGateSeams())
	if st, _ := g.snapshot(); !st.Armed {
		t.Fatal("a node that does not lead disarmed the stored gate")
	}
	gateLeader(t, true)
	g.maybeDisarm(tab, livePublishGateSeams())
	if st, _ := g.snapshot(); st.Armed {
		t.Fatal("not disarmed with no enrolled node")
	}
}

// The report path runs the disarm check on the evaluation goroutine.
func TestPublishGate_TheReportPathRunsTheDisarm(t *testing.T) {
	recordGateAlerts(t)
	g := freshPublicationGate(t)
	gateLeader(t, true)
	gateEnrolled(t)
	g.load(filepath.Join(t.TempDir(), haPublishGateFile))
	if err := g.arm(ancestry.Lineage{0xd6, 0xd}, nil, publishGateArmPromotion); err != nil {
		t.Fatal(err)
	}
	globalPublicationGateAlerts.maybeEvaluate(&dpClassTable{entries: map[string]dpClassEntry{}}, time.Now())
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st, _ := g.snapshot(); !st.Armed {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the evaluation did not disarm")
}

// An unreadable stored state reads as unarmed and is reported.
func TestPublishGate_AnUnreadableStateIsReported(t *testing.T) {
	g := freshPublicationGate(t)
	gateLeader(t, true)
	path := filepath.Join(t.TempDir(), haPublishGateFile)
	if err := os.WriteFile(path, []byte("{junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.load(path)
	out := dpClassStatus{}
	addPublicationGateState(&out, g, &dpClassTable{entries: map[string]dpClassEntry{}})
	if out.Armed || out.StateError == "" || len(out.Lines) == 0 || !strings.Contains(out.Lines[0], "could not be read") {
		t.Fatalf("status %+v", out)
	}
	if err := g.arm(ancestry.Lineage{0xd6, 0xe}, nil, publishGateArmPromotion); err != nil {
		t.Fatal(err)
	}
	if _, err := g.snapshot(); err != nil {
		t.Fatal("a successful write did not clear the load error")
	}
}

// The enrolled set the disarm waits for: enrolled nodes, less revoked ones
// (by status, or by a revoked current serial).
func TestPublishGate_TheEnrolledSetLeavesOutRevokedNodes(t *testing.T) {
	resetCPSecurityTestGlobals(t)
	enrolNode(t, "node-live", 0x61)
	enrolNode(t, "node-revoked", 0x62)
	enrolNode(t, "node-serial-revoked", 0x63)
	if err := globalClusterStore.RevokeNode("node-revoked", "test", "test"); err != nil {
		t.Fatal(err)
	}
	if err := globalClusterStore.RevokeSerial("63", "node-serial-revoked", "test", "test"); err != nil {
		t.Fatal(err)
	}
	// A status-only revocation (stored state with no matching CRL entry) is
	// still revoked.
	enrolNode(t, "node-status-revoked", 0x64)
	globalClusterStore.mu.Lock()
	globalClusterStore.st.Nodes["node-status-revoked"].Status = "revoked"
	globalClusterStore.mu.Unlock()
	if got := livePublishGateSeams().enrolled(); len(got) != 1 || got[0] != "node-live" {
		t.Fatalf("enrolled %v, want only node-live", got)
	}
}

// GET /api/cluster/ha carries the armed state, and the reply matches the
// OpenAPI contract.
func TestPublishGate_HAStatusCarriesTheArmedState(t *testing.T) {
	freshDPClassTable(t)
	g := freshPublicationGate(t)
	gateLeader(t, true)
	gateEnrolled(t, "a")
	g.load(filepath.Join(t.TempDir(), haPublishGateFile))
	src := &pubgate.Source{Lineage: lineageOf(0x52), Cap: 77}
	if err := g.arm(lineageOf(0x53), src, publishGateArmPromotion); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	apiClusterHA(rec, viewerReqM(http.MethodGet, "/api/cluster/ha"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: %d", rec.Code)
	}
	if err := loadContract(t).ValidateJSONResponse("GET", "/api/cluster/ha", rec.Code, rec.Body.Bytes()); err != nil {
		t.Fatalf("response does not match the OpenAPI contract: %v", err)
	}
	var got struct {
		Gate dpClassStatus `json:"publication_gate"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	gs := got.Gate
	if !gs.Armed || gs.ArmReason != "promotion" || gs.ArmedLineage != lineageOf(0x53).String() || gs.ArmedAt == "" ||
		gs.PromotedFrom == nil || gs.PromotedFrom.Cap != 77 || gs.DisarmEnrolled != 1 || gs.DisarmPending != 1 ||
		len(gs.Lines) != 1 || !strings.Contains(gs.Lines[0], "armed since") {
		t.Fatalf("publication_gate %+v", gs)
	}
}

// The promoted-from segment is the record's newest segment or tombstone only
// when it is capped (a followed leader); this node's own leadership, an empty
// or a resyncing record has none.
func TestPublishGate_PromotionSource(t *testing.T) {
	l1, l2 := lineageOf(0x71), lineageOf(0x72)
	for _, c := range []struct {
		name string
		rec  ancestry.Record
		want *pubgate.Source
	}{
		{"empty", ancestry.Record{}, nil},
		{"own leadership", ancestry.Record{Segments: []ancestry.Segment{
			{Lineage: l1, First: 1, Last: 9, End: ancestry.Capped},
			{Lineage: l2, First: 10, Last: 20, End: ancestry.Closed},
		}}, nil},
		{"followed", ancestry.Record{Segments: []ancestry.Segment{
			{Lineage: l1, First: 1, Last: 9, End: ancestry.Closed},
			{Lineage: l2, First: 10, Last: 20, End: ancestry.Capped},
		}}, &pubgate.Source{Lineage: l2, Cap: 20}},
		{"followed, newest is a tombstone", ancestry.Record{
			Segments:   []ancestry.Segment{{Lineage: l1, First: 1, Last: 9, End: ancestry.Closed}},
			Tombstones: []ancestry.Tombstone{{Lineage: l2, First: 10, Last: 30, End: ancestry.Capped}},
		}, &pubgate.Source{Lineage: l2, Cap: 30}},
		{"resyncing", ancestry.Record{State: ancestry.Resyncing, Segments: []ancestry.Segment{
			{Lineage: l2, First: 10, Last: 20, End: ancestry.Capped},
		}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := &ConfigStore{ancestry: c.rec}
			got := s.promotionSource()
			if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
				t.Fatalf("source %+v, want %+v", got, c.want)
			}
		})
	}
}

// The inputs a disarm check reads are resolved when the check starts, on the
// caller's goroutine: maybeEvaluate's goroutine outlives its caller, so a
// global swapped after the start (a later test's swapGlobalHA, a replaced
// cluster store) must not reach it. Re-reading the globals there was the data
// race a sharded -race run caught (TestAPIClusterHA_ExposesFailoverEvents's
// evaluation against TestLegacyAutoFailover_*'s swapGlobalHA).
func TestLivePublishGateSeams_ResolvedOnTheCallersGoroutine(t *testing.T) {
	t.Cleanup(swapGlobalHA(t))
	globalHA.role = "leader"
	origStore := globalClusterStore
	t.Cleanup(func() { globalClusterStore = origStore })
	globalClusterStore = newTestClusterStore(t)

	seams := livePublishGateSeams()

	globalHA = &HAState{role: "standby"}
	globalClusterStore = nil // a re-read would dereference nil

	if !seams.leader() {
		t.Fatal("the leader check re-read globalHA after it started; it must use the HA source it was started with")
	}
	if ids := seams.enrolled(); len(ids) != 0 {
		t.Fatalf("enrolled = %v, want the (empty) store the check was started with", ids)
	}
}
