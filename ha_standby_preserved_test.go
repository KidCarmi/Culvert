package main

// ADR-0064 part D7b: a standby states its preserved snapshot's lineage and
// record on HASync until the leader acknowledges the tuple; a leader that
// does not know a lineage in it arms in place, durably, before it
// acknowledges.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/ancestry"
)

// statementLeader is a leading node holding its boot lineage, with one
// commit, a servable config and no earlier arming decision.
func statementLeader(t *testing.T) ancestry.Lineage {
	t.Helper()
	boot := promotionFixture(t)
	t.Cleanup(swapGlobalHA(t))
	globalHA.mu.Lock()
	globalHA.role, globalHA.token = "leader", "d7b-token"
	globalHA.mu.Unlock()
	if err := globalConfigStore.Update(ConfigSnapshot{}); err != nil {
		t.Fatal(err)
	}
	prev := standbyStatementArmed.key
	t.Cleanup(func() {
		standbyStatementArmed.key, standbyStatementArmed.lineage = prev, ancestry.Lineage{}
	})
	standbyStatementArmed.key, standbyStatementArmed.lineage = [32]byte{}, ancestry.Lineage{}
	return boot
}

// statement is a standby's statement of (l, v) with record rec.
func statement(t *testing.T, l ancestry.Lineage, v int64, rec ancestry.Record) json.RawMessage {
	t.Helper()
	enc, err := ancestry.Encode(rec)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(haPreservedStatement{Lineage: l.String(), Version: v, Record: enc})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// followerRecord is a standby's record following leader lineage l to v, plus
// its own segment own (it led own up to ownV).
func followerRecord(l ancestry.Lineage, v int64, own ancestry.Lineage, ownV int64) ancestry.Record {
	return ancestry.Record{Segments: []ancestry.Segment{
		{Lineage: l, First: 1, Last: v, End: ancestry.Capped},
		{Lineage: own, First: v + 1, Last: ownV, End: ancestry.Closed},
	}}
}

func gateArmedFor(t *testing.T) (armed bool, l ancestry.Lineage, reason string) {
	t.Helper()
	st, err := livePublicationGate().snapshot()
	if err != nil {
		t.Fatal(err)
	}
	return st.Armed, st.Lineage, st.Reason
}

func TestStandbyStatement_AKnownLineageIsAcknowledgedWithoutArming(t *testing.T) {
	boot := statementLeader(t)
	raw := statement(t, boot, 1, ancestry.Record{Segments: []ancestry.Segment{{Lineage: boot, First: 1, Last: 1, End: ancestry.Capped}}})
	ack := answerPreservedStatement(raw)
	if ack == nil || ack.Lineage != boot.String() || ack.Version != 1 {
		t.Fatalf("ack %+v, want the stated tuple", ack)
	}
	if armed, _, _ := gateArmedFor(t); armed || globalConfigStore.heldLineage() != boot {
		t.Fatalf("a statement this node knows armed it (armed %v, lineage %s, boot %s)", armed, globalConfigStore.heldLineage(), boot)
	}
}

func TestStandbyStatement_AnUnknownLineageArmsInPlaceDurablyThenAcknowledges(t *testing.T) {
	boot := statementLeader(t)
	other := ancestry.Lineage{0xbb}
	var gateWrittenFirst bool
	prev := publishGateWriteFile
	t.Cleanup(func() { publishGateWriteFile = prev })
	publishGateWriteFile = func(p string, d []byte, m os.FileMode) error {
		gateWrittenFirst = true
		return prev(p, d, m)
	}
	ack := answerPreservedStatement(statement(t, other, 7, followerRecord(boot, 1, other, 7)))
	if !gateWrittenFirst {
		t.Fatal("no durable arming")
	}
	l := globalConfigStore.heldLineage()
	if l == boot || l.IsZero() {
		t.Fatalf("no new lineage: held %s (boot %s)", l, boot)
	}
	st := readGate(t, dataDir)
	if !st.Armed || st.Lineage != l || st.Reason != publishGateArmInPlace+publishGateArmStandbyUnknown {
		t.Fatalf("gate on disk: %+v (lineage %s)", st, l)
	}
	if rec := readAncestry(t, dataDir); rec.Segments[len(rec.Segments)-1].Lineage != l {
		t.Fatalf("the new lineage is not durable: %+v", rec.Segments)
	}
	if ack == nil || ack.Lineage != other.String() || ack.Version != 7 {
		t.Fatalf("ack %+v, want the stated tuple", ack)
	}
}

// Every lineage the statement names counts, not only the preserved one.
func TestStandbyStatement_AnUnknownLineageAnywhereInTheRecordArms(t *testing.T) {
	for name, rec := range map[string]func(boot ancestry.Lineage) ancestry.Record{
		"segment": func(boot ancestry.Lineage) ancestry.Record {
			return ancestry.Record{Segments: []ancestry.Segment{
				{Lineage: ancestry.Lineage{0xcc}, First: 1, Last: 3, End: ancestry.Capped},
				{Lineage: boot, First: 4, Last: 4, End: ancestry.Capped},
			}}
		},
		"tombstone": func(boot ancestry.Lineage) ancestry.Record {
			return ancestry.Record{
				Segments:   []ancestry.Segment{{Lineage: boot, First: 4, Last: 4, End: ancestry.Capped}},
				Tombstones: []ancestry.Tombstone{{Lineage: ancestry.Lineage{0xcc}, First: 1, Last: 3, End: ancestry.Capped}},
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			boot := statementLeader(t)
			if ack := answerPreservedStatement(statement(t, boot, 1, rec(boot))); ack == nil {
				t.Fatal("not acknowledged")
			}
			if armed, l, _ := gateArmedFor(t); !armed || l == boot {
				t.Fatalf("an unknown %s lineage did not arm in place (armed %v, lineage %s)", name, armed, l)
			}
		})
	}
}

// A lineage this node knows only as a tombstone is known.
func TestStandbyStatement_ALineageKnownAsATombstoneIsKnown(t *testing.T) {
	boot := statementLeader(t)
	gone := ancestry.Lineage{0xdd}
	globalConfigStore.mu.Lock()
	globalConfigStore.ancestry.Tombstones = append(globalConfigStore.ancestry.Tombstones, ancestry.Tombstone{Lineage: gone, First: 1, Last: 1, End: ancestry.Capped})
	globalConfigStore.mu.Unlock()
	if answerPreservedStatement(statement(t, gone, 1, ancestry.Record{Segments: []ancestry.Segment{{Lineage: gone, First: 1, Last: 1, End: ancestry.Closed}}})) == nil {
		t.Fatal("not acknowledged")
	}
	if armed, _, _ := gateArmedFor(t); armed || globalConfigStore.heldLineage() != boot {
		t.Fatal("a lineage known as a tombstone armed the leader")
	}
}

// A statement that cannot be read arms: nothing then says the standby did not
// lead. Its tuple is acknowledged only when it names one.
func TestStandbyStatement_AnUnreadableStatementArms(t *testing.T) {
	for name, tc := range map[string]struct {
		raw   func(boot ancestry.Lineage) json.RawMessage
		acked bool
	}{
		"malformed record": {func(boot ancestry.Lineage) json.RawMessage {
			return json.RawMessage(`{"lineage":"` + boot.String() + `","version":1,"record":{"format":99}}`)
		}, true},
		"not an object": {func(ancestry.Lineage) json.RawMessage { return json.RawMessage(`5`) }, false},
		"malformed lineage": {func(ancestry.Lineage) json.RawMessage {
			return json.RawMessage(`{"lineage":"zz","version":1,"record":{}}`)
		}, false},
		"zero version": {func(boot ancestry.Lineage) json.RawMessage {
			return statement(t, boot, 0, ancestry.Record{Segments: []ancestry.Segment{{Lineage: boot, First: 1, Last: 1, End: ancestry.Capped}}})
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			boot := statementLeader(t)
			ack := answerPreservedStatement(tc.raw(boot))
			if (ack != nil) != tc.acked {
				t.Fatalf("ack %+v, want acknowledged=%v", ack, tc.acked)
			}
			if armed, l, _ := gateArmedFor(t); !armed || l == boot {
				t.Fatalf("an unreadable statement did not arm (armed %v)", armed)
			}
		})
	}
}

// A standby that cannot store the acknowledgement states the tuple again: the
// leader answers it without arming again while it holds the lineage it opened
// for it, and decides afresh on a later lineage.
func TestStandbyStatement_AStatementIsArmedForOncePerLineage(t *testing.T) {
	boot := statementLeader(t)
	other := ancestry.Lineage{0xbb}
	raw := statement(t, other, 7, followerRecord(boot, 1, other, 7))
	if answerPreservedStatement(raw) == nil {
		t.Fatal("first statement not acknowledged")
	}
	first := globalConfigStore.heldLineage()
	if ack := answerPreservedStatement(raw); ack == nil || globalConfigStore.heldLineage() != first {
		t.Fatalf("the repeated statement armed again (ack %+v, lineage %s, first %s)", ack, globalConfigStore.heldLineage(), first)
	}
	if _, err := globalConfigStore.openLineage("test: a later activation", true); err != nil {
		t.Fatal(err)
	}
	later := globalConfigStore.heldLineage()
	if answerPreservedStatement(raw) == nil || globalConfigStore.heldLineage() == later {
		t.Fatal("a later activation did not decide afresh")
	}
}

// An arming that cannot be written is not acknowledged; the next poll decides
// again.
func TestStandbyStatement_AnArmingThatCannotBeWrittenIsNotAcknowledged(t *testing.T) {
	boot := statementLeader(t)
	other := ancestry.Lineage{0xbb}
	raw := statement(t, other, 7, followerRecord(boot, 1, other, 7))
	prev := publishGateWriteFile
	t.Cleanup(func() { publishGateWriteFile = prev })
	publishGateWriteFile = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	if ack := answerPreservedStatement(raw); ack != nil {
		t.Fatalf("acknowledged an arming that was not written: %+v", ack)
	}
	publishGateWriteFile = prev
	if answerPreservedStatement(raw) == nil {
		t.Fatal("the next poll did not decide again")
	}
	if armed, _, _ := gateArmedFor(t); !armed {
		t.Fatal("the retry did not arm")
	}
}

// Only a leader holding a lineage decides.
func TestStandbyStatement_OnlyALeaderDecides(t *testing.T) {
	boot := statementLeader(t)
	raw := statement(t, ancestry.Lineage{0xbb}, 7, followerRecord(boot, 1, ancestry.Lineage{0xbb}, 7))
	globalHA.mu.Lock()
	globalHA.role = "standby"
	globalHA.mu.Unlock()
	if answerPreservedStatement(raw) != nil || globalConfigStore.heldLineage() != boot {
		t.Fatal("a standby decided on a statement")
	}
	globalHA.mu.Lock()
	globalHA.role = "leader"
	globalHA.mu.Unlock()
	globalConfigStore.endLineage()
	if answerPreservedStatement(raw) != nil || globalConfigStore.holdsLineage() {
		t.Fatal("a leader holding no lineage decided on a statement")
	}
	if armed, _, _ := gateArmedFor(t); armed {
		t.Fatal("armed")
	}
}

// A demotion during the arming ends the lineage the arming opened.
func TestStandbyStatement_ADemotionDuringTheArmingEndsItsLineage(t *testing.T) {
	boot := statementLeader(t)
	prev := publishGateWriteFile
	t.Cleanup(func() { publishGateWriteFile = prev })
	publishGateWriteFile = func(p string, d []byte, m os.FileMode) error {
		globalHA.mu.Lock()
		globalHA.role = "standby"
		globalHA.mu.Unlock()
		return prev(p, d, m)
	}
	if ack := answerPreservedStatement(statement(t, ancestry.Lineage{0xbb}, 7, followerRecord(boot, 1, ancestry.Lineage{0xbb}, 7))); ack != nil {
		t.Fatalf("a demoted node acknowledged: %+v", ack)
	}
	if globalConfigStore.holdsLineage() {
		t.Fatalf("a demoted node holds the lineage the arming opened: %s", globalConfigStore.heldLineage())
	}
}

// End to end through the handler: the arming is decided before the bundle is
// built (the bundle carries the new lineage), and a malformed statement never
// fails the request.
func TestStandbyStatement_HASyncArmsBeforeItBuildsTheBundle(t *testing.T) {
	boot := statementLeader(t)
	other := ancestry.Lineage{0xbb}
	req, _ := json.Marshal(map[string]any{
		"token": "d7b-token", "role": "standby",
		"preserved": statement(t, other, 7, followerRecord(boot, 1, other, 7)),
	})
	raw, err := (&controlPlaneServer{}).HASync(context.Background(), req)
	if err != nil {
		t.Fatalf("HASync: %v", err)
	}
	var bundle HAStateBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	l := globalConfigStore.heldLineage()
	if l == boot {
		t.Fatal("not armed")
	}
	// Codex P2 (PR #2266): until its first commit the new lineage is empty, so
	// the bundle names the lineage its config was committed on, followable.
	if bundle.Lineage != boot.String() {
		t.Fatalf("bundle lineage %q before the new lineage's first commit, want the committed one %s", bundle.Lineage, boot)
	}
	followable(t, bundle)
	if bundle.PreservedAck == nil || *bundle.PreservedAck != (haPreservedAck{Lineage: other.String(), Version: 7}) {
		t.Fatalf("bundle ack %+v", bundle.PreservedAck)
	}

	bad, _ := json.Marshal(map[string]any{"token": "d7b-token", "role": "standby", "preserved": 5})
	if raw, err = (&controlPlaneServer{}).HASync(context.Background(), bad); err != nil {
		t.Fatalf("a malformed statement failed the sync: %v", err)
	}
	if bundle = (HAStateBundle{}); json.Unmarshal(raw, &bundle) != nil || bundle.PreservedAck != nil {
		t.Fatalf("a malformed statement was acknowledged: %+v", bundle.PreservedAck)
	}
	plain, _ := json.Marshal(map[string]any{"token": "d7b-token", "role": "standby"})
	if raw, err = (&controlPlaneServer{}).HASync(context.Background(), plain); err != nil || strings.Contains(string(raw), "preserved_ack") {
		t.Fatalf("a poll stating nothing: err %v, ack present %v", err, strings.Contains(string(raw), "preserved_ack"))
	}

	// The first commit on the new lineage exports it, followable. (The
	// unreadable statement above armed again, so read the lineage now.)
	if err := globalConfigStore.Update(ConfigSnapshot{}); err != nil {
		t.Fatal(err)
	}
	l = globalConfigStore.heldLineage()
	if raw, err = (&controlPlaneServer{}).HASync(context.Background(), plain); err != nil {
		t.Fatal(err)
	}
	if bundle = (HAStateBundle{}); json.Unmarshal(raw, &bundle) != nil || bundle.Lineage != l.String() {
		t.Fatalf("bundle lineage %q after the first commit, want %s", bundle.Lineage, l)
	}
	followable(t, bundle)
}

// followable asserts a standby can follow the bundle: its record caps the
// bundle's lineage at the bundle's version.
func followable(t *testing.T, b HAStateBundle) {
	t.Helper()
	l, rec, err := bundleAncestry(&b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ancestry.FollowLeader(rec, l, b.Version)
	if err != nil {
		t.Fatalf("the standby cannot follow the bundle (lineage %s, version %d): %v", l, b.Version, err)
	}
	if v := got.Lookup(l, b.Version); v != ancestry.Ancestor {
		t.Fatalf("followed record classifies the applied version as %d", v)
	}
}

// ── the standby side ─────────────────────────────────────────────────────────

// preservedStandby is a demoted leader that preserved its last commit, as the
// global store; it returns the preserved tuple.
func preservedStandby(t *testing.T) (dir string, l ancestry.Lineage, v int64) {
	t.Helper()
	tempHADir(t)
	origDir, origStore := dataDir, globalConfigStore
	t.Cleanup(func() { dataDir, globalConfigStore = origDir, origStore })
	dataDir = t.TempDir()
	globalConfigStore = ledStore(t, dataDir)
	l, v = globalConfigStore.lineage, globalConfigStore.snap.Version
	globalConfigStore.endLedLineage()
	if err := globalConfigStore.beginStandbyResync(ancestry.Lineage{0xee}); err != nil {
		t.Fatal(err)
	}
	return dataDir, l, v
}

func pollStatement(t *testing.T) *haPreservedStatement {
	t.Helper()
	h := &HAState{}
	st, _ := h.haSyncPoll("tok")["preserved"].(*haPreservedStatement)
	return st
}

func TestPreservedStatement_StatedUntilTheLeaderAcknowledgesItsTuple(t *testing.T) {
	dir, l, v := preservedStandby(t)
	st := pollStatement(t)
	if st == nil || st.Lineage != l.String() || st.Version != v {
		t.Fatalf("poll states %+v, want (%s, %d)", st, l, v)
	}
	rec, err := ancestry.Decode(st.Record)
	if err != nil || len(rec.Segments) == 0 || rec.Segments[len(rec.Segments)-1].Lineage != l {
		t.Fatalf("stated record is not the record at demotion: %+v %v", rec, err)
	}

	for name, ack := range map[string]haPreservedAck{
		"other lineage": {Lineage: ancestry.Lineage{0xbb}.String(), Version: v},
		"other version": {Lineage: l.String(), Version: v + 1},
	} {
		globalConfigStore.notePreservedAck(&ack)
		if pollStatement(t) == nil {
			t.Fatalf("an acknowledgement of %s silenced the statement", name)
		}
	}
	globalConfigStore.notePreservedAck(nil)
	if pollStatement(t) == nil {
		t.Fatal("no acknowledgement silenced the statement")
	}

	globalConfigStore.notePreservedAck(&haPreservedAck{Lineage: l.String(), Version: v})
	if pollStatement(t) != nil {
		t.Fatal("still stated after the leader acknowledged it")
	}
	if got := globalConfigStore.preservedSnapshotStatus()["acknowledged"]; got != true {
		t.Fatalf("status acknowledged = %v", got)
	}
	// Durable: a restart does not state it again.
	globalConfigStore = armedAncestryStore(t, dir, true)
	if pollStatement(t) != nil {
		t.Fatal("stated again after a restart")
	}
}

// A new preservation is stated afresh: the acknowledgement names one tuple.
func TestPreservedStatement_ANewPreservationIsStatedAgain(t *testing.T) {
	dir, l, v := preservedStandby(t)
	globalConfigStore.notePreservedAck(&haPreservedAck{Lineage: l.String(), Version: v})
	if pollStatement(t) != nil {
		t.Fatal("precondition: acknowledged")
	}
	globalConfigStore = ledStore(t, dir)
	l2, v2 := globalConfigStore.lineage, globalConfigStore.snap.Version
	globalConfigStore.endLedLineage()
	if err := globalConfigStore.beginStandbyResync(ancestry.Lineage{0xef}); err != nil {
		t.Fatal(err)
	}
	if st := pollStatement(t); st == nil || st.Lineage != l2.String() || st.Version != v2 {
		t.Fatalf("the new preservation (%s, %d) is not stated: %+v", l2, v2, st)
	}
	if got := globalConfigStore.preservedSnapshotStatus()["acknowledged"]; got != false {
		t.Fatalf("status acknowledged = %v for an unacknowledged tuple", got)
	}
}

// An acknowledgement that cannot be stored keeps the tuple stated; one that
// cannot be read is none.
func TestPreservedStatement_AnUnstoredOrUnreadableAcknowledgementKeepsItStated(t *testing.T) {
	dir, l, v := preservedStandby(t)
	prev := preservedAckWriteFile
	t.Cleanup(func() { preservedAckWriteFile = prev })
	preservedAckWriteFile = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	globalConfigStore.notePreservedAck(&haPreservedAck{Lineage: l.String(), Version: v})
	if pollStatement(t) == nil {
		t.Fatal("an acknowledgement that was not stored silenced the statement")
	}
	preservedAckWriteFile = prev
	if err := os.WriteFile(filepath.Join(dir, haPreservedAckFile), []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	globalConfigStore = armedAncestryStore(t, dir, true)
	if pollStatement(t) == nil {
		t.Fatal("an unreadable acknowledgement silenced the statement")
	}
}

// A node with nothing preserved states nothing.
func TestPreservedStatement_NothingPreservedStatesNothing(t *testing.T) {
	statementLeader(t)
	if pollStatement(t) != nil {
		t.Fatal("stated a snapshot it does not have")
	}
}

// The standby believes an acknowledgement only from a bundle past the epoch
// fence, and before the bundle is applied (an apply that fails still records
// that the leader decided).
func TestPreservedStatement_TheAcknowledgementIsReadPastTheEpochFence(t *testing.T) {
	body := cpFuncBody(t, cpReadSource(t, "ha.go"), "func (h *HAState) syncFromLeader(")
	fence := strings.Index(body, "h.verifyBundleEpoch(")
	note := strings.Index(body, "globalConfigStore.notePreservedAck(bundle.PreservedAck)")
	apply := strings.Index(body, "h.applyBundleUnlessPromoting(")
	if fence < 0 || note < 0 || apply < 0 || fence >= note || note >= apply {
		t.Fatalf("syncFromLeader order: fence %d, acknowledgement %d, apply %d", fence, note, apply)
	}
	if !strings.Contains(body, "h.haSyncPoll(token)") {
		t.Fatal("syncFromLeader does not send haSyncPoll's request")
	}
}

// Codex P2 (PR #2266): an arming in place replaces the held lineage, so its
// last commit is captured then; a demotion before the next commit still
// preserves it, and a commit on the new lineage replaces the capture.
func TestStandbyStatement_ALineageReplacedInPlaceKeepsItsLastCommit(t *testing.T) {
	for name, commitAfter := range map[string]bool{"demoted before the next commit": false, "a commit on the new lineage": true} {
		t.Run(name, func(t *testing.T) {
			boot := statementLeader(t)
			v := globalConfigStore.snap.Version
			if answerPreservedStatement(statement(t, ancestry.Lineage{0xbb}, 7, followerRecord(boot, 1, ancestry.Lineage{0xbb}, 7))) == nil {
				t.Fatal("not acknowledged")
			}
			l2 := globalConfigStore.heldLineage()
			wantL, wantV := boot, v
			if commitAfter {
				if err := globalConfigStore.Update(ConfigSnapshot{}); err != nil {
					t.Fatal(err)
				}
				wantL, wantV = l2, globalConfigStore.snap.Version
			}
			globalConfigStore.endLedLineage()
			if err := globalConfigStore.beginStandbyResync(ancestry.Lineage{0xee}); err != nil {
				t.Fatal(err)
			}
			p, ok := readPreserved(t, dataDir)
			if !ok || p.Lineage != wantL || p.Version != wantV {
				t.Fatalf("preserved (%x, %d, present %v), want (%s, %d)", p.Lineage, p.Version, ok, wantL, wantV)
			}
		})
	}
}

// The export before the first commit reopens the replaced segment only when
// the published snapshot is exactly its last commit; anything else is
// exported as held.
func TestStandbyStatement_TheExportBeforeTheFirstCommitIsExact(t *testing.T) {
	boot := statementLeader(t)
	if _, err := globalConfigStore.openLineage("test: in place", true); err != nil {
		t.Fatal(err)
	}
	s := globalConfigStore
	s.mu.Lock()
	l, rec, ok := s.beforeFirstCommitLocked()
	s.mu.Unlock()
	if !ok || l != boot || rec.Segments[len(rec.Segments)-1].Lineage != boot || rec.Segments[len(rec.Segments)-1].End != ancestry.Open {
		t.Fatalf("export (%s, %+v, %v), want boot reopened", l, rec.Segments, ok)
	}
	s.mu.Lock()
	s.snap.Version--
	_, _, ok = s.beforeFirstCommitLocked()
	s.snap.Version++
	s.mu.Unlock()
	if ok {
		t.Fatal("reopened a segment the published snapshot does not end")
	}
}
