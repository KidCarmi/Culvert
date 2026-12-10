package main

// ADR-0064 part D6c: a lease-mode resume arms the publication gate when the
// lease history says another node may have led since this one.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/halease"
)

func TestPublishGate_ResumeArmReason(t *testing.T) {
	own := func(note string) bool { return note == "mine" || note == "undecided" }
	pending := func(note string) bool { return note == "undecided" }
	cases := []struct {
		name string
		prev halease.Previous
		want string
	}{
		{"fresh cluster", halease.Previous{}, ""},
		{"own grant to an own lineage", halease.Previous{Found: true, Holder: "me", Note: "mine", Epoch: 7}, ""},
		{"another holder", halease.Previous{Found: true, Holder: "other", Note: "mine", Epoch: 7}, publishGateArmResumeOtherHolder},
		{"own ID, a lineage this node never opened", halease.Previous{Found: true, Holder: "me", Note: "theirs"}, publishGateArmResumeUnknownLineage},
		{"own ID, no note (an older build)", halease.Previous{Found: true, Holder: "me"}, publishGateArmResumeUnknownLineage},
		{"malformed", halease.Previous{Found: true, Malformed: true, Epoch: 7}, publishGateArmResumeMalformed},
		{"unrecorded", halease.Previous{Unrecorded: true}, publishGateArmResumeUnrecorded},
		{"own grant whose decision was never recorded", halease.Previous{Found: true, Holder: "me", Note: "undecided"}, publishGateArmResumeUndecided},
		{"another holder's note matching a pending lineage", halease.Previous{Found: true, Holder: "other", Note: "undecided"}, publishGateArmResumeOtherHolder},
	}
	for _, c := range cases {
		if got := resumeArmReason(c.prev, "me", own, pending); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A lineage is this node's own when its record holds it as a segment or
// tombstone it opened; never one it followed, and nothing mid-resync.
func TestPublishGate_OwnsLineage(t *testing.T) {
	opened, closed, followed, buried := ancestry.Lineage{1}, ancestry.Lineage{2}, ancestry.Lineage{3}, ancestry.Lineage{4}
	s := &ConfigStore{ancestry: ancestry.Record{
		Segments: []ancestry.Segment{
			{Lineage: followed, First: 1, Last: 5, End: ancestry.Capped},
			{Lineage: closed, First: 6, Last: 9, End: ancestry.Closed},
			{Lineage: opened, End: ancestry.Open},
		},
		Tombstones: []ancestry.Tombstone{{Lineage: buried, First: 1, Last: 1, End: ancestry.Closed}},
	}}
	for l, want := range map[ancestry.Lineage]bool{opened: true, closed: true, buried: true, followed: false, {5}: false} {
		if got := s.ownsLineage(l.String()); got != want {
			t.Errorf("%s: %v, want %v", l, got, want)
		}
	}
	for _, bad := range []string{"", "not hex", ancestry.Lineage{}.String()} {
		if s.ownsLineage(bad) {
			t.Errorf("%q read as own", bad)
		}
	}
	s.ancestry.State = ancestry.Resyncing
	if s.ownsLineage(closed.String()) {
		t.Fatal("a record mid-resync owns a lineage")
	}
}

// resumeFixture is a restarted lease-mode leader: a prior activation whose
// lineage the record holds closed, and the boot activation's lineage open.
func resumeFixture(t *testing.T) (f *halease.Fake, prior, boot ancestry.Lineage) {
	t.Helper()
	prior = promotionFixture(t)
	if err := globalConfigStore.activateLineage("boot", true); err != nil {
		t.Fatal(err)
	}
	return halease.NewFake(time.Minute), prior, globalConfigStore.lineage
}

// seedGrant records a grant by holder noting note, then lets it lapse.
func seedGrant(t *testing.T, f *halease.Fake, holder, note string) {
	t.Helper()
	if ok, _, _, err := f.AcquireNoting(context.Background(), holder, note); !ok || err != nil {
		t.Fatalf("seed grant: %v %v", ok, err)
	}
	f.ExpireForTest()
}

func resumeLeader(t *testing.T, f *halease.Fake) *HAState {
	t.Helper()
	h := &HAState{}
	h.SetLeaseProvider(f, "cp-me")
	t.Cleanup(h.Stop)
	h.ResumeAsLeader(&haConfig{Enabled: true, Role: "leader", PeerAddr: "10.0.0.9:50051", Token: "tok"})
	return h
}

// A resume after another node held the lease arms the gate for the boot
// activation's lineage, on disk before the leader role is visible, audited.
func TestPublishGate_LeaseResumeAfterAnotherHolderArms(t *testing.T) {
	f, prior, boot := resumeFixture(t)
	seedGrant(t, f, "cp-me", prior.String())
	seedGrant(t, f, "cp-other", ancestry.Lineage{0xbb}.String())
	var during bool
	orig := haAfterResumeSaveHook
	haAfterResumeSaveHook = func() { during = readGate(t, dataDir).Armed }
	t.Cleanup(func() { haAfterResumeSaveHook = orig })

	h := resumeLeader(t, f)
	if !h.IsLeader() || h.CurrentEpoch() == 0 {
		t.Fatalf("not resumed with the fence: role=%q epoch=%d", h.Status().Role, h.CurrentEpoch())
	}
	if !during {
		t.Fatal("the gate was not armed on disk before the leader role was visible")
	}
	st := readGate(t, dataDir)
	if !st.Armed || st.Lineage != boot || st.Reason != publishGateArmResumeOtherHolder || st.Source != nil {
		t.Fatalf("gate on disk: %+v (boot lineage %s)", st, boot)
	}
	if _, ok := findAuditByActionObject(t, "ha.publication_gate.arm", boot.String()); !ok {
		t.Fatal("the arming is not audited")
	}
}

// A resume whose previous grant was this node's own, for a lineage it
// activated, arms nothing; nor does a fresh cluster.
func TestPublishGate_LeaseResumeAfterItsOwnGrantDoesNotArm(t *testing.T) {
	for _, seeded := range []bool{true, false} {
		f, prior, _ := resumeFixture(t)
		if seeded {
			seedGrant(t, f, "cp-me", prior.String())
		}
		h := resumeLeader(t, f)
		if !h.IsLeader() || h.CurrentEpoch() == 0 {
			t.Fatalf("seeded=%v: not resumed with the fence", seeded)
		}
		if st, _ := livePublicationGate().snapshot(); st.Armed {
			t.Fatalf("seeded=%v: armed: %+v", seeded, st)
		}
		h.Stop()
	}
}

// The resume's grant names the boot activation's lineage in the history.
func TestPublishGate_LeaseGrantRecordsItsLineage(t *testing.T) {
	f, _, boot := resumeFixture(t)
	resumeLeader(t, f)
	f.ExpireForTest()
	_, _, prev, _ := f.AcquireNoting(context.Background(), "probe", "")
	if !prev.Found || prev.Holder != "cp-me" || prev.Note != boot.String() {
		t.Fatalf("history after the resume: %+v, want cp-me noting %s", prev, boot)
	}
}

// failWritesTo makes the gate's durable writes fail for files named base.
func failWritesTo(t *testing.T, base string) {
	t.Helper()
	orig := publishGateWriteFile
	t.Cleanup(func() { publishGateWriteFile = orig })
	publishGateWriteFile = func(path string, data []byte, mode os.FileMode) error {
		if filepath.Base(path) == base {
			return errors.New("disk refused")
		}
		return orig(path, data, mode)
	}
}

// A resume whose arming cannot be written does not take the leader role: the
// node stays roleless (gated) and the attempt is retried.
func TestPublishGate_LeaseResumeRefusedWhenTheGateCannotBeWritten(t *testing.T) {
	f, _, _ := resumeFixture(t)
	seedGrant(t, f, "cp-other", "")
	failWritesTo(t, haPublishGateFile)

	h := resumeLeader(t, f)
	if h.IsLeader() || h.Status().Role != "" || h.CurrentEpoch() != 0 {
		t.Fatalf("resumed despite an unwritten gate: role=%q epoch=%d", h.Status().Role, h.CurrentEpoch())
	}
	if st, _ := livePublicationGate().snapshot(); st.Armed {
		t.Fatal("armed in memory without the write")
	}
}

// Codex P2 on #2262: the refused resume's grant already replaced the history
// that named the other holder. Its retry, in the same process or after a
// restart, finds only this node's own entry, and must still arm: the grant
// was recorded as pending before it was made.
func TestPublishGate_ARefusedResumesRetryStillArms(t *testing.T) {
	for _, restart := range []bool{false, true} {
		f, _, boot := resumeFixture(t)
		seedGrant(t, f, "cp-other", "")
		orig := publishGateWriteFile
		publishGateWriteFile = func(path string, data []byte, mode os.FileMode) error {
			if filepath.Base(path) == haPublishGateFile {
				return errors.New("disk refused")
			}
			return orig(path, data, mode)
		}
		h := resumeLeader(t, f)
		publishGateWriteFile = orig
		h.Stop()
		if h.IsLeader() {
			t.Fatalf("restart=%v: the first resume was not refused", restart)
		}
		f.ExpireForTest()
		want := boot
		if restart {
			// A new process: the gate and its pending record are read back from
			// disk, and the boot activation opens a new lineage.
			livePublicationGate().load(filepath.Join(dataDir, haPublishGateFile))
			if err := globalConfigStore.activateLineage("boot", true); err != nil {
				t.Fatal(err)
			}
			want = globalConfigStore.lineage
		}
		h2 := resumeLeader(t, f)
		if !h2.IsLeader() || h2.CurrentEpoch() == 0 {
			t.Fatalf("restart=%v: the retry did not resume", restart)
		}
		st := readGate(t, dataDir)
		if !st.Armed || st.Lineage != want || st.Reason != publishGateArmResumeUndecided {
			t.Fatalf("restart=%v: the retry did not arm: %+v", restart, st)
		}
		if livePublicationGate().pendingHolds(boot.String()) {
			t.Fatalf("restart=%v: the pending record was not cleared once the arming was durable", restart)
		}
	}
}

// A pending record that cannot be written means nothing is acquired: the
// history still names the other holder, and the node takes the unknown-fence
// stance (a read-only leader, no epoch).
func TestPublishGate_LeaseResumeAcquiresNothingWhenThePendingRecordCannotBeWritten(t *testing.T) {
	f, _, _ := resumeFixture(t)
	seedGrant(t, f, "cp-other", "theirs")
	failWritesTo(t, haLeasePendingFile)

	h := resumeLeader(t, f)
	if h.CurrentEpoch() != 0 || h.WriteAllowed() {
		t.Fatalf("took the fence without a pending record: epoch=%d", h.CurrentEpoch())
	}
	h.Stop()
	_, _, prev, _ := f.AcquireNoting(context.Background(), "probe", "")
	if prev.Holder != "cp-other" || prev.Note != "theirs" {
		t.Fatalf("the history was replaced: %+v", prev)
	}
}

// unfencedLeader is a running leader that lost its fence (lease recovery's
// starting state), leading on the fixture's boot lineage.
func unfencedLeader(t *testing.T, f *halease.Fake) *HAState {
	t.Helper()
	h := &HAState{}
	h.SetLeaseProvider(f, "cp-me")
	t.Cleanup(h.Stop)
	h.mu.Lock()
	h.role = "leader"
	h.mu.Unlock()
	return h
}

// ADR-0064 part D6d: a lease recovery whose grant follows another holder arms
// the running leader in place — a new lineage, the gate armed for it — before
// its write authority returns, and clears the pending record.
func TestPublishGate_ARecoveryAfterAnotherHolderArmsInPlace(t *testing.T) {
	f, _, boot := resumeFixture(t)
	seedGrant(t, f, "cp-me", boot.String())
	seedGrant(t, f, "cp-other", ancestry.Lineage{0xbb}.String())
	h := unfencedLeader(t, f)
	if !cpRecoveryRound(h) || h.CurrentEpoch() == 0 || !h.WriteAllowed() {
		t.Fatal("precondition: the recovery round did not restore write authority")
	}
	l := globalConfigStore.heldLineage()
	if l == boot || l.IsZero() {
		t.Fatalf("no new lineage: held %s (boot %s)", l, boot)
	}
	st := readGate(t, dataDir)
	if !st.Armed || st.Lineage != l || st.Reason != publishGateArmInPlace+publishGateArmResumeOtherHolder {
		t.Fatalf("gate after the recovery: %+v (lineage %s)", st, l)
	}
	if rec := readAncestry(t, dataDir); rec.Segments[len(rec.Segments)-1].Lineage != l {
		t.Fatalf("the new lineage is not durable: %+v", rec.Segments)
	}
	if livePublicationGate().pendingHolds(boot.String()) {
		t.Fatal("the pending record was not cleared once the arming was durable")
	}
}

// A recovery after its own grant, for the lineage it leads on, arms nothing:
// that lineage being pending NOW (this attempt recorded it) is not evidence.
func TestPublishGate_ARecoveryAfterItsOwnGrantDoesNotArm(t *testing.T) {
	f, _, boot := resumeFixture(t)
	seedGrant(t, f, "cp-me", boot.String())
	h := unfencedLeader(t, f)
	if !cpRecoveryRound(h) || !h.WriteAllowed() {
		t.Fatal("precondition: the recovery round did not restore write authority")
	}
	if st, _ := livePublicationGate().snapshot(); st.Armed {
		t.Fatalf("armed: %+v", st)
	}
	if globalConfigStore.heldLineage() != boot {
		t.Fatal("a new lineage was opened with no arming")
	}
	if livePublicationGate().pendingHolds(boot.String()) {
		t.Fatal("the pending record was not cleared")
	}
}

// A recovery whose arming could not be written installs nothing; its grant
// already replaced the other holder's entry, and the next round, which finds
// only this node's own entry for the same lineage, still arms: that lineage
// was pending BEFORE the round.
func TestPublishGate_ARecoveryRetryAfterAFailedArmingStillArms(t *testing.T) {
	f, _, boot := resumeFixture(t)
	seedGrant(t, f, "cp-other", "")
	h := unfencedLeader(t, f)
	orig := publishGateWriteFile
	publishGateWriteFile = func(path string, data []byte, mode os.FileMode) error {
		if filepath.Base(path) == haPublishGateFile {
			return errors.New("disk refused")
		}
		return orig(path, data, mode)
	}
	done := cpRecoveryRound(h)
	publishGateWriteFile = orig
	if done || h.CurrentEpoch() != 0 || h.WriteAllowed() {
		t.Fatalf("installed a grant with no durable arming: done=%v epoch=%d", done, h.CurrentEpoch())
	}
	f.ExpireForTest()
	if !cpRecoveryRound(h) || !h.WriteAllowed() {
		t.Fatal("the retry did not recover")
	}
	st := readGate(t, dataDir)
	if !st.Armed || st.Reason != publishGateArmInPlace+publishGateArmResumeUndecided || st.Lineage == boot {
		t.Fatalf("the retry did not arm in place: %+v", st)
	}
}

// A pending record that cannot be read counts every earlier grant of this
// node as undecided.
func TestPublishGate_AnUnreadablePendingRecordArms(t *testing.T) {
	f, prior, _ := resumeFixture(t)
	seedGrant(t, f, "cp-me", prior.String())
	if err := os.WriteFile(filepath.Join(dataDir, haLeasePendingFile), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	livePublicationGate().load(filepath.Join(dataDir, haPublishGateFile))
	resumeLeader(t, f)
	if st := readGate(t, dataDir); !st.Armed || st.Reason != publishGateArmResumeUndecided {
		t.Fatalf("an unreadable pending record did not arm: %+v", st)
	}
}

func TestPublishGate_PendingRecordStoredForm(t *testing.T) {
	l := ancestry.Lineage{7}
	data, err := encodeLeasePending(leasePending{lineages: []ancestry.Lineage{l}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := decodeLeasePending(data)
	if err != nil || !p.holds(l.String()) || p.holds(ancestry.Lineage{8}.String()) {
		t.Fatalf("round trip: %+v %v", p, err)
	}
	for _, bad := range []string{
		`{"v":2}`,
		`{"v":1,"pending":["zz"]}`,
		`{"v":1,"pending":["` + ancestry.Lineage{}.String() + `"]}`,
		`{"v":1,"extra":true}`,
		`[]`,
	} {
		if _, err := decodeLeasePending([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if !(leasePending{overflow: true}).holds("anything") {
		t.Fatal("an overflowed record does not hold every grant")
	}
}

// The set is bounded: past the bound it stores overflow, which holds every
// grant until a decision clears it.
func TestPublishGate_PendingRecordOverflows(t *testing.T) {
	promotionFixture(t)
	g := livePublicationGate()
	for i := 0; i <= haLeasePendingMax; i++ {
		if err := g.notePending(ancestry.Lineage{byte(i + 1), 0xee}); err != nil {
			t.Fatal(err)
		}
	}
	if !g.pendingHolds(ancestry.Lineage{0xff}.String()) {
		t.Fatal("past the bound the record does not hold every grant")
	}
	g.resolvePending()
	if g.pendingHolds(ancestry.Lineage{1, 0xee}.String()) {
		t.Fatal("a decision did not clear the record")
	}
}

// A resume that keeps no arming keeps the armed state it had.
func TestPublishGate_LeaseResumeKeepsAnEarlierArming(t *testing.T) {
	f, prior, _ := resumeFixture(t)
	if err := livePublicationGate().arm(prior, nil, publishGateArmPromotion); err != nil {
		t.Fatal(err)
	}
	seedGrant(t, f, "cp-me", prior.String())
	resumeLeader(t, f)
	if st := readGate(t, dataDir); !st.Armed || st.Lineage != prior || st.Reason != publishGateArmPromotion {
		t.Fatalf("an earlier arming was not kept: %+v", st)
	}
}

// Codex P2 on #2262: the pending record and the grant's note name the SAME
// lineage, read once, even when another activation opens one in between (an
// admin HA enable racing a delayed-bind resume).
func TestPublishGate_ThePendingRecordAndTheNoteNameOneLineage(t *testing.T) {
	f, _, _ := resumeFixture(t)
	orig := leaseHistoryLineage
	t.Cleanup(func() { leaseHistoryLineage = orig })
	var n byte
	leaseHistoryLineage = func() ancestry.Lineage { n++; return ancestry.Lineage{0xd6, 0xc, n} }
	h := &HAState{}
	h.SetLeaseProvider(f, "cp-me")
	t.Cleanup(h.Stop)
	if granted, _, _, err := h.acquireLeaseAttempt("test", true); !granted || err != nil {
		t.Fatalf("acquire: %v %v", granted, err)
	}
	f.ExpireForTest()
	_, _, prev, _ := f.AcquireNoting(context.Background(), "probe", "")
	if n != 1 || !livePublicationGate().pendingHolds(prev.Note) {
		t.Fatalf("the lineage was read %d times; noted %q is pending=%v", n, prev.Note, livePublicationGate().pendingHolds(prev.Note))
	}
}

// Codex P2 (third round) on #2262: an admin HA enable that overlaps a resume
// after another holder, between its arming and its exposure, is denied the
// lease the resume holds; it must not disarm what the resume armed.
func TestPublishGate_AFailedEnableDoesNotDisarmAResume(t *testing.T) {
	f, _, boot := resumeFixture(t)
	seedGrant(t, f, "cp-other", "")
	h := &HAState{}
	h.SetLeaseProvider(f, "cp-me")
	t.Cleanup(h.Stop)
	var enableErr error
	orig := haBeforeResumeSaveHook
	haBeforeResumeSaveHook = func() {
		haBeforeResumeSaveHook = orig
		_, enableErr = h.EnableAsLeader("10.0.0.5:50051", false)
	}
	t.Cleanup(func() { haBeforeResumeSaveHook = orig })
	h.ResumeAsLeader(&haConfig{Enabled: true, Role: "leader", PeerAddr: "10.0.0.9:50051", Token: "tok"})
	if enableErr == nil {
		t.Fatal("precondition: the overlapping enable succeeded")
	}
	if !h.IsLeader() || h.CurrentEpoch() == 0 {
		t.Fatal("precondition: the resume did not lead")
	}
	if st := readGate(t, dataDir); !st.Armed || st.Lineage != boot || st.Reason != publishGateArmResumeOtherHolder {
		t.Fatalf("a failed enable disarmed the resume's arming: %+v", st)
	}
}
