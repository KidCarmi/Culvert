package main

// ADR-0064 part D6c: a lease-mode resume arms the publication gate when the
// lease history says another node may have led since this one.

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/halease"
)

func TestPublishGate_ResumeArmReason(t *testing.T) {
	own := func(note string) bool { return note == "mine" }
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
	}
	for _, c := range cases {
		if got := resumeArmReason(c.prev, "me", own); got != c.want {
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

// A resume whose arming cannot be written does not take the leader role: the
// node stays roleless (gated) and the attempt is retried.
func TestPublishGate_LeaseResumeRefusedWhenTheGateCannotBeWritten(t *testing.T) {
	f, _, _ := resumeFixture(t)
	seedGrant(t, f, "cp-other", "")
	orig := publishGateWriteFile
	t.Cleanup(func() { publishGateWriteFile = orig })
	publishGateWriteFile = func(string, []byte, os.FileMode) error { return errors.New("disk refused") }

	h := resumeLeader(t, f)
	if h.IsLeader() || h.Status().Role != "" || h.CurrentEpoch() != 0 {
		t.Fatalf("resumed despite an unwritten gate: role=%q epoch=%d", h.Status().Role, h.CurrentEpoch())
	}
	if st, _ := livePublicationGate().snapshot(); st.Armed {
		t.Fatal("armed in memory without the write")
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
