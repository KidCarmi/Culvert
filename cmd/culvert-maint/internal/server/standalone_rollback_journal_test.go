package server

import (
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
)

// ADR-0062 gap 6: a standalone image rollback records its prior before it
// changes anything, a fail-closed barrier before its tag move, its phases and
// its gate; and the converge reconcile decides each crash point of it from that
// evidence instead of handing every one to an operator.
//
// The crash points are taken from the REAL flow: the record is read off disk at
// the instant each docker command is issued (before it has any effect), which
// is what a crash at that instant leaves. Docker's state at that instant is the
// fake world's, which follows real Docker (dockerModel: `tag` moves the fixed
// tag, a successful `up` runs whatever it points at).

// standaloneCrashRecords runs a standalone rollback from the running image
// (digOld, config cfgOld) to digNew and returns the record as it stood when
// each step began: "pull", "tag", "up" and "gate" (the first health probe).
func standaloneCrashRecords(t *testing.T) map[string]journal.Record {
	t.Helper()
	rig := modelRig(t)
	defer rig.stop()
	var mu sync.Mutex
	at := map[string]journal.Record{}
	snap := func(point string) {
		recs, err := rig.journal.List()
		mu.Lock()
		defer mu.Unlock()
		if _, seen := at[point]; !seen && err == nil && len(recs) == 1 {
			at[point] = recs[0]
		}
	}
	rig.onCommand = func(argv []string) {
		switch {
		case argvHas(argv, "pull"):
			snap("pull")
		case argvHas(argv, "tag"):
			snap("tag")
		case argvHas(argv, "up"):
			snap("up")
		}
	}
	rig.onProbe = func(string) { snap("gate") }
	op, _ := rig.rollbackAndWait(t, map[string]interface{}{"mode": "image", "image_ref": repo + "@sha256:" + digNew})
	if op["state"] != "succeeded" {
		t.Fatalf("rollback = %v (%v)", op["state"], op["failure_reason"])
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range []string{"pull", "tag", "up", "gate"} {
		if _, ok := at[p]; !ok {
			t.Fatalf("no record observed at %q (have %v)", p, keysOf(at))
		}
	}
	return at
}

func keysOf(m map[string]journal.Record) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestStandaloneRollback_RecordsTheEvidenceAheadOfEachStep: what each crash
// point finds on disk. Before the pull: the prior and the target, at
// captured. Before the tag move: the barrier. During the gate: restarted, the
// target's digest-verified id and an open gate:target.
func TestStandaloneRollback_RecordsTheEvidenceAheadOfEachStep(t *testing.T) {
	at := standaloneCrashRecords(t)
	for point, want := range map[string]journal.Phase{
		"pull": journal.PhaseCaptured, "tag": journal.PhaseRestarting,
		"up": journal.PhaseRestarting, "gate": journal.PhaseRestarted,
	} {
		rec := at[point]
		if rec.Kind != ops.KindRollbackCreate || rec.Mode != "image" || rec.Phase != want {
			t.Errorf("%s: %s/%s at %s, want rollbacks.create/image at %s", point, rec.Kind, rec.Mode, rec.Phase, want)
		}
		if rec.PriorImageID != "sha256:"+cfgOld || rec.PriorRef != repo+"@sha256:"+digOld || rec.PriorDigest != digOld {
			t.Errorf("%s: prior = %q %q %q, want the image that was running", point, rec.PriorImageID, rec.PriorRef, rec.PriorDigest)
		}
		if rec.TargetRef != repo+"@sha256:"+digNew || rec.TargetDigest != digNew {
			t.Errorf("%s: target = %q %q", point, rec.TargetRef, rec.TargetDigest)
		}
	}
	if g := at["gate"]; g.TargetImageID != "sha256:"+cfgNew || g.Checkpoint == nil || g.Checkpoint.Step != journal.StepGateTarget || g.Checkpoint.Result != "" {
		t.Errorf("gate: target id %q checkpoint %+v, want the target's id and an open gate:target", g.TargetImageID, g.Checkpoint)
	}
}

// TestStandaloneRollback_EveryCrashPointConverges: the converge reconcile, on
// the record a crash at each point leaves and Docker as it then is. Each
// either returns Docker to the image that ran before the rollback, finishes on
// the rollback target only once it has passed the gate, or (when nothing can
// establish safety) reports without touching Docker. None starts an ungated
// image, and none moves anything twice.
func TestStandaloneRollback_EveryCrashPointConverges(t *testing.T) {
	at := standaloneCrashRecords(t)
	verified := at["gate"]
	verified.Phase = journal.PhaseVerified
	verified.Checkpoint = nil
	type want struct {
		decision, reason string
		calls            []string
		running, tag     string
		retired          bool
	}
	cases := []struct {
		name         string
		rec          journal.Record
		running, tag string
		resume       bool
		diedInUp     bool
		want         want
	}{
		{"before the pull", at["pull"], cfgOld, cfgOld, false, false,
			want{"noop", "safe_boundary_unchanged", nil, cfgOld, cfgOld, true}},
		{"barrier written, tag not moved", at["tag"], cfgOld, cfgOld, false, false,
			want{"noop", "already_on_prior", nil, cfgOld, cfgOld, true}},
		{"tag moved, up not run", at["up"], cfgOld, cfgNew, false, false,
			want{"realign", "tag_ahead_container_on_prior", []string{"tag:" + cfgOld}, cfgOld, cfgOld, true}},
		{"died inside its own up", at["up"], "", cfgNew, false, true,
			want{"restore_prior", "stack_down_up_interrupted", []string{"tag:" + cfgOld, "up"}, cfgOld, cfgOld, true}},
		{"stack down, nothing attributes it", at["up"], "", cfgNew, false, false,
			want{"recovery_required", "stack_down", nil, "", cfgNew, false}},
		{"gate interrupted, resume off", at["gate"], cfgNew, cfgNew, false, false,
			want{"recovery_required", "target_live_ungated", nil, cfgNew, cfgNew, false}},
		{"gate interrupted, resumed", at["gate"], cfgNew, cfgNew, true, false,
			want{"resume_gate", "target_gate_interrupted", nil, cfgNew, cfgNew, true}},
		{"verified, record not yet removed", verified, cfgNew, cfgNew, false, false,
			want{"adopt", "verified_target_live", nil, cfgNew, cfgNew, true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newReconRig(t, true)
			if tc.resume {
				r.enableResume()
			}
			r.world.running, r.world.pinned = tc.running, tc.tag
			rec := tc.rec
			r.seed(t, rec.Phase, func(out *journal.Record) {
				opID := out.OpID
				*out = rec
				out.OpID = opID
				// The first start after the crash has counted the record before its
				// reconcile runs (main marks interrupted records first).
				out.InterruptedSeen = 1
			})
			if tc.diedInUp {
				r.srv.SetCommandAttribution(map[string]string{testOpULID: journal.MutationComposeUp})
				r.world.leftover = true
			}
			got := r.run(t)
			if got.Decision != tc.want.decision || got.Reason != tc.want.reason {
				t.Fatalf("result = %+v, want %s/%s", got, tc.want.decision, tc.want.reason)
			}
			if c := r.world.calls(); !reflect.DeepEqual(c, tc.want.calls) && (len(c) != 0 || len(tc.want.calls) != 0) {
				t.Errorf("mutating calls = %v, want %v", c, tc.want.calls)
			}
			if r.world.running != tc.want.running || r.world.pinned != tc.want.tag {
				t.Errorf("Docker after: container %.8s tag %.8s, want %.8s / %.8s", r.world.running, r.world.pinned, tc.want.running, tc.want.tag)
			}
			if retired := r.recordOnDisk(t) == nil; retired != tc.want.retired {
				t.Errorf("record retired = %v, want %v", retired, tc.want.retired)
			}
		})
	}
}

// TestStandaloneRollback_LegacyRecordStillOnlyReported: a record an agent
// before gap 6 wrote stays at admitted whatever its rollback did, and it moved
// the tag without a barrier. With the tag on the rollback target it is
// reported, not realigned, although an upgrade record in the same state would
// be (negative control for the phase split).
func TestStandaloneRollback_LegacyRecordStillOnlyReported(t *testing.T) {
	r := newReconRig(t, true)
	r.world.running, r.world.pinned = cfgOld, cfgNew
	r.seed(t, journal.PhaseAdmitted, func(rec *journal.Record) {
		rec.Kind, rec.Mode = ops.KindRollbackCreate, "image"
		rec.PriorRef, rec.PriorDigest, rec.PriorImageID = "", "", ""
	})
	got := r.run(t)
	if got.Outcome != OutcomeRecoveryRequired || got.Reason != "rollback_target_partially_applied" {
		t.Fatalf("result = %+v, want recovery_required/rollback_target_partially_applied", got)
	}
	if c := r.world.calls(); len(c) != 0 {
		t.Errorf("a legacy record changed Docker: %v", c)
	}
	if r.recordOnDisk(t) == nil {
		t.Error("a legacy record was retired")
	}
}

// TestStandaloneRollback_BarrierUnwritableMovesNothing: no durable barrier, no
// tag move. The rollback fails before `docker tag`; the record (still at
// pulled, as the journal last held it) says the tag never moved, and it is.
func TestStandaloneRollback_BarrierUnwritableMovesNothing(t *testing.T) {
	rig := modelRig(t)
	defer rig.stop()
	var mu sync.Mutex
	var ran []string
	rig.onCommand = func(argv []string) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case argvHas(argv, "pull"):
			ran = append(ran, "pull")
			breakJournalDir(t, rig.journal)
		case argvHas(argv, "tag"):
			ran = append(ran, "tag")
		case argvHas(argv, "up"):
			ran = append(ran, "up")
		}
	}
	op, _ := rig.rollbackAndWait(t, map[string]interface{}{"mode": "image", "image_ref": repo + "@sha256:" + digNew})
	if op["state"] != "failed" {
		t.Fatalf("rollback = %v, want failed", op["state"])
	}
	mu.Lock()
	defer mu.Unlock()
	if got := strings.Join(ran, ","); got != "pull" {
		t.Errorf("commands = %s; nothing may move without a durable barrier", got)
	}
}

// breakJournalDir makes every later journal read and write fail, the way a
// state directory that went away does.
func breakJournalDir(t *testing.T, j *journal.Journal) {
	t.Helper()
	if err := os.Rename(j.Dir(), j.Dir()+".gone"); err != nil {
		t.Fatal(err)
	}
}
