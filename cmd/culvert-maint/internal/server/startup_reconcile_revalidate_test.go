package server

// ADR-0063 Phase 3b: adopt-only revalidation of stale gate evidence, driven
// through the real reconcile (journal, audit log, runner argv, health probe)
// over the reconWorld Docker model.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"culvert-maint/internal/audit"
	"culvert-maint/internal/journal"
)

// seedStale: an ungated live target (container and tag on it, record at
// restarted) seen by seen starts, every one of which ran converge with resume
// in effect when chain == seen.
func seedStale(t *testing.T, r *reconRig, seen, chain int, ck *journal.Checkpoint) {
	t.Helper()
	seedUngatedTT(t, r, seen, ck)
	rec := r.recordOnDisk(t)
	rec.ResumeChain = chain
	if err := r.jnl.Write(*rec); err != nil {
		t.Fatal(err)
	}
}

func revalidateGate(attempts, epoch int, result string) *journal.Checkpoint {
	return &journal.Checkpoint{Step: journal.StepGateRevalidate, IntentAt: time.Now().UTC().Add(-time.Minute),
		Attempts: attempts, Epoch: epoch, Result: result, ImageID: "sha256:" + cfgNew}
}

// nextStart is what main's startup counting does before the next reconcile:
// one more start, eligible for the chain.
func (r *reconRig) nextStart(t *testing.T) {
	t.Helper()
	rec := r.recordOnDisk(t)
	if rec.ResumeChain == rec.InterruptedSeen {
		rec.ResumeChain++
	}
	rec.InterruptedSeen++
	if err := r.jnl.Write(*rec); err != nil {
		t.Fatal(err)
	}
	r.restart(t)
}

func TestRevalidate_PassedGateAdoptsWithoutChangingDocker(t *testing.T) {
	for _, tc := range []struct {
		name       string
		seen       int
		ck         *journal.Checkpoint
		restarting bool
		wantRuns   int
	}{
		{"never began, a later start", 2, nil, false, 1},
		{"interrupted gate, a later start", 2, openTargetGate(1, 0), false, 2},
		{"interrupted revalidation", 2, revalidateGate(1, 1, ""), false, 2},
		{"interrupted revalidation, recounted", 3, revalidateGate(1, 1, ""), false, 2},
		{"never began, restart unrecorded", 2, nil, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newReconRig(t, true)
			r.enableResume()
			seedStale(t, r, tc.seen, tc.seen, tc.ck)
			if tc.restarting {
				seedRestarting(t, r)
			}
			var during *journal.Checkpoint
			r.world.mu.Lock()
			r.world.onPS = func(int) {
				if rec, found, err := r.jnl.Read(testOpULID); err == nil && found && during == nil &&
					rec.Checkpoint != nil && rec.Checkpoint.Epoch == tc.seen {
					cp := *rec.Checkpoint
					during = &cp
				}
			}
			r.world.mu.Unlock()
			got := r.run(t)
			if got.Decision != "resume_gate" || got.Reason != "target_gate_revalidated" || got.Outcome != OutcomeConverged {
				t.Fatalf("result = %+v, want resume_gate/target_gate_revalidated converged", got)
			}
			if during == nil || during.Step != journal.StepGateRevalidate || during.Attempts != tc.wantRuns || during.Result != "" {
				t.Errorf("checkpoint written ahead = %+v, want an open revalidation, gate run %d", during, tc.wantRuns)
			}
			if c := r.world.calls(); len(c) != 0 {
				t.Errorf("mutating calls = %v, want none", c)
			}
			if r.recordOnDisk(t) != nil {
				t.Error("record not retired")
			}
			if n := auditEntries(t, r, ":resumed"); n[audit.OutcomeSucceeded] != 1 || n[audit.OutcomeFailed] != 0 {
				t.Errorf(":resumed entries = %v, want exactly one succeeded", n)
			}
		})
	}
}

// A revalidation that fails never arms and never rolls back: the stale
// operation's authority to change Docker is not reused (AS-1, AS-2). The
// result is durable, so the next start runs no gate and changes nothing.
func TestRevalidate_FailedGateNeverArmsOrRollsBack(t *testing.T) {
	for _, tc := range []struct {
		name string
		ck   *journal.Checkpoint
	}{
		{"never began", nil},
		// epoch 1 at seen 2 is what a fresh gate:target would look like: the
		// step alone keeps it from authorizing the rollback (no laundering)
		{"interrupted revalidation at the fresh epoch", revalidateGate(1, 1, "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newReconRig(t, false) // the target never answers ready
			r.enableResume()
			seedStale(t, r, 2, 2, tc.ck)
			got := r.run(t)
			if got.Decision != "resume_gate" || got.Reason != "revalidated_gate_failed_unhealthy" || got.Outcome != OutcomeRecoveryRequired {
				t.Fatalf("result = %+v, want resume_gate/revalidated_gate_failed_unhealthy recovery_required", got)
			}
			if c := r.world.calls(); len(c) != 0 {
				t.Errorf("mutating calls = %v, want none: a failed revalidation changes nothing", c)
			}
			rec := r.recordOnDisk(t)
			if rec == nil || rec.RollbackArmed || rec.Checkpoint == nil || rec.Checkpoint.Step != journal.StepGateRevalidate ||
				rec.Checkpoint.Result != journal.CheckpointFailedPrefix+"unhealthy" {
				t.Fatalf("record = %+v, want it kept, unarmed, with the failed revalidation", rec)
			}
			if n := auditEntries(t, r, ":resumed"); n[audit.OutcomeFailed] != 1 || n[audit.OutcomeSucceeded] != 0 {
				t.Errorf(":resumed entries = %v, want exactly one failed", n)
			}
			r.nextStart(t)
			if got := r.run(t); got.Decision == "resume_gate" || got.Outcome == OutcomeConverged {
				t.Errorf("next start = %+v, want it reported, no gate", got)
			}
			if c := r.world.calls(); len(c) != 0 {
				t.Errorf("next start: mutating calls = %v, want none", c)
			}
		})
	}
}

// A revalidated gate that passes but whose digest verify fails is a failure
// like any other: nothing armed, nothing rolled back, the record kept.
func TestRevalidate_VerifyFailureNeverRollsBack(t *testing.T) {
	count := func() int {
		r := newReconRig(t, true)
		r.enableResume()
		seedStale(t, r, 2, 2, nil)
		r.run(t)
		r.world.mu.Lock()
		defer r.world.mu.Unlock()
		return r.world.psCount
	}
	last := count() // the verify's read is the last `compose ps` of a passing run
	r := newReconRig(t, true)
	r.enableResume()
	seedStale(t, r, 2, 2, nil)
	r.world.mu.Lock()
	r.world.onPS = func(n int) {
		if n == last {
			r.world.mu.Lock()
			r.world.wrongDigest = cfgNew
			r.world.mu.Unlock()
		}
	}
	r.world.mu.Unlock()
	got := r.run(t)
	if got.Reason != "revalidated_gate_failed_verify" || got.Outcome != OutcomeRecoveryRequired {
		t.Fatalf("result = %+v, want revalidated_gate_failed_verify recovery_required", got)
	}
	if c := r.world.calls(); len(c) != 0 {
		t.Errorf("mutating calls = %v, want none", c)
	}
	if rec := r.recordOnDisk(t); rec == nil || rec.RollbackArmed {
		t.Errorf("record = %+v, want it kept and unarmed", rec)
	}
}

// Every condition revalidation needs, broken alone, leaves the record
// reported as before: no gate, no checkpoint change, Docker unchanged.
func TestRevalidate_Refused(t *testing.T) {
	for _, tc := range []struct {
		name        string
		seen, chain int
		ck          *journal.Checkpoint
		world       func(*reconWorld)
		off         bool
	}{
		{"an off or explicit-false start since (chain broken, D1)", 2, 1, nil, nil, false},
		{"an older agent since (chain lost)", 3, 0, openTargetGate(1, 0), nil, false},
		{"resume_interrupted_gate false now", 2, 2, nil, nil, true},
		{"Compose left a never-started container", 2, 2, nil, func(w *reconWorld) { w.leftover = true }, false},
		{"the Compose listing is unreadable", 2, 2, nil, func(w *reconWorld) { w.psAllFail = true }, false},
		{"the gate-run cap reached by a revalidation", 3, 3, revalidateGate(resumeMaxGateRuns, 1, ""), nil, false},
		{"the gate-run cap reached by the operation's gate", 2, 2, openTargetGate(resumeMaxGateRuns, 0), nil, false},
		{"a closed revalidation", 3, 3, revalidateGate(1, 1, "failed:verify"), nil, false},
		{"a checkpoint from a later start", 2, 2, revalidateGate(1, 2, ""), nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newReconRig(t, true)
			r.enableResume()
			if tc.off {
				r.opts.Cfg.ResumeInterruptedGate = false
			}
			seedStale(t, r, tc.seen, tc.chain, tc.ck)
			if tc.world != nil {
				r.world.mu.Lock()
				tc.world(r.world)
				r.world.mu.Unlock()
			}
			before := r.recordOnDisk(t).Checkpoint
			got := r.run(t)
			if got.Decision == "resume_gate" || got.Outcome == OutcomeConverged {
				t.Fatalf("result = %+v, want it reported, not revalidated", got)
			}
			if c := r.world.calls(); len(c) != 0 {
				t.Errorf("mutating calls = %v, want none", c)
			}
			rec := r.recordOnDisk(t)
			if rec == nil {
				t.Fatal("record retired")
			}
			if (before == nil) != (rec.Checkpoint == nil) || (before != nil && *before != *rec.Checkpoint) {
				t.Errorf("checkpoint %+v -> %+v, want it unchanged (no gate begun)", before, rec.Checkpoint)
			}
			if n := auditEntries(t, r, ":resumed"); len(n) != 0 {
				t.Errorf(":resumed entries = %v, want none", n)
			}
		})
	}
}

// A revalidation that passed and was cut before its retirement is finished
// by the next start without a gate, only with the chain still intact, and its
// adoption transfers the record's provenance (D3).
func TestRevalidate_PassKilledBeforeRetirement(t *testing.T) {
	t.Run("chain intact: retired, provenance transferred", func(t *testing.T) {
		r := newReconRig(t, true)
		r.storeOn(t)
		r.enableResume()
		seedStale(t, r, 3, 3, revalidateGate(1, 2, journal.CheckpointPassed))
		got := r.run(t)
		if got.Decision != "resume_gate" || got.Reason != "gate_passed_not_retired" || got.Outcome != OutcomeConverged {
			t.Fatalf("result = %+v, want resume_gate/gate_passed_not_retired converged", got)
		}
		if strings.Contains(strings.Join(got.Actions, ","), "gate") {
			t.Errorf("actions = %v, want no gate run", got.Actions)
		}
		if r.recordOnDisk(t) != nil {
			t.Error("record not retired")
		}
		wantProvenance(t, r.installed(t))
	})
	t.Run("chain broken: kept", func(t *testing.T) {
		r := newReconRig(t, true)
		r.enableResume()
		seedStale(t, r, 3, 2, revalidateGate(1, 2, journal.CheckpointPassed))
		if got := r.run(t); got.Decision == "resume_gate" || r.recordOnDisk(t) == nil {
			t.Fatalf("result = %+v, want it reported and kept", got)
		}
	})
}

// A revalidation that passes but cannot retire (its provenance cannot be
// written) records its pass at this start's epoch before the retirement, so
// the next start finishes the retirement without another gate (review of
// #2201, finding 5: a pass not recorded would re-run the gate or meet the cap).
func TestRevalidate_PassRecordedBeforeRetirement(t *testing.T) {
	r := newReconRig(t, true)
	r.enableResume()
	r.storeOn(t)
	healthDir := filepath.Join(r.opts.Cfg.StateDir, "health")
	if err := os.RemoveAll(healthDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(healthDir, []byte("not a directory"), 0o600); err != nil { // installed.json cannot be written
		t.Fatal(err)
	}
	seedStale(t, r, 2, 2, nil)
	if got := r.run(t); got.Outcome != OutcomeConvergedNotRetired || got.Reason != "provenance_transfer_failed" {
		t.Fatalf("result = %+v, want converged_not_retired/provenance_transfer_failed", got)
	}
	ck := r.recordOnDisk(t).Checkpoint
	if ck == nil || ck.Step != journal.StepGateRevalidate || ck.Result != journal.CheckpointPassed || ck.Epoch != 2 ||
		ck.ImageID != "sha256:"+cfgNew {
		t.Fatalf("checkpoint = %+v, want the revalidation's pass at epoch 2 on the target", ck)
	}
	if err := os.Remove(healthDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(healthDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r.restart(t)
	r.nextStart(t)
	got := r.run(t)
	if got.Outcome != OutcomeConverged || got.Reason != "gate_passed_not_retired" || strings.Contains(strings.Join(got.Actions, ","), "gate") {
		t.Fatalf("second start = %+v, want only the retirement finished, no gate", got)
	}
	wantProvenance(t, r.installed(t))
}

// D3 on revalidated adoption: the record's provenance reaches installed.json
// before the record goes.
func TestRevalidate_AdoptionTransfersProvenance(t *testing.T) {
	r := newReconRig(t, true)
	r.storeOn(t)
	r.enableResume()
	seedStale(t, r, 2, 2, nil)
	if got := r.run(t); got.Reason != "target_gate_revalidated" || got.Outcome != OutcomeConverged {
		t.Fatalf("result = %+v", got)
	}
	wantProvenance(t, r.installed(t))
}
