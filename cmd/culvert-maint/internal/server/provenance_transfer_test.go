package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"culvert-maint/internal/audit"
	"culvert-maint/internal/journal"
	"culvert-maint/internal/runtimehealth"
)

// ADR-0063 D3: an adopting retirement transfers the AGT-010 provenance the
// record carried to installed.json, committed and verified before the record
// goes; a record that carried none creates none.

func (r *reconRig) installed(t *testing.T) *runtimehealth.Installed {
	t.Helper()
	st, err := runtimehealth.Open(r.opts.Cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	in, err := st.ReadInstalled()
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// countStart is what initJournal does at a real agent start before the
// reconcile runs (the rig's restart does not): count the record as seen.
func (r *reconRig) countStart(t *testing.T) {
	t.Helper()
	rec := r.recordOnDisk(t)
	rec.InterruptedSeen++
	if err := r.jnl.Write(*rec); err != nil {
		t.Fatal(err)
	}
}

// storeOn turns the runtime health store on (runtime_health_interval set):
// AGT-009 provenance is written only then.
func (r *reconRig) storeOn(t *testing.T) *runtimehealth.Store {
	t.Helper()
	st, err := runtimehealth.Open(r.opts.Cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	r.opts.RuntimeHealth, r.srv.opts.RuntimeHealth = st, st
	return st
}

func wantProvenance(t *testing.T, in *runtimehealth.Installed) {
	t.Helper()
	if in == nil {
		t.Fatal("no installed.json")
	}
	if in.OpID != testOpULID || in.ImageID != "sha256:"+cfgNew || in.Ref != repo+"@sha256:"+digNew || in.Digest != "sha256:"+digNew ||
		in.ReplacedImageID != "sha256:"+cfgOld || in.ReplacedRef != repo+"@sha256:"+digOld {
		t.Errorf("installed.json = %+v, want exactly the record's provenance", in)
	}
}

func TestProvenance_TransferredOnResumedAdoption(t *testing.T) {
	r := newReconRig(t, true)
	r.storeOn(t)
	r.enableResume()
	seedUngatedTT(t, r, 1, openTargetGate(1, 0))
	if got := r.run(t); got.Decision != "resume_gate" || got.Outcome != OutcomeConverged {
		t.Fatalf("result = %+v", got)
	}
	if r.recordOnDisk(t) != nil {
		t.Fatal("record not retired")
	}
	wantProvenance(t, r.installed(t))
}

func TestProvenance_TransferredOnVerifiedAdopt(t *testing.T) {
	r := newReconRig(t, true)
	r.storeOn(t)
	r.setWorld(cfgNew, cfgNew)
	r.seed(t, journal.PhaseVerified, func(rec *journal.Record) { rec.TargetImageID = "sha256:" + cfgNew })
	if got := r.run(t); got.Decision != "adopt" || got.Outcome != OutcomeConverged {
		t.Fatalf("result = %+v", got)
	}
	wantProvenance(t, r.installed(t))
}

// A record at restarting has no recorded target id: AGT-010 never treated it
// as provenance, so its adoption creates none (no expansion), and an
// installed.json already there is left exactly as it was.
func TestProvenance_NoneCreatedForARecordThatWasNotProvenance(t *testing.T) {
	r := newReconRig(t, true)
	r.enableResume()
	st := r.storeOn(t)
	other := runtimehealth.Installed{OpID: "01ARZ3NDEKTSV4RRFFQ69G5FAZ", Kind: "upgrades.apply", ImageID: "sha256:" + cfgOld,
		Ref: repo + "@sha256:" + digOld, Digest: "sha256:" + digOld, ReplacedImageID: "sha256:" + cfgMid(), InstalledAt: time.Now().UTC()}
	if err := st.WriteInstalled(other); err != nil {
		t.Fatal(err)
	}
	seedUngatedTT(t, r, 1, nil)
	seedRestarting(t, r)
	if got := r.run(t); got.Decision != "resume_gate" || got.Outcome != OutcomeConverged {
		t.Fatalf("result = %+v", got)
	}
	if in := r.installed(t); in == nil || in.OpID != other.OpID || in.ImageID != other.ImageID {
		t.Errorf("installed.json = %+v, want the earlier one untouched", in)
	}
}

// A resumed gate that fails becomes a rollback: nothing is transferred.
func TestProvenance_NotTransferredWhenTheResumedGateFails(t *testing.T) {
	r := newReconRig(t, false)
	r.enableResume()
	seedUngatedTT(t, r, 1, openTargetGate(1, 0))
	r.run(t)
	if in := r.installed(t); in != nil {
		t.Errorf("installed.json = %+v after a rollback, want none", in)
	}
}

// Owner requirement 3 and 4 (failed persistence): the record is never retired
// before its provenance is committed. With installed.json unwritable the
// record is kept, unaudited as succeeded; once writable, the next start
// transfers and retires it with exactly one entry.
func TestProvenance_FailedPersistenceKeepsTheRecord(t *testing.T) {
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
	seedUngatedTT(t, r, 1, openTargetGate(1, 0))
	got := r.run(t)
	if got.Outcome != OutcomeConvergedNotRetired || got.Reason != "provenance_transfer_failed" {
		t.Fatalf("result = %+v, want converged_not_retired/provenance_transfer_failed", got)
	}
	if r.recordOnDisk(t) == nil {
		t.Fatal("record retired without its provenance")
	}
	if n := auditEntries(t, r, ":resumed"); n[audit.OutcomeSucceeded] != 0 {
		t.Errorf("succeeded :resumed entries = %d before the transfer, want 0", n[audit.OutcomeSucceeded])
	}
	if err := os.Remove(healthDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(healthDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if ck := r.recordOnDisk(t).Checkpoint; ck == nil || ck.Result != "passed" {
		t.Fatalf("checkpoint = %+v, want the pass recorded before the retirement", ck)
	}
	r.restart(t)
	r.countStart(t)
	if got := r.run(t); got.Outcome != OutcomeConverged || got.Reason != "gate_passed_not_retired" {
		t.Fatalf("second start = %+v, want only the retirement finished", got)
	}
	wantProvenance(t, r.installed(t))
	if n := auditEntries(t, r, ":resumed"); n[audit.OutcomeSucceeded] != 1 {
		t.Errorf("succeeded :resumed entries = %d, want exactly 1", n[audit.OutcomeSucceeded])
	}
}

// Owner requirement 4 (interrupted provenance transfer): committed, then the
// audit cannot be written (the cut a crash between the two leaves). The record
// stays; the next start finishes it once, and the provenance is the same.
func TestProvenance_InterruptedAfterCommitIsFinishedOnce(t *testing.T) {
	r := newReconRig(t, true)
	r.storeOn(t)
	r.enableResume()
	seedUngatedTT(t, r, 1, openTargetGate(1, 0))
	_ = r.al.Close() // the audit write after the commit fails
	got := r.run(t)
	if got.Outcome != OutcomeConvergedNotRetired || r.recordOnDisk(t) == nil {
		t.Fatalf("result = %+v, want the record kept", got)
	}
	wantProvenance(t, r.installed(t))
	al, err := audit.New(r.al.Path())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = al.Close() })
	r.al, r.opts.Audit = al, al
	r.restart(t)
	r.countStart(t)
	if got := r.run(t); got.Outcome != OutcomeConverged || r.recordOnDisk(t) != nil {
		t.Fatalf("second start = %+v", got)
	}
	wantProvenance(t, r.installed(t))
	if n := auditEntries(t, r, ":resumed"); n[audit.OutcomeSucceeded] != 1 {
		t.Errorf("succeeded :resumed entries = %d, want exactly 1", n[audit.OutcomeSucceeded])
	}
}

// AGT-010 finds the transferred provenance with the same source op, so its
// per-(source, image) attempt count carries on, and the same restore image.
func TestProvenance_RuntimeRecoveryFindsTheSameSource(t *testing.T) {
	r := newReconRig(t, true)
	r.enableResume()
	st, err := runtimehealth.Open(r.opts.Cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	r.srv.opts.RuntimeHealth = st
	seedUngatedTT(t, r, 1, openTargetGate(1, 0))
	before, why := r.srv.recoverySource("sha256:" + cfgNew)
	if why != "" {
		t.Fatalf("kept record not provenance before the adoption: %s", why)
	}
	r.run(t)
	after, why := r.srv.recoverySource("sha256:" + cfgNew)
	if why != "" {
		t.Fatalf("no provenance after the adoption: %s", why)
	}
	if after.sourceOpID != before.sourceOpID || normID(after.r.ImageID) != normID(before.r.ImageID) {
		t.Errorf("provenance changed: before %+v after %+v", before, after)
	}
}

// cfgMid is a third image id, for a provenance record of an unrelated install.
func cfgMid() string { return "3333333333333333333333333333333333333333333333333333333333333333" }

// passedTargetGate is the checkpoint the forward upgrade (or a resumption)
// closes as passed only after the gate AND the digest verify passed.
func passedTargetGate(attempts, epoch int) *journal.Checkpoint {
	ck := openTargetGate(attempts, epoch)
	at := time.Now().UTC()
	ck.Result, ck.ResultAt = journal.CheckpointPassed, &at
	return ck
}

// The forward upgrade closes gate:target as passed after its gate and digest
// verify, and its next write is phase verified. Killed between the two, the
// pass is as strong as verified: the next start (and only the next) finishes
// the retirement on fresh identity and a fresh ready probe, without a gate it
// could no longer run (attempts already at the cap), and transfers the
// provenance. With resume_interrupted_gate = false (D6) it stays reported.
func TestProvenance_ForwardPassBeforeVerifiedIsAdopted(t *testing.T) {
	r := newReconRig(t, true)
	r.storeOn(t)
	r.enableResume()
	seedUngatedTT(t, r, 1, passedTargetGate(resumeMaxGateRuns, 0))
	got := r.run(t)
	if got.Decision != "resume_gate" || got.Reason != "gate_passed_not_retired" || got.Outcome != OutcomeConverged {
		t.Fatalf("result = %+v, want resume_gate/gate_passed_not_retired converged", got)
	}
	if c := r.world.calls(); len(c) != 0 {
		t.Errorf("mutating calls = %v, want none", c)
	}
	wantProvenance(t, r.installed(t))
	if n := auditEntries(t, r, ":resumed"); n[audit.OutcomeSucceeded] != 1 {
		t.Errorf("succeeded :resumed entries = %d, want 1", n[audit.OutcomeSucceeded])
	}

	for _, tc := range []struct {
		name string
		seen int
		off  bool
	}{
		{"override false", 1, true},
		{"a start already passed since the pass", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newReconRig(t, true)
			r.enableResume()
			if tc.off {
				r.opts.Cfg.ResumeInterruptedGate = false
			}
			seedUngatedTT(t, r, tc.seen, passedTargetGate(1, 0))
			if got := r.run(t); got.Outcome != OutcomeRecoveryRequired || got.Reason != "target_live_ungated" {
				t.Fatalf("result = %+v, want recovery_required/target_live_ungated", got)
			}
			if r.recordOnDisk(t) == nil {
				t.Fatal("record retired")
			}
		})
	}
}

// Review of #2193 (finding 2): with the runtime health store off, as for a
// forward upgrade, an adoption writes no installed.json (AGT-009) and its
// retirement does not depend on the health directory.
func TestProvenance_NoneWithTheStoreOff(t *testing.T) {
	r := newReconRig(t, true)
	r.setWorld(cfgNew, cfgNew)
	r.seed(t, journal.PhaseVerified, func(rec *journal.Record) { rec.TargetImageID = "sha256:" + cfgNew })
	if got := r.run(t); got.Decision != "adopt" || got.Outcome != OutcomeConverged || r.recordOnDisk(t) != nil {
		t.Fatalf("result = %+v, want adopted and retired", got)
	}
	if _, err := os.Stat(filepath.Join(r.opts.Cfg.StateDir, "health", "installed.json")); !os.IsNotExist(err) {
		t.Errorf("installed.json written with the store off (stat err %v)", err)
	}
}

// Review of #2193 (finding 1): a resumed gate that passes but fails its
// digest verify becomes the armed rollback; the prior answers ready and the
// record retires. Nothing is transferred: neither the adopting flag nor the
// fresh read (container and tag back on the prior) lets the failed target
// become provenance.
func TestProvenance_NotTransferredAfterAFailedVerifyRollback(t *testing.T) {
	r := newReconRig(t, true)
	r.storeOn(t)
	r.enableResume()
	seedUngatedTT(t, r, 1, nil)
	after := 0
	r.world.mu.Lock()
	r.world.onPS = func(int) {
		if rec, found, err := r.jnl.Read(testOpULID); err == nil && found && rec.Checkpoint != nil {
			after++
			if after == 3 {
				r.world.mu.Lock()
				r.world.wrongDigest = cfgNew
				r.world.mu.Unlock()
			}
		}
	}
	r.world.mu.Unlock()
	got := r.run(t)
	if got.Decision != "finish_rollback_retag" || got.Outcome != OutcomeConverged || r.recordOnDisk(t) != nil {
		t.Fatalf("result = %+v, want the rollback converged and retired", got)
	}
	if in := r.installed(t); in != nil {
		t.Errorf("installed.json = %+v after the failed target was rolled back, want none", in)
	}
}

// Review of #2193 (finding 1): the transfer re-reads Docker and writes
// provenance only for what runs now. A container that moved off the target
// after the decision (here, just before the transfer's own read, the last
// `compose ps` of the start) keeps the record and writes no installed.json.
func TestProvenance_NotTransferredWhenTheTargetStoppedServing(t *testing.T) {
	adopt := func(t *testing.T, flipAt int) (*reconRig, ReconcileRecord) {
		r := newReconRig(t, true)
		r.storeOn(t)
		r.setWorld(cfgNew, cfgNew)
		r.seed(t, journal.PhaseVerified, func(rec *journal.Record) { rec.TargetImageID = "sha256:" + cfgNew })
		r.world.mu.Lock()
		r.world.onPS = func(n int) {
			if n == flipAt {
				r.world.mu.Lock()
				r.world.running = cfgOld
				r.world.mu.Unlock()
			}
		}
		r.world.mu.Unlock()
		got := r.run(t)
		return r, got
	}
	base, _ := adopt(t, -1)
	base.world.mu.Lock()
	last := base.world.psCount
	base.world.mu.Unlock()
	r, got := adopt(t, last)
	if r.recordOnDisk(t) == nil {
		t.Fatalf("result = %+v: record retired though the target stopped serving before the transfer", got)
	}
	if in := r.installed(t); in != nil {
		t.Errorf("installed.json = %+v for a target that no longer runs", in)
	}
}
