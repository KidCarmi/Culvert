package server

import (
	"context"
	"testing"
	"time"

	"culvert-maint/internal/journal"
)

// ADR-0063 Phase 1 (contract AGT-011): the post-reconcile readiness
// observation reports what a kept record's running image answers, and changes
// nothing: not the decision, not Docker, not the record, not the audit.
func TestObserveKept_ReportsReadinessAndChangesNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ready bool
		body  string
		want  string
	}{
		{"ready", true, "", ObservedReady},
		{"not ready", false, "", ObservedNotReady},
		{"degraded", true, `{"status":"ready","checks":{"policy_store":{"status":"ok","class":"critical"},"ca_expiry":{"status":"fail","class":"degraded"}}}`, ObservedReadyDegraded},
		{"critical row failing", true, `{"status":"ready","checks":{"policy_store":{"status":"fail","class":"critical"}}}`, ObservedNotReady},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newReconRig(t, tc.ready)
			r.body.Store(tc.body)
			seedUngatedTT(t, r, 1, openTargetGate(1, 0)) // resume off: kept, target_live_ungated
			before := r.recordOnDisk(t)
			got := r.run(t)
			if got.Decision != "recovery_required" || got.Reason != "target_live_ungated" || got.Outcome != OutcomeRecoveryRequired {
				t.Fatalf("decision changed: %+v", got)
			}
			if got.ObservedReadiness != tc.want || r.rt.Snapshot().ObservedReadiness != tc.want {
				t.Errorf("observed = %q / tracker %q, want %q", got.ObservedReadiness, r.rt.Snapshot().ObservedReadiness, tc.want)
			}
			if c := r.world.calls(); len(c) != 0 {
				t.Errorf("mutating calls = %v, want none", c)
			}
			after := r.recordOnDisk(t)
			if after == nil || after.Checkpoint == nil || after.Checkpoint.Attempts != before.Checkpoint.Attempts ||
				after.Checkpoint.Result != "" || after.ReconcileAttempts != before.ReconcileAttempts {
				t.Errorf("record changed by the observation: before %+v after %+v", before, after)
			}
			if n := auditEntries(t, r, ":reconciled"); len(n) != 0 {
				t.Errorf("audit entries %v, want none for a report-only record", n)
			}
		})
	}
}

// A record that converged is not observed: the observation is for what keeps
// serving under a kept record only.
func TestObserveKept_NotTakenWhenEverythingConverged(t *testing.T) {
	r := newReconRig(t, true)
	r.world.pinned = cfgNew
	r.seed(t, journal.PhaseRestarting, nil)
	got := r.run(t)
	if got.Outcome != OutcomeConverged {
		t.Fatalf("result = %+v", got)
	}
	if got.ObservedReadiness != "" || r.rt.Snapshot().ObservedReadiness != "" {
		t.Errorf("observation taken for a converged record: %+v", got)
	}
}

// Group C2: at restarted, a recorded target id that names another image than
// the one container and tag run is reported as the contradiction it is, and is
// never resumed, with resume on or off.
func TestRecordedTargetIDContradiction_ReportedNeverResumed(t *testing.T) {
	for _, resume := range []bool{false, true} {
		r := newReconRig(t, true)
		if resume {
			r.enableResume()
		}
		seedUngatedTT(t, r, 1, openTargetGate(1, 0))
		rec := r.recordOnDisk(t)
		rec.TargetImageID = "sha256:" + cfgOld // the prior's id: what the harness forges
		if err := r.jnl.Write(*rec); err != nil {
			t.Fatal(err)
		}
		got := r.run(t)
		if got.Decision != "recovery_required" || got.Reason != "recorded_target_id_contradicts_docker" {
			t.Errorf("resume=%v: result = %+v", resume, got)
		}
		if c := r.world.calls(); len(c) != 0 {
			t.Errorf("resume=%v: mutating calls = %v", resume, c)
		}
		if n := auditEntries(t, r, ":resumed"); len(n) != 0 {
			t.Errorf("resume=%v: a gate was resumed: %v", resume, n)
		}
	}
}

func TestBuildRecoverySummary(t *testing.T) {
	yes, no := true, false
	io := func(id string) InterruptedOperation { return InterruptedOperation{OpID: id, Kind: "upgrades.apply"} }
	rt := NewReconcileTracker()
	obsAt := time.Now().UTC()
	rt.put(ReconcileRecord{OpID: "A", Outcome: OutcomeRecoveryRequired, Decision: "recovery_required", Reason: "target_live_ungated",
		ObservedReadiness: ObservedReady, ObservedAt: &obsAt})
	rt.setObserved(ObservedReady)
	rt.setState(ReconcileRecoveryNeeded)
	for _, tc := range []struct {
		name     string
		converge bool
		ops      []InterruptedOperation
		jerr     bool
		required *bool
		state    string
	}{
		{"clear", true, nil, false, &no, RecoveryClear},
		{"journal unreadable", true, nil, true, nil, RecoveryUnknown},
		{"off reports every record", false, []InterruptedOperation{io("A")}, false, nil, RecoveryRequiredState},
		{"converge required", true, []InterruptedOperation{io("A")}, false, &yes, RecoveryRequiredState},
		// a pass that finished without deciding B: the operator's (finding 3)
		{"converge, finished without deciding", true, []InterruptedOperation{io("B")}, false, &no, RecoveryRequiredState},
	} {
		var tr *ReconcileTracker
		if tc.converge {
			tr = rt
		}
		s := BuildRecoverySummary(tc.converge, tc.ops, tc.jerr, tr, tc.required)
		if s.State != tc.state {
			t.Errorf("%s: state %s, want %s", tc.name, s.State, tc.state)
		}
		if s.State == RecoveryClear && s.ObservedReadiness != "" {
			t.Errorf("%s: an observation reported with nothing to act on", tc.name)
		}
	}
	skipped := NewReconcileTracker()
	skipped.setState(ReconcileLockUnavailable)
	if s := BuildRecoverySummary(true, []InterruptedOperation{io("B")}, false, skipped, &no); s.State != RecoveryRequiredState {
		t.Errorf("reconcile that will not run: state %s, want recovery_required (never pending forever)", s.State)
	}
	s := BuildRecoverySummary(true, []InterruptedOperation{io("A")}, false, rt, &yes)
	if e := s.Records[0]; e.Reason != "target_live_ungated" || e.ObservedReadiness != ObservedReady || s.ObservedReadiness != ObservedReady {
		t.Errorf("entry = %+v summary observed %q", e, s.ObservedReadiness)
	}
	many := make([]InterruptedOperation, MaxRecoveryEntries+5)
	for i := range many {
		many[i] = io("X")
	}
	s = BuildRecoverySummary(false, many, false, nil, nil)
	if len(s.Records) != MaxRecoveryEntries || !s.Truncated || s.Count != MaxRecoveryEntries+5 {
		t.Errorf("bound: %d records, truncated %v, count %d", len(s.Records), s.Truncated, s.Count)
	}
}

// SetOnFinish: every finished pass calls the hook (main.go wires the recovery
// publisher's Kick to it), outside the tracker's lock.
func TestReconcileTracker_FinishCallsTheHookOutsideTheLock(t *testing.T) {
	rt := NewReconcileTracker()
	called := make(chan string, 2)
	rt.SetOnFinish(func() { called <- rt.Snapshot().State }) // would deadlock under the lock
	rt.finish(ReconcileDone, time.Now().UTC())
	rt.finish(ReconcileRecoveryNeeded, time.Now().UTC())
	if a, b := <-called, <-called; a != ReconcileDone || b != ReconcileRecoveryNeeded {
		t.Errorf("hook saw %s, %s", a, b)
	}
}

// Review of #2186, finding 3: a record the reconcile has finished without
// deciding (it could not list the journal, or the record appeared after the
// pass) is never "pending" forever: nobody in this process will decide it.
func TestRecoverySummary_NeverPendingForever(t *testing.T) {
	no := false
	op := func(id string) InterruptedOperation { return InterruptedOperation{OpID: id, Kind: "upgrades.apply"} }
	for _, tc := range []struct {
		state string
		put   []ReconcileRecord
		want  string
	}{
		{ReconcileNotStarted, nil, RecoveryPending},
		{ReconcileInProgress, nil, RecoveryPending},
		{ReconcileRecoveryNeeded, nil, RecoveryRequiredState}, // could not list the journal
		{ReconcileDone, nil, RecoveryRequiredState},           // the record appeared after the pass
		{ReconcileDeferred, []ReconcileRecord{{OpID: "A", Outcome: OutcomeDeferred}}, RecoveryPending},
		{ReconcileDone, []ReconcileRecord{{OpID: "A", Outcome: OutcomeDeferred}}, RecoveryPending},
		{ReconcileSkippedInstance, nil, RecoveryRequiredState},
		{"a-state-from-a-later-build", nil, RecoveryRequiredState},
	} {
		rt := NewReconcileTracker()
		rt.setState(tc.state)
		for _, r := range tc.put {
			rt.put(r)
		}
		if s := BuildRecoverySummary(true, []InterruptedOperation{op("A")}, false, rt, &no); s.State != tc.want {
			t.Errorf("tracker %s with %v: %s, want %s", tc.state, tc.put, s.State, tc.want)
		}
	}
}

// Review of #2186, finding 5: the summary shows only an observation a listed
// record carries, the newest one, with its time; an observation taken for a
// record no longer listed is not shown.
func TestRecoverySummary_ObservationOnlyFromListedRecords(t *testing.T) {
	yes := true
	rt := NewReconcileTracker()
	rt.setState(ReconcileRecoveryNeeded)
	old, newer := time.Now().UTC().Add(-time.Hour), time.Now().UTC()
	rt.put(ReconcileRecord{OpID: "GONE", Outcome: OutcomeRecoveryRequired, ObservedReadiness: ObservedReady, ObservedAt: &newer})
	rt.put(ReconcileRecord{OpID: "A", Outcome: OutcomeRecoveryRequired, ObservedReadiness: ObservedNotReady, ObservedAt: &old})
	rt.put(ReconcileRecord{OpID: "B", Outcome: OutcomeRecoveryRequired})
	s := BuildRecoverySummary(true, []InterruptedOperation{{OpID: "A"}, {OpID: "B"}}, false, rt, &yes)
	if s.ObservedReadiness != ObservedNotReady || s.ObservedAt == nil || !s.ObservedAt.Equal(old) {
		t.Errorf("summary observed %q at %v, want the listed record's not_ready at %v", s.ObservedReadiness, s.ObservedAt, old)
	}
	s = BuildRecoverySummary(true, []InterruptedOperation{{OpID: "B"}}, false, rt, &yes)
	if s.ObservedReadiness != "" || s.ObservedAt != nil {
		t.Errorf("an observation shown although no listed record carries one: %q", s.ObservedReadiness)
	}
}

// Review of #2186, finding 4: a probe that ran out of time observed nothing:
// not_probed, never not_ready.
func TestObserveKept_OutOfTimeIsNotProbed(t *testing.T) {
	prev := observeKeptBudget
	observeKeptBudget = time.Millisecond
	t.Cleanup(func() { observeKeptBudget = prev })
	r := newReconRig(t, false) // /ready 503 until the probe's budget would end
	seedUngatedTT(t, r, 1, openTargetGate(1, 0))
	got := r.run(t)
	if got.ObservedReadiness != ObservedNotProbed || got.ObservedAt == nil {
		t.Errorf("observed %q at %v, want not_probed with its time", got.ObservedReadiness, got.ObservedAt)
	}
	if observedOf(nil, context.Canceled) != ObservedNotProbed {
		t.Error("a probe error must be not_probed")
	}
}

// A status snapshot lists the journal and then reads the tracker. Read live,
// the tracker can be a pass further on: here the retry retired A after the
// listing, and the pair reads as recovery_required, a false alarm (seen on
// real Docker, cl_retry_realign). The frozen view the status takes before it
// lists is the same pass throughout: A is still pending.
func TestReconcileTracker_FrozenIsOneViewOfThePass(t *testing.T) {
	rt := NewReconcileTracker()
	rt.begin("pass-1", time.Now().UTC())
	rt.put(ReconcileRecord{OpID: "A", Outcome: OutcomeDeferred, Decision: "defer", Reason: "docker_unavailable"})
	rt.finish(ReconcileDeferred, time.Now().UTC())
	rt.begin("retry", time.Now().UTC())
	frozen := rt.Frozen()
	listed := []InterruptedOperation{{OpID: "A", Kind: "upgrades.apply"}} // listed before the retirement
	rt.put(ReconcileRecord{OpID: "A", Outcome: OutcomeConverged, Decision: "realign", Reason: "tag_ahead_container_on_prior"})
	rt.finish(ReconcileDone, time.Now().UTC())

	no := false
	if s := BuildRecoverySummary(true, listed, false, rt, &no); s.State != RecoveryRequiredState {
		t.Fatalf("the hazard this guards: live tracker with the earlier listing = %q, want %q", s.State, RecoveryRequiredState)
	}
	if s := BuildRecoverySummary(true, listed, false, frozen, &no); s.State != RecoveryPending {
		t.Fatalf("frozen view = %q, want %q", s.State, RecoveryPending)
	}
	if st := frozen.Snapshot(); st.State != ReconcileInProgress || st.OpID != "retry" {
		t.Fatalf("the frozen view moved with the tracker: %s %s", st.State, st.OpID)
	}
	if r, _ := frozen.RecordFor("A"); r.Outcome != OutcomeDeferred {
		t.Fatalf("frozen record outcome = %q, want %q", r.Outcome, OutcomeDeferred)
	}
	if s := BuildRecoverySummary(true, nil, false, rt, &no); s.State != RecoveryClear {
		t.Fatalf("the next snapshot (A retired, live tracker done) = %q, want %q", s.State, RecoveryClear)
	}
}
