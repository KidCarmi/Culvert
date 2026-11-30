package server

import (
	"testing"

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
	rt.put(ReconcileRecord{OpID: "A", Outcome: OutcomeRecoveryRequired, Decision: "recovery_required", Reason: "target_live_ungated", ObservedReadiness: ObservedReady})
	rt.setObserved(ObservedReady)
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
		{"converge undecided", true, []InterruptedOperation{io("B")}, false, &no, RecoveryPending},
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
