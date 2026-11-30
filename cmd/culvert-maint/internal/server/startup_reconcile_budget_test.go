package server

import (
	"os"
	"strings"
	"testing"

	"culvert-maint/internal/journal"
)

// ADR-0063 Phase 2: the progress-aware reconcile budget. An attempt cut by the
// process dying with the Compose project and the fixed tag exactly as it found
// them is credited as an interruption; anything else is charged. The cap (2)
// applies to effective attempts; at most 3 credits, so at most 5 are begun.

const clamavLine = `{"Service":"clamav","State":"running","ID":"c1a0c1a0c1a0"}`

// seedArmedTP: the inline rollback was armed and moved the tag back to the
// prior; the failed target still runs (T/P armed). finish_rollback is [up, gate].
func seedArmedTP(t *testing.T, r *reconRig, mod func(*journal.Record)) {
	t.Helper()
	r.world.running, r.world.pinned = cfgNew, cfgOld
	r.seed(t, journal.PhaseRestarted, func(rec *journal.Record) {
		rec.RollbackArmed = true
		rec.TargetImageID = "sha256:" + cfgNew
		rec.InterruptedSeen = 3
		if mod != nil {
			mod(rec)
		}
	})
}

// cutAt is the record a write-ahead of attempt `attempts` left when the
// process died before the Docker change.
func cutAt(attempts, credits int, basis *journal.ReconcileBasis) func(*journal.Record) {
	return func(rec *journal.Record) {
		rec.ReconcileAttempts, rec.ReconcileNoEffect, rec.ReconcileOpen, rec.ReconcileBasis = attempts, credits, attempts, basis
	}
}

// tpBasis is the basis of a T/P attempt in the default world (proxy only).
func tpBasis(extra ...journal.BasisContainer) *journal.ReconcileBasis {
	b := &journal.ReconcileBasis{TagID: cfgOld, Containers: []journal.BasisContainer{{Service: "proxy", ID: "abcdef012345", State: "running"}}}
	b.Containers = append(b.Containers, extra...)
	return b
}

func TestBudget_CutWithNoEffectIsCreditedAndAudited(t *testing.T) {
	r := newReconRig(t, true)
	seedArmedTP(t, r, cutAt(2, 0, tpBasis()))
	got := r.run(t)
	if got.Decision != "finish_rollback" || got.Outcome != OutcomeConverged {
		t.Fatalf("result = %+v, want the armed rollback finished after the credit", got)
	}
	if c := r.world.calls(); len(c) != 1 || c[0] != "up" {
		t.Errorf("mutating calls = %v, want [up]", c)
	}
	if r.recordOnDisk(t) != nil {
		t.Error("record not retired")
	}
	b, _ := os.ReadFile(r.al.Path())
	if !strings.Contains(string(b), `"credited_no_effect":true`) || !strings.Contains(string(b), `"attempts_begun":3`) {
		t.Errorf("the credit is not in the audit trail: %s", b)
	}
}

func TestBudget_AnythingElseIsCharged(t *testing.T) {
	other := journal.BasisContainer{Service: "clamav", ID: "c1a0c1a0c1a0", State: "running"}
	for _, tc := range []struct {
		name  string
		mod   func(*journal.Record)
		world func(*reconWorld)
	}{
		{"the attempt returned (no open marker)", func(rec *journal.Record) {
			cutAt(2, 0, tpBasis())(rec)
			rec.ReconcileOpen = 0
		}, nil},
		// review F4 of ADR-0063: an older agent began attempt 2 and could not close attempt 1's marker
		{"another attempt began since", func(rec *journal.Record) {
			cutAt(2, 0, tpBasis())(rec)
			rec.ReconcileOpen = 1
		}, nil},
		{"the tag moved", cutAt(2, 0, &journal.ReconcileBasis{TagID: cfgNew, Containers: tpBasis().Containers}), nil},
		{"the proxy was recreated", cutAt(2, 0, &journal.ReconcileBasis{TagID: cfgOld,
			Containers: []journal.BasisContainer{{Service: "proxy", ID: "abcdef999999", State: "running"}}}), nil},
		// owner requirement 2: the basis is the whole project, not the proxy alone
		{"another service changed", cutAt(2, 0, tpBasis(journal.BasisContainer{Service: "clamav", ID: "c1a0deadbeef", State: "running"})),
			func(w *reconWorld) { w.others = []string{clamavLine} }},
		{"another service appeared", cutAt(2, 0, tpBasis()), func(w *reconWorld) { w.others = []string{clamavLine} }},
		{"another service stopped", cutAt(2, 0, tpBasis(other)), nil},
		{"compose ps -a lists a leftover", cutAt(2, 0, tpBasis()), func(w *reconWorld) { w.leftover = true }},
		{"compose ps -a cannot be read", cutAt(2, 0, tpBasis()), func(w *reconWorld) { w.psAllFail = true }},
		{"no basis was recorded", cutAt(2, 0, nil), nil},
		{"the credits are spent", cutAt(5, 3, tpBasis()), nil},
		{"credits above the attempts (not written by any build)", cutAt(2, 3, tpBasis()), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newReconRig(t, true)
			if tc.world != nil {
				tc.world(r.world)
			}
			seedArmedTP(t, r, tc.mod)
			before := r.recordOnDisk(t)
			got := r.run(t)
			if got.Decision != "recovery_required" || got.Reason != "reconcile_exhausted" {
				t.Fatalf("result = %+v, want recovery_required/reconcile_exhausted (charged)", got)
			}
			if c := r.world.calls(); len(c) != 0 {
				t.Errorf("mutating calls = %v, want none", c)
			}
			after := r.recordOnDisk(t)
			if after == nil || after.ReconcileAttempts != before.ReconcileAttempts || after.ReconcileNoEffect != before.ReconcileNoEffect {
				t.Errorf("budget changed by a charged start: before %+v after %+v", before, after)
			}
		})
	}
}

// With the credits spent, the remaining effective attempt is still allowed:
// the fifth and last attempt begins, and its write-ahead is exactly as
// specified: begun 5, credits 3, open = 5, the basis it acts from.
func TestBudget_TheFifthAttemptIsTheLast(t *testing.T) {
	r := newReconRig(t, true)
	r.world.failCmd = "up" // the attempt returns with an error: charged
	var open *journal.Record
	r.world.onUp = func() { open, _, _ = r.jnl.Read(testOpULID) }
	seedArmedTP(t, r, cutAt(4, 3, tpBasis()))
	got := r.run(t)
	if got.Decision != "finish_rollback" {
		t.Fatalf("result = %+v, want the fifth attempt", got)
	}
	if open == nil || open.ReconcileAttempts != 5 || open.ReconcileNoEffect != 3 || open.ReconcileOpen != 5 ||
		open.ReconcileBasis == nil || open.ReconcileBasis.TagID != cfgOld || len(open.ReconcileBasis.Containers) != 1 {
		t.Fatalf("write-ahead before the up = %+v", open)
	}
	after := r.recordOnDisk(t)
	if after == nil || after.ReconcileOpen != 0 || after.ReconcileAttempts != 5 {
		t.Fatalf("after a returned failure: %+v, want the marker closed and 5 begun", after)
	}
	r.restart(t)
	r.world.failCmd = ""
	if got := r.run(t); got.Reason != "reconcile_exhausted" {
		t.Errorf("after the fifth: %+v, want exhausted", got)
	}
}

// Docker unreadable: nothing is decided, so the open marker is kept for a
// start that can read it (it is neither credited nor charged here).
func TestBudget_UnreadableDockerKeepsTheMarker(t *testing.T) {
	r := newReconRig(t, true)
	seedArmedTP(t, r, cutAt(2, 0, tpBasis()))
	r.world.down = true
	if got := r.run(t); got.Decision != "defer" {
		t.Fatalf("result = %+v, want defer", got)
	}
	if rec := r.recordOnDisk(t); rec == nil || rec.ReconcileOpen != 2 || rec.ReconcileNoEffect != 0 {
		t.Errorf("record = %+v, want the open marker kept and no credit", rec)
	}
}

// Downgrade: the begun count stays monotonic, so an agent that predates the
// credit (it caps reconcile_attempts itself) stops sooner, never later.
func TestBudget_AnOlderAgentIsMoreConservative(t *testing.T) {
	r := newReconRig(t, true)
	r.world.failCmd = "up"
	seedArmedTP(t, r, cutAt(2, 0, tpBasis()))
	r.run(t) // credited, acts as attempt 3, fails: begun 3, credits 1
	rec := r.recordOnDisk(t)
	if rec == nil || rec.ReconcileAttempts != 3 || rec.ReconcileNoEffect != 1 {
		t.Fatalf("record = %+v", rec)
	}
	older := r.srv.reconcileInputsFor(rec)
	older.Attempts = rec.ReconcileAttempts // what 8bc65dd reads
	older.DockerReadable = true
	if v := reconcileDecisionV2(older); v.Reason != "reconcile_exhausted" {
		t.Errorf("an older agent would decide %v, want exhausted", v)
	}
}

// The basis is identified from the fact read alone: a `compose ps` entry
// without an id leaves no basis, and such an attempt is never credited.
func TestBudget_UnidentifiableListingLeavesNoBasis(t *testing.T) {
	r := newReconRig(t, true)
	r.world.others = []string{`{"Service":"clamav","State":"running"}`}
	var open *journal.Record
	r.world.onUp = func() { open, _, _ = r.jnl.Read(testOpULID) }
	r.world.failCmd = "up"
	seedArmedTP(t, r, nil)
	r.run(t)
	if open == nil || open.ReconcileOpen != 1 || open.ReconcileBasis != nil {
		t.Fatalf("write-ahead = %+v, want open with no basis", open)
	}
}
