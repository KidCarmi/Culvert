package server

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"culvert-maint/internal/journal"
)

// ADR-0068 Phase 2: the progress-aware reconcile budget. An attempt cut by the
// process dying with the Compose project and the fixed tag exactly as it found
// them is credited as an interruption; anything else is charged. The cap (2)
// applies to effective attempts; at most 3 credits, so at most 5 are begun.

const clamavLine = `{"Service":"clamav","State":"running","ID":"c1a0c1a0c1a0"}`

// seedArmedTP: the inline rollback was armed and moved the tag back to the
// prior; the failed target still runs (T/P armed). finish_rollback is [up, gate].
func seedArmedTP(t *testing.T, r *reconRig, mod func(*journal.Record)) {
	t.Helper()
	// A credit needs the whole settle window to have passed since this
	// process started (fullSettleElapsed): a tiny window that has.
	r.opts.Cfg.InterruptedSettle = time.Millisecond
	time.Sleep(2 * time.Millisecond)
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
		// review F4 of ADR-0068: an older agent began attempt 2 and could not close attempt 1's marker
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
		// review of #2189: the basis is (id, service, state), not ids only
		{"the same container in another state", cutAt(2, 0, tpBasis(journal.BasisContainer{Service: "clamav", ID: "c1a0c1a0c1a0", State: "paused"})),
			func(w *reconWorld) { w.others = []string{clamavLine} }},
		{"the same container id under another service", cutAt(2, 0, tpBasis(journal.BasisContainer{Service: "worker", ID: "c1a0c1a0c1a0", State: "running"})),
			func(w *reconWorld) { w.others = []string{clamavLine} }},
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

// Review of #2189: the settle wait can end early or be configured off; a
// credit needs the whole window to have passed.
func TestBudget_NoCreditWithoutTheFullSettleWindow(t *testing.T) {
	for _, w := range []time.Duration{0, time.Hour} {
		r := newReconRig(t, true)
		seedArmedTP(t, r, cutAt(2, 0, tpBasis()))
		r.opts.Cfg.InterruptedSettle = w
		got := r.run(t)
		// 0: decided at once, charged (exhausted). 1h: the settle wait cannot
		// complete first (settle_wait_cut_short). Either way: not credited,
		// nothing changed.
		if got.Outcome != OutcomeRecoveryRequired || len(r.world.calls()) != 0 {
			t.Errorf("window %s: %+v calls %v, want no action", w, got, r.world.calls())
		}
		if rec := r.recordOnDisk(t); rec == nil || rec.ReconcileNoEffect != 0 {
			t.Errorf("window %s: record %+v, want no credit", w, rec)
		}
	}
}

// Review of #2189: a credit is never durable without an audit entry. A start
// that credits and then does not act leaves the attempt charged; one whose
// write-ahead made the credit durable and that stopped before any change
// audits it.
func TestBudget_ACreditIsNeverDurableUnaudited(t *testing.T) {
	r := newReconRig(t, false) // the armed prior is not ready: no retirement
	seedArmedTP(t, r, cutAt(2, 0, tpBasis()))
	r.world.onPS = func(n int) {
		if n == 3 { // the recheck before the up: Docker changed under the plan
			r.world.mu.Lock()
			r.world.pinned = cfgNew
			r.world.mu.Unlock()
		}
	}
	got := r.run(t)
	if got.Reason != "docker_changed_before_action" {
		t.Fatalf("result = %+v", got)
	}
	rec := r.recordOnDisk(t)
	b, _ := os.ReadFile(r.al.Path())
	if rec.ReconcileNoEffect != 1 {
		t.Fatalf("record = %+v, want the credit durable through the write-ahead", rec)
	}
	if !strings.Contains(string(b), `"credited_no_effect":true`) {
		t.Errorf("credit durable with no audit entry: %s", b)
	}
	// A start that credits (Docker exactly at the basis) and then decides not
	// to act on something that is not Docker (here a record reference that no
	// longer validates) persists no credit.
	r2 := newReconRig(t, true)
	seedArmedTP(t, r2, func(rec *journal.Record) {
		cutAt(2, 0, tpBasis())(rec)
		rec.PriorRef = repo + "-evil@sha256:" + digOld
	})
	if got := r2.run(t); got.Reason != "invalid_record_ref" {
		t.Fatalf("second case = %+v, want a report-only decision", got)
	}
	if rec := r2.recordOnDisk(t); rec == nil || rec.ReconcileNoEffect != 0 || rec.ReconcileOpen != 0 {
		t.Errorf("record = %+v, want the credit dropped and the marker closed", rec)
	}
}

// Codex review of #2189: an attempt that RETURNS (its up failed without
// effect) closes its marker; a transient write failure at that close is
// retried, so a later start never takes the returned attempt for a cut one.
func TestBudget_AReturnedAttemptClosesItsMarkerThroughATransientFailure(t *testing.T) {
	r := newReconRig(t, true)
	seedArmedTP(t, r, func(rec *journal.Record) { rec.ReconcileAttempts = 1 })
	r.world.failCmd = "up"
	failed := false // the first write that records the outcome fails, once
	r.jnl.SetWriteHookForTest(func(rec journal.Record) error {
		if rec.ReconcileOutcome != "" && !failed {
			failed = true
			return errors.New("transient")
		}
		return nil
	})
	got := r.run(t)
	r.jnl.SetWriteHookForTest(nil)
	if !failed {
		t.Fatal("the outcome write was never attempted")
	}
	if got.Outcome == OutcomeConverged {
		t.Fatalf("result = %+v, want the failed up kept", got)
	}
	rec := r.recordOnDisk(t)
	if rec == nil || rec.ReconcileAttempts != 2 || rec.ReconcileOpen != 0 {
		t.Fatalf("record = %+v, want attempt 2 charged and its marker closed", rec)
	}
	r.world.failCmd = ""
	r.restart(t)
	if got := r.run(t); got.Outcome == OutcomeConverged || len(r.world.calls()) != 0 {
		t.Errorf("next start = %+v calls %v, want no credit and no third attempt", got, r.world.calls())
	}
}

// Codex review of #2524: the write-ahead that would make a credit durable
// fails once. Nothing is acted on or audited, so the outcome write that
// follows (which succeeds) must not carry the credit either.
func TestBudget_AFailedWriteAheadDropsItsCredit(t *testing.T) {
	r := newReconRig(t, true)
	seedArmedTP(t, r, cutAt(2, 0, tpBasis()))
	failed := false
	r.jnl.SetWriteHookForTest(func(rec journal.Record) error {
		if rec.ReconcileNoEffect == 1 && !failed {
			failed = true
			return errors.New("transient")
		}
		return nil
	})
	got := r.run(t)
	r.jnl.SetWriteHookForTest(nil)
	if !failed || got.Reason != "journal_write_failed" || len(r.world.calls()) != 0 {
		t.Fatalf("failed=%v result=%+v calls=%v, want a refused write-ahead and no Docker change", failed, got, r.world.calls())
	}
	rec := r.recordOnDisk(t)
	if rec == nil || rec.ReconcileNoEffect != 0 || rec.ReconcileOpen != 0 {
		t.Errorf("record = %+v, want the credit dropped and the marker closed", rec)
	}
	if b, _ := os.ReadFile(r.al.Path()); strings.Contains(string(b), `"credited_no_effect":true`) {
		t.Errorf("a dropped credit was audited: %s", b)
	}
}

// Codex review of #2524: every exit after a successful credit-bearing
// write-ahead that keeps the record leaves exactly one audit entry carrying
// the credit; here the exits after the rollback itself succeeded.
func TestBudget_EveryKeptExitAuditsItsDurableCredit(t *testing.T) {
	lastRead := 0 // the ps read that verifies the finished rollback
	probe := newReconRig(t, true)
	seedArmedTP(t, probe, cutAt(2, 0, tpBasis()))
	probe.world.onPS = func(n int) { lastRead = n }
	if got := probe.run(t); got.Outcome != OutcomeConverged {
		t.Fatalf("baseline = %+v, want converged", got)
	}
	for reason, arrange := range map[string]func(*reconRig){
		"not_ready_at_retirement": func(r *reconRig) { r.ready.Store(false) },
		"settle_not_established": func(r *reconRig) {
			r.srv.opts.Cfg.InterruptedSettle = time.Hour
		},
	} {
		t.Run(reason, func(t *testing.T) {
			r := newReconRig(t, true)
			seedArmedTP(t, r, cutAt(2, 0, tpBasis()))
			r.world.onPS = func(n int) {
				if n == lastRead {
					arrange(r)
				}
			}
			got := r.run(t)
			if got.Reason != reason || got.Outcome != OutcomeRecoveryRequired {
				t.Fatalf("result = %+v, want %s", got, reason)
			}
			if rec := r.recordOnDisk(t); rec == nil || rec.ReconcileNoEffect != 1 {
				t.Fatalf("record = %+v, want the credit durable", rec)
			}
			b, _ := os.ReadFile(r.al.Path())
			if n := strings.Count(string(b), `"credited_no_effect":true`); n != 1 {
				t.Errorf("%d audit entries carry the credit, want 1: %s", n, b)
			}
		})
	}
}

// Codex review of #2524: the agent dies after its credit-bearing write-ahead,
// before any audit entry. The credit is in the record, so the next start (or
// the operation that supersedes the record) audits it, whatever it decides.
func TestBudget_ACreditCutBeforeItsAuditIsAuditedLater(t *testing.T) {
	cut := cutAt(2, 1, tpBasis()) // attempt 2 credited attempt 1, then was cut
	credits := func(r *reconRig) int {
		b, _ := os.ReadFile(r.al.Path())
		return strings.Count(string(b), `"credited_no_effect":true`)
	}
	t.Run("retired", func(t *testing.T) {
		r := newReconRig(t, true)
		seedArmedTP(t, r, cut)
		// Its up had recreated the proxy on the prior: no new credit.
		r.world.running, r.world.newIDOnRecreate, r.world.recreated = cfgOld, true, 1
		if got := r.run(t); got.Outcome != OutcomeConverged || r.recordOnDisk(t) != nil {
			t.Fatalf("result = %+v, want converged and retired", got)
		}
		if n := credits(r); n != 1 {
			t.Errorf("%d audit entries carry the credit, want 1", n)
		}
	})
	t.Run("kept, audited once", func(t *testing.T) {
		r := newReconRig(t, true)
		seedArmedTP(t, r, func(rec *journal.Record) {
			cut(rec)
			rec.PriorRef = repo + "-evil@sha256:" + digOld // report only
		})
		for start := 0; start < 2; start++ {
			if got := r.run(t); got.Decision != "recovery_required" || len(r.world.calls()) != 0 {
				t.Fatalf("result = %+v, want a report-only decision", got)
			}
			if n := credits(r); n != 1 {
				t.Errorf("start %d: %d audit entries carry the credit, want 1", start, n)
			}
			r.restart(t)
		}
	})
	t.Run("superseded", func(t *testing.T) {
		r := newReconRig(t, true)
		seedArmedTP(t, r, cut)
		if ids := r.srv.retireSupersededRecords("01ARZ3NDEKTSV4RRFFQ69G5FAW", "cp"); len(ids) != 1 {
			t.Fatalf("retired %v, want the record", ids)
		}
		if n := credits(r); n != 1 {
			t.Errorf("%d audit entries carry the credit, want 1", n)
		}
	})
}
