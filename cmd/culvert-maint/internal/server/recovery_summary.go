package server

// Recovery visibility (ADR-0063 Phase 1, contract AGT-011).
//
// One summary answers "does an operator have to act on this appliance, and on
// what": GET /v1/status `recovery`, the durable state_dir/recovery_status.json
// and the periodic journald warning are all this one value, so they cannot
// disagree. It is derived from the journal and the reconcile tracker only (no
// Docker read): it is complete when Docker, the proxy and the main application
// are all down, which is exactly when an ungated or failed image may be
// serving.

import "time"

// Recovery states (RecoverySummary.State).
const (
	// RecoveryClear: no journal record needs anyone.
	RecoveryClear = "clear"
	// RecoveryRequired: an operator must act (AGT-900 recovery_required, a kept
	// failed operation, or any interrupted record under reconcile_on_startup =
	// "off", where reporting is the only thing the agent does).
	RecoveryRequiredState = "recovery_required"
	// RecoveryPending: records exist and the reconcile has not decided them yet
	// (not started, in progress, or deferred until Docker answers).
	RecoveryPending = "pending"
	// RecoveryUnknown: the journal could not be read.
	RecoveryUnknown = "unknown"
)

// Observed readiness of the running proxy (ReconcileRecord.ObservedReadiness).
// A read-only observation taken after every record was decided; never an input
// to a decision, never a gate, never a reason to retire anything.
const (
	ObservedReady         = "ready"
	ObservedReadyDegraded = "ready_degraded"
	ObservedNotReady      = "not_ready"
	ObservedNotProbed     = "not_probed"
)

// MaxRecoveryEntries bounds the summary (and the file). The count is exact
// even when the list is cut.
const MaxRecoveryEntries = 32

// RecoverySummary is GET /v1/status `recovery`.
type RecoverySummary struct {
	State string `json:"state"`
	// Mode is reconcile_on_startup ("converge" or "off").
	Mode string `json:"mode"`
	// Count is the number of journal records reported, exact.
	Count int `json:"count"`
	// ObservedReadiness is the last post-reconcile observation of the running
	// proxy, when one was taken.
	ObservedReadiness string          `json:"observed_readiness,omitempty"`
	Records           []RecoveryEntry `json:"records"`
	Truncated         bool            `json:"truncated,omitempty"`
}

// RecoveryEntry is one record of the summary: ids and closed-set strings only.
type RecoveryEntry struct {
	OpID string `json:"op_id"`
	Kind string `json:"kind"`
	// Outcome and Reason are the startup reconcile's (converge), empty when it
	// has not decided the record. Under "off" Outcome is "reported".
	Outcome           string `json:"outcome,omitempty"`
	Decision          string `json:"decision,omitempty"`
	Reason            string `json:"reason,omitempty"`
	ObservedReadiness string `json:"observed_readiness,omitempty"`
	// TerminalOutcome is set for an operation that ended failed and kept its
	// record (ADR-0062 slice 1).
	TerminalOutcome string     `json:"terminal_outcome,omitempty"`
	InterruptedAt   *time.Time `json:"interrupted_at,omitempty"`
}

// OutcomeReported is RecoveryEntry.Outcome under reconcile_on_startup = "off".
const OutcomeReported = "reported"

// BuildRecoverySummary derives the summary. converge: reconcile_on_startup;
// journalErr: the journal could not be read; required: Status.RecoveryRequired
// (converge only); rt may be nil (off).
func BuildRecoverySummary(converge bool, interrupted []InterruptedOperation, journalErr bool,
	rt *ReconcileTracker, required *bool) RecoverySummary {
	out := RecoverySummary{Mode: "off", Records: []RecoveryEntry{}}
	if converge {
		out.Mode = "converge"
	}
	if journalErr {
		out.State = RecoveryUnknown
		return out
	}
	out.Count = len(interrupted)
	out.Records, out.Truncated = recoveryEntries(converge, interrupted, rt)
	out.State = recoveryState(converge, len(interrupted), rt, required)
	if out.State != RecoveryClear && rt != nil {
		out.ObservedReadiness = rt.Snapshot().ObservedReadiness
	}
	return out
}

// recoveryEntries lists at most MaxRecoveryEntries records with what the
// reconcile decided for each.
func recoveryEntries(converge bool, interrupted []InterruptedOperation, rt *ReconcileTracker) ([]RecoveryEntry, bool) {
	entries := []RecoveryEntry{}
	for i := range interrupted {
		if len(entries) == MaxRecoveryEntries {
			return entries, true
		}
		io := &interrupted[i]
		e := RecoveryEntry{OpID: io.OpID, Kind: io.Kind, TerminalOutcome: io.TerminalOutcome, InterruptedAt: io.InterruptedAt}
		switch {
		case !converge:
			e.Outcome = OutcomeReported
		case rt != nil:
			if r, ok := rt.RecordFor(io.OpID); ok {
				e.Outcome, e.Decision, e.Reason, e.ObservedReadiness = r.Outcome, r.Decision, r.Reason, r.ObservedReadiness
			}
		}
		entries = append(entries, e)
	}
	return entries, false
}

// recoveryState: clear with no record; under off every record is the
// operator's; under converge the reconcile's recovery_required, or a reconcile
// that will not decide in this process, is; anything else is pending.
func recoveryState(converge bool, records int, rt *ReconcileTracker, required *bool) string {
	switch {
	case records == 0:
		return RecoveryClear
	case !converge, required != nil && *required:
		return RecoveryRequiredState
	case rt != nil && reconcileWillNotDecide(rt.Snapshot().State):
		// The reconcile did not run and will not in this process: nobody will
		// decide these records, so they are the operator's, not pending.
		return RecoveryRequiredState
	}
	return RecoveryPending
}

// reconcileWillNotDecide: tracker states in which this process's reconcile
// ended without deciding (or could not start).
func reconcileWillNotDecide(state string) bool {
	return state == ReconcileSkippedInstance || state == ReconcileLockUnavailable || state == ReconcileAbandoned
}
