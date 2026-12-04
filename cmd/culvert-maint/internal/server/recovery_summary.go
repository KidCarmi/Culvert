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
	// ObservedReadiness and ObservedAt are the newest post-reconcile
	// observation of the running proxy that a listed record carries (never one
	// taken for records no longer listed).
	ObservedReadiness string          `json:"observed_readiness,omitempty"`
	ObservedAt        *time.Time      `json:"observed_at,omitempty"`
	Records           []RecoveryEntry `json:"records"`
	Truncated         bool            `json:"truncated,omitempty"`
}

// RecoveryEntry is one record of the summary: ids and closed-set strings only.
type RecoveryEntry struct {
	OpID string `json:"op_id"`
	Kind string `json:"kind"`
	// Outcome and Reason are the startup reconcile's (converge), empty when it
	// has not decided the record. Under "off" Outcome is "reported".
	Outcome           string     `json:"outcome,omitempty"`
	Decision          string     `json:"decision,omitempty"`
	Reason            string     `json:"reason,omitempty"`
	ObservedReadiness string     `json:"observed_readiness,omitempty"`
	ObservedAt        *time.Time `json:"observed_at,omitempty"`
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
	out.State = recoveryState(converge, out.Records, len(interrupted), rt, required)
	for i := range out.Records {
		e := &out.Records[i]
		if e.ObservedAt != nil && (out.ObservedAt == nil || e.ObservedAt.After(*out.ObservedAt)) {
			out.ObservedReadiness, out.ObservedAt = e.ObservedReadiness, e.ObservedAt
		}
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
				e.Outcome, e.Decision, e.Reason = r.Outcome, r.Decision, r.Reason
				e.ObservedReadiness, e.ObservedAt = r.ObservedReadiness, r.ObservedAt
			}
		}
		entries = append(entries, e)
	}
	return entries, false
}

// recoveryState: clear with no record; under off every record is the
// operator's; under converge the reconcile's recovery_required is. A record is
// pending only while a reconcile that may still decide it has not: before it
// starts, while it runs, or while it waits for Docker (deferred). A listed
// record the reconcile has finished without deciding (it could not list the
// journal, was skipped, abandoned, or the record is newer than the pass) is
// nobody's to decide in this process, so it is the operator's: never pending
// forever (review of #2186, finding 3).
func recoveryState(converge bool, entries []RecoveryEntry, records int, rt *ReconcileTracker, required *bool) string {
	switch {
	case records == 0:
		return RecoveryClear
	case !converge, required != nil && *required, rt == nil:
		return RecoveryRequiredState
	}
	switch st := rt.Snapshot().State; st {
	case ReconcileNotStarted, ReconcileInProgress:
		return RecoveryPending
	case ReconcileDeferred, ReconcileDone, ReconcileRecoveryNeeded:
		for i := range entries {
			if entries[i].Outcome == "" {
				return RecoveryRequiredState // finished, and never decided this one
			}
		}
		if len(entries) < records {
			return RecoveryRequiredState // cut by the bound: assume the worst
		}
		if st == ReconcileDeferred {
			return RecoveryPending
		}
		for i := range entries {
			if entries[i].Outcome == OutcomeDeferred {
				return RecoveryPending
			}
		}
		return RecoveryRequiredState
	}
	// skipped_second_instance, lock_unavailable, abandoned, or a state this
	// build does not know: nobody will decide these records here.
	return RecoveryRequiredState
}
