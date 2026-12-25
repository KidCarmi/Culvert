package main

import (
	"fmt"
	"strings"
)

// setup_window_diagnostics.go — CHAOS-139's operator surfaces for a first-run
// setup window held CLOSED because the durable anchor could not be established.
//
// The seal is the right security answer and a hard availability event at the
// same time: nobody can sign in, because the roster this node could not read is
// also the roster it would authenticate against. So it cannot reach the
// operator only as a startup log line that the next rotation scrolls away —
// that is the mistake checkDataDirWriterPosture was written to correct for the
// single-writer lock, and this row is deliberately its sibling.
//
// It is `fail`, not `warn`, for one reason: unlike the writer-lock postures,
// this one names a condition under which the admin plane is UNUSABLE until an
// operator acts, and the action is a documented break-glass rather than a
// setting to change. Report-only; the guard itself lives in
// setup_bootstrap_window.go.

// checkBootstrapWindowSealed surfaces a sealed first-run window. Contributes
// nothing on every healthy node, which is every node whose roster loaded.
func checkBootstrapWindowSealed() []OperatorContractCheck {
	reason, sealed := setupWindowSealed()
	if !sealed {
		return nil
	}
	var cause string
	switch reason {
	case sealReasonUnreadable:
		cause = "the admin roster file could not be read (wrong ownership after an image upgrade, a bind-mount source that resolved to a directory, or an I/O error)"
	case sealReasonUnparseable:
		cause = "the admin roster file is present but is not a roster this build can parse (truncated by a power loss, restored from a partial backup, or hand-edited)"
	case sealReasonQuarantined:
		cause = "a prior corrupt load quarantined the admin roster, so the accounts are in its .corrupt.* sibling and not at the roster path"
	default:
		cause = "the admin roster's durable state could not be established"
	}
	return []OperatorContractCheck{{
		Code:   "setup_window_sealed",
		Status: diagFail,
		Message: "the first-run setup window is being held CLOSED because " + cause + ". " +
			"That window grants unauthenticated admin access, so an unprovable state refuses it instead of granting it — but no one can sign in " +
			"on this node until the roster is readable again",
		OperatorAction: "Restore the admin roster (or its quarantined .corrupt.* sibling) to the configured path and fix its ownership and permissions, " +
			"then restart. If the accounts are unrecoverable, use the --reset-password break-glass to create one, then restart. Do NOT work around this " +
			"by pointing the node at an empty roster path: that reopens the unauthenticated setup window on a configured gateway.",
	}}
}

// writeSetupWindowMetrics exposes the seal as a gauge so a monitoring system
// can alert on it. Always emitted, so a flat 0 means "the anchor is
// establishable" and never "the feature is off" — the same rule the session
// revocation counters beside it follow.
func writeSetupWindowMetrics(w *strings.Builder) {
	reason, sealed := setupWindowSealed()
	var v int
	if sealed {
		v = 1
	}
	fmt.Fprintf(w, "\n# HELP culvert_setup_window_sealed 1 when the unauthenticated first-run setup window is being held closed because this node could not establish from the durable admin roster whether setup already completed (CHAOS-139). The security posture is correct — an unprovable state must not grant admin — but the admin plane is UNUSABLE on this node until the roster is readable: see the setup_window_sealed diagnostics row\n")
	fmt.Fprintf(w, "# TYPE culvert_setup_window_sealed gauge\nculvert_setup_window_sealed %d\n", v)
	fmt.Fprintf(w, "\n# HELP culvert_setup_window_seal_reason 1 for the reason the first-run setup window is sealed, 0 for every other reason. All series are always present, so a dashboard can select on the label without the series appearing and disappearing\n")
	fmt.Fprintf(w, "# TYPE culvert_setup_window_seal_reason gauge\n")
	for _, r := range []string{sealReasonUnreadable, sealReasonUnparseable, sealReasonQuarantined} {
		var rv int
		if sealed && reason == r {
			rv = 1
		}
		fmt.Fprintf(w, "culvert_setup_window_seal_reason{reason=%q} %d\n", r, rv)
	}
}
