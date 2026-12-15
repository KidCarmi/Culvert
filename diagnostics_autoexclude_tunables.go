package main

// diagnostics_autoexclude_tunables.go — operator-contract row for saved
// adaptive decryption-exclusion tunables that the settings load refused.
//
// An administrator tunes the auto-exclusion cache under Decryption →
// Auto-Exclusions → Cache tuning; the set is persisted with a sentinel and
// re-applied on every boot. A persisted set that fails the bounds contract
// (hand-edited file, a restored file from another build, a value written
// before a bound was tightened) is refused wholesale and the engine keeps its
// built-in defaults — fail-closed, and correctly so. But the refusal is ONE
// boot log line: the panel then shows the defaults as the live values, so the
// operator sees their tuning silently "revert" with no reason, while the
// configuration-source row still lists the tunables as a saved override.
//
// Report-only: the refusal, the defaults installed and the bounds are
// unchanged. The row clears on the next load that applies (or does not have)
// a saved set, and on a successful save from the panel.

import (
	"sync/atomic"
)

const autoExcludeTunablesRefusedCode = "autoexclude_tunables_refused"

// autoExcludeTunablesRefusedMax bounds the reason carried into the row.
const autoExcludeTunablesRefusedMax = 200

// autoExcludeTunablesRefused holds the validation reason of the most recent
// settings load's refusal; nil when the last load applied (or had no) saved set.
var autoExcludeTunablesRefused atomic.Pointer[string]

// noteAutoExcludeTunablesRefused records (err != nil) or clears (err == nil)
// the refusal. The reason names only the offending tunable and its bounds.
func noteAutoExcludeTunablesRefused(err error) {
	if err == nil {
		autoExcludeTunablesRefused.Store(nil)
		return
	}
	reason := sanitizeLog(err.Error())
	if r := []rune(reason); len(r) > autoExcludeTunablesRefusedMax {
		reason = string(r[:autoExcludeTunablesRefusedMax]) + "…"
	}
	autoExcludeTunablesRefused.Store(&reason)
}

// checkAutoExcludeTunablesRefused returns zero or one row.
func checkAutoExcludeTunablesRefused() []OperatorContractCheck {
	reason := autoExcludeTunablesRefused.Load()
	if reason == nil {
		return nil
	}
	return []OperatorContractCheck{{
		Code:   autoExcludeTunablesRefusedCode,
		Status: diagWarn,
		Message: "The saved decryption auto-exclusion tunables are outside the allowed bounds and were REFUSED " +
			"when settings were loaded (" + *reason + ") — the built-in defaults are in effect instead " +
			"(fail-closed; no guardrail is relaxed, but your saved tuning is not applied)",
		OperatorAction: "Review the values under Decryption → Auto-Exclusions → Cache tuning and save them " +
			"(saving a valid set applies it and clears this warning), or reset them to the defaults.",
	}}
}
