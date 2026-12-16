package main

// diagnostics_ca_provenance_env.go — operator-contract row for a
// CULVERT_CA_PROVENANCE value that startup did not recognise.
//
// CULVERT_CA_PROVENANCE classifies an SSL inspection CA bundle that predates
// provenance tracking. It is startup-only by design (it asserts who owns a
// trust anchor). ca.ParseProvenance accepts exactly "culvert-managed" or
// "imported"; anything else ("culvert_managed", "Culvert-Managed", "managed")
// is logged once and ignored, the CA stays unclassified and is NOT renewed.
//
// The health report then told the operator to "set CULVERT_CA_PROVENANCE=
// culvert-managed" — which they believe they already did. Nothing on the
// report said the value was rejected; finding that out meant reading the boot
// log over SSH.
//
// Report-only: the classification, renewal and trust behaviour are unchanged.
// The rejected value itself is never echoed (an environment value is not
// something the health report should repeat); a near miss is answered with
// the canonical spelling it most likely meant.

import (
	"strings"
	"sync/atomic"

	"github.com/KidCarmi/Culvert/internal/ca"
)

const caProvenanceUnrecognisedCode = "inspection_ca_provenance_unrecognised"

// caProvenanceRejected holds the CULVERT_CA_PROVENANCE value the most recent
// startup classification refused; nil when it was empty or recognised.
var caProvenanceRejected atomic.Pointer[string]

// noteCAProvenanceEnv records the outcome of parsing the startup value.
func noteCAProvenanceEnv(raw string, recognised bool) {
	if recognised || raw == "" {
		caProvenanceRejected.Store(nil)
		return
	}
	caProvenanceRejected.Store(&raw)
}

// caProvenanceNearMiss returns the accepted value a rejected one most likely
// meant, or "" when it resembles neither.
func caProvenanceNearMiss(raw string) string {
	n := strings.ToLower(strings.TrimSpace(raw))
	n = strings.NewReplacer("_", "-", " ", "-", `"`, "", "'", "").Replace(n)
	switch n {
	case string(ca.ProvenanceManaged), "managed", "culvertmanaged", "culvert":
		return string(ca.ProvenanceManaged)
	case string(ca.ProvenanceImported), "import", "imported-ca", "external":
		return string(ca.ProvenanceImported)
	}
	return ""
}

// checkCAProvenanceEnv returns zero or one row. It contributes nothing when the
// value was empty or accepted, when no CA is loaded, or when the loaded bundle
// carries its own provenance record (the value is only consulted for a
// record-less bundle, so a rejected value there changed nothing).
func checkCAProvenanceEnv() []OperatorContractCheck {
	raw := caProvenanceRejected.Load()
	if raw == nil || certMgr == nil || !certMgr.Ready() || certMgr.Provenance() != ca.ProvenanceUnknown {
		return nil
	}
	msg := caProvenanceEnv + " is set, but its value is not recognised and was ignored — the SSL inspection Root CA " +
		"stays unclassified and will NOT be renewed automatically"
	if hint := caProvenanceNearMiss(*raw); hint != "" {
		msg += " (the value looks like a misspelling of " + hint + ")"
	}
	return []OperatorContractCheck{{
		Code:    caProvenanceUnrecognisedCode,
		Status:  diagWarn,
		Message: msg,
		OperatorAction: "Set " + caProvenanceEnv + " to exactly culvert-managed (Culvert generated this CA and may renew it) " +
			"or imported (your PKI issued it) — lowercase, with a hyphen — and restart. Accepted values are case-sensitive.",
	}}
}
