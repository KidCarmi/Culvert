package main

// diagnostics_ip_filter_startup.go — operator-contract row for IP-filter
// entries in the configuration file that startup could not parse.
//
// security.ip_list is loaded at boot through ipf.AddAll; an entry that is
// neither an IP nor a CIDR ("10.0.0.0/33", "10.0.0.1-10.0.0.9",
// "192.168.1.0/24 # office") is skipped and named in ONE boot log line. The
// IP filter panel then simply lists the surviving entries, so the operator
// sees nothing missing unless they compare it line by line with the file.
// The consequence is silent and security-relevant in both directions: in
// allowlist mode the clients the entry describes are refused, in blocklist
// mode the addresses it describes are NOT blocked.
//
// Report-only: what the filter loads, enforces and refuses is unchanged. The
// row persists until the file is fixed and the gateway restarted, because the
// same entries are skipped again on every boot until then.

import (
	"strconv"
	"strings"
	"sync/atomic"
)

const ipFilterStartupRejectedCode = "ip_filter_config_entries_rejected"

// ipFilterStartupRejectedSamples bounds how many rejected entries the row
// names; the total is always reported.
const ipFilterStartupRejectedSamples = 5

// ipFilterStartupRejectedEntryMax bounds the length of each named entry.
const ipFilterStartupRejectedEntryMax = 64

type ipFilterStartupRejection struct {
	total   int
	samples []string
}

// ipFilterStartupRejected holds the most recent startup load's rejected
// entries; nil when every entry was accepted.
var ipFilterStartupRejected atomic.Pointer[ipFilterStartupRejection]

// noteIPFilterStartupRejected records the entries the startup load skipped.
func noteIPFilterStartupRejected(entries []string) {
	if len(entries) == 0 {
		ipFilterStartupRejected.Store(nil)
		return
	}
	rec := &ipFilterStartupRejection{total: len(entries)}
	for i := 0; i < len(entries) && i < ipFilterStartupRejectedSamples; i++ {
		e := sanitizeLog(entries[i])
		if r := []rune(e); len(r) > ipFilterStartupRejectedEntryMax {
			e = string(r[:ipFilterStartupRejectedEntryMax]) + "…"
		}
		rec.samples = append(rec.samples, strconv.Quote(e))
	}
	ipFilterStartupRejected.Store(rec)
}

// checkIPFilterStartupRejected returns zero or one row. It contributes nothing
// when every configured entry loaded, or when the IP filter is currently off
// (a missing entry then changes no decision).
func checkIPFilterStartupRejected() []OperatorContractCheck {
	rec := ipFilterStartupRejected.Load()
	if rec == nil {
		return nil
	}
	var impact string
	switch ipf.Mode() {
	case "allow":
		impact = "the IP filter is an allowlist, so clients those entries describe are REFUSED"
	case "block":
		impact = "the IP filter is a blocklist, so addresses those entries describe are NOT blocked"
	default:
		return nil
	}
	noun, verb := "entries", "were"
	if rec.total == 1 {
		noun, verb = "entry", "was"
	}
	msg := strconv.Itoa(rec.total) + " IP filter " + noun + " in the configuration file (security.ip_list) " +
		"could not be parsed and " + verb + " skipped at startup — " + impact + ". Skipped: " + strings.Join(rec.samples, ", ")
	if rec.total > len(rec.samples) {
		msg += " and " + strconv.Itoa(rec.total-len(rec.samples)) + " more"
	}
	return []OperatorContractCheck{{
		Code:    ipFilterStartupRejectedCode,
		Status:  diagWarn,
		Message: msg,
		OperatorAction: "Each entry must be a single IP address (192.0.2.10) or a CIDR block (192.0.2.0/24); ranges, " +
			"hostnames, inline comments and out-of-range prefixes are not accepted. To restore the intended filtering " +
			"now, add the corrected entries from the IP filter settings panel; then correct or remove them in " +
			"security.ip_list and restart so this warning clears.",
	}}
}
