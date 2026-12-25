package main

import (
	"fmt"
	"strings"

	"github.com/KidCarmi/Culvert/internal/geoip"
)

// geoip_database_health.go — operator-contract row for "country rules exist but
// no GeoIP database is loaded".
//
// Without a loaded database a destCountry rule can never match (it fails closed
// to "no match"), so an enabled country BLOCK rule silently stops blocking.
// Until this row existed that fact lived only in the startup log line
// ("GeoIP: disabled …" / "failed to open …") and, for a failed load, in
// GET /api/geoip; the Diagnostics panel instead said "no GeoIP database loaded,
// or no destination-country rules in use" (geo_resolution), which cannot tell
// the operator which of the two applies. Report-only: no rule, matcher or
// loader behaviour changes.

const geoDatabaseMaxNamedRules = 5

// checkGeoDatabaseForRules returns a single WARN row when at least one enabled
// rule carries a destCountry condition and no GeoIP database is loaded. It
// contributes nothing otherwise (database loaded, or no such rule).
func checkGeoDatabaseForRules(rules []PolicyRule) []OperatorContractCheck {
	if geoip.Enabled() {
		return nil
	}
	var names []string
	total := 0
	for i := range rules {
		if len(rules[i].DestCountry) == 0 || !ruleIsEnabled(&rules[i]) {
			continue
		}
		total++
		if len(names) < geoDatabaseMaxNamedRules {
			names = append(names, fmt.Sprintf("%q", rules[i].Name))
		}
	}
	if total == 0 {
		return nil
	}
	listed := strings.Join(names, ", ")
	if total > len(names) {
		listed += fmt.Sprintf(" and %d more", total-len(names))
	}
	reason := "no GeoIP database is configured"
	action := "Configure a country database in the MMDB format (-geoip-db / the GeoIP setting; the container image bundles DB-IP Country Lite) and restart, or remove the country condition from these rules. Until then they never match."
	if msg, _, ok := geoip.LoadError(); ok {
		reason = "the configured GeoIP database failed to load (" + sanitizeLog(msg) + ")"
		action = "Put a readable, valid .mmdb file at the path shown under the GeoIP settings. Culvert retries that path automatically (every two minutes at most) and loads it without a restart; a different path still needs the setting changed and a restart. Until it loads these rules never match."
	}
	// CHAOS-150: a database that loaded and then lost its mapping is a third
	// cause, and it must not inherit the failed-load ACTION above. Nothing
	// retries this one: the deferred loader only re-attempts a load that failed
	// at STARTUP, and GEO-1 (internal/geoip/geoip.go) records why this engine has
	// no reload path at all — closing a reader an in-flight lookup may still
	// hold is itself a process kill. Telling the operator that Culvert retries
	// every two minutes would be telling them to wait for something that will
	// never happen while the country half of policy is silently not enforcing.
	if faults, degraded := geoMemFaultsFn(); degraded {
		reason = fmt.Sprintf("the GeoIP database's memory mapping faulted after a healthy open (%d contained fault(s)) and country lookups were switched off to keep the gateway alive", faults)
		action = "Treat the data volume as suspect: the .mmdb was readable at startup and could not be read later, which usually means the filesystem or the device under it. Check the volume, replace the GeoIP database file, then restart Culvert — nothing retries this automatically and there is no reload path. Until the restart these rules never match."
	}
	return []OperatorContractCheck{{
		Code:   "geoip_database_for_rules",
		Status: diagWarn,
		Message: fmt.Sprintf("%d enabled rule(s) use a destination-country condition but %s, so they do not match any traffic: %s",
			total, reason, listed),
		OperatorAction: action,
	}}
}
