package main

// diagnostics_cdr_unpooled.go — the "cdr" operator-contract row's view of
// enrolled Sluice instances that are NOT in the live scan pool.
//
// A pool build skips an enabled, enrolled instance whose credential bundle
// cannot be read (cdr_pool_reconcile.go), and the health poller re-dials it
// automatically. Until that succeeds the row used to read either
// "enabled-healthy" (the other members were fine; the pool length, not the
// registry, was the denominator) or, with every member skipped, advise the
// operator to "Enroll at least one Sluice instance" — wrong advice for an
// appliance whose instances ARE enrolled. CDR → Instances already marks such a
// row "not pooled"; this file only makes the summary row agree with it.
//
// Read-only: the registry snapshot and the pool list are both RLock copies.
// Nothing is dialled, reserved or rebuilt, and cdrPoolLifecycleMu is not taken.

import "fmt"

// cdrUnpooledEnabledCount returns how many ENABLED registry instances are not
// in the live pool, and how many enabled instances the registry holds. This is
// the same membership rule cdrMissingPoolMembers uses for the re-dial (minus
// the empty-registry bootstrap, which has no enrolled instance to name).
func cdrUnpooledEnabledCount() (unpooled, enabled int) {
	inPool := make(map[string]struct{})
	for _, pc := range cdrPool.List() {
		inPool[pc.Name] = struct{}{}
	}
	instances := cdrInstances.SnapshotView()
	for i := range instances {
		if !instances[i].IsEnabled() {
			continue
		}
		enabled++
		if _, ok := inPool[instances[i].Name]; !ok {
			unpooled++
		}
	}
	return unpooled, enabled
}

// cdrUnpooledFixAction is the shared operator guidance for a skipped member.
const cdrUnpooledFixAction = "Open CDR → Instances: rows marked \"not pooled\" are enrolled but were skipped when the scan pool was built, " +
	"usually because their credential files (ca.pem, client.pem, client.key) could not be read — the data volume was not mounted yet, " +
	"or file ownership or permissions are wrong. Fix the files; Culvert re-tries these instances automatically and adds them without a restart."

// checkCDRNoPoolMember is the empty-pool row when instances ARE enrolled.
// ok=false means the registry holds no enabled instance, and the caller keeps
// its "enroll an instance" guidance.
func checkCDRNoPoolMember() (OperatorContractCheck, bool) {
	unpooled, _ := cdrUnpooledEnabledCount()
	if unpooled == 0 {
		return OperatorContractCheck{}, false
	}
	return OperatorContractCheck{
		Code:   "cdr",
		Status: diagFail,
		Message: fmt.Sprintf("enabled-broken: CDR is enabled and %d Sluice instance(s) are enrolled, but none could be loaded into the scan pool",
			unpooled),
		OperatorAction: cdrUnpooledFixAction + " Until one loads, documents are refused (fail_mode closed) or delivered unsanitized (fail_mode open).",
	}, true
}

// withCDRUnpooled folds skipped members into a capacity row computed from the
// live pool. A healthy pool with a skipped member is reduced capacity, not
// healthy; an already-warning row keeps its status and gains one sentence.
func withCDRUnpooled(row OperatorContractCheck) OperatorContractCheck {
	unpooled, enabled := cdrUnpooledEnabledCount()
	if unpooled == 0 {
		return row
	}
	if row.Status == diagOK {
		return OperatorContractCheck{
			Code:   "cdr",
			Status: diagWarn,
			Message: fmt.Sprintf("enabled-reduced: %d of %d enrolled Sluice instances are not in the scan pool; the rest are scanning",
				unpooled, enabled),
			OperatorAction: cdrUnpooledFixAction + " Scanning continues on the pooled instances with reduced capacity and no redundancy margin.",
		}
	}
	row.Message += fmt.Sprintf("; %d further enrolled instance(s) are not in the scan pool", unpooled)
	row.OperatorAction += " " + cdrUnpooledFixAction
	return row
}
