package main

// Durability PR5b-3: the configuration durability state on /healthz and on
// the HA status read.
//
// The diagnostics rows (config_store_durability, config_restart_trust) carry
// the full evidence. A load balancer or fleet monitor reads /healthz and the
// HA panel instead, so both now carry the two facts those rows rest on:
//
//   - config_stores_durable: whether a commit made now would be recorded
//     durable, by the same predicate the commit record uses (every tracked
//     store file holds what memory holds, and no admin-settings save is
//     outstanding). Present once the store targets are registered at
//     startup.
//   - config_restart_trust: the verdict on the commit record this process
//     started with (verified, unverified, no_record). Present only when the
//     config store was armed (Control Plane activation); a standalone node or
//     a DP-only process has no record to judge.
//
// /healthz is unauthenticated, so it carries the states only: no reason text,
// file names or versions. The viewer-gated HA status adds the reason and the
// last durable version. Neither field changes a status code or the "status"
// value: durability is reported, never a reason to leave the load balancer
// (durability plan, decision iv).

// configStoresDurableNow reports whether a commit made now would be recorded
// durable. noteCommitDurabilityLocked uses the same predicate, so the two can
// never disagree. A tracked store whose memory is ahead of its last landed
// write (a save not yet landed, or one that failed) makes it false at once,
// before the ledger learns the save's outcome (config_store_generations.go).
func configStoresDurableNow() bool {
	return storageLedgerClean() && !adminSettingsSavesInFlight() && !configStoreGenerationsAhead()
}

// configStoresDurableReport is the heartbeat's stores_durable. Unlike
// configStoresDurableNow it requires registered targets: an empty ledger is
// clean only because nothing is tracked, which is no evidence the node's
// configuration is on disk, so it reports false (fail closed).
func configStoresDurableReport() bool {
	return configLedgerRegistered() && configStoresDurableNow()
}

// addConfigDurabilityHealth adds the public /healthz fields.
func addConfigDurabilityHealth(resp map[string]any) {
	if configLedgerRegistered() {
		resp["config_stores_durable"] = configStoresDurableNow()
	}
	if t := configRestartTrustState(); t.State != "" {
		resp["config_restart_trust"] = string(t.State)
	}
}

// addConfigDurabilityStatus adds the HA status fields: the /healthz fields,
// plus why the record is unverified and the last version it shows durable.
func addConfigDurabilityStatus(resp map[string]any) {
	addConfigDurabilityHealth(resp)
	t := configRestartTrustState()
	if t.State == "" || t.State == restartTrustNoRecord {
		return
	}
	if t.Reason != "" {
		resp["config_restart_trust_reason"] = t.Reason
	}
	resp["config_restart_durable_through"] = t.DurableThrough
}
