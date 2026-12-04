package main

// config_restart_trust.go — the commit durability record (durability PR5a).
//
// Every commit writes, in the same atomic write as the CHAOS-01 version floor
// (cp_config_version.json), whether every registered configuration store's
// latest write had fully landed at that moment (stores_durable) and the
// highest version for which that held (durable_through). The version and its
// durability claim therefore cannot diverge, and no extra fsync is taken.
//
// At CP activation armVersionPersistence reads the record back into a restart
// trust verdict: did the configuration this node last committed reach every
// store file before it stopped? The verdict is report-only (decision iv: a
// commit is never refused here; ADR-0064 part D decides what an HA node does
// with it) and is exposed through configRestartTrustState and the
// config_restart_trust diagnostics row.
//
// Known window, closed by the generation-race PR: a publish that captures a
// mutation after it is made in memory but before its store save starts can
// record "durable" for a commit whose save then fails.

import "fmt"

// restartTrustState is the verdict on the record this process started with.
// The zero value ("") means the store was never armed: no CP activation in
// this process (standalone, a DP-only process), so there is no record to judge.
type restartTrustState string

const (
	// restartTrustNoRecord: CP activation found no record — a first activation,
	// or a deleted file. Nothing was claimed, so nothing is contradicted.
	restartTrustNoRecord restartTrustState = "no_record"
	// restartTrustVerified: the last committed version was durable.
	restartTrustVerified restartTrustState = "verified"
	// restartTrustUnverified: a record exists but does not show the last
	// committed version as durable; Reason says why.
	restartTrustUnverified restartTrustState = "unverified"
)

const (
	restartTrustReasonOlderBuild = "the commit record was written by a build that did not track store durability"
	restartTrustReasonCorrupt    = "the commit record is corrupt"
	restartTrustReasonUnreadable = "the commit record could not be read"
)

// configRestartTrust is the restart trust verdict and its evidence.
type configRestartTrust struct {
	State  restartTrustState
	Reason string // set when State is unverified
	// Version and DurableThrough are the record's values (0 when unknown).
	Version        int64
	DurableThrough int64
}

// restartTrustFromRecord judges a record that decoded cleanly.
func restartTrustFromRecord(st cpConfigVersionState) configRestartTrust {
	t := configRestartTrust{Version: st.Version, DurableThrough: st.DurableThrough}
	switch {
	case st.StoresDurable == nil:
		t.State, t.Reason = restartTrustUnverified, restartTrustReasonOlderBuild
	case *st.StoresDurable && st.DurableThrough == st.Version:
		t.State = restartTrustVerified
	case st.DurableThrough > 0:
		t.State = restartTrustUnverified
		t.Reason = fmt.Sprintf("not every configuration store file held the running configuration when version %d was committed "+
			"(a save had failed or not finished, or a rollback left settings unsaved); the last version committed with every store durable is %d",
			st.Version, st.DurableThrough)
	default:
		t.State = restartTrustUnverified
		t.Reason = fmt.Sprintf("not every configuration store file held the running configuration when version %d was committed "+
			"(a save had failed or not finished, or a rollback left settings unsaved), and no earlier commit on record was durable", st.Version)
	}
	return t
}

// noteCommitDurabilityLocked records whether the commit being made is durable.
// Caller holds s.mu and has already advanced s.version. The ledger lock is a
// leaf (persistVersionLocked already takes it under s.mu), so this adds no lock
// order. Strict reading: a landed-but-unsynced store is not durable.
//
// An admin-settings save still in flight also makes the commit not durable:
// memory is ahead of admin_settings.json until it returns, and the ledger
// learns its outcome only then (admin_settings_save_ticket.go). The ticket
// registry lock is a leaf too. So is a tracked store whose memory is ahead of
// its last landed write (config_store_generations.go); the generation
// tracker's lock is a leaf as well.
func (s *ConfigStore) noteCommitDurabilityLocked() {
	s.commitDurable = configStoresDurableNow()
	if s.commitDurable {
		s.durableThrough = s.version
	}
}

// RestartTrust returns the restart trust verdict this store was armed with.
// Lock-free: it never waits on a commit holding mu across its fsync.
func (s *ConfigStore) RestartTrust() configRestartTrust {
	if t := s.restartTrust.Load(); t != nil {
		return *t
	}
	return configRestartTrust{}
}

// configRestartTrustState is the accessor ADR-0064 part D consumes.
func configRestartTrustState() configRestartTrust { return globalConfigStore.RestartTrust() }

// checkConfigRestartTrust is the config_restart_trust operator-contract row.
func checkConfigRestartTrust() []OperatorContractCheck {
	return configRestartTrustRows(configRestartTrustState())
}

// configRestartTrustRows reports an unverified record as WARN. Report-only: it
// is not on /ready and refuses nothing. Unlike config_store_durability, no
// other row is guaranteed to be warning alongside it (storage_path is fresh
// after a restart), so it holds the diagnostics verdict at warn for the life
// of this process, deliberately: the configuration enforced since startup may
// be missing changes, which is the attention the verdict exists to draw. The
// verdict gates nothing. A verified record, no record, and an unarmed store
// produce no row.
func configRestartTrustRows(t configRestartTrust) []OperatorContractCheck {
	if t.State != restartTrustUnverified {
		return nil
	}
	return []OperatorContractCheck{{
		Code:   "config_restart_trust",
		Status: diagWarn,
		Message: "This node cannot confirm that the configuration it last committed before it started had reached every " +
			"configuration store file: " + t.Reason + ".",
		OperatorAction: "Review the configuration this node is enforcing (policy, blocklist, admin settings) and re-save " +
			"anything that is missing or stale. The next commit made while every store save succeeds is recorded as durable; " +
			"this row describes the record this process started with and clears at the next restart after that.",
	}}
}
