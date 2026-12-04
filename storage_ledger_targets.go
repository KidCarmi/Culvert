package main

// storage_ledger_targets.go — which files the config durability ledger
// (storage_health.go) tracks, and the startup step that registers them.
//
// The ledger is an ALLOWLIST: a failed write marks it only when the path is a
// registered configuration-store target, so a failing audit, hit-counter,
// support or config-version write never reads as "a configuration store does
// not hold what this node enforces". The allowlist is this table.
//
// Coverage contract (TestConfigLedgerTargets_CoverEveryCapturedStore): every
// configSurfaces row that binds a ConfigSnapshot field as configuration names
// an Owner present here, or is restart-durable through admin_settings.json
// (AdminDurable); admin_settings.json and cluster.json are always present. A new
// captured store added without a row here fails that test.

// Ledger target owners that are not configSurfaces Owner names.
const (
	ledgerOwnerAdminSettings = "admin_settings" // every AdminDurable slice
	ledgerOwnerClusterStore  = "cluster_store"  // cluster.json (enrollment, revocations)
)

// configLedgerTarget is one store whose persistence file(s) the ledger tracks.
type configLedgerTarget struct {
	// owner is the configSurfaces Owner name of the store (or one of the
	// ledgerOwner* constants above).
	owner string
	// paths reads the store's CURRENT persistence file(s) from the live owner.
	// An empty string means the store does not persist and is skipped.
	paths func() []string
	// gen says how the store's mutation-to-save window is closed, so a
	// commit never records memory the file may not hold as durable
	// (config_store_generations.go). Every target must be classified.
	gen genCoverage
}

// configLedgerTargets is the registry. Each paths func reads the bound owner,
// so it must be evaluated after the stores are loaded (phase 2 of
// runStartupSequence), never from a write observer.
func configLedgerTargets() []configLedgerTarget {
	one := func(p string) []string { return []string{p} }
	return []configLedgerTarget{
		{owner: "bl", gen: genTracked, paths: func() []string {
			// The main file holds every listed host; the .manual sidecar marks
			// which of them an operator added (lost, a feed sync would drop
			// them). The .mode / .exceptions sidecars are node-local and not
			// captured by the snapshot; .sources is attribution only.
			p := bl.Path()
			if p == "" {
				return nil
			}
			return []string{p, p + ".manual"}
		}},
		{owner: "policyStore", gen: genPendingMemoryFirst, paths: func() []string { return one(policyStore.Path()) }},
		{owner: "sslBypass", gen: genPendingOther, paths: func() []string { return one(sslBypass.Path()) }},
		{owner: "dpiScanner", gen: genPendingOther, paths: func() []string { return one(dpiScanner.Path()) }},
		{owner: "fileBlocker", gen: genClosedByLock, paths: func() []string { return one(fileBlocker.Path()) }},
		{owner: "pacStore", gen: genClosedByLock, paths: func() []string { return one(pacStore.Path()) }},
		{owner: "pacProfiles", gen: genClosedByLock, paths: func() []string { return one(pacProfiles.Path()) }},
		{owner: "globalCategoryGroups", gen: genPendingMemoryFirst, paths: func() []string { return one(globalCategoryGroups.Path()) }},
		{owner: "globalDecryptionProfiles", gen: genPendingMemoryFirst, paths: func() []string { return one(globalDecryptionProfiles.Path()) }},
		{owner: "catStore", gen: genPendingMemoryFirst, paths: func() []string { return one(catStore.Path()) }},
		{owner: "globalCategoryOverrides", gen: genPendingMemoryFirst, paths: func() []string { return one(globalCategoryOverrides.Path()) }},
		{owner: "globalProfileStore", gen: genClosedByLock, paths: func() []string { return one(globalProfileStore.Path()) }},
		{owner: "globalThreatFeed", gen: genTracked, paths: func() []string { return one(globalThreatFeed.DBPath()) }},
		{owner: "idpRegistry", gen: genClosedByLock, paths: func() []string {
			idpRegistry.mu.RLock()
			defer idpRegistry.mu.RUnlock()
			return one(idpRegistry.path)
		}},
		{owner: "globalBandwidth", gen: genClosedByLock, paths: func() []string {
			if globalBandwidth == nil {
				return nil
			}
			return one(globalBandwidth.Path())
		}},
		{owner: "globalNodeGroups", gen: genClosedByLock, paths: func() []string {
			if globalNodeGroups == nil {
				return nil
			}
			return one(globalNodeGroups.Path())
		}},
		{owner: "session", gen: genPendingOther, paths: func() []string {
			// <dataDir>/.session_secret (session_secret_persist.go). With no
			// data directory nothing is persisted at a stable location.
			if dataDir == "" {
				return nil
			}
			return one(sessionSecretPath())
		}},
		{owner: ledgerOwnerAdminSettings, gen: genAdminTickets, paths: func() []string {
			adminSettingsMu.Lock()
			defer adminSettingsMu.Unlock()
			return one(adminSettingsPath)
		}},
		{owner: ledgerOwnerClusterStore, gen: genPendingOther, paths: func() []string {
			globalClusterStore.mu.RLock()
			defer globalClusterStore.mu.RUnlock()
			return one(globalClusterStore.path)
		}},
	}
}

// registerConfigLedgerTargets registers every bound configuration store's
// persistence file with the ledger (replacing the tracked set). It runs in
// runStartupSequence, after the last store is loaded and before the cluster
// role activates (an HA standby or data-plane replay writes those stores),
// and again on a hot reload (refreshConfigLedgerTargets). Writes that fail BEFORE
// it runs — boot-time migrations — are not in the ledger; they are still
// counted, logged and alerted by CHAOS-45 and shown on the storage_path row.
func registerConfigLedgerTargets() {
	paths := currentConfigLedgerPaths()
	n := replaceConfigLedgerTargets(paths)
	retainConfigStoreGenerations(paths)
	if logger != nil {
		logger.Printf("Storage: config durability ledger tracking %d configuration store file(s)", n)
	}
}

// refreshConfigLedgerTargets re-derives the tracked set from the live owners
// after a hot reload rebinds a store to another file (proxy.blocklist,
// proxy.policy_file): the new file is tracked, the old one retired with its
// entry. A no-op before the startup registration, so boot-time writes stay
// outside the ledger as documented above. A save racing the rebind itself
// (between the store's Load and this call) can go unrecorded; the
// storage_path row and the log still carry it.
func refreshConfigLedgerTargets() {
	if !configLedgerRegistered() {
		return
	}
	registerConfigLedgerTargets()
}

// currentConfigLedgerPaths evaluates every target's live path(s).
func currentConfigLedgerPaths() []string {
	var paths []string
	for _, tg := range configLedgerTargets() {
		paths = append(paths, tg.paths()...)
	}
	return paths
}
