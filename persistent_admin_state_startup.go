package main

// persistent_admin_state_startup.go — loader for the persistent-admin-state
// slice. Owns the side effects: the storage writability probe, config
// versioning bootstrap, the node-group / bandwidth store constructions,
// hit-counter persistence + restore, and the admin-settings restore. The
// resolver + DTO live in persistent_admin_state_startup_config.go; the
// initPersistentAdminState shim in main.go wires them.

import "context"

// loadPersistentAdminState runs the persistent-admin-state startup sequence.
// ORDER IS THE CONTRACT (verbatim from the pre-slice init):
//
//  1. probeStorageWritability — one-shot, cached for /api/diagnostics so the
//     handler stays side-effect-free; never retries, never blocks startup.
//  2. initConfigVersioning — scans configVersionsDir to seed the version seq.
//  3. node-group + bandwidth stores — constructed before anything can consume
//     them (ConfigSnapshot building, admin API).
//  4. alert-webhook store Init — RISK-017 closure: this call was never wired
//     pre-slice (webhooks silently vanished on restart; the RISK-003
//     encryption-at-rest protected a file production never wrote). NOT part
//     of the verbatim pre-slice order — added 2026-07-03. The F16 retry loop
//     (background-services slice, started earlier in main()) reads the store
//     through a provider closure on each 10s tick, so it picks up the loaded
//     webhooks without an ordering dependency.
//  5. hit-counter persistence: loadHitCounters → RestoreHitCounts (restores
//     persisted values into stable per-rule counter cells; must run AFTER the
//     policy store is loaded — initPolicy precedes this slice in main()) →
//     startHitCounterPersistence (the ctx-parented saver goroutine). Order
//     matters: the saver must start only AFTER restore so a save racing the
//     load→restore window cannot clobber hit_counters.json with still-zero cells.
//  6. LoadAdminSettings — it restores GUI-saved state (e.g. re-enables
//     the log store) and therefore must run after the subsystems it toggles
//     have been initialised earlier in startup.
//     6a. startSupportRetentionJanitor — started here, AFTER LoadAdminSettings, so
//     its immediate boot sweep observes the GUI-configured retention caps (Slice B)
//     instead of the compiled defaults. Moved out of the background-services slice
//     for this ordering guarantee.
//  7. flushStartupAlerts LAST — earlier init slices (e.g. the Root-CA load,
//     CHAOS-06) queue alerts via deferStartupAlert because the webhook store
//     only becomes real at step 4; the flush delivers them now that it is.
//
// It returns the hit-counter saver's done channel (startHitCounterPersistence)
// so the shutdown sequence can wait for the saver's final save before the
// process exits (the hit-counter-flush hook).
func loadPersistentAdminState(cfg persistentAdminStateStartupConfig, ctx context.Context) <-chan struct{} {
	probeStorageWritability()
	initConfigVersioning()
	globalNodeGroups = NewNodeGroupStore(cfg.NodeGroupsPath)
	globalBandwidth = NewBandwidthManager(cfg.BandwidthPath)
	noteStoreLoadFailed(cfg.NodeGroupsPath, globalNodeGroups.LoadErr())
	noteStoreLoadFailed(cfg.BandwidthPath, globalBandwidth.LoadErr())
	alertStore().Init(cfg.AlertWebhooksPath)
	// Load the persisted baseline, then merge it into the per-rule counter cells
	// (RestoreHitCounts) BEFORE starting the periodic/shutdown saver. Starting
	// the saver first would let a save racing the load→restore window (e.g. ctx
	// cancelled mid-startup) persist still-zero cells over a non-empty
	// hit_counters.json — the metrics.go:96 startup-window regression.
	loadHitCounters(cfg.HitCountersPath)
	RestoreHitCounts()
	saverDone := startHitCounterPersistence(ctx, cfg.HitCountersPath)
	// Rewrite legacy name-only records immediately with stable rule IDs. This
	// closes the rename/crash window before the first periodic counter save.
	saveHitCounters(cfg.HitCountersPath)
	LoadAdminSettings(cfg.AdminSettingsPath)
	// The saved choice of threat lists is installed, or there was none and the
	// defaults stand: scheduled feed rounds may run. When the file EXISTS and
	// could not be read or decoded the choice is unknown, not absent, and the
	// gate is refused instead — see releaseThreatFeedSourceGate (CHAOS-152).
	releaseThreatFeedSourceGate()
	// Durable Authentication Posture (ADR-0063): every source of migration
	// evidence is now loaded (IdP registry, legacy providers, and the legacy
	// LDAP retirement sentinel from admin settings), and neither the SOCKS5
	// pre-posture gate (released later by openTrafficGates) nor the HTTP proxy
	// listener has opened yet. A no-op unless the marker was missing at boot;
	// a later establish (for example a data plane's last-good replay) can only
	// raise the posture, and RecordFresh never lowers it.
	completeProxyAuthPostureMigration()
	// CHAOS-102: the admission posture restore has now run. The SOCKS5
	// pre-posture gate initSOCKS5 armed is NOT released here any more: it is
	// released by the boot sequence (runStartupSequence → openTrafficGates)
	// after the cluster activation, so a data plane's SOCKS5 listener never
	// serves on file-loaded state ahead of its last-good replay. The release
	// stays unconditional on THIS function's outcome — see openTrafficGates.
	// M7 Slice 2: validate the node-local telemetry consent config once, at
	// boot, so a malformed/unsafe/invalid config is surfaced immediately
	// rather than on the next admin page load. SYNCHRONOUS AND INERT — it
	// reads one local file and logs the posture; it starts no worker, arms
	// no timer, resolves no DNS, and cannot transmit anything (there is no
	// telemetry sender in this build; that is Slice 3, gated on §13).
	loadTelemetryConfigAtStartup()
	// Slice B: start the support-bundle retention janitor only AFTER LoadAdminSettings
	// has restored the GUI-configured caps, so its immediate boot sweep enforces the
	// operator's caps rather than the compiled defaults for up to one tick. Parented
	// to ctx so it exits on shutdown (identical lifetime to the old placement in the
	// background-services slice, just later in the boot order).
	go startSupportRetentionJanitor(ctx)
	// M6 secure upload: start the queue-drain worker AFTER LoadAdminSettings too, so
	// it observes the restored upload posture. It only ever transfers bundles an
	// operator explicitly consented to upload (via the consent gate), idles when
	// upload is disabled, and exits on ctx — no auto-upload, no shutdown hook.
	go startSupportUploadWorker(ctx)
	flushStartupAlerts()
	return saverDone
}
