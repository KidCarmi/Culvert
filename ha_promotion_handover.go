package main

// ha_promotion_handover.go — durability PR8: a promoted standby makes the
// configuration it adopted from the leader its own durable state.
//
// A follower deliberately never writes admin_settings.json on the apply path:
// its local settings are its own, the leader re-syncs it on every version
// bump, and (PR7) a restarted standby replays the bundle it last applied. None
// of that holds once the node IS the leader. Before this, the memory-only
// slices it took from the bundle (default action, IP filter, rate limit,
// rewrite rules, base URL, OTLP, ...) were enforced and published by the new
// leader but lived only in memory, so a restart as leader came back on the
// node's own pre-promotion settings and published them fleet-wide (F6).
//
// promote() therefore runs one synchronous SaveAdminSettings after the lease
// grant and before onPromote. That point is:
//   - promotion-only: data-plane and follower applies are unchanged;
//   - on every path to leadership: automatic, manual and planned promotion,
//     and a demoted ex-leader re-promoting (whose onPromote is a no-op
//     because its Control Plane is still running) all funnel through promote;
//   - before the activation's first publish, so the first leader commit's
//     durability record reflects the handover's outcome.
//
// A failed save never refuses the promotion: manual promotion is the
// break-glass, and the node already enforces these values. The file is marked
// behind memory first, so a save that fails, or is refused before it writes,
// leaves admin_settings.json on the durability ledger and every leader commit
// is recorded not durable until a later save lands (decision iv: commit,
// record and expose).

import (
	"errors"
	"sync"
)

// haBundleApplyMu serializes a standby's bundle apply with its promotion.
// Without it a manual promotion (on the API goroutine) could save and publish
// while the sync loop was halfway through applying a bundle, and the rest of
// that apply would change memory after the handover saved it. The sync loop
// holds it only around applyHABundle; promote() holds it while it opens its
// lineage (openPromotionLineage) and across the handover and the activation. Nothing under it calls the other, so there is no lock
// order to keep beyond this one.
var haBundleApplyMu sync.Mutex

// handOverAndActivate runs the promotion handover and then onPromote (the
// activation and its first publish) under haBundleApplyMu, so neither sees a
// bundle apply half done. It reports whether onPromote succeeded; the
// handover never refuses the promotion.
func (h *HAState) handOverAndActivate(pc promoteContext, reason string) bool {
	haBundleApplyMu.Lock()
	defer haBundleApplyMu.Unlock()
	persistPromotionHandover(reason)
	return h.runOnPromote(pc)
}

// applyBundleUnlessPromoting applies a leader bundle unless a promotion of
// this node has begun (skipped=true): an apply that would land after the
// handover saved, or after the node became leader, would put the old
// leader's configuration back into memory behind the file.
func (h *HAState) applyBundleUnlessPromoting(bundle *HAStateBundle, token string) (ok, skipped bool) {
	haBundleApplyMu.Lock()
	defer haBundleApplyMu.Unlock()
	if h.promoted.Load() {
		logger.Printf("HA: bundle v%d not applied: this node is being promoted", bundle.Version)
		return false, true
	}
	// ADR-0064 part D: a promotion opens its lineage only under this mutex
	// and with the once-guard set, and a leader keeps the guard set. A lineage
	// held here is therefore a failed promotion's whose deferred cleanup has
	// not run yet (every failure path clears the guard first). End it before
	// the apply, or the apply would skip its resyncing mark and then refuse
	// to follow, leaving the discarded local history trusted.
	if globalConfigStore.holdsLineage() {
		logger.Printf("HA: ending a failed promotion's lineage before applying bundle v%d", bundle.Version)
		globalConfigStore.endLineage()
	}
	return applyHABundle(bundle, token), false
}

// haPromotionHandoverSave is the save the handover runs. A variable so a test
// can fail it.
var haPromotionHandoverSave = SaveAdminSettings

// persistPromotionHandover writes the configuration this node enforces to its
// admin_settings.json at promotion. Never fails the promotion.
func persistPromotionHandover(reason string) {
	path := currentAdminSettingsPath()
	if path == "" {
		return // persistence not configured: nothing on disk to hand over to
	}
	// Memory holds the leader's values and the file holds the node's own
	// until the save below lands; a landed write clears this entry.
	markConfigLedgerRuntimeOnly(path)
	// ADR-0066 RC3: the settings adopted whole from the leader become this
	// node's claims now, so the save stamps their sentinels and an adopted
	// off value survives a restart as leader.
	claimHAAdoptedSettings()
	var err error
	if runGuarded(haPromoteComponent, func() { err = haPromotionHandoverSave() }) {
		err = errors.New("the admin-settings save panicked (contained)")
	}
	if err != nil {
		logger.Printf("HA: promote (%q): the configuration adopted from the leader could not be persisted to admin_settings.json; promoting anyway, and leader commits are recorded not durable until a save lands: %q",
			sanitizeLog(reason), sanitizeLog(err.Error()))
		return
	}
	logger.Printf("HA: promote (%q): persisted the configuration adopted from the leader to admin_settings.json", sanitizeLog(reason))
}
