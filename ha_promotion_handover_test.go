package main

// ha_promotion_handover_test.go — durability PR8: a promoted standby makes the
// configuration it adopted from the leader its own durable state, before the
// activation's first publish, and never refuses the promotion over it.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// handoverSetup isolates a standby whose admin_settings.json holds its own
// boot settings (default action allow, 100 rpm) and is a tracked ledger
// target. Returns the settings path.
func handoverSetup(t *testing.T) string {
	t.Helper()
	durIsolateCommon(t)
	withConfigLedgerTargetsForTest(t)
	withAdminSettingsDurableState(t)
	tempHADir(t)
	prevData := dataDir
	dataDir = t.TempDir()
	t.Cleanup(func() { dataDir = prevData })
	origSave := haPromotionHandoverSave
	t.Cleanup(func() { haPromotionHandoverSave = origSave })

	path := filepath.Join(dataDir, "admin_settings.json")
	raw, err := json.Marshal(AdminSettings{DefaultAction: "allow", RateLimitRPM: 100})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	swapAdminSettingsPath(t, path)
	registerConfigLedgerPath(path)
	return path
}

// applyDenyBundle applies a leader bundle whose default action (deny) and
// rate limit (555) differ from the node's boot settings, through the real
// standby resync path.
func applyDenyBundle(t *testing.T) {
	t.Helper()
	if durRunApplyC(t, ConfigSnapshot{DefaultAction: "deny", RateLimitRPM: 555}, durApplyRow{}, true) {
		t.Fatal("applyHABundle refused the bundle")
	}
	if defaultPolicyAction() != "deny" || rl.Limit() != 555 {
		t.Fatalf("bundle not enforced: default %q, rpm %d", defaultPolicyAction(), rl.Limit())
	}
}

func readAdminSettingsFile(t *testing.T, path string) AdminSettings {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s AdminSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// The owner's test: promote with the bundle's default action = deny, restart
// as leader, and deny is still there. The file is written before onPromote
// (the activation and its first publish).
func TestPromotionHandover_LeaderRestartKeepsTheAdoptedConfig(t *testing.T) {
	path := handoverSetup(t)
	applyDenyBundle(t)
	adminSettingsSaveWG.Wait()
	// Negative control: the follower apply itself still writes nothing.
	if s := readAdminSettingsFile(t, path); s.DefaultAction != "allow" || s.RateLimitRPM != 100 {
		t.Fatalf("the standby apply wrote admin_settings.json: %+v", s)
	}

	var atActivation AdminSettings
	h := standbyWith(func() error {
		atActivation = readAdminSettingsFile(t, path)
		return nil
	})
	if err := h.PromoteManually(); err != nil {
		t.Fatalf("PromoteManually: %v", err)
	}
	if !h.IsLeader() {
		t.Fatal("not leader after promotion")
	}
	if atActivation.DefaultAction != "deny" || atActivation.RateLimitRPM != 555 {
		t.Fatalf("at activation the file held %+v; the handover must land before onPromote's first publish", atActivation)
	}
	if !configStoresDurableNow() {
		t.Fatalf("stores not durable after a landed handover: %+v", storageLedgerSnapshot())
	}

	// "Restart as leader": fresh owners on the boot values, then the boot
	// replay of admin_settings.json for the slices it owns.
	bindFreshAdmissionOwners(t)
	setDefaultPolicyAction("allow")
	origRequireCommit := requireCommitEnabled()
	t.Cleanup(func() { setRequireCommit(origRequireCommit) })
	// The boot replay writes process globals (the rewrite rules and the
	// load-time rewrite ownership flags finalizeRewriteSeedIdentities
	// consumes); restore them, or a later LoadAdminSettings in this binary
	// takes the settings-owned path and a test that expects the rewrite
	// identity degradation latch sees none.
	durRestoreRewriteLoadState(t)
	t.Cleanup(rewriter.Snapshot())
	s := readAdminSettingsFile(t, path)
	applyAdminSecurity(&s)
	if defaultPolicyAction() != "deny" || rl.Limit() != 555 {
		t.Fatalf("after a restart as leader: default %q, rpm %d; want the adopted deny / 555", defaultPolicyAction(), rl.Limit())
	}
}

// A failed handover never refuses the promotion: the node is leader, the
// failure is logged, and admin_settings.json stays on the ledger (commits are
// recorded not durable) until a later save lands. Covers an error return, a
// contained panic and a save refused before it writes anything.
func TestPromotionHandover_FailureIsRecordedNotRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		save func() error
	}{
		{name: "write failed", save: func() error { return errors.New("handover-probe: no space left on device") }},
		{name: "panicked", save: func() error { panic("handover-probe panic") }},
		{name: "refused before writing", save: func() error { return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := handoverSetup(t)
			applyDenyBundle(t)
			haPromotionHandoverSave = tc.save
			h := standbyWith(func() error { return nil })
			var promoteErr error
			out := captureLogger(t, func() { promoteErr = h.PromoteManually() })
			if promoteErr != nil || !h.IsLeader() {
				t.Fatalf("a failed handover refused the promotion: err %v, leader %v", promoteErr, h.IsLeader())
			}
			snap := storageLedgerSnapshot()
			if !slices.Contains(snap.RuntimeOnly, "admin_settings.json") {
				t.Fatalf("admin_settings.json not on the ledger after a failed handover: %+v", snap)
			}
			if configStoresDurableNow() {
				t.Fatal("stores reported durable while the file is behind memory")
			}
			if tc.name != "refused before writing" && !strings.Contains(out, "could not be persisted") {
				t.Fatalf("handover failure not logged; log:\n%s", out)
			}
			if s := readAdminSettingsFile(t, path); s.DefaultAction != "allow" {
				t.Fatalf("file changed by a failed handover: %+v", s)
			}

			// A later save lands: the ledger clears.
			if err := SaveAdminSettings(); err != nil {
				t.Fatal(err)
			}
			if !configStoresDurableNow() {
				t.Fatalf("a landed save did not clear the ledger: %+v", storageLedgerSnapshot())
			}
		})
	}
}

// No promotion, no handover: a standby without a promote context, and a
// node with no settings file bound, save nothing.
func TestPromotionHandover_OnlyOnAPromotion(t *testing.T) {
	handoverSetup(t)
	var saves atomic.Int32
	haPromotionHandoverSave = func() error { saves.Add(1); return nil }

	h := &HAState{}
	h.mu.Lock()
	h.role = "standby" // no promote context
	h.mu.Unlock()
	if err := h.PromoteManually(); err == nil {
		t.Fatal("promoted without a promote context")
	}
	if saves.Load() != 0 {
		t.Fatalf("a refused promotion ran the handover (%d saves)", saves.Load())
	}

	swapAdminSettingsPath(t, "")
	if err := standbyWith(func() error { return nil }).PromoteManually(); err != nil {
		t.Fatal(err)
	}
	if saves.Load() != 0 {
		t.Fatalf("the handover ran with no settings file bound (%d saves)", saves.Load())
	}
}

// The real save against a target whose directory is gone (an unmounted
// volume): the write observer records the failure, the promotion stands, and
// a write that lands once the directory is back clears it.
func TestPromotionHandover_RealWriteFailure(t *testing.T) {
	handoverSetup(t)
	applyDenyBundle(t)
	path, heal := ledgerBrokenTarget(t, "admin_settings.json")
	swapAdminSettingsPath(t, path)
	registerConfigLedgerPath(path)

	h := standbyWith(func() error { return nil })
	if err := h.PromoteManually(); err != nil || !h.IsLeader() {
		t.Fatalf("a failed handover write refused the promotion: %v", err)
	}
	if snap := storageLedgerSnapshot(); !slices.Contains(snap.Failed, "admin_settings.json") {
		t.Fatalf("the failed handover write is not on the ledger: %+v", snap)
	}
	heal()
	if err := SaveAdminSettings(); err != nil {
		t.Fatal(err)
	}
	if !configStoresDurableNow() {
		t.Fatalf("ledger not cleared by the landed save: %+v", storageLedgerSnapshot())
	}
	if s := readAdminSettingsFile(t, path); s.DefaultAction != "deny" {
		t.Fatalf("the landed save holds %q, want the adopted deny", s.DefaultAction)
	}
}

// A manual promotion that lands while the sync loop is applying a bundle
// waits for that apply: the handover saves the whole bundle, never half of
// it. The test holds haBundleApplyMu as the in-flight apply would.
func TestPromotionHandover_WaitsForAnInFlightApply(t *testing.T) {
	path := handoverSetup(t)
	saved := make(chan struct{}, 1)
	haPromotionHandoverSave = func() error {
		saved <- struct{}{}
		return SaveAdminSettings()
	}
	// The apply has set the default action but not yet the rate limit.
	setDefaultPolicyAction("deny")
	haBundleApplyMu.Lock()
	h := standbyWith(func() error { return nil })
	done := make(chan error, 1)
	go func() { done <- h.PromoteManually() }()
	select {
	case <-saved:
		haBundleApplyMu.Unlock()
		t.Fatal("the handover saved while a bundle apply was in flight")
	case <-time.After(200 * time.Millisecond):
	}
	rl.Configure(555, time.Minute) // the apply finishes
	haBundleApplyMu.Unlock()
	if err := <-done; err != nil || !h.IsLeader() {
		t.Fatalf("promotion: %v", err)
	}
	if s := readAdminSettingsFile(t, path); s.DefaultAction != "deny" || s.RateLimitRPM != 555 {
		t.Fatalf("the handover saved a half-applied bundle: %+v", s)
	}
}

// Once a promotion has begun, the sync loop applies no further bundle: it
// would put the old leader's configuration back behind the handover.
func TestApplyBundleUnlessPromoting(t *testing.T) {
	durIsolateCommon(t)
	tempHADir(t)
	prevData := dataDir
	dataDir = t.TempDir()
	t.Cleanup(func() { dataDir = prevData })
	resetReplicatedLeaderVersion(t)
	isolateHAStandbyBundle(t)
	origCS := globalConfigStore
	globalConfigStore = &ConfigStore{}
	t.Cleanup(func() { globalConfigStore = origCS })
	bundle := func(rpm int) *HAStateBundle {
		return &HAStateBundle{Version: 60, ClusterState: json.RawMessage(`{}`),
			Config: ConfigSnapshot{Version: 60, DefaultAction: "deny", RateLimitRPM: rpm}}
	}

	h := standbyWith(func() error { return nil })
	h.promoted.Store(true)
	if ok, skipped := h.applyBundleUnlessPromoting(bundle(611), "tok"); ok || !skipped || rl.Limit() == 611 {
		t.Fatalf("a promoting node applied a bundle: ok %v skipped %v rpm %d", ok, skipped, rl.Limit())
	}
	h.promoted.Store(false) // positive control: a plain standby applies it
	// ...but not while a promotion holds the apply lock: it waits for it.
	haBundleApplyMu.Lock()
	applied := make(chan bool, 1)
	go func() {
		ok, _ := h.applyBundleUnlessPromoting(bundle(612), "tok")
		applied <- ok
	}()
	select {
	case <-applied:
		haBundleApplyMu.Unlock()
		t.Fatal("a bundle applied while a promotion held haBundleApplyMu")
	case <-time.After(200 * time.Millisecond):
	}
	haBundleApplyMu.Unlock()
	if ok := <-applied; !ok || rl.Limit() != 612 {
		t.Fatalf("a standby did not apply the bundle: ok %v rpm %d", ok, rl.Limit())
	}

	// The sync loop's only apply goes through the guarded helper.
	body := cpFuncBody(t, cpReadSource(t, "ha.go"), "func (h *HAState) syncFromLeader(")
	if strings.Contains(body, "applyHABundle(") || !strings.Contains(body, "h.applyBundleUnlessPromoting(") {
		t.Error("syncFromLeader applies the bundle outside applyBundleUnlessPromoting (haBundleApplyMu)")
	}
}
