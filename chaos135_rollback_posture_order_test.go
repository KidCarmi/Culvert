package main

// chaos135_rollback_posture_order_test.go — CHAOS-135.
//
// A config rollback publishes the two halves of the ACCESS POSTURE
// separately: the restored rulebase through policyStore.ReplaceAll, and the
// restored default action through a process-wide packed atomic word
// (defaultPolicyActionState, proxy.go:33). The enforcement path reads them
// independently and under neither owner's lock — proxy.go's applyPolicyDecision
// for HTTP/CONNECT, defaultPolicyAllows() for SOCKS5 — and nothing in the data
// path takes configRollbackMu, which serializes rollbacks against each other
// only. So whatever sits BETWEEN the two publications is a window in which
// traffic is judged by the restored rules under the pre-rollback default.
//
// What sat between them was policyStore.Save(): marshal, temp file, fsync,
// rename, parent-directory fsync. A rollback FROM a permissive configuration
// (default_action: allow) TO a hardened one (deny) therefore kept allowing
// traffic that matched none of the restored rules for the duration of a
// synchronous disk write, and recorded each such request as an ordinary
// "default-allow" with nothing naming the rollback.
//
// These gates pin the corrected contract: the restrictive edge leads. The
// deny-ward publication happens BEFORE the rulebase swap and its durable
// write; the allow-ward publication happens AFTER. Both transition directions
// therefore spend their window fail-CLOSED, which is the register's stated
// posture.

import (
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/fileutil"
)

// chaos135DurablePolicyStore points the policy store at a real file so
// Save() performs an actual AtomicWrite and the fileutil write observer
// fires. snapshotPolicyStoreForTest disables persistence (path = ""), which
// is exactly the window this test needs to measure, so it cannot be reused.
func chaos135DurablePolicyStore(t *testing.T) string {
	t.Helper()
	origRules := policyStore.List()
	origPath := policyStore.path
	path := filepath.Join(t.TempDir(), "policy.json")
	policyStore.path = path
	t.Cleanup(func() {
		policyStore.ReplaceAll(origRules)
		policyStore.path = origPath
	})
	return path
}

// chaos135RestoreDefaultAction restores the process-wide default action.
// Rules and the default action are restored TOGETHER (conventions.md): a test
// that leaves one of the pair moved has changed the posture every later test
// in the package evaluates under.
func chaos135RestoreDefaultAction(t *testing.T) {
	t.Helper()
	orig := defaultPolicyAction()
	t.Cleanup(func() { setDefaultPolicyAction(orig) })
}

// chaos135BackupFromLive is a config version captured from the LIVE
// configuration with only the two posture halves replaced. applyConfigBackup
// restores every surface, and a sparse version would clear the blocklist,
// rewrite rules, scan and filter stores and PAC for every later test. The
// admission owners are replaced for the test: the apply mutates them in place.
func chaos135BackupFromLive(t *testing.T, rules []PolicyRule, action string) *configBackup {
	t.Helper()
	bindFreshAdmissionOwners(t)
	b := captureConfigBackup()
	b.PolicyRules = rules
	b.DefaultAction = action
	return b
}

// chaos135Observation is the live posture captured at the instant the
// restored rulebase reached disk.
type chaos135Observation struct {
	seen          bool
	defaultAction string
	ruleCount     int
}

// chaos135ObservePolicyWrite installs a write-success observer that records
// the live default action and rule count when the policy file lands. The
// observer is called synchronously on the applying goroutine (the fileutil
// contract), so what it reads IS the state a concurrent request would have
// evaluated under at that moment.
func chaos135ObservePolicyWrite(t *testing.T, policyPath string) *chaos135Observation {
	t.Helper()
	obs := &chaos135Observation{}
	fileutil.SetWriteSuccessObserver(func(path string) {
		if path != policyPath || obs.seen {
			return
		}
		obs.seen = true
		obs.defaultAction = defaultPolicyAction()
		obs.ruleCount = len(policyStore.List())
	})
	// Restore the production observer, not nil: storage_health.go publishes
	// noteStorageWriteSuccess at startup and the recovery-by-evidence row
	// reads it (global-test cleanup, conventions.md).
	t.Cleanup(func() { fileutil.SetWriteSuccessObserver(noteStorageWriteSuccess) })
	return obs
}

// chaos135HardenedRules is the rulebase a hardened snapshot carries: one
// narrow allowance, so anything else depends on the default action.
func chaos135HardenedRules() []PolicyRule {
	return []PolicyRule{{
		Name: "chaos135-allow-partner", Action: ActionAllow, DestFQDN: "partner.example.com",
	}}
}

// TestCHAOS135_RollbackToDeny_NeverAllowsThroughTheDurableWrite is the
// security gate. Rolling back from a permissive configuration to a hardened
// one must not leave a moment in which the restored rules are live under the
// revoked allow-by-default. The observation point is the completion of the
// rulebase's own durable write, which is the widest part of the old window.
func TestCHAOS135_RollbackToDeny_NeverAllowsThroughTheDurableWrite(t *testing.T) {
	policyPath := chaos135DurablePolicyStore(t)
	chaos135RestoreDefaultAction(t)

	// Live: permissive. The configuration the operator is rolling AWAY from.
	policyStore.ReplaceAll(nil)
	setDefaultPolicyAction("allow")

	obs := chaos135ObservePolicyWrite(t, policyPath)

	// Stored: hardened. One allowance plus deny-by-default.
	backup := chaos135BackupFromLive(t, chaos135HardenedRules(), "deny")
	if err := applyConfigBackup(backup); err != nil {
		t.Fatalf("applyConfigBackup: %v", err)
	}

	if !obs.seen {
		t.Fatal("policy file never reached disk; the window this test measures was not exercised")
	}
	if obs.ruleCount != 1 {
		t.Fatalf("restored rulebase not live at the durable write: %d rules, want 1", obs.ruleCount)
	}
	if obs.defaultAction != "deny" {
		t.Errorf("CHAOS-135: at the instant the restored rulebase hit disk the default action was %q, "+
			"so traffic matching none of the restored rules was ALLOWED for the duration of an fsync "+
			"after the operator revoked that posture; want %q", obs.defaultAction, "deny")
	}
	if got := defaultPolicyAction(); got != "deny" {
		t.Errorf("post-apply default action = %q, want %q", got, "deny")
	}
}

// TestCHAOS135_RollbackToAllow_DeniesThroughTheDurableWrite pins the other
// direction, and it is a DELIBERATE fail-closed choice rather than an
// oversight: rolling back TO a permissive configuration spends the window
// denying. Publishing the allow first would make this direction's window
// fail OPEN (the pre-rollback hardened rules under the restored allow), which
// is the one combination that must never happen. The cost is bounded by one
// durable write and is an availability blip, not a posture inversion.
func TestCHAOS135_RollbackToAllow_DeniesThroughTheDurableWrite(t *testing.T) {
	policyPath := chaos135DurablePolicyStore(t)
	chaos135RestoreDefaultAction(t)

	// Live: hardened.
	policyStore.ReplaceAll(chaos135HardenedRules())
	setDefaultPolicyAction("deny")

	obs := chaos135ObservePolicyWrite(t, policyPath)

	backup := chaos135BackupFromLive(t, nil, "allow")
	if err := applyConfigBackup(backup); err != nil {
		t.Fatalf("applyConfigBackup: %v", err)
	}

	if !obs.seen {
		t.Fatal("policy file never reached disk; the window this test measures was not exercised")
	}
	if obs.defaultAction != "deny" {
		t.Errorf("the allow-ward window must stay fail-closed: default action at the durable write = %q, want %q",
			obs.defaultAction, "deny")
	}
	if got := defaultPolicyAction(); got != "allow" {
		t.Errorf("post-apply default action = %q, want %q", got, "allow")
	}
}

// ── The control-plane snapshot path ──────────────────────────────────────────
//
// The data plane's snapshot install moves the same two halves, far more often
// than any operator rollback: every fleet policy push reaches every node. It
// published the default action FIRST unconditionally, which is the correct
// order for a hardening push and the wrong one for a relaxing push.

// chaos135SnapshotFromLive builds a snapshot out of the LIVE configuration and
// overrides only the two posture halves, so applying it is a self-apply no-op
// for every other surface.
//
// It also binds fresh admission owners, which is mandatory and enforced:
// applySnapshotAdmission replaces the IP filter and reconfigures the rate
// limiter IN PLACE (RISK-030), so a test that applies a snapshot against the
// package's live owners leaves the next test with a cleared filter or a zeroed
// limiter. TestSnapshotApplyFixture_Wall_EveryApplyCallerBindsFreshOwners
// fails the build for an apply caller that skips it — and did fail for these
// two tests until this call was added, which is the wall working.
func chaos135SnapshotFromLive(t *testing.T, rules []PolicyRule, action string) ConfigSnapshot {
	t.Helper()
	bindFreshAdmissionOwners(t)
	snap := CurrentConfigSnapshot()
	snap.PolicyRules = rules
	snap.DefaultAction = action
	return snap
}

// TestCHAOS135_SnapshotRelaxing_DeniesThroughTheDurableWrite is the
// fleet-scale half of the finding. A push that relaxes the default action
// must not publish the allow until the rules it belongs with are live and
// durable — otherwise every node spends the window allowing exactly what the
// incoming rulebase was about to deny.
func TestCHAOS135_SnapshotRelaxing_DeniesThroughTheDurableWrite(t *testing.T) {
	policyPath := chaos135DurablePolicyStore(t)
	chaos135RestoreDefaultAction(t)

	policyStore.ReplaceAll(chaos135HardenedRules())
	setDefaultPolicyAction("deny")

	obs := chaos135ObservePolicyWrite(t, policyPath)

	applySnapshotTrafficExceptBlocklist(chaos135SnapshotFromLive(t, []PolicyRule{{
		Name: "chaos135-deny-malware", Action: ActionBlockPage, DestFQDN: "malware.example.com",
	}}, "allow"))

	if !obs.seen {
		t.Fatal("policy file never reached disk; the window this test measures was not exercised")
	}
	if obs.defaultAction != "deny" {
		t.Errorf("CHAOS-135: at the instant the pushed rulebase hit disk the default action was already %q, "+
			"so for the width of an fsync this node allowed everything the push was about to block; want %q",
			obs.defaultAction, "deny")
	}
	if got := defaultPolicyAction(); got != "allow" {
		t.Errorf("post-apply default action = %q, want %q", got, "allow")
	}
}

// TestCHAOS135_SnapshotHardening_NeverAllowsThroughTheDurableWrite is the
// negative control for the direction this path already had right: a
// hardening push must keep publishing the deny FIRST. It would fail if the
// fix had merely inverted the order instead of choosing it by direction.
func TestCHAOS135_SnapshotHardening_NeverAllowsThroughTheDurableWrite(t *testing.T) {
	policyPath := chaos135DurablePolicyStore(t)
	chaos135RestoreDefaultAction(t)

	policyStore.ReplaceAll(nil)
	setDefaultPolicyAction("allow")

	obs := chaos135ObservePolicyWrite(t, policyPath)

	applySnapshotTrafficExceptBlocklist(chaos135SnapshotFromLive(t, chaos135HardenedRules(), "deny"))

	if !obs.seen {
		t.Fatal("policy file never reached disk; the window this test measures was not exercised")
	}
	if obs.defaultAction != "deny" {
		t.Errorf("hardening push allowed unmatched traffic through its own window: default action = %q, want %q",
			obs.defaultAction, "deny")
	}
}

// ── Customer-facing negative control ────────────────────────────────────────

// TestCHAOS135_RollbackNotTouchingThePosture_NeverDenies is the control that
// protects availability. A rollback whose stored default action equals the
// live one must not introduce a deny window: the fix must not buy its
// fail-closed guarantee by interrupting traffic on every unrelated rollback.
// "allow" is the direction that can regress — an allow-ward publication
// follows the swap, so the window inherits the live action, which is already
// allow.
func TestCHAOS135_RollbackNotTouchingThePosture_NeverDenies(t *testing.T) {
	policyPath := chaos135DurablePolicyStore(t)
	chaos135RestoreDefaultAction(t)

	policyStore.ReplaceAll(nil)
	setDefaultPolicyAction("allow")

	obs := chaos135ObservePolicyWrite(t, policyPath)

	if err := applyConfigBackup(chaos135BackupFromLive(t, chaos135HardenedRules(), "allow")); err != nil {
		t.Fatalf("applyConfigBackup: %v", err)
	}

	if !obs.seen {
		t.Fatal("policy file never reached disk; the window this test measures was not exercised")
	}
	if obs.defaultAction != "allow" {
		t.Errorf("a rollback that does not change the default action denied through its own window "+
			"(observed %q): the ordering fix must not cost availability on unrelated rollbacks", obs.defaultAction)
	}
}

// TestCHAOS135_PreExtensionSnapshotDefaultActionLeads covers the empty
// stored value a pre-extension config version carries. A rollback enforces ""
// as deny (default_action_noncanonical.go), so it is deny-ward and must lead
// the swap like any other deny.
func TestCHAOS135_PreExtensionSnapshotDefaultActionLeads(t *testing.T) {
	policyPath := chaos135DurablePolicyStore(t)
	chaos135RestoreDefaultAction(t)

	policyStore.ReplaceAll(nil)
	setDefaultPolicyAction("allow")

	obs := chaos135ObservePolicyWrite(t, policyPath)

	if err := applyConfigBackup(chaos135BackupFromLive(t, chaos135HardenedRules(), "")); err != nil {
		t.Fatalf("applyConfigBackup: %v", err)
	}

	if !obs.seen {
		t.Fatal("policy file never reached disk; the window this test measures was not exercised")
	}
	if obs.defaultAction != "deny" {
		t.Errorf("a pre-extension snapshot is enforced as deny but did not lead the swap: observed %q, want %q",
			obs.defaultAction, "deny")
	}
	if got := defaultPolicyAction(); got != "deny" {
		t.Errorf("post-apply default action = %q, want %q", got, "deny")
	}
}

// ── The chokepoint itself ───────────────────────────────────────────────────

// TestCHAOS135_DefaultActionPublicationDenies pins the decision table. Only
// the exact word "allow" is allow-ward; the legacy "block", a capitalised
// "Allow", a typo and the empty string all reach enforcement as deny through
// the non-canonical path, so all of them must lead.
func TestCHAOS135_DefaultActionPublicationDenies(t *testing.T) {
	for _, tc := range []struct {
		raw        string
		wantDenies bool
	}{
		{"allow", false},
		{"deny", true},
		{"", true},
		{"block", true},
		{"Allow", true},
		{"ALLOW", true},
		{" allow", true},
		{"allow ", true},
		{"passthrough", true},
	} {
		if got := defaultActionPublicationDenies(tc.raw); got != tc.wantDenies {
			t.Errorf("defaultActionPublicationDenies(%q) = %v, want %v (enforced action is %q)",
				tc.raw, got, tc.wantDenies, map[bool]string{true: "deny", false: "allow"}[tc.wantDenies])
		}
	}
}

// TestCHAOS135_PublishPostureDefaultActionOrder pins the sequencing contract
// directly: each side runs exactly once, and the deny-ward publication leads
// while the allow-ward one follows.
func TestCHAOS135_PublishPostureDefaultActionOrder(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want []string
	}{
		{"deny", []string{"publish:deny", "swap"}},
		{"", []string{"publish:", "swap"}},
		{"block", []string{"publish:block", "swap"}},
		{"allow", []string{"swap", "publish:allow"}},
	} {
		var seq []string
		publishPostureDefaultAction(tc.raw,
			func(raw string) { seq = append(seq, "publish:"+raw) },
			func() { seq = append(seq, "swap") })
		if len(seq) != len(tc.want) || seq[0] != tc.want[0] || seq[1] != tc.want[1] {
			t.Errorf("publishPostureDefaultAction(%q) sequence = %v, want %v", tc.raw, seq, tc.want)
		}
	}
}
