package main

// blocklist_governed_test.go — on a managed data plane the control plane owns
// what the blocklist means: the list, its mode and its exceptions (CFG-001
// owner decision of 2026-12-19). Local configuration may only ADD restrictions,
// and only where adding one restricts: in allow mode an added entry is an
// added grant.

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// bgCapture returns the real control-plane capture of a blocklist in mode with
// hosts and exceptions.
func bgCapture(t *testing.T, mode string, hosts, exceptions []string) ConfigSnapshot {
	t.Helper()
	cp := blocklist.New()
	cp.SetMode(mode)
	for _, h := range hosts {
		cp.Add(h)
	}
	for _, e := range exceptions {
		cp.AddException(e)
	}
	bmsSwapBL(t, cp)
	return CurrentConfigSnapshot()
}

// A data plane's own exception, read under the control plane's allow mode,
// lets through a destination the control plane's allow-list does not name.
func TestGovernedBlocklist_LocalExceptionDoesNotWidenControlPlaneAllowList(t *testing.T) {
	snap := bgCapture(t, "allow", []string{"allowed.example"}, nil)
	bmsDataPlane(t, "block")
	bl.AddException("local-exception.example")
	applySnapshotBlocklist(snap)
	if !bl.IsBlocked("local-exception.example") {
		t.Fatal("DP ALLOWS local-exception.example: the CP's allow-list does not name it and the CP excepts nothing — a local exception widened central policy")
	}
	if bl.IsBlocked("allowed.example") {
		t.Fatal("control: the CP's allowed host must be allowed")
	}
}

// A local manual block must stay a restriction when the control plane switches
// the fleet to allow mode.
func TestGovernedBlocklist_ControlPlaneAllowModeDoesNotGrantLocalManualBlock(t *testing.T) {
	snap := bgCapture(t, "allow", []string{"allowed.example"}, nil)
	bmsDataPlane(t, "block")
	bl.AddManual("local-block.example")
	applySnapshotBlocklist(snap)
	if !bl.IsBlocked("local-block.example") {
		t.Fatal("DP ALLOWS local-block.example under the CP's allow mode: the DP admin's block became a grant")
	}
}

// The control plane's exceptions are part of its policy: a host it lists but
// excepts is reachable on the control plane and must be on every data plane.
func TestGovernedBlocklist_ControlPlaneExceptionsReachTheDataPlane(t *testing.T) {
	snap := bgCapture(t, "block", []string{"listed.example", "*.family.example"}, []string{"listed.example"})
	bmsDataPlane(t, "block")
	applySnapshotBlocklist(snap)
	if bl.IsBlocked("listed.example") {
		t.Fatal("DP blocks listed.example, which the CP lists but excepts: the CP's exceptions never reach its fleet")
	}
	if !bl.IsBlocked("kid.family.example") {
		t.Fatal("control: the CP's wildcard block must be enforced")
	}
}

// An older control plane does not send the exceptions: that is no update, so
// the data plane keeps its last-known set; an explicit empty set clears it.
func TestGovernedBlocklist_AbsentExceptionsKeepLastKnownExplicitEmptyClears(t *testing.T) {
	bmsDataPlane(t, "block")
	bl.AddException("kept.example")
	older := ConfigSnapshot{Version: 3, BlockedHosts: []string{"kept.example"}, BlocklistMode: "block"}
	applySnapshotBlocklist(older)
	if bl.IsBlocked("kept.example") {
		t.Fatal("an older CP's snapshot (no exceptions field) dropped the DP's last-known exception")
	}
	current := older
	current.Version, current.BlocklistAlwaysAllowed = 4, []string{}
	applySnapshotBlocklist(current)
	if !bl.IsBlocked("kept.example") || len(bl.ListExceptions()) != 0 {
		t.Fatalf("an explicit empty exception set did not clear the DP's: %v", bl.ListExceptions())
	}
}

// bgGovernedDataPlane installs the process blocklist (governed by the role
// predicate, as in production) on a managed data plane enforcing snap.
func bgGovernedDataPlane(t *testing.T, snap ConfigSnapshot) {
	t.Helper()
	bmsSwapBL(t, newProcessBlocklist())
	ppSetRole(t, "data-plane")
	applySnapshotBlocklist(snap)
}

func TestGovernedBlocklist_ManagedDataPlaneRefusesLocalExceptions(t *testing.T) {
	bgGovernedDataPlane(t, ConfigSnapshot{Version: 2, BlockedHosts: []string{"cp.example"}, BlocklistMode: "block",
		BlocklistAlwaysAllowed: []string{"cp-ex.example"}})
	for _, w := range []*httptest.ResponseRecorder{
		ppDo(apiBlocklistExceptions, "POST", "/api/blocklist/exceptions", map[string]any{"host": "cp.example"}),
		ppDo(apiBlocklistExceptions, "DELETE", "/api/blocklist/exceptions?host=cp-ex.example", nil),
	} {
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "control-plane managed") {
			t.Errorf("managed DP exception door answered %d %q, want 409", w.Code, w.Body.String())
		}
	}
	if got := bl.ListExceptions(); len(got) != 1 || got[0] != "cp-ex.example" || !bl.IsBlocked("cp.example") {
		t.Errorf("a refused exception write changed the DP's policy: %v", got)
	}
}

func TestGovernedBlocklist_ManagedDataPlaneRefusesLocalGrantUnderAllowMode(t *testing.T) {
	bgGovernedDataPlane(t, ConfigSnapshot{Version: 2, BlockedHosts: []string{"allowed.example"}, BlocklistMode: "allow",
		BlocklistAlwaysAllowed: []string{}})
	w := ppDo(apiBlocklist, "POST", "/api/blocklist", map[string]any{"host": "local-grant.example"})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "allow-list") {
		t.Fatalf("managed DP POST /api/blocklist under allow mode answered %d %q, want 409", w.Code, w.Body.String())
	}
	if !bl.IsBlocked("local-grant.example") {
		t.Error("the refused entry is ALLOWED")
	}
	// A local feed is no way around it.
	bl.MergeFromLines([]string{"feed-grant.example"}, "https://local.feed/list.txt")
	if !bl.IsBlocked("feed-grant.example") {
		t.Error("a local feed widened the control plane's allow-list")
	}
}

// Control: in block mode a local entry only restricts, and the door takes it.
func TestGovernedBlocklist_ManagedDataPlaneAcceptsLocalRestrictionUnderBlockMode(t *testing.T) {
	bgGovernedDataPlane(t, ConfigSnapshot{Version: 2, BlockedHosts: []string{"cp.example"}, BlocklistMode: "block",
		BlocklistAlwaysAllowed: []string{}})
	w := ppDo(apiBlocklist, "POST", "/api/blocklist", map[string]any{"host": "local-block.example"})
	if w.Code >= 300 {
		t.Fatalf("managed DP POST /api/blocklist under block mode answered %d %q", w.Code, w.Body.String())
	}
	if !bl.IsBlocked("local-block.example") || !bl.IsBlocked("cp.example") {
		t.Error("the local restriction or the CP's entry is not enforced")
	}
}

// A delta reply whose exceptions differ is declined before any mutation; the
// full path installs them with the list and mode.
func TestGovernedBlocklist_DeltaDeclinesExceptionsChange(t *testing.T) {
	bindFreshAdmissionOwners(t)
	bmsDataPlane(t, "block")
	bl.ReplaceFeedEntries([]string{"evil.example"})
	fp0 := bl.SyncedFingerprint()
	target := []string{"evil.example", "more.example"}
	chain := []blocklistDelta{{Added: []string{"more.example"}}}
	remainder := ConfigSnapshot{Version: 5, BlocklistMode: "block", BlocklistAlwaysAllowed: []string{"evil.example"}}
	err := applyBlocklistDeltaSnapshot(remainder, chain, blocklistSyncedFingerprint(target))
	if !errors.Is(err, errBlocklistModeNeedsFullSync) {
		t.Fatalf("an exceptions-changing delta returned %v, want errBlocklistModeNeedsFullSync", err)
	}
	if bl.SyncedFingerprint() != fp0 || len(bl.ListExceptions()) != 0 || bl.IsBlocked("more.example") {
		t.Error("the declined delta mutated the blocklist")
	}
	// Control: the same exceptions (normalized) do not decline.
	same := ConfigSnapshot{Version: 5, BlocklistMode: "block", BlocklistAlwaysAllowed: []string{}}
	if err := applyBlocklistDeltaSnapshot(same, chain, blocklistSyncedFingerprint(target)); errors.Is(err, errBlocklistModeNeedsFullSync) {
		t.Errorf("an unchanged exception set declined the delta: %v", err)
	}
}

// A last-good written before the exceptions were synced cannot prove the node
// enforces the control plane's exceptions: its version is not seeded.
func TestGovernedBlocklist_LastGoodWithoutExceptionsResyncs(t *testing.T) {
	c := &DataPlaneClient{}
	c.seedAppliedFacts(&ConfigSnapshot{Version: 7, BlocklistMode: "block"})
	if c.lastVersion.Load() != 0 {
		t.Errorf("a last-good without exceptions seeded version %d, want 0 (full fetch)", c.lastVersion.Load())
	}
	c2 := &DataPlaneClient{}
	c2.seedAppliedFacts(&ConfigSnapshot{Version: 7, BlocklistMode: "block", BlocklistAlwaysAllowed: []string{}, DPIBypassHosts: []string{}})
	if c2.lastVersion.Load() != 7 {
		t.Errorf("control: a complete last-good seeded %d, want 7", c2.lastVersion.Load())
	}
}

// The last-good replay after a restart with the control plane unreachable
// re-installs the control plane's list, mode and exceptions together.
func TestGovernedBlocklist_LastGoodReplayRestoresExceptions(t *testing.T) {
	withDPLastGoodConfigTestGlobals(t)
	bmsDataPlane(t, "block")
	snap := ConfigSnapshot{Version: 9, BlockedHosts: []string{"allowed.example"}, BlocklistMode: "allow",
		BlocklistAlwaysAllowed: []string{"cp-ex.example"}}
	persistDPLastGoodConfigSnapshot(snap)
	lastGood, err := loadDPLastGoodConfigSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	bmsSwapBL(t, blocklist.New())
	bl.AddException("stale-local.example")
	applySnapshotBlocklist(lastGood)
	if bl.IsBlocked("cp-ex.example") || !bl.IsBlocked("stale-local.example") || bl.IsBlocked("allowed.example") {
		t.Errorf("the last-good replay did not restore the CP's exceptions: %v", bl.ListExceptions())
	}
}

// Under a control plane that sends no exceptions (an older one, or one whose
// exceptions are unproven) a data plane's own exceptions stay in force
// (absent is no update) and stay the node's: one that exempts a host the
// control plane blocks must remain removable, because a removal only
// restricts. Adding one stays refused. Once the control plane carries its
// exceptions, removal is refused too.
func TestGovernedBlocklist_StaleLocalExceptionRemovableUntilControlPlaneAsserts(t *testing.T) {
	bmsSwapBL(t, newProcessBlocklist())
	bl.AddException("evil.example") // before enrollment: an ungoverned node's own exception
	ppSetRole(t, "data-plane")
	applySnapshotBlocklist(ConfigSnapshot{Version: 2, BlockedHosts: []string{"evil.example"}, BlocklistMode: "block"})
	if bl.IsBlocked("evil.example") {
		t.Fatal("control: the stale local exception must still exempt the host (absent keeps last-known)")
	}
	if w := ppDo(apiBlocklistExceptions, "POST", "/api/blocklist/exceptions", map[string]any{"host": "other.example"}); w.Code != http.StatusConflict {
		t.Errorf("adding an exception on a managed DP answered %d, want 409", w.Code)
	}
	if w := ppDo(apiBlocklistExceptions, "DELETE", "/api/blocklist/exceptions?host=evil.example", nil); w.Code >= 300 {
		t.Fatalf("removing the node's own stale exception answered %d %q: it exempts a host the control plane blocks and cannot be removed", w.Code, w.Body.String())
	}
	if !bl.IsBlocked("evil.example") {
		t.Error("after the removal the control plane's blocked host is still allowed")
	}

	applySnapshotBlocklist(ConfigSnapshot{Version: 3, BlockedHosts: []string{"evil.example"}, BlocklistMode: "block",
		BlocklistAlwaysAllowed: []string{"cp-ex.example"}})
	if w := ppDo(apiBlocklistExceptions, "DELETE", "/api/blocklist/exceptions?host=cp-ex.example", nil); w.Code != http.StatusConflict {
		t.Errorf("removing the control plane's exception answered %d, want 409", w.Code)
	}
	if got := bl.ListExceptions(); len(got) != 1 || got[0] != "cp-ex.example" {
		t.Errorf("the control plane's exceptions changed: %v", got)
	}
}
