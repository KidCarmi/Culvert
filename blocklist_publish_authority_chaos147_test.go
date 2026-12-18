package main

// blocklist_publish_authority_chaos147_test.go — CHAOS-147.
//
// CLU-010 gives every owner-authority list the configuration snapshot carries
// one rule: an EMPTY list is published as an explicit clear ([], every data
// plane wipes its copy) only when the owning store PROVES the state — parsed
// from an existing file, changed by a mutation in this process, or installed
// from a peer snapshot — and is otherwise published as ABSENT (null), so a
// control plane that restored nothing leaves the fleet's copies alone.
//
// `blocked_hosts` was outside that machinery. It was captured as a bare
// bl.List(), bound semAlwaysReplace with no WireWipeCapable row, and applied
// with an unconditional bl.ReplaceFeedEntries, which wipes the synced feed
// entries for a nil list exactly as it does for an empty one. A control plane
// whose blocklist file was absent — a replacement node, a restore that did not
// carry it, a data directory moved or replaced — therefore published
// blocked_hosts: [] on its first snapshot and every data plane stopped
// enforcing the largest deny list in the product, while eleven sibling lists
// were correctly published as absent in the very same snapshot.
//
// The blocklist is harder than its siblings in one way that is load-bearing
// here: it is the only list that also rides a DELTA chain, so "absent" has to
// be honoured by the delta producer too. A capture-only fix would have moved
// the wipe from the full path to the delta path.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// c147ServedBlockedHosts is the blocked_hosts field of the snapshot an
// enrolled data plane is served, exactly as it appears on the wire.
func c147ServedBlockedHosts(t *testing.T) (raw string, present bool) {
	t.Helper()
	m := cuwServedRaw(t)
	v, ok := m["blocked_hosts"]
	return string(v), ok && string(v) != "null"
}

// c147FreshStore returns a blocklist store bound to path, as start-up leaves
// one, and installs it as the process blocklist for the duration of the test.
func c147FreshStore(t *testing.T, path string) *blocklist.Store {
	t.Helper()
	orig := bl
	t.Cleanup(func() { bl = orig })
	b := blocklist.New()
	_ = b.Load(path) // a missing file binds the path and restores nothing
	bl = b
	return b
}

// TestChaos147_UnrestoredControlPlaneDoesNotClearTheFleetsBlocklist is THE
// REPRODUCTION, end to end through the real served snapshot and the real data
// plane poll. A control plane whose blocklist restored no file publishes the
// list as absent, and a data plane that is enforcing one keeps enforcing it.
//
// On the unfixed tree the served field is `[]` and the data plane's entry is
// gone after the poll.
func TestChaos147_UnrestoredControlPlaneDoesNotClearTheFleetsBlocklist(t *testing.T) {
	dir := t.TempDir()
	cspControlPlane(t)
	ccpIsolateExtra(t)
	// The control plane's blocklist: the path is bound, the file is absent.
	// This is exactly what tryLoadBlocklistFile leaves behind when it logs
	// "Blocklist not found at %s — starting with empty list".
	cpStore := c147FreshStore(t, filepath.Join(dir, "blocklist.txt"))
	if cpStore.ContentsAuthoritative() {
		t.Fatal("control: a store that restored no file reports its contents as authority")
	}
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if raw, present := c147ServedBlockedHosts(t); present {
		t.Errorf("an unrestored control plane serves blocked_hosts=%s: an authoritative clear. "+
			"Every data plane wipes its synced blocklist on the strength of this node's failed load", raw)
	}

	// The data plane: enrolled, enforcing one feed entry and one manual block.
	dp, poll := cspDataPlane(t)
	dpStore := c147FreshStore(t, filepath.Join(t.TempDir(), "blocklist.txt"))
	dpStore.ReplaceFeedEntries([]string{"evil.example.com"})
	dpStore.AddManual("manual.example.com")
	if !dpStore.IsBlocked("evil.example.com") {
		t.Fatal("control: the data plane is not enforcing the feed entry before the poll")
	}

	poll()
	if got := dp.lastVersion.Load(); got != globalConfigStore.Version() {
		t.Fatalf("control: the data plane is at v%d, the control plane committed v%d", got, globalConfigStore.Version())
	}
	if !dpStore.IsBlocked("evil.example.com") {
		t.Error("a data plane applied a snapshot from an unrestored control plane and stopped blocking evil.example.com: " +
			"the fleet's blocklist was cleared by a control plane that never had one")
	}
	if !dpStore.IsBlocked("manual.example.com") {
		t.Error("the data plane's own manual block was lost")
	}
}

// TestChaos147_AnAuthoritativeClearStillWipes is the POSITIVE CONTROL that
// matters most: the fix must not cost an operator the ability to clear the
// fleet's blocklist. A deliberate clear on a control plane whose store holds
// entries is a change, so the empty list is authority and still wipes.
func TestChaos147_AnAuthoritativeClearStillWipes(t *testing.T) {
	dir := t.TempDir()
	cspControlPlane(t)
	ccpIsolateExtra(t)
	cpStore := c147FreshStore(t, filepath.Join(dir, "blocklist.txt"))
	cpStore.AddManual("gone.example.com")
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("seed publish: %v", err)
	}
	dp, poll := cspDataPlane(t)
	dpStore := c147FreshStore(t, filepath.Join(t.TempDir(), "blocklist.txt"))
	poll()
	if !dpStore.IsBlocked("gone.example.com") {
		t.Fatalf("control: the data plane did not take the control plane's entry (v%d)", dp.lastVersion.Load())
	}

	bl = cpStore
	cpStore.Remove("gone.example.com") // the operator deletes the last entry
	if !cpStore.ContentsAuthoritative() {
		t.Fatal("removing the last entry did not prove the empty list")
	}
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("clear publish: %v", err)
	}
	raw, present := c147ServedBlockedHosts(t)
	if !present || raw != "[]" {
		t.Fatalf("a deliberate clear serves blocked_hosts=%q (present=%v), want []: the clear never reaches the fleet", raw, present)
	}
	bl = dpStore
	poll()
	if dpStore.IsBlocked("gone.example.com") {
		t.Error("the operator cleared the last blocklist entry and a data plane still enforces it")
	}
}

// TestChaos147_AParsedFileIsAuthority is the NEGATIVE CONTROL for the capture:
// a control plane whose blocklist file exists and parses publishes it, an
// EMPTY file included. Removing the file is the only thing that withholds the
// list, so the fix cannot be mistaken for "the blocklist is never published".
func TestChaos147_AParsedFileIsAuthority(t *testing.T) {
	for _, tc := range []struct {
		name, content, wantServed string
	}{
		{"an empty file an operator's clear wrote", "", "[]"},
		{"a file with one entry", "listed.example.com\n", `["listed.example.com"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cspControlPlane(t)
			ccpIsolateExtra(t)
			path := filepath.Join(dir, "blocklist.txt")
			ccpMust(t, os.WriteFile(path, []byte(tc.content), 0o600))
			store := c147FreshStore(t, path)
			if !store.ContentsAuthoritative() {
				t.Fatal("a parsed existing file did not prove the contents")
			}
			if err := publishCurrentConfigSnapshot(); err != nil {
				t.Fatalf("publish: %v", err)
			}
			raw, present := c147ServedBlockedHosts(t)
			if !present || raw != tc.wantServed {
				t.Errorf("served blocked_hosts=%q (present=%v), want %s", raw, present, tc.wantServed)
			}
		})
	}
}

// TestChaos147_TheApplyHonoursAbsentAndEmptySeparately pins the two wire
// shapes at the apply itself, which is where the data plane's copy lives or
// dies. ReplaceFeedEntries wipes for both, so the distinction has to be made
// before it.
func TestChaos147_TheApplyHonoursAbsentAndEmptySeparately(t *testing.T) {
	for _, tc := range []struct {
		name, wire   string
		wantEnforced bool
	}{
		{"absent keeps the data plane's copy", `{"blocked_hosts":null}`, true},
		{"an authoritative empty list wipes it", `{"blocked_hosts":[]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProxyTest(t)
			store := c147FreshStore(t, filepath.Join(t.TempDir(), "blocklist.txt"))
			store.ReplaceFeedEntries([]string{"evil.example.com"})
			store.AddManual("manual.example.com")
			var snap ConfigSnapshot
			ccpMust(t, json.Unmarshal([]byte(tc.wire), &snap))
			applySnapshotBlocklist(snap)
			if got := store.IsBlocked("evil.example.com"); got != tc.wantEnforced {
				t.Errorf("%s: after applying %s the feed entry is enforced=%v, want %v", tc.name, tc.wire, got, tc.wantEnforced)
			}
			if !store.IsBlocked("manual.example.com") {
				t.Error("the data plane's manual block did not survive the apply (PR #249 regression)")
			}
		})
	}
}

// TestChaos147_AnAbsentBlocklistCommitsAResyncMarkerNotARemoveEverything is
// the DELTA half. Without it the capture's fix only moves the wipe: the
// commit would diff the previously published hosts against nil and record a
// delta that removes every one of them, which a data plane applies without
// ever seeing the absent field.
func TestChaos147_AnAbsentBlocklistCommitsAResyncMarkerNotARemoveEverything(t *testing.T) {
	d := buildBlocklistDelta(7, 8, []string{"a.example.com", "b.example.com"}, nil, blocklistSyncedFingerprint(nil), 3)
	if len(d.Removed) > 0 {
		t.Errorf("a commit whose blocklist is absent recorded a delta removing %v: the delta path wipes what the full path keeps", d.Removed)
	}
	if !d.Resync {
		t.Error("a commit whose blocklist is absent is traversable as a delta; it must be a resync marker so the data plane takes the full path")
	}
	if d.FP != "" {
		t.Errorf("an absent blocklist advertises target fingerprint %q; this node asserts no target set", d.FP)
	}
	// Control: a genuinely empty PUBLISHED list (non-nil) still deltas, so an
	// authoritative clear is still delivered incrementally.
	c := buildBlocklistDelta(7, 8, []string{"a.example.com"}, []string{}, blocklistSyncedFingerprint([]string{}), 3)
	if c.Resync || len(c.Removed) != 1 {
		t.Errorf("an authoritative clear no longer deltas: resync=%v removed=%v", c.Resync, c.Removed)
	}
}

// TestChaos147_NoAdvertisedFingerprintIsNoDriftVerdict closes the loop the
// resync marker would otherwise open: the idle-drift check compares the data
// plane's fingerprint with the ring's newest. A version that advertises none
// must read as UNKNOWN, not as "", or a data plane that legitimately kept its
// own entries is declared drifted and pulls a full snapshot on every poll for
// as long as the control plane's own list stays unproven.
func TestChaos147_NoAdvertisedFingerprintIsNoDriftVerdict(t *testing.T) {
	var r blocklistDeltaRing
	r.reserve(9)
	r.complete(buildBlocklistDelta(8, 9, []string{"a.example.com"}, nil, "", 1))
	if fp, ok := r.newestFP(9); ok {
		t.Errorf("a version whose blocklist was published as absent reports fingerprint %q as known: "+
			"every data plane holding its own entries reads as drifted and resyncs on every poll", fp)
	}
	// Control: a version that does advertise one still answers.
	var r2 blocklistDeltaRing
	r2.reserve(9)
	r2.complete(buildBlocklistDelta(8, 9, []string{"a.example.com"}, []string{"b.example.com"}, "deadbeef", 1))
	if fp, ok := r2.newestFP(9); !ok || fp != "deadbeef" {
		t.Errorf("newestFP(9) = %q, %v; want deadbeef, true — idle-drift detection is disabled", fp, ok)
	}
}

// TestChaos147_LastGoodReplayDoesNotReplayAnAbsence: the data plane persists a
// reconstructed list for a snapshot that carried none, so a restart replays
// what this node holds instead of an absence — and, because lastVersion is
// restored from that file, the first poll after a restart can still resume by
// delta.
func TestChaos147_LastGoodReplayDoesNotReplayAnAbsence(t *testing.T) {
	dir := t.TempDir()
	cspControlPlane(t)
	ccpIsolateExtra(t)
	c147FreshStore(t, filepath.Join(dir, "cp-blocklist.txt")) // unproven control plane
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	dp, poll := cspDataPlane(t)
	ccpForceFullPath(dp) // the full path is the one that persists snapForDisk
	dpStore := c147FreshStore(t, filepath.Join(t.TempDir(), "blocklist.txt"))
	dpStore.ReplaceFeedEntries([]string{"evil.example.com"})
	poll()

	raw, err := os.ReadFile(dpLastGoodConfigSnapshotPath())
	if err != nil {
		t.Fatalf("read last-known-good snapshot: %v", err)
	}
	var m map[string]json.RawMessage
	ccpMust(t, json.Unmarshal(raw, &m))
	if got := string(m["blocked_hosts"]); got != `["evil.example.com"]` {
		t.Errorf("the last-known-good snapshot carries blocked_hosts=%s, want this node's own feed list: "+
			"a restart replays an absence and the first poll cannot resume by delta", got)
	}
}

// TestChaos147_PeerInstallAssertsAuthorityUnconditionally: a standby whose own
// blocklist restored nothing and which then applies the leader's list — even
// one identical to what it held, even an empty one — must publish that list
// once promoted, not withhold it as unproven.
func TestChaos147_PeerInstallAssertsAuthorityUnconditionally(t *testing.T) {
	for _, tc := range []struct {
		name  string
		carry func(b *blocklist.Store)
	}{
		{"an empty list over an empty, unproven store", func(b *blocklist.Store) { b.ReplaceFeedEntries([]string{}) }},
		{"a delta that changes nothing", func(b *blocklist.Store) { b.ApplyDelta(nil, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := blocklist.New()
			_ = b.Load(filepath.Join(t.TempDir(), "blocklist.txt"))
			if b.ContentsAuthoritative() {
				t.Fatal("control: an unrestored store already reports authority")
			}
			tc.carry(b)
			if !b.ContentsAuthoritative() {
				t.Error("a peer install did not assert authority: promoted, this node publishes the leader's list as absent " +
					"and a data plane that missed the leader's clear keeps its stale blocklist")
			}
		})
	}
}

// TestChaos147_R1AnImportThatRestoresNoBlocklistProvesNothing is the R1 gate
// at the step a replace-mode configuration import actually takes: ClearAll
// over an already-empty, unproven store. Proving there would publish a
// fleet-wide clear for an import that carried no blocklist at all.
func TestChaos147_R1AnImportThatRestoresNoBlocklistProvesNothing(t *testing.T) {
	b := blocklist.New()
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	_ = b.Load(path)
	b.ClearAll()
	if b.ContentsAuthoritative() {
		t.Error("R1: clearing an already-empty, unproven blocklist asserted authority")
	}
	// Control: clearing a store that held something IS a change.
	b.AddManual("held.example.com")
	b2 := blocklist.New()
	_ = b2.Load(filepath.Join(t.TempDir(), "other.txt"))
	b2.Add("held.example.com")
	b2.ClearAll()
	if !b2.ContentsAuthoritative() {
		t.Error("clearing a blocklist that held an entry did not prove the empty list")
	}
	// R2: the unproven store's save left no file for the next start to parse
	// as an authoritative empty list.
	b3 := blocklist.New()
	p3 := filepath.Join(t.TempDir(), "blocklist.txt")
	_ = b3.Load(p3)
	b3.Save()
	if _, err := os.Stat(p3); !os.IsNotExist(err) {
		t.Errorf("R2: a save of an unproven empty blocklist wrote %s (%v): the next start parses it as an "+
			"authoritative empty list and clears the fleet", p3, err)
	}
}

// TestChaos147_EveryClusterSyncedListIsGated is the wall this round exists to
// close: the served snapshot of a node that restored nothing must withhold
// EVERY owner-authority list, with no survivor. blocked_hosts was the
// survivor, in a snapshot where eleven siblings were already absent.
func TestChaos147_EveryClusterSyncedListIsGated(t *testing.T) {
	dir := t.TempDir()
	cspControlPlane(t)
	cpaIsolateUnprovenStandby(t, dir)
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	served := cuwServedRaw(t)
	for _, r := range cpaRows() {
		if cuwPresent(served, r.wire) {
			t.Errorf("%s is published as %s by a node that restored nothing: data planes wipe their copy",
				r.wire, csdShort(served[r.wire]))
		}
	}
}
