package main

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

// CHAOS-142 — the DP fences a control plane's epoch stamp only AFTER it has
// fully materialized the snapshot that stamp authenticates.
//
// A fenced-out (demoted) CP keeps answering GetConfig: controlplane_server.go
// gates that RPC on ServableConfig, never on leadership, which is exactly why
// the DP-side epoch fence exists. Before this round the DP reached that fence
// only after json.Unmarshal had built the whole ConfigSnapshot, so a zombie CP
// could spend ~4x its reply's wire bytes of the DP's live heap on every poll
// and the fence — an INTEGRITY control — could not prevent any of it. The cost
// also repeats without bound: a stale-epoch rejection is not an RPC failure, so
// pollConfig has already called resetBackoff and dpMarkCPPollHealthy, the DP
// keeps selecting the same address, and the node goes on reporting a healthy
// control-plane poll while applying no config at all.
//
// These gates pin the fix and, more importantly, the things the fix must NOT
// change: the accept path, the ratchet's writer, and who grades config content.

// chaos142Epochs saves and restores the PROCESS-GLOBAL fencing ratchet.
// dpLastSeenEpoch is shared by every test in this package and setupProxyTest
// does not restore what a test changes (see docs/agent-context/conventions.md,
// "Go code and test hygiene"), so a test that moves it must put it back.
func chaos142Epochs(t *testing.T, seen int64) {
	t.Helper()
	prev := dpLastSeenEpoch.Load()
	t.Cleanup(func() { dpLastSeenEpoch.Store(prev) })
	dpLastSeenEpoch.Store(seen)
}

// chaos142Snapshot renders a syntactically valid ConfigSnapshot reply carrying
// `hosts` blocked-host entries at the given version and epoch. The entries are
// deliberately the cheapest possible shape on the wire (4 bytes each) and the
// most expensive in Go (one string header plus one allocation each) — the same
// asymmetry an adversarial CP would pick.
func chaos142Snapshot(version, epoch int64, hosts int) json.RawMessage {
	var b strings.Builder
	fmt.Fprintf(&b, `{"version":%d,"epoch":%d,"blocked_hosts":[`, version, epoch)
	for i := 0; i < hosts; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"a"`)
	}
	b.WriteString(`],"ip_filter_mode":"off","rate_limit_rpm":0,` +
		`"auth_enabled":false,"updated_at":"chaos142"}`)
	return json.RawMessage(b.String())
}

// chaos142RestoreTrafficState saves and restores the SHARED enforcement state
// that applying a snapshot replaces. setupProxyTest resets state at test START
// and restores nothing afterwards (docs/agent-context/conventions.md), so a
// test that drives a real apply has to put the globals back itself or it
// poisons every later test in the package.
//
// Found the hard way: the first draft of chaos142Snapshot emitted
// `"url_categories":[]`, and ConfigSnapshot's URLCategories carries
// semNilSkipEmptyWipe semantics (config_surfaces.go) — an ABSENT key skips, an
// EMPTY list WIPES. So the accepted-path control silently cleared catStore and
// TestObjectHandlers_IfVersionFence then failed 29 tests later, because "ai"
// had stopped being a known category name and its handler answered 400 where
// the test expected the version fence's 409. The payload now omits every slice
// it does not need, and this helper restores the two stores the remaining
// fields still touch.
func chaos142RestoreTrafficState(t *testing.T) {
	t.Helper()
	origCats := catStore.All()
	origFeed := bl.FeedList()
	t.Cleanup(func() {
		catStore.ReplaceAll(origCats)
		bl.ReplaceFeedEntries(origFeed)
	})
}

// chaos142Alloc reports CUMULATIVE bytes allocated by this process
// (MemStats.TotalAlloc) and the number of objects. TotalAlloc is the right
// meter here and the live-heap figure is the WRONG one: the decoded snapshot
// becomes garbage the moment fetchAndApply returns, so any measurement taken
// after a GC shows a fenced reply and an un-fenced one as identical and the
// gate proves nothing. The defect is a TRANSIENT peak — heap the DP must find,
// on every poll, for a payload it then throws away — and TotalAlloc counts
// exactly that, whether or not the collector has since reclaimed it.
//
// Verified both ways: with the pre-decode fence removed this gate reports tens
// of MiB and fails; with it in place it reports kilobytes.
func chaos142Alloc() (bytes, objects uint64) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.TotalAlloc, m.Mallocs
}

func chaos142MiB(d uint64) float64 { return float64(d) / (1 << 20) }

// chaos142Client serves one canned reply and counts the polls.
func chaos142Client(reply json.RawMessage) (*DataPlaneClient, *atomic.Int32) {
	var calls atomic.Int32
	return &DataPlaneClient{
		nodeID: "dp-chaos142",
		callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
			calls.Add(1)
			return reply, nil
		},
	}, &calls
}

// TestChaos142_FencedSnapshotIsNotMaterialized is the gate that fails without
// the fix. A DP that has seen epoch 9 polls a zombie CP still serving epoch 3.
// The reply decodes to roughly 1.5M blocked hosts; if the DP reaches the full
// unmarshal before the fence, that costs tens of MiB of live heap per poll.
//
// The threshold is a BAND rather than an exact figure: it is measured heap, so
// it is asserted only against the magnitude the unfixed path cannot avoid. The
// companion gate below measures the unfenced cost in the same process, so the
// two numbers are comparable on whatever machine runs them.
func TestChaos142_FencedSnapshotIsNotMaterialized(t *testing.T) {
	bindFreshAdmissionOwners(t)
	// The assertion below reads a process-wide latch. Start it clear, or a
	// content rejection an EARLIER test left behind fails this one under
	// -shuffle (seed 1798027918129268293).
	resetConfigSnapshotApplyHealth(t)
	const hosts = 1 << 20
	chaos142Epochs(t, 9)
	stale := chaos142Snapshot(100, 3, hosts) // epoch 3 < last seen 9: fenced out

	c, calls := chaos142Client(stale)
	baseBytes, baseObjs := chaos142Alloc()
	c.fetchAndApply(context.Background())
	gotBytes, gotObjs := chaos142Alloc()
	grew, grewObjs := gotBytes-baseBytes, gotObjs-baseObjs

	if calls.Load() != 1 {
		t.Fatalf("expected exactly one poll, got %d", calls.Load())
	}
	// The fence must have refused it: lastVersion stays untouched.
	if got := c.lastVersion.Load(); got != 0 {
		t.Fatalf("fenced snapshot advanced lastVersion to %d; the fence did not hold", got)
	}
	// A fenced reply is a topology condition, NOT a content rejection
	// (configsnapshot_apply_health.go excludes the fenced step deliberately).
	if configSnapshotApplyFailing.Load() {
		t.Fatal("a fenced snapshot was recorded as a config-CONTENT rejection; " +
			"configsnapshot_apply_health.go excludes the fenced step on purpose")
	}

	const budget = 8 << 20 // 8 MiB: generous headroom over the probe's ~0
	if grew > budget {
		t.Fatalf("fenced snapshot allocated %.1f MiB (budget %d MiB): "+
			"the DP materialized a payload from a fenced-out control plane before "+
			"fencing it. %d blocked_hosts entries were decoded that no gate downstream "+
			"could ever use", chaos142MiB(grew), budget>>20, hosts)
	}
	t.Logf("fenced reply (%d wire bytes, %d entries): allocated %.2f MiB in %d objects",
		len(stale), hosts, chaos142MiB(grew), grewObjs)
}

// TestChaos142_UnfencedSnapshotStillCostsItsDecode is the NEGATIVE CONTROL for
// the measurement above: the same payload at an ACCEPTABLE epoch must still be
// decoded and applied, and must therefore still show the heap the fenced case
// does not. Without this, a fix that simply stopped decoding snapshots would
// pass the gate above while breaking every config update in the fleet.
func TestChaos142_UnfencedSnapshotStillCostsItsDecode(t *testing.T) {
	bindFreshAdmissionOwners(t)
	setupProxyTest(t)
	chaos142RestoreTrafficState(t)
	const hosts = 1 << 20
	chaos142Epochs(t, 3)
	fresh := chaos142Snapshot(100, 3, hosts) // epoch 3 == last seen 3: acceptable

	c, _ := chaos142Client(fresh)
	baseBytes, _ := chaos142Alloc()
	c.fetchAndApply(context.Background())
	gotBytes, _ := chaos142Alloc()
	grew := gotBytes - baseBytes

	if got := c.lastVersion.Load(); got != 100 {
		t.Fatalf("an acceptable snapshot was not applied: lastVersion=%d, want 100. "+
			"The pre-decode fence must short-circuit ONLY a stamp the authoritative "+
			"check would reject", got)
	}
	if grew < 8<<20 {
		t.Fatalf("an accepted snapshot allocated only %.2f MiB: the negative control "+
			"is not exercising a real decode, so the fenced gate above proves nothing",
			chaos142MiB(grew))
	}
	t.Logf("accepted reply (%d wire bytes, %d entries): allocated %.2f MiB",
		len(fresh), hosts, chaos142MiB(grew))
}

// TestChaos142_PredicateAgreesWithTheAuthoritativeFence is the differential
// oracle for the one thing the fix duplicates. dpEpochWouldReject restates
// dpObserveEpoch's rejection conditions so the question can be asked without
// ratcheting; if the two ever disagree, the DP either pays the decode it was
// meant to skip (harmless) or — the real hazard — short-circuits a stamp the
// authoritative fence would have ACCEPTED, silently dropping good config.
func TestChaos142_PredicateAgreesWithTheAuthoritativeFence(t *testing.T) {
	for _, last := range []int64{0, 1, 5, 9} {
		for _, epoch := range []int64{-1, 0, 1, 4, 5, 6, 9, 10} {
			chaos142Epochs(t, last)
			dpLastSeenEpoch.Store(last)
			predicted := dpEpochWouldReject(epoch)
			// dpObserveEpoch may ratchet, so re-seed for the authoritative read.
			dpLastSeenEpoch.Store(last)
			authoritative := !dpObserveEpoch("chaos142 oracle", epoch)
			if predicted != authoritative {
				t.Errorf("last=%d epoch=%d: dpEpochWouldReject=%v but dpObserveEpoch rejected=%v",
					last, epoch, predicted, authoritative)
			}
			dpLastSeenEpoch.Store(last)
		}
	}
}

// TestChaos142_RejectedSnapshotStillCannotRatchetTheEpoch is the REGRESSION
// control on the ordering the fix must preserve. The ratchet is advanced only
// by the authoritative dpObserveEpoch, which still sits AFTER
// validateConfigSnapshot — so an over-cap snapshot carrying a NEW epoch must
// not move the ratchet, exactly as before this round. Gating earlier on the
// probe's epoch is a short-circuit for REJECTION only; had it been written as
// an unconditional early dpObserveEpoch call it would have ratcheted here.
func TestChaos142_RejectedSnapshotStillCannotRatchetTheEpoch(t *testing.T) {
	bindFreshAdmissionOwners(t)
	chaos142Epochs(t, 3)
	// blocked_hosts far past maxSnapBlockedHosts, stamped with a HIGHER epoch.
	overCap := chaos142Snapshot(200, 7, maxSnapBlockedHosts+1)

	c, _ := chaos142Client(overCap)
	c.fetchAndApply(context.Background())

	if got := dpLastSeenEpoch.Load(); got != 3 {
		t.Fatalf("an over-cap snapshot advanced the fencing ratchet to %d (want 3): "+
			"a snapshot this node REJECTED must not move the epoch ratchet", got)
	}
	if !configSnapshotApplyFailing.Load() {
		t.Fatal("an over-cap snapshot at an acceptable epoch must still be recorded " +
			"as a config-CONTENT rejection")
	}
	configSnapshotApplyFailing.Store(false)
	if got := c.lastVersion.Load(); got != 0 {
		t.Fatalf("an over-cap snapshot advanced lastVersion to %d", got)
	}
}

// TestChaos142_ProbeKeysMatchTheSnapshot pins the probe's json keys to the
// types it probes. The gate is only as good as the key it reads: a renamed
// `epoch` tag on ConfigSnapshot would leave the probe silently reading 0 on
// every reply, which the monotonic ratchet turns into "accept while unseeded,
// reject once seeded" — a fleet-wide config stall that no other test would
// catch, because every gate downstream still reads the decoded snapshot.
func TestChaos142_ProbeKeysMatchTheSnapshot(t *testing.T) {
	probe := jsonTagSet(t, configReplyProbe{})
	snap := jsonTagSet(t, ConfigSnapshot{})
	unchanged := jsonTagSet(t, configUnchangedReply{})

	if !probe["epoch"] {
		t.Fatal("configReplyProbe no longer carries \"epoch\"")
	}
	if !snap["epoch"] {
		t.Fatal("ConfigSnapshot no longer carries \"epoch\": the pre-decode fence in " +
			"fetchAndApply reads this key and would silently read 0 for every reply")
	}
	if !probe["config_unchanged"] || !unchanged["config_unchanged"] {
		t.Fatal("the config_unchanged sentinel key drifted between the probe and the CP reply")
	}
}

// jsonTagSet returns the set of json field names a struct declares, read from
// the struct TAGS rather than from marshaled output: every key this gate cares
// about carries omitempty, so a zero value would simply omit it and the gate
// would pass while proving nothing.
func jsonTagSet(t *testing.T, v any) map[string]bool {
	t.Helper()
	rt := reflect.TypeOf(v)
	if rt.Kind() != reflect.Struct {
		t.Fatalf("jsonTagSet: %T is not a struct", v)
	}
	out := make(map[string]bool, rt.NumField())
	for i := 0; i < rt.NumField(); i++ {
		tag := rt.Field(i).Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		out[strings.Split(tag, ",")[0]] = true
	}
	return out
}
