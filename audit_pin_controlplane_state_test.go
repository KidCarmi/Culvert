package main

import (
	"strings"
	"sync/atomic"
	"testing"
)

// audit_pin_controlplane_state_test.go pins control-plane branches that the
// sharded-vs-unsharded coverage audit saw flip because they were reached only
// through state an earlier test left in process globals:
//
//   - controlplane_delta.go blocklistDeltaRing.newestFP's empty-ring and
//     version-mismatch returns, reached in-suite only through
//     globalConfigStore.deltaRing (computeFleetConvergence, the
//     GetConfigDelta idle-drift check), whose contents depend on which
//     publishing tests ran first.
//   - cluster_metrics.go writeConfigSnapshotSizeMetrics's "nothing published
//     yet" return, reached only while no test in the process had published a
//     snapshot (lastPublishedSnapshotSizes is never cleared).

func auditPinDelta(version int64, fp string) blocklistDelta {
	return blocklistDelta{Version: version, Base: version - 1, FP: fp}
}

// TestAuditPin_DeltaRingNewestFP pins every return of newestFP on a private
// ring: an empty ring has no fingerprint to vouch for, a ring whose newest
// retained version is not the one asked about must not vouch for it either (a
// stale FP would make the idle-drift check force a needless resync, or confirm
// a drifted DP), and only an exact version match returns the fingerprint.
func TestAuditPin_DeltaRingNewestFP(t *testing.T) {
	var r blocklistDeltaRing

	if fp, ok := r.newestFP(0); ok || fp != "" {
		t.Fatalf("empty ring: newestFP(0) = (%q, %v), want (\"\", false)", fp, ok)
	}
	if fp, ok := r.newestFP(7); ok || fp != "" {
		t.Fatalf("empty ring: newestFP(7) = (%q, %v), want (\"\", false)", fp, ok)
	}

	r.mu.Lock()
	r.appendLocked(auditPinDelta(7, "fp-7"))
	r.appendLocked(auditPinDelta(8, "fp-8"))
	r.mu.Unlock()

	for _, want := range []int64{6, 7, 9} {
		if fp, ok := r.newestFP(want); ok || fp != "" {
			t.Errorf("newest is 8: newestFP(%d) = (%q, %v), want (\"\", false)", want, fp, ok)
		}
	}
	if fp, ok := r.newestFP(8); !ok || fp != "fp-8" {
		t.Errorf("newestFP(8) = (%q, %v), want (\"fp-8\", true)", fp, ok)
	}
}

// auditPinUnpublishedSnapshotSizes makes lastPublishedSnapshotSizes read as
// "never published" for the duration of the test and restores what was there.
// An atomic.Value cannot be emptied once stored, so the variable itself is
// replaced; the test does not run concurrently with any publisher.
func auditPinUnpublishedSnapshotSizes(t *testing.T) {
	t.Helper()
	prev := lastPublishedSnapshotSizes.Load()
	lastPublishedSnapshotSizes = atomic.Value{}
	t.Cleanup(func() {
		lastPublishedSnapshotSizes = atomic.Value{}
		if prev != nil {
			lastPublishedSnapshotSizes.Store(prev)
		}
	})
}

// TestAuditPin_ConfigSnapshotSizeMetricsAbsentUntilFirstPublish pins the
// documented "absent until the first publish" contract: a node that has never
// published emits no snapshot-size gauges at all (no zero-valued series that
// would read as "empty config"), and the first publish makes them appear.
func TestAuditPin_ConfigSnapshotSizeMetricsAbsentUntilFirstPublish(t *testing.T) {
	auditPinUnpublishedSnapshotSizes(t)

	var before strings.Builder
	writeConfigSnapshotSizeMetrics(&before)
	if before.Len() != 0 {
		t.Fatalf("before any publish: want no snapshot-size metrics, got\n%s", before.String())
	}

	recordPublishedSnapshotSizes(ConfigSnapshot{BlockedHosts: []string{"a.pin.example"}})
	var after strings.Builder
	writeConfigSnapshotSizeMetrics(&after)
	if want := `culvert_config_snapshot_slice_entries{slice="blocked_hosts"} 1`; !strings.Contains(after.String(), want) {
		t.Fatalf("after the first publish: metrics missing %q\n---\n%s", want, after.String())
	}
}
