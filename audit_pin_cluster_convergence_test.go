package main

// audit_pin_cluster_convergence_test.go — pins computeFleetConvergence's
// "node ahead of the CP" clamp (cluster_convergence.go). The CP version is the
// process-global globalConfigStore's, so whether some other test's reported
// node happened to be ahead of it depended on what earlier tests had
// published; the coverage-equivalence audit saw the branch flip. This test
// owns both sides.

import "testing"

// TestAuditPin_FleetConvergenceNodeAheadIsNotBehind: a node that raced a fresh
// publish and reports a version NEWER than the CP's must read as zero
// versions behind (never a negative count) and as converged.
func TestAuditPin_FleetConvergenceNodeAheadIsNotBehind(t *testing.T) {
	orig := globalConfigStore
	t.Cleanup(func() { globalConfigStore = orig; gcMarshalCache.reset(); gcDeltaRemainderCache.reset() })
	globalConfigStore = &ConfigStore{}
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"a.example"}}); err != nil {
		t.Fatalf("publish v1: %v", err)
	}
	if v := globalConfigStore.Version(); v != 1 {
		t.Fatalf("precondition: CP version = %d, want 1", v)
	}

	setConvergenceNodes(t, MetricsReport{NodeID: "ahead", ConfigVersion: 3})

	fc := computeFleetConvergence()
	if len(fc.Nodes) != 1 {
		t.Fatalf("nodes = %d, want 1", len(fc.Nodes))
	}
	n := fc.Nodes[0]
	if n.VersionsBehind != 0 {
		t.Errorf("versions_behind = %d for a node AHEAD of the CP, want 0", n.VersionsBehind)
	}
	if !n.Reporting || !n.Converged || n.FPMismatch {
		t.Errorf("ahead node: reporting=%v converged=%v fp_mismatch=%v, want true/true/false",
			n.Reporting, n.Converged, n.FPMismatch)
	}
	if fc.Converged != 1 || fc.Stragglers != 0 {
		t.Errorf("fleet: converged=%d stragglers=%d, want 1/0", fc.Converged, fc.Stragglers)
	}
}
