package main

// mgmt_surface_selftest_test.go — the harness self-test of design §16.6
// (ADR-0066, product contract MGT-001): a harness that passes whatever the
// handler does proves nothing, so for every bound capability each effect of
// the accepted admin write is dropped in turn and the harness must FAIL, in
// the phase that owns that effect:
//
//	drop-apply    → applies    (the owner the data path reads never changed)
//	drop-persist  → persists   (a fresh owner loaded from disk lacks it)
//	drop-audit    → audit      (no attributable entry)
//	drop-publish  → converges  (cluster-synced rows: the DP never receives it)
//
// The faults wrap the commit path at the test side (mgmtFault.around): no
// production file carries a hook, and this file is compiled by `go test`
// alone, so nothing of it exists in a product build. It runs in the ordinary
// suite and therefore in the -race lane.

import "testing"

// mgmtSelfTestCases lists the faults a row is subjected to and the phase
// each must fail.
func mgmtSelfTestCases(b *binding) []struct {
	fault mgmtFault
	phase string
} {
	cases := []struct {
		fault mgmtFault
		phase string
	}{
		{mgmtFaultDropApply, mgmtPhaseApplies},
		{mgmtFaultDropPersist, mgmtPhasePersists},
		{mgmtFaultDropAudit, mgmtPhaseAudit},
	}
	if b.Engine.Synced {
		cases = append(cases, struct {
			fault mgmtFault
			phase string
		}{mgmtFaultDropPublish, mgmtPhaseConverges})
	}
	return cases
}

func TestManagementSurfaceHarness_SelfTest(t *testing.T) {
	s := newMgmtSession(t)
	bs := mgmtBindings()
	synced := 0
	for i := range bs {
		b := &bs[i]
		if b.Secret {
			continue
		}
		if b.Engine.Synced {
			synced++
		}
		// Control: with no fault the same run is sound, so a failure below
		// is caused by the fault, not by the fixture.
		t.Run(b.Capability+"/no-fault", func(t *testing.T) {
			runMgmtHarness(t, s, b, mgmtNoFault).requireSound(t, b)
		})
		for _, c := range mgmtSelfTestCases(b) {
			t.Run(b.Capability+"/"+string(c.fault), func(t *testing.T) {
				rec := runMgmtHarness(t, s, b, c.fault)
				if len(rec.failures[c.phase]) == 0 {
					t.Fatalf("%s: the harness stayed green in phase %s with the %s fault: it cannot detect that defect", b.Capability, c.phase, c.fault)
				}
				for _, f := range rec.failures[c.phase] {
					t.Logf("caught (%s): %s", c.phase, f)
				}
			})
		}
	}
	if synced == 0 {
		t.Fatal("no cluster-synced row is bound: the publish fault (and the data-plane convergence proof) would never run")
	}
}
