package main

import (
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/coveragetrend"
	"github.com/KidCarmi/Culvert/internal/decryptobs"
)

// decryption_trend_test.go — ADR-0011 §3 coverage-trend wiring. The engine contract
// (per-interval delta sampling, ratio semantics, ring cap, seed-baseline) is pinned
// beside its owner in internal/coveragetrend; this file pins the production counter
// source and the instance the API reads.

// TestCoverageTotals_Folding pins the outcome→bucket folding used by the sampler.
func TestCoverageTotals_Folding(t *testing.T) {
	beforeI, beforeB, beforeF := coverageTotals()
	recordDecryptSession(&DecryptionOutcome{Outcome: decryptobs.OutcomeInspected, DecisionSource: decryptobs.DecisionPolicyInspect, TLSVersion: decryptobs.TLSVersion13})
	recordDecryptSession(&DecryptionOutcome{Outcome: decryptobs.OutcomeBypassManual, DecisionSource: decryptobs.DecisionManualSSLBypass})
	recordDecryptSession(&DecryptionOutcome{Outcome: decryptobs.OutcomeRescued, DecisionSource: decryptobs.DecisionAutoexcludeRescue})
	recordDecryptFailure(&DecryptionOutcome{Outcome: decryptobs.OutcomeFailed, DecisionSource: decryptobs.DecisionNoFailOpen502, FailStage: decryptobs.FailStageUpstreamHandshake, FailCategory: decryptobs.FailCategoryOther})

	i, b, f := coverageTotals()
	if i-beforeI != 1 {
		t.Fatalf("inspected delta = %d, want 1", i-beforeI)
	}
	if b-beforeB != 2 { // bypass_manual + rescued both fold to bypassed
		t.Fatalf("bypassed delta = %d, want 2", b-beforeB)
	}
	if f-beforeF != 1 {
		t.Fatalf("failed delta = %d, want 1", f-beforeF)
	}
}

// TestDecTrend_ProductionInstanceSamplesCoverageTotals pins the wiring the engine tests
// cannot see: a ring built the way decTrend is built reports the delta of the REAL
// session counters, and keeps decTrendCap samples (the documented 6h window).
func TestDecTrend_ProductionInstanceSamplesCoverageTotals(t *testing.T) {
	if got := decTrendInterval * decTrendCap; got != 6*time.Hour {
		t.Fatalf("trend window = %v, want 6h", got)
	}
	tr := coveragetrend.New(coverageTotals, func() time.Time { return time.Unix(42, 0) }, decTrendCap)
	tr.SeedBaseline()
	recordDecryptSession(&DecryptionOutcome{Outcome: decryptobs.OutcomeInspected, DecisionSource: decryptobs.DecisionPolicyInspect, TLSVersion: decryptobs.TLSVersion13})
	tr.Sample()
	s := tr.Snapshot()
	// Other tests may record sessions concurrently with this one only if run in
	// parallel; none are, so the delta is at least the session recorded here.
	if len(s) != 1 || s[0].Inspected < 1 || s[0].TS != 42000 {
		t.Fatalf("production-wired sample = %+v, want one sample with inspected >= 1 at ts 42000", s)
	}
	for i := 0; i < decTrendCap+5; i++ {
		tr.Sample()
	}
	if got := len(tr.Snapshot()); got != decTrendCap {
		t.Fatalf("ring len = %d, want capped at decTrendCap %d", got, decTrendCap)
	}
}
