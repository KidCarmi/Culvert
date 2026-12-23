package main

// decryption_trend.go — ADR-0011 §3 "inspection-coverage trend" backend. A bounded,
// volatile in-memory time-series of the decryption COVERAGE ratio, sampled at a fixed
// interval by a background loop. It answers the auditor's question "is my coverage
// eroding?" as a chart, which the point-in-time /api/decryption/health snapshot cannot.
//
// Each sample stores the DELTA over its interval (not the cumulative total): the coverage
// counter is monotonic, so a cumulative ratio flattens and hides recent change — the
// per-interval delta ratio is a true trend. Volatile like the metrics themselves (resets
// on restart; never persisted or CP→DP synced). Interval/window are constants (recorded
// deferral, matching the other ADR-0011 thresholds).

import (
	"context"
	"time"

	"github.com/KidCarmi/Culvert/internal/coveragetrend"
)

const (
	// decTrendInterval is the sampling cadence. decTrendCap points at this cadence sets
	// the visible window (60s × 360 = 6h).
	decTrendInterval = time.Minute
	decTrendCap      = 360
)

// decTrend is the application's coverage-trend ring. The engine (delta sampling,
// ratio, bounded ring) is owned by internal/coveragetrend; this file keeps the
// production counter source, the cadence and the guarded sampling loop.
var decTrend = coveragetrend.New(coverageTotals, time.Now, decTrendCap)

// crashComponentDecryptionTrend names this worker in the crash record the
// per-round guard writes (CHAOS-105).
const crashComponentDecryptionTrend = "decryption_trend"

// coverageTotals folds the monotonic session counter into the three coverage buckets
// (inspected / all bypass-or-exclusion / failed), matching the /api/decryption/health
// partition.
func coverageTotals() (inspected, bypassed, failed int64) {
	for _, s := range decSessions.snapshot() {
		switch s.Outcome {
		case "inspected":
			inspected += s.Count
		case "failed":
			failed += s.Count
		default: // bypass_manual / bypass_learned / rescued / not_decrypted
			bypassed += s.Count
		}
	}
	return inspected, bypassed, failed
}

// startDecCoverageSampler runs the sampling loop until ctx is cancelled. Parented to the
// lifecycle context (loadBackgroundServices), so it exits on shutdown.
func startDecCoverageSampler(ctx context.Context) {
	decTrend.SeedBaseline()
	tick := time.NewTicker(decTrendInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			// CHAOS-105: a sampler for an audit CHART must not be able to end
			// the process; a bad round costs one interval.
			runGuarded(crashComponentDecryptionTrend, decTrend.Sample)
		}
	}
}
