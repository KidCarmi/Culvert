// Package coveragetrend owns the bounded, volatile time-series behind the
// ADR-0011 §3 inspection-coverage trend: one sample per interval, each holding
// the DELTA of the cumulative decryption counters over that interval.
//
// The counters are monotonic, so a cumulative ratio flattens and hides recent
// change; the per-interval delta ratio is a true trend. The series is in-memory
// only (it resets on restart and is never persisted or synced).
//
// The package holds no package-level state and starts no goroutine. The caller
// owns the instance, the sampling cadence, the counter source and the clock.
package coveragetrend

import (
	"sync"
	"time"
)

// Sample is one interval's coverage delta. Inspected/Bypassed/Failed are the
// counts that accrued DURING the interval; Ratio is Ratio(Inspected, Bypassed).
// The JSON names are the /api/decryption/health "trend" wire format.
type Sample struct {
	TS        int64   `json:"ts"` // unix millis at sample time
	Inspected int64   `json:"inspected"`
	Bypassed  int64   `json:"bypassed"`
	Failed    int64   `json:"failed"`
	Ratio     float64 `json:"ratio"`
}

// Ratio is the ADR-0011 §3 headline coverage number: inspected ÷ (inspected +
// bypass/exclusion). Failures are deliberately NOT in the denominator: a
// decryption that was attempted and failed is a failure to triage, not a
// deliberate coverage gap. Returns 0 when nothing was decisioned.
func Ratio(inspected, bypassed int64) float64 {
	denom := inspected + bypassed
	if denom <= 0 {
		return 0
	}
	return float64(inspected) / float64(denom)
}

// Trend is the bounded ring of interval samples. Safe for concurrent use.
type Trend struct {
	mu                  sync.RWMutex
	samples             []Sample
	lastI, lastB, lastF int64 // last observed cumulative totals (the delta baseline)
	seeded              bool
	capacity            int
	now                 func() time.Time
	totals              func() (inspected, bypassed, failed int64)
}

// New returns an empty Trend that keeps the newest capacity samples. totals
// returns the CUMULATIVE counters. A nil now uses time.Now; a capacity below 1
// keeps one sample.
func New(totals func() (inspected, bypassed, failed int64), now func() time.Time, capacity int) *Trend {
	if now == nil {
		now = time.Now
	}
	if capacity < 1 {
		capacity = 1
	}
	return &Trend{totals: totals, now: now, capacity: capacity}
}

// SeedBaseline records the current cumulative totals WITHOUT emitting a sample,
// so the first real sample's delta reflects only what accrued after the sampler
// started (not the pre-existing lifetime totals). Idempotent.
func (t *Trend) SeedBaseline() {
	i, b, f := t.totals()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastI, t.lastB, t.lastF, t.seeded = i, b, f, true
}

// Sample appends one interval-delta sample and trims the ring to its capacity.
func (t *Trend) Sample() {
	i, b, f := t.totals()
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.seeded { // defensive: Sample before SeedBaseline seeds instead of emitting a jump
		t.lastI, t.lastB, t.lastF, t.seeded = i, b, f, true
		return
	}
	di, db, df := i-t.lastI, b-t.lastB, f-t.lastF
	t.lastI, t.lastB, t.lastF = i, b, f
	t.samples = append(t.samples, Sample{
		TS:        t.now().UnixMilli(),
		Inspected: di,
		Bypassed:  db,
		Failed:    df,
		Ratio:     Ratio(di, db),
	})
	if len(t.samples) > t.capacity {
		t.samples = t.samples[len(t.samples)-t.capacity:]
	}
}

// Snapshot returns a copy of the ring, oldest first.
func (t *Trend) Snapshot() []Sample {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Sample, len(t.samples))
	copy(out, t.samples)
	return out
}
