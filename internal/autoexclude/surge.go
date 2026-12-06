package autoexclude

// surge.go: abnormal learning-rate detection (F4). A per-promotion alert is the
// wrong granularity for spotting a POISONING CAMPAIGN: 50 promotions produce 50
// individual alerts, none flagged as anomalous. SurgeDetector is a latched,
// fire-once gate on the RATE of promotions: it fires once when a window
// accumulates >= SurgeThreshold promotions and re-arms on the next window, so a
// sustained flood produces one alert per window rather than silence or spam.
//
// Like the cache it watches, a detector is node-local and volatile. It only
// counts and answers; the caller owns the audit entry, alert and metric text.
// Thresholds are compile-time constants (recorded deferral: they become
// per-deployment tunables under the F10 GUI-parity work); they are deliberately
// conservative so a legitimate staged rollout does not false-fire.

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	// SurgeWindow is the fixed rate window. A poisoning campaign concentrates
	// promotions in time; a legitimate rollout spreads them out.
	SurgeWindow = 5 * time.Minute
	// SurgeThreshold is the promotions-per-window count that trips the alert.
	// Each promotion is itself confirm-count-gated, so a sustained 4/min of
	// DISTINCT hosts going dark is already well outside a normal staged rollout.
	SurgeThreshold = 20
)

// SurgeDetector is a fixed-window latched rate gate over promotion events.
// The zero value is not ready; use NewSurgeDetector.
type SurgeDetector struct {
	mu          sync.Mutex
	windowStart time.Time
	count       int
	latched     bool // fired for the current window already
	now         func() time.Time

	fired atomic.Int64 // windows that crossed the threshold, read lock-free
}

// NewSurgeDetector returns a detector reading time from now (time.Now if nil).
func NewSurgeDetector(now func() time.Time) *SurgeDetector {
	if now == nil {
		now = time.Now
	}
	return &SurgeDetector{now: now}
}

// ObservePromotion records one promotion and reports whether THIS promotion
// tripped the surge threshold. It fires at most once per window; the next
// window re-arms. count is the promotions-in-window tally at this event.
// O(1), bounded memory (a counter, not an event log).
func (d *SurgeDetector) ObservePromotion() (fire bool, count int) {
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.windowStart.IsZero() || now.Sub(d.windowStart) >= SurgeWindow {
		// Roll into a fresh window (also re-arms the latch).
		d.windowStart = now
		d.count = 0
		d.latched = false
	}
	d.count++
	if !d.latched && d.count >= SurgeThreshold {
		d.latched = true
		d.fired.Add(1)
		return true, d.count
	}
	return false, d.count
}

// Fired is the number of threshold crossings this detector has reported (one
// per window at most). It backs culvert_decrypt_autoexclude_surge_total.
func (d *SurgeDetector) Fired() int64 { return d.fired.Load() }
