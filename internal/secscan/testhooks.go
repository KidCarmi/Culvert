package secscan

import "time"

// testhooks.go — test seams a sibling package needs.
//
// Mirrors the internal/syslog and internal/audit convention: an exported,
// restore-returning seam rather than an unexported hook package main's tests
// cannot reach.

// SetScanBudgetForTest shortens the body-scan budget (ScanBodyTimeout) and
// returns a restore function, so a test in another package can drive the
// fail-closed budget path without waiting out the production ten seconds.
// Test-only; production never calls it.
func SetScanBudgetForTest(d time.Duration) (restore func()) {
	prev := scanBodyTimeoutOverride.Swap(int64(d))
	return func() { scanBodyTimeoutOverride.Store(prev) }
}
