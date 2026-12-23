package main

// Equivalence-audit pin: auditOpenRetryDelay (audit_persist_retry.go) is the
// production backoff behind the audit-log, request-log and GeoIP deferred
// retries and the CDR pool re-dial gate (cdrRedialDelay). Every test of those
// loops injects its own delay, so the production function ran only when the
// CDR health poller armed by TestCDRRuntimePoller_FirstEnrollmentAutoEnableArmsPoller
// happened to finish its first round before the subtest's cleanup cancelled
// it — a race the sharded run won and the unsharded run lost. This pins the
// schedule itself.

import (
	"testing"
	"time"
)

// TestAuditPin_AuditOpenRetryDelay: 10s doubling to a 2-minute cap, plus at
// most 25% jitter, never below the base; out-of-range attempts take the cap.
func TestAuditPin_AuditOpenRetryDelay(t *testing.T) {
	for _, tc := range []struct {
		attempt int
		base    time.Duration
	}{
		{-1, auditOpenRetryMaxDelay}, // a negative count is not a shift amount
		{0, 10 * time.Second},
		{1, 20 * time.Second},
		{2, 40 * time.Second},
		{3, 80 * time.Second},
		{4, auditOpenRetryMaxDelay}, // 160s doubles past the cap
		{7, auditOpenRetryMaxDelay},
		{8, auditOpenRetryMaxDelay}, // no shift beyond the bounded range
		{1 << 20, auditOpenRetryMaxDelay},
	} {
		limit := tc.base + time.Duration(auditOpenRetryJitterFrac*float64(tc.base))
		for range 32 {
			if d := auditOpenRetryDelay(tc.attempt); d < tc.base || d > limit {
				t.Fatalf("auditOpenRetryDelay(%d) = %v, want within [%v, %v]", tc.attempt, d, tc.base, limit)
			}
		}
	}
}
