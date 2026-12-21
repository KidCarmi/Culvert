package main

// audit_pin_idp_log_limiters_test.go — pins the two once-per-interval log
// limiters in idp_metadata_health.go: noteIdPAuthzEndpointUnverified and
// noteIdPRecoverySuperseded (CI-REDESIGN §29).
//
// Both keep their last-logged stamp in a process-global atomic. Before this
// pin, the suppress arm (`d >= 0 && d < idpMetadataLogInterval → return`) was
// reached only when two of the TestChaos87_* tests that reach a limiter ran in
// the SAME test process: the first stamped it, the second was suppressed. The
// shard partition decided that. The 4-shard plan always put at least two of
// the six authorization-endpoint reachers together (CI run 50525253131:
// shard 0 held 2, shard 2 held 4). The 8-shard plan put each in its own shard
// (run 50525253125), so the arm went uncovered there in every run.
//
// resetIdPMetadataHealthForTest now clears both stamps, so every chaos87 test
// starts from "never logged". This pin owns the stamps and drives each arm on
// purpose, using a seeded stamp in place of wall-clock waits: first line
// logged, repeat inside the interval suppressed (still counted), a stamp older
// than the interval logs again, and a stamp in the FUTURE — a clock that
// stepped backwards — re-arms rather than silencing (the CHAOS-61 rule).

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type idpLogLimiterCase struct {
	name    string
	marker  string
	note    func(profileID string)
	stamp   *atomic.Int64
	counter *atomic.Int64
}

func idpLogLimiterCases() []idpLogLimiterCase {
	return []idpLogLimiterCase{
		{"authz-unverified", "IDP_AUTHZ_ENDPOINT_UNVERIFIED", noteIdPAuthzEndpointUnverified,
			&idpAuthzUnverifiedLogLast, &idpAuthzEndpointUnverified},
		{"recovery-superseded", "IDP_RECOVERY_SUPERSEDED", noteIdPRecoverySuperseded,
			&idpRecoverySupersededLogLast, &idpRecoverySuperseded},
	}
}

// ownIdPLogStamp gives the test the limiter's stamp and puts back whatever
// was there, so this pin neither depends on nor leaks process state.
func ownIdPLogStamp(t *testing.T, stamp *atomic.Int64, v int64) {
	t.Helper()
	prev := stamp.Load()
	stamp.Store(v)
	t.Cleanup(func() { stamp.Store(prev) })
}

// TestAuditPin_IdPLogLimitersSuppressOnlyInsideTheInterval: per limiter,
// every arm, each from a seeded stamp.
func TestAuditPin_IdPLogLimitersSuppressOnlyInsideTheInterval(t *testing.T) {
	for _, tc := range idpLogLimiterCases() {
		t.Run(tc.name, func(t *testing.T) {
			lines := func(out string) int { return strings.Count(out, tc.marker) }

			// Never logged: the first line is emitted and the stamp taken.
			ownIdPLogStamp(t, tc.stamp, 0)
			before := tc.counter.Load()
			if out := captureLogger(t, func() { tc.note("pin-idp") }); lines(out) != 1 {
				t.Fatalf("first note logged %d %s line(s), want 1:\n%s", lines(out), tc.marker, out)
			}
			if tc.stamp.Load() == 0 {
				t.Fatal("a logged line must record its stamp, or nothing is ever suppressed")
			}

			// Inside the interval: suppressed, but still COUNTED.
			if out := captureLogger(t, func() { tc.note("pin-idp") }); lines(out) != 0 {
				t.Fatalf("a repeat inside idpMetadataLogInterval logged again:\n%s", out)
			}
			if got := tc.counter.Load() - before; got != 2 {
				t.Fatalf("counter moved by %d over two notes, want 2 — suppression must not skip the count", got)
			}

			// Older than the interval: logs again.
			tc.stamp.Store(time.Now().Add(-2 * idpMetadataLogInterval).UnixNano())
			if out := captureLogger(t, func() { tc.note("pin-idp") }); lines(out) != 1 {
				t.Fatalf("a stamp older than the interval suppressed the line:\n%s", out)
			}

			// In the future (the clock stepped back): re-arms, never silences.
			tc.stamp.Store(time.Now().Add(time.Hour).UnixNano())
			if out := captureLogger(t, func() { tc.note("pin-idp") }); lines(out) != 1 {
				t.Fatalf("a future stamp (negative age) silenced the line — the CHAOS-61 rule says re-arm:\n%s", out)
			}

			// No profile: an admin diagnostic, neither counted nor logged.
			n := tc.counter.Load()
			tc.stamp.Store(0)
			if out := captureLogger(t, func() { tc.note("") }); lines(out) != 0 || tc.counter.Load() != n {
				t.Fatalf("an empty profile id was counted or logged:\n%s", out)
			}
		})
	}
}

// TestAuditPin_IdPMetadataResetClearsTheLogStamps: the isolation half. A
// stamp left by one test must not decide whether the next test's first line
// is logged.
func TestAuditPin_IdPMetadataResetClearsTheLogStamps(t *testing.T) {
	for _, tc := range idpLogLimiterCases() {
		ownIdPLogStamp(t, tc.stamp, time.Now().UnixNano())
	}
	resetIdPMetadataHealthForTest()
	t.Cleanup(resetIdPMetadataHealthForTest)
	for _, tc := range idpLogLimiterCases() {
		if got := tc.stamp.Load(); got != 0 {
			t.Errorf("%s: stamp survived resetIdPMetadataHealthForTest (%d) — the next test's first line "+
				"would be suppressed by whichever test ran before it", tc.name, got)
		}
	}
}
