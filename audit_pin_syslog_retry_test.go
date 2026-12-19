package main

// audit_pin_syslog_retry_test.go — pins waitSyslogRetryTurn's shutdown branch
// while a retry timer is armed (syslog_intent_retry.go). The retry-loop gates
// reach it only when their cleanup cancellation happens to land during an
// armed backoff wait, so the coverage-equivalence audit saw it flip. The wait
// is called directly here, with the wake channel drained by the established
// isolation helper, so the cancelled context is the only ready case.

import (
	"context"
	"testing"
	"time"
)

// TestAuditPin_SyslogRetryTurnAbortsArmedWaitOnShutdown: a pending boot dial
// with an hour of backoff left must not be attempted once the lifecycle
// context is cancelled — the turn is refused at once, not after the timer.
func TestAuditPin_SyslogRetryTurnAbortsArmedWaitOnShutdown(t *testing.T) {
	isolateSyslogRetry(t)
	want := syslogRetryIntent{addr: "tcp://127.0.0.1:1", format: "rfc5424"}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if waitSyslogRetryTurn(ctx, want, time.Hour) {
		t.Fatal("a cancelled lifecycle granted a retry turn — the loop would dial after shutdown")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("shutdown took %s to abort an armed retry wait", elapsed)
	}

	// Control: the same armed wait on a live context is granted when its
	// timer fires, so the refusal above is the shutdown's doing.
	if !waitSyslogRetryTurn(context.Background(), want, time.Millisecond) {
		t.Fatal("an armed wait on a live context must be granted when its timer fires")
	}
}
