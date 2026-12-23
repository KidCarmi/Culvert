package main

// audit_pin_syslog_feed_row_test.go — pins two arms of the `syslog_feed`
// delivery row (syslog_health.go, syslogFeedDeliveryRow) that were reached
// only by timing (CI-REDESIGN §29):
//
//   - "no event has EVER reached the collector" inside the DEGRADED branch.
//     No test asserted it. It was covered only when some chaos gate's writer
//     happened to cross the degradation window without ever delivering
//     (2 of 10 identical runs in §28.1).
//   - "N event(s) were lost to an earlier target", for a live target that has
//     neither delivered nor dropped while the process carries an earlier
//     target's losses. Its reachers were TestChaos81_WriterHandleIsSafeUnder
//     ConcurrentRepointAndTraffic (a concurrency stress test) and
//     TestChaos81_ReplacedWriterDoesNotCorruptTheSuccessorsState, whose own
//     comment says its drop count "depends on when the queue fills".
//
// The first is driven through the real path, made immune to stray writes:
// the installed Writer is closed, so a write can only be a loss, never a
// delivery. The second needs a live Writer with no delivery AND no drop of its
// own, which any stray audit/request write would break either way, so it is
// driven from a fixed snapshot through the pure row function.

import (
	"strings"
	"testing"
	"time"
)

// TestAuditPin_SyslogDegradedRowSaysNeverDelivered: a feed whose Writer has
// never delivered, and whose re-point to a new collector failed, is DOWN and
// must say nothing ever arrived; the same verdict for a feed that HAS
// delivered must not.
func TestAuditPin_SyslogDegradedRowSaysNeverDelivered(t *testing.T) {
	col := startSyslogCollector(t)
	armSyslogFeed(t, "tcp://"+col.addr)
	if err := syslogHandle().Close(); err != nil {
		t.Fatalf("close the installed writer: %v", err)
	}

	// Control: installed, idle, no failing intent: not down.
	if row, ok := checkSyslogFeedDelivery(); !ok || row.Status == diagFail {
		t.Fatalf("idle installed feed = ok:%v %v %q, want a non-fail row", ok, row.Status, row.Message)
	}

	// The re-point to B failed and its dial has returned: the intent is unmet
	// now, while the closed Writer for A still describes the feed.
	noteSyslogFailedDial("tcp://collector-b.example:601")
	snap := syslogFeedState()
	if !snap.Degraded || !snap.NeverDelivered {
		t.Fatalf("fixture: degraded=%v neverDelivered=%v, want both — an unmet intent over a writer that never delivered",
			snap.Degraded, snap.NeverDelivered)
	}
	row, ok := checkSyslogFeedDelivery()
	if !ok || row.Status != diagFail {
		t.Fatalf("down feed row = ok:%v %v, want fail", ok, row.Status)
	}
	const never = "no event has EVER reached the collector since this target was configured"
	if !strings.Contains(row.Message, never) {
		t.Fatalf("down, never-delivered feed row does not say nothing ever arrived: %q", row.Message)
	}

	// Control: the same DOWN verdict for a feed that delivered once must date
	// the silence instead of claiming nothing ever arrived.
	snap.NeverDelivered = false
	if row, _ := syslogFeedDeliveryRow(snap); row.Status != diagFail || strings.Contains(row.Message, "EVER") ||
		!strings.Contains(row.Message, "no event has reached the collector for") {
		t.Fatalf("down feed that has delivered = %v %q, want fail dated from the last delivery", row.Status, row.Message)
	}
}

// TestAuditPin_SyslogRowReportsAnEarlierTargetsLossAsHistory: losses that
// belong to a Writer this one replaced are reported as history and not
// blamed on the new collector; the neighbouring arms are the controls.
func TestAuditPin_SyslogRowReportsAnEarlierTargetsLossAsHistory(t *testing.T) {
	base := syslogFeedSnapshot{Configured: true, NeverDelivered: true, Age: 2 * time.Second}

	inherited := base
	inherited.Drops = 7 // process-lifetime: all of it from the replaced Writer
	row, ok := syslogFeedDeliveryRow(inherited)
	if !ok || row.Status != diagWarn {
		t.Fatalf("inherited-loss row = ok:%v %v, want warn", ok, row.Status)
	}
	if !strings.Contains(row.Message, "7 event(s) were lost to an earlier target in this process") {
		t.Fatalf("inherited-loss row does not report the earlier target's loss as history: %q", row.Message)
	}
	if strings.Contains(row.Message, "NEVER delivered an event since this target was configured") {
		t.Fatalf("inherited-loss row blames the new collector: %q", row.Message)
	}

	// Control: the CURRENT Writer's own drops with no delivery are this
	// target's failure, and are reported as such.
	own := inherited
	own.WriterDrops = 3
	if row, _ := syslogFeedDeliveryRow(own); row.Status != diagWarn ||
		!strings.Contains(row.Message, "has NEVER delivered an event since this target was configured") {
		t.Fatalf("own-loss row = %v %q, want the never-delivered warning for this target", row.Status, row.Message)
	}

	// Control: no loss anywhere is a clean row.
	if row, _ := syslogFeedDeliveryRow(base); row.Status != diagOK {
		t.Fatalf("no-loss row = %v %q, want ok", row.Status, row.Message)
	}

	// Not configured: no row at all.
	if _, ok := syslogFeedDeliveryRow(syslogFeedSnapshot{}); ok {
		t.Fatal("an unconfigured feed produced a delivery row")
	}
}
