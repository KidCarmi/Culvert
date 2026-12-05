package main

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/audit"
)

// CHAOS-134, main-side: the audit-log-close hook's discard report reaches a
// LIVE operator log.
//
// internal/audit owns the charge and the line (see its own gates). What only
// this side can prove is that the line is not written into an already-closed
// sink: the discard happens in the `audit-log-close` hook at order 135 and the
// `log-closer` hook runs at 140, so the report must land while the operator's
// log file is still open. That ordering is the whole reason the counter is not
// the deliverable here — by the time this hook runs the admin UI is down
// (order 70) and nothing is scraping /metrics, /healthz or /api/stats, so the
// log line is the only artifact of the gap that outlives the process.
//
// The register already records the opposite mistake one hook away: the
// flush-phase post-mortem that is logged AFTER RunAll returns, into a sink the
// last flush hook just closed.

// orderedSink is the destination of the package logger for the duration of a
// test. It records, for each line, whether the log closer had already run when
// the line arrived — which is the ordering this gate exists to pin.
//
// It is installed by swapping `logger`, NOT by replacing the internal/obs sink:
// TestMain wires obs into `logger` for the whole binary with a closure that
// reads the variable at call time (ADR-0003 seam), so swapping the logger
// captures obs-emitted lines without touching process-wide state another test
// in the same binary depends on.
type orderedSink struct {
	mu     sync.Mutex
	closed bool
	lines  []string
	afterC []bool
}

// Write takes one already-formatted log record from the standard logger.
func (o *orderedSink) Write(p []byte) (int, error) {
	o.mu.Lock()
	o.lines = append(o.lines, string(p))
	o.afterC = append(o.afterC, o.closed)
	o.mu.Unlock()
	return len(p), nil
}

// install points the package logger at this sink for the test's lifetime.
func (o *orderedSink) install(t *testing.T) {
	t.Helper()
	orig := logger
	logger = log.New(o, "", 0)
	t.Cleanup(func() { logger = orig })
}

func (o *orderedSink) Close() error {
	o.mu.Lock()
	o.closed = true
	o.mu.Unlock()
	return nil
}

// find returns the index of the single line containing want, or -1.
func (o *orderedSink) find(want string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i, l := range o.lines {
		if strings.Contains(l, want) {
			return i
		}
	}
	return -1
}

func (o *orderedSink) snapshot() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]string, len(o.lines))
	copy(out, o.lines)
	return out
}

// TestChaos134_ShutdownDiscardReportReachesALiveLog runs the REAL late
// shutdown registry against a node whose configured audit log never opened,
// and pins both halves: the entries recorded in the meantime are charged to
// the durable-loss counter, and the line that says so arrives before the log
// closer.
func TestChaos134_ShutdownDiscardReportReachesALiveLog(t *testing.T) {
	snapshotLateShutdownGlobals(t)
	restoreErrs := audit.ResetWriteErrorsForTest()
	t.Cleanup(restoreErrs)

	sink := &orderedSink{}
	sink.install(t)

	// A configured path whose parent directory does not exist: exactly the
	// not-yet-provisioned volume loadObservability tolerates at boot.
	path := filepath.Join(t.TempDir(), "not-yet", "audit.jsonl")
	if err := InitAuditLog(path); err == nil {
		t.Fatal("the unopenable path opened; the fixture no longer reproduces a failed startup open")
	}
	// The production arming entry point, not audit.ArmDeferredOpen directly.
	armAuditDeferredOpen(path)
	if audit.DeferredOpenPending() != path {
		t.Fatalf("deferred open pending = %q, want %q", audit.DeferredOpenPending(), path)
	}

	// Admin actions audited while the trail has no file. Unique per run so a
	// shuffled cumulative suite cannot confuse them with another test's.
	const recorded = 4
	discriminator := fmt.Sprintf("chaos134.backlog-%d", time.Now().UnixNano())
	for i := 0; i < recorded; i++ {
		auditAdd(AuditEntry{
			TS:     time.Now().UnixMilli(),
			Time:   time.Now().UTC().Format("2006-01-02 15:04:05"),
			Actor:  "198.51.100.134",
			Action: discriminator,
			Object: fmt.Sprintf("obj-%d", i),
			Detail: "recorded while the configured audit log was unopenable",
		})
	}
	if got := audit.WriteErrors(); got != 0 {
		t.Fatalf("WriteErrors() = %d before shutdown, want 0: these entries are still recoverable", got)
	}

	s := &startupState{logCloser: sink}
	var late shutdownRegistry
	registerLateShutdownHooks(&late, s, testInertHTTPServer())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := late.RunAll(ctx); err != nil {
		t.Fatalf("late.RunAll: %v", err)
	}
	audit.ClearPersistForTest()

	if got := audit.WriteErrors(); got != recorded {
		t.Fatalf("WriteErrors() = %d after shutdown, want %d: the hook destroyed %d entries that never reached any durable record", got, recorded, recorded)
	}
	idx := sink.find("were discarded WITHOUT ever reaching the durable record")
	if idx < 0 {
		t.Fatalf("the shutdown discard was never reported to the operator log; lines: %v", sink.snapshot())
	}
	sink.mu.Lock()
	afterClose := sink.afterC[idx]
	line := sink.lines[idx]
	sink.mu.Unlock()
	if afterClose {
		t.Fatalf("the discard report was written into an already-closed log sink: %q", line)
	}
	if !strings.Contains(line, fmt.Sprintf("%d audit entries", recorded)) {
		t.Fatalf("the report does not carry the magnitude: %q", line)
	}
	if !strings.Contains(line, fmt.Sprintf("%q", path)) {
		t.Fatalf("the report does not name the configured path: %q", line)
	}
	if !sink.closed {
		t.Fatal("the log-closer hook did not run, so the ordering assertion proved nothing")
	}
}

// TestChaos134_AnOrdinaryShutdownReportsNoDiscard is the control: a node with
// a healthy audit log takes the same hook and must charge and say nothing.
func TestChaos134_AnOrdinaryShutdownReportsNoDiscard(t *testing.T) {
	snapshotLateShutdownGlobals(t)
	restoreErrs := audit.ResetWriteErrorsForTest()
	t.Cleanup(restoreErrs)

	sink := &orderedSink{}
	sink.install(t)

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := InitAuditLog(path); err != nil {
		t.Fatalf("InitAuditLog: %v", err)
	}
	auditAdd(AuditEntry{
		TS:     time.Now().UnixMilli(),
		Actor:  "198.51.100.134",
		Action: fmt.Sprintf("chaos134.control-%d", time.Now().UnixNano()),
		Object: "obj",
	})

	var late shutdownRegistry
	registerLateShutdownHooks(&late, &startupState{logCloser: sink}, testInertHTTPServer())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := late.RunAll(ctx); err != nil {
		t.Fatalf("late.RunAll: %v", err)
	}
	audit.ClearPersistForTest()

	if got := audit.WriteErrors(); got != 0 {
		t.Fatalf("WriteErrors() = %d on a healthy shutdown, want 0", got)
	}
	if idx := sink.find("were discarded WITHOUT ever reaching the durable record"); idx >= 0 {
		t.Fatalf("a healthy shutdown reported a discard: %q", sink.snapshot()[idx])
	}
}
