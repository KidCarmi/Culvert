package audit

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/KidCarmi/Culvert/internal/obs"
)

// CHAOS-134 — the deferred-open backlog's uncounted exits.
//
// The deferred open (deferred.go) keeps up to MaxRing entries in RAM for a
// configured audit log that could not be opened at startup, and charged the
// ones it had to evict on exactly one exit: the one where the file opens.
// Close — the shutdown hook — destroyed the whole backlog with no charge, no
// log line and no observer call, so a node that exited while its configured
// log was still unopenable lost up to 500 admin-action records while
// WriteErrors, documented as "the operator's count of entries missing from the
// durable trail", read 0, and nothing anywhere recorded that the gap existed.
//
// The gates below pin the charge on every exit that discards, the dedicated
// log line that survives the process (the counter's own surfaces are no longer
// served by the time the audit close hook runs), and — as controls — that
// nothing which actually REACHED the file is charged, and that the healthy
// shutdown is byte-for-byte unchanged.

// captureAuditLog redirects the internal/obs sink to a buffer for the duration
// of the test. obs.SetSink is a process global with no getter and ignores nil,
// so the cleanup restores the package default (stderr) rather than the previous
// sink, matching the established pattern in internal/blocklistfeed and
// internal/feedsync.
func captureAuditLog(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var lines []string
	obs.SetSink(func(line string) {
		mu.Lock()
		lines = append(lines, line)
		mu.Unlock()
	})
	t.Cleanup(func() { obs.SetSink(func(line string) { fmt.Fprintln(os.Stderr, line) }) })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(lines))
		copy(out, lines)
		return out
	}
}

// discardLines returns the captured lines that are the deferred-backlog
// discard report, identified by the phrase that only it emits.
func discardLines(lines []string) []string {
	var out []string
	for _, l := range lines {
		if strings.Contains(l, "were discarded WITHOUT ever reaching the durable record") {
			out = append(out, l)
		}
	}
	return out
}

// The defect, at the size an operator actually meets it: the volume is not
// writable at boot, admin actions are audited into the backlog, and the node
// is restarted — which is precisely what the pre-deferred-open documentation
// told the operator to do after fixing the path.
func TestChaos134_CloseChargesTheBacklogItDestroys(t *testing.T) {
	isolateDeferred(t)
	logged := captureAuditLog(t)
	_, path := unopenablePath(t)
	if !ArmDeferredOpen(path) {
		t.Fatal("arm refused")
	}
	const kept = 7
	for i := 0; i < kept; i++ {
		Add(entry(i))
	}
	if err := Close(); err != nil {
		t.Fatal(err)
	}
	if got := WriteErrors(); got != kept {
		t.Fatalf("WriteErrors() = %d, want %d: the shutdown hook destroyed %d entries that never reached any durable record", got, kept, kept)
	}
	got := discardLines(logged())
	if len(got) != 1 {
		t.Fatalf("discard log lines = %d, want exactly 1: %v", len(got), logged())
	}
	if !strings.Contains(got[0], fmt.Sprintf("%d audit entries", kept)) {
		t.Fatalf("the line does not carry the magnitude: %q", got[0])
	}
	if !strings.Contains(got[0], fmt.Sprintf("%q", path)) {
		t.Fatalf("the line does not name the configured path: %q", got[0])
	}
	if DeferredOpenPending() != "" {
		t.Fatal("still armed after Close")
	}
}

// Entries ALREADY evicted from the full backlog were only ever going to be
// charged "when the file opens" (deferred.go). At a shutdown they are lost
// twice over, so the charge is kept + evicted, not kept alone.
func TestChaos134_CloseChargesEvictedEntriesToo(t *testing.T) {
	isolateDeferred(t)
	captureAuditLog(t)
	_, path := unopenablePath(t)
	if !ArmDeferredOpen(path) {
		t.Fatal("arm refused")
	}
	const extra = 4
	for i := 0; i < MaxRing+extra; i++ {
		Add(entry(i))
	}
	if err := Close(); err != nil {
		t.Fatal(err)
	}
	if got, want := WriteErrors(), int64(MaxRing+extra); got != want {
		t.Fatalf("WriteErrors() = %d, want %d (%d still backlogged + %d already evicted)", got, want, MaxRing, extra)
	}
}

// CONTROL — the entries the deferred open actually WROTE must not be charged
// by the Close that follows it. The cheapest way to pass the gate above is to
// charge the backlog twice, or to charge it after it has been written; this is
// the gate that refuses both.
func TestChaos134_AnOpenedBacklogIsNotChargedAtTheCloseAfterIt(t *testing.T) {
	isolateDeferred(t)
	captureAuditLog(t)
	dir, path := unopenablePath(t)
	if !ArmDeferredOpen(path) {
		t.Fatal("arm refused")
	}
	const kept = 5
	for i := 0; i < kept; i++ {
		Add(entry(i))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	res, ok, err := TryDeferredOpen()
	if err != nil || !ok {
		t.Fatalf("deferred open: ok=%v err=%v", ok, err)
	}
	if res.Backfilled != kept || res.Dropped != 0 {
		t.Fatalf("result = %+v, want backfilled=%d dropped=0", res, kept)
	}
	if err := Close(); err != nil {
		t.Fatal(err)
	}
	if got := WriteErrors(); got != 0 {
		t.Fatalf("WriteErrors() = %d, want 0: these entries reached the file", got)
	}
	if objs := fileObjects(t, path); len(objs) != kept {
		t.Fatalf("file holds %d entries, want %d", len(objs), kept)
	}
}

// CONTROL — an ordinary shutdown, with the configured log open and healthy,
// charges nothing and logs nothing. This is the path every node takes.
func TestChaos134_AHealthyShutdownIsUnchanged(t *testing.T) {
	isolateDeferred(t)
	logged := captureAuditLog(t)
	path := t.TempDir() + "/audit.jsonl"
	if err := Init(path); err != nil {
		t.Fatal(err)
	}
	Add(entry(1))
	if err := Close(); err != nil {
		t.Fatal(err)
	}
	if got := WriteErrors(); got != 0 {
		t.Fatalf("WriteErrors() = %d, want 0 on a healthy shutdown", got)
	}
	if got := discardLines(logged()); len(got) != 0 {
		t.Fatalf("a healthy shutdown reported a discard: %v", got)
	}
}

// CONTROL — no audit path configured at all is the operator's own choice of a
// volatile trail, not a loss. Close must charge nothing.
func TestChaos134_NoConfiguredLogIsNotALoss(t *testing.T) {
	isolateDeferred(t)
	logged := captureAuditLog(t)
	Add(entry(1))
	if err := Close(); err != nil {
		t.Fatal(err)
	}
	if got := WriteErrors(); got != 0 {
		t.Fatalf("WriteErrors() = %d, want 0: nothing was configured to persist to", got)
	}
	if got := discardLines(logged()); len(got) != 0 {
		t.Fatalf("an unconfigured trail reported a discard: %v", got)
	}
}

// The one-shot gate control. logFirstWriteFailure deliberately reports only
// the FIRST write failure of the process, because a failing disk fails every
// write. Routing the discard report through that gate would mean a node which
// had already reported one failure loses its whole backlog in SILENCE — the
// defect, with an extra step. The line must still appear.
func TestChaos134_TheDiscardLineSurvivesAnEarlierWriteFailure(t *testing.T) {
	isolateDeferred(t)
	logged := captureAuditLog(t)

	// Trip the one-shot gate on a failing sink first.
	restorePath := setPersistPathForTest("/data/audit.jsonl")
	restoreSink := SetPersistForTest(failWriter{err: errors.New("read-only file system")})
	Add(entry(0))
	restoreSink()
	restorePath()
	if !writeErrLogged.Load() {
		t.Fatal("the one-shot log gate was not consumed by the first failure")
	}
	if got := WriteErrors(); got != 1 {
		t.Fatalf("WriteErrors() = %d, want 1 after the live write failure", got)
	}

	_, path := unopenablePath(t)
	if !ArmDeferredOpen(path) {
		t.Fatal("arm refused after the sink was cleared")
	}
	const kept = 3
	for i := 0; i < kept; i++ {
		Add(entry(i))
	}
	if err := Close(); err != nil {
		t.Fatal(err)
	}
	if got, want := WriteErrors(), int64(1+kept); got != want {
		t.Fatalf("WriteErrors() = %d, want %d", got, want)
	}
	if got := discardLines(logged()); len(got) != 1 {
		t.Fatalf("discard log lines = %d, want 1 even though the one-shot gate was already consumed: %v", len(got), logged())
	}
}

// Re-arming on a DIFFERENT path discards a backlog that can never be written
// to the new one. Defensive today — main arms once, at its boot site — and
// charged so the accounting does not depend on that staying true.
func TestChaos134_ReArmOnADifferentPathCharges(t *testing.T) {
	isolateDeferred(t)
	captureAuditLog(t)
	_, first := unopenablePath(t)
	_, second := unopenablePath(t)
	if first == second {
		t.Fatal("the two temp paths collided")
	}
	if !ArmDeferredOpen(first) {
		t.Fatal("arm refused")
	}
	const kept = 2
	for i := 0; i < kept; i++ {
		Add(entry(i))
	}
	if !ArmDeferredOpen(second) {
		t.Fatal("re-arm refused")
	}
	if got := WriteErrors(); got != kept {
		t.Fatalf("WriteErrors() = %d, want %d: the first path's backlog cannot reach the second", got, kept)
	}
	// Re-arming on the SAME path keeps its backlog, so it charges nothing.
	Add(entry(99))
	if !ArmDeferredOpen(second) {
		t.Fatal("same-path re-arm refused")
	}
	if got := WriteErrors(); got != kept {
		t.Fatalf("WriteErrors() = %d, want %d: a same-path re-arm discards nothing", got, kept)
	}
}

// CONTROL for a deliberate restraint, not an omission: the discard does NOT
// call the write-failure observer. That observer latches "this node's durable
// writes are failing" and is cleared only by an OBSERVED successful write, so
// latching it from a terminal discard would pin a degraded state nothing can
// clear and would hand an alert to a new goroutine from inside the shutdown
// sequence. The unwritable sink itself is already reported for this whole
// window by the audit_log_persistence contract row (PersistActive); what was
// missing is the magnitude, which the counter and the line carry.
func TestChaos134_TheDiscardDoesNotLatchTheStorageHealthObserver(t *testing.T) {
	isolateDeferred(t)
	captureAuditLog(t)
	var calls int
	SetWriteFailureObserver(func(string, error) { calls++ })
	_, path := unopenablePath(t)
	if !ArmDeferredOpen(path) {
		t.Fatal("arm refused")
	}
	Add(entry(0))
	if err := Close(); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("the write-failure observer was called %d times by a terminal discard, want 0", calls)
	}
	if got := WriteErrors(); got != 1 {
		t.Fatalf("WriteErrors() = %d, want 1: the counter still charges", got)
	}
}

// chargeDiscardedBacklog is the only accounting path for a discard, so a
// zero-sized one must be free of side effects: every ordinary exit takes it.
func TestChaos134_ChargingNothingIsANoOp(t *testing.T) {
	isolateDeferred(t)
	logged := captureAuditLog(t)
	chargeDiscardedBacklog("/data/audit.jsonl", 0)
	chargeDiscardedBacklog("/data/audit.jsonl", -1)
	if got := WriteErrors(); got != 0 {
		t.Fatalf("WriteErrors() = %d, want 0", got)
	}
	if got := discardLines(logged()); len(got) != 0 {
		t.Fatalf("an empty discard logged: %v", got)
	}
}
