package main

// audit_pin_request_log_backpressure_test.go — pins ha.go addRequestLogHealth's
// requestLogBackpressure annotation. reqlog.Backpressure() is a process-global
// counter that only grows, and it grows only when a request-log entry finds the
// JSONL persistence queue full. No test filled the queue on purpose: the branch
// ran in every /healthz read that came after some load-heavy test happened to
// saturate the queue, and in none before it, so the shuffle order decided
// whether it was covered and the coverage-equivalence audit saw it flip. The pin
// saturates the queue deterministically: the drain goroutine is held inside its
// first write, the queue is filled until an Add has to wait, and only then is
// the write released.

import (
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/reqlog"
)

// heldRequestLogWriter blocks its first Write until released.
type heldRequestLogWriter struct {
	enteredOnce sync.Once
	entered     chan struct{}
	release     chan struct{}
}

func (w *heldRequestLogWriter) Write(p []byte) (int, error) {
	w.enteredOnce.Do(func() { close(w.entered) })
	<-w.release
	return len(p), nil
}

// waitParkedOnFullRequestLogQueue returns once some goroutine is blocked in
// reqlog's enqueue on a full queue. enqueue counts the backpressure BEFORE it
// blocks, so such a goroutine has necessarily already counted it: this is a
// condition wait on observable state, not a timing guess (the same wait as
// internal/authposture's waitParkedOnRatchetLock).
func waitParkedOnFullRequestLogQueue(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	buf := make([]byte, 1<<20)
	for time.Now().Before(deadline) {
		n := runtime.Stack(buf, true)
		for _, g := range strings.Split(string(buf[:n]), "\n\n") {
			if strings.Contains(g, "[select") && strings.Contains(g, "internal/reqlog.enqueue(") {
				return
			}
		}
		runtime.Gosched()
	}
	t.Fatal("no request-log Add ever waited on the full persistence queue")
}

// TestAuditPin_HealthzReportsRequestLogBackpressure: once an entry has had to
// wait on a saturated persistence queue, the healthy /healthz body carries
// requestLogBackpressure with the current count.
func TestAuditPin_HealthzReportsRequestLogBackpressure(t *testing.T) {
	t.Cleanup(reqlog.SwapRingForTest())
	t.Cleanup(reqlog.SwapPersistenceForTest())
	prevStore := globalLogStore.Load()
	globalLogStore.Store(nil) // keep the flood out of the queryable history
	t.Cleanup(func() { globalLogStore.Store(prevStore) })

	w := &heldRequestLogWriter{entered: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(reqlog.SetWriterForTest(w)) // starts the drain goroutine
	var releaseOnce sync.Once
	releaseWriter := func() { releaseOnce.Do(func() { close(w.release) }) }
	t.Cleanup(releaseWriter) // LIFO: released before the writer restore stops the drain

	before := reqlog.Backpressure()
	var stop atomic.Bool
	fillerDone := make(chan struct{})
	go func() {
		defer close(fillerDone)
		reqlog.Add(reqlog.Entry{Host: "backpressure-pin.example"})
		<-w.entered // the drain goroutine now holds that entry inside Write
		// Fill until an Add has to wait; the bound only stops a runaway if the
		// queue never fills, which the parked-wait below then reports.
		for i := 0; i < 1<<20 && !stop.Load(); i++ {
			reqlog.Add(reqlog.Entry{Host: "backpressure-pin.example"})
		}
	}()

	waitParkedOnFullRequestLogQueue(t)
	stop.Store(true)
	releaseWriter()
	<-fillerDone

	got := reqlog.Backpressure()
	if got <= before {
		t.Fatalf("Backpressure() = %d after an Add waited on the full queue, want > %d", got, before)
	}
	resp := map[string]any{}
	addRequestLogHealth(resp)
	if v, ok := resp["requestLogBackpressure"].(int64); !ok || v < got {
		t.Fatalf("/healthz requestLogBackpressure = %#v, want the saturation count (>= %d)", resp["requestLogBackpressure"], got)
	}
}
