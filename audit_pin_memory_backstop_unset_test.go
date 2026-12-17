package main

// audit_pin_memory_backstop_unset_test.go — pins memory_backstop.go's
// not-yet-run read (the zero status returned when nothing has been cached).
// The process-global cache stays empty only until the first memory-backstop
// test stores to it, and atomic.Value cannot be emptied again, so a
// diagnostics read reached that return only when -shuffle happened to put it
// first; the coverage-equivalence audit saw it flip. The pin reads a
// test-local cache through memoryBackstopStatusFrom, the global reader's body.

import (
	"sync/atomic"
	"testing"
)

// TestAuditPin_MemoryBackstopEmptyCacheReadsAsNotYetRun: an empty cache reads
// as the zero status (Mode "", the documented "startup probe has not run"
// value), and a stored decision is returned verbatim.
func TestAuditPin_MemoryBackstopEmptyCacheReadsAsNotYetRun(t *testing.T) {
	var state atomic.Value
	if got := memoryBackstopStatusFrom(&state); got != (memoryBackstopStatus{}) {
		t.Fatalf("empty cache read as %+v, want the zero (not-yet-run) status", got)
	}

	want := memoryBackstopStatus{Mode: memBackstopActive, SoftMiB: 800, ContainerMiB: 1000}
	state.Store(want) // control: the reader is not constant
	if got := memoryBackstopStatusFrom(&state); got != want {
		t.Fatalf("stored decision read as %+v, want %+v", got, want)
	}
}
