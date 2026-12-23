package main

// idp_metadata_watchdog_leak_test.go — the IdP metadata degradation watchdog
// must not outlive the test that started it.
//
// loadUIAccessPolicy starts `go runIdPMetadataDegradationWatchdog(
// resolveLifecycleCtx())` unconditionally. In production that is once per
// process, after initLifecycleContext, so the loop is bounded by
// appLifecycleCtx. In the test binary appLifecycleCtx is nil, so
// resolveLifecycleCtx returned context.Background() and every test that
// called loadUIAccessPolicy left a watchdog running for the rest of the
// package. Its first round fires idpMetadataWatchdogInterval (2.5 minutes)
// later and reads idpRegistry and the idpAnyProfileDark seam while whichever
// test is running then swaps them: nine unrelated tests reported DATA RACE
// with that goroutine's creation stack pointing at
// TestLoadUIAccessPolicy_MergesCLIAndFileAllowList. The race was timing
// dependent; the leak is not, so this file checks the leak.

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// idpWatchdogFrame is the frame every degradation watchdog goroutine has in its
// stack for its whole life (the loop never returns until its context is done).
// Derived from the function value, not spelled out: in the test binary the
// package is named by its import path ("github.com/KidCarmi/Culvert."), not
// "main.". The leading newline anchors it to a frame line, so the "created by"
// line of a goroutine the watchdog spawned cannot be counted.
var idpWatchdogFrame = "\n" +
	runtime.FuncForPC(reflect.ValueOf(runIdPMetadataDegradationWatchdog).Pointer()).Name() + "("

// countIdPMetadataWatchdogGoroutines reports how many degradation watchdog
// goroutines are alive in this process.
func countIdPMetadataWatchdogGoroutines() int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return strings.Count(string(buf[:n]), idpWatchdogFrame)
		}
		buf = make([]byte, 2*len(buf))
	}
}

// waitIdPMetadataWatchdogsAtMost polls, bounded by timeout, until at most limit
// watchdog goroutines are alive, and returns the last count observed. A
// cancelled watchdog leaves its select at once, so the bound is generous.
func waitIdPMetadataWatchdogsAtMost(limit int, timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	for {
		n := countIdPMetadataWatchdogGoroutines()
		if n <= limit || time.Now().After(deadline) {
			return n
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// checkNoLeakedIdPMetadataWatchdog is the package-level guard TestMain runs
// after m.Run: no test may leave a degradation watchdog alive. Production never
// starts one inside the test binary, so any survivor is a test that called
// loadUIAccessPolicy without bounding it (withIdPWatchdogLifecycle).
func checkNoLeakedIdPMetadataWatchdog() error {
	if n := waitIdPMetadataWatchdogsAtMost(0, 2*time.Second); n != 0 {
		return fmt.Errorf("%d IdP metadata degradation watchdog goroutine(s) still running after all tests: "+
			"a test called loadUIAccessPolicy without withIdPWatchdogLifecycle, and the leaked loop "+
			"will read idpRegistry and its seams while later tests swap them (DATA RACE)", n)
	}
	return nil
}

// The watchdog a loadUIAccessPolicy test starts must be gone once that test's
// cleanups have run. Positive control inside the subtest: the watchdog was
// actually started, so the post-test count cannot pass vacuously. Delta-based,
// so a watchdog leaked by some other test that ran earlier is not blamed here
// (the TestMain guard owns the absolute check).
func TestLoadUIAccessPolicy_LeavesNoDegradationWatchdogRunning(t *testing.T) {
	before := countIdPMetadataWatchdogGoroutines()
	t.Run("load", func(t *testing.T) {
		resetUIAccessPolicyGlobals(t)
		ensureUIAccessPolicyTestLogger(t)
		if err := loadUIAccessPolicy(uiAccessPolicyStartupConfig{}); err != nil {
			t.Fatalf("loadUIAccessPolicy: %v", err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for countIdPMetadataWatchdogGoroutines() <= before {
			if time.Now().After(deadline) {
				t.Fatalf("positive control: loadUIAccessPolicy started no degradation watchdog (count stayed %d)", before)
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
	if after := countIdPMetadataWatchdogGoroutines(); after > before {
		t.Fatalf("degradation watchdog outlived its test: %d running before, %d after the test's cleanups", before, after)
	}
}
