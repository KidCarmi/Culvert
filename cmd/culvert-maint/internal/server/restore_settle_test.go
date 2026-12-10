package server

import (
	"strings"
	"sync"
	"testing"
	"time"

	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
)

// ADR-0062 gap 8: a restore and a data rollback stop the stack, replace the
// data directory and start the stack again. A request an interrupted compose
// up/down left in dockerd must not land in the middle of that: an `up` the
// previous agent process sent could start the proxy on a data directory being
// swapped, and a stop could take down the stack this operation has just
// started. So, like apply and image rollback (settle.go), nothing is stopped
// or started while the settle window is open.

// timedRestoreRig records when each docker command ran, relative to the
// agent process start.
func timedRestoreRig(t *testing.T) (rig *restoreRig, commandTimes func() map[string]time.Duration) {
	t.Helper()
	rig = newRestoreRig(t)
	var mu sync.Mutex
	at := map[string]time.Duration{}
	rig.onExec = func(c string) {
		mu.Lock()
		defer mu.Unlock()
		if _, seen := at[c]; !seen {
			at[c] = time.Since(rig.srv.startedAt)
		}
	}
	return rig, func() map[string]time.Duration {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]time.Duration{}
		for k, v := range at {
			out[k] = v
		}
		return out
	}
}

// TestRestore_WaitsOutTheSettleWindowBeforeStopping: after a start that may
// have left a compose command unfinished, `compose down` waits for the window.
// The read-only preflight runs first: it changes nothing and a restore that
// would be refused should say so without waiting.
func TestRestore_WaitsOutTheSettleWindowBeforeStopping(t *testing.T) {
	const settle = 1200 * time.Millisecond
	for _, k := range restoreKinds {
		t.Run(k.name, func(t *testing.T) {
			rig, at := timedRestoreRig(t)
			rig.srv.opts.Cfg.InterruptedSettle = settle
			rig.srv.startedAt = time.Now()
			rig.srv.startHazard = true // a marker found at start names a compose down

			op := rig.run(t, k.kind)
			if op.State != ops.StateSucceeded {
				t.Fatalf("op = %s(%s) %+v", op.State, op.FailureReason, op.Progress)
			}
			times := at()
			if times[restoreCmdDown] < settle {
				t.Errorf("compose down ran %v after the start, inside the %v settle window", times[restoreCmdDown], settle)
			}
			if times[restoreCmdDryRun] >= settle {
				t.Errorf("the read-only preflight waited for the window (ran at %v)", times[restoreCmdDryRun])
			}
			if got := strings.Join(rig.commands(), ","); got != "dryrun,down,commit,up" {
				t.Errorf("commands = %s", got)
			}
		})
	}
}

// TestRestore_SettleCutShortStopsNothing: an operation whose deadline ends
// before the window does stops nothing, commits nothing and starts nothing.
// The record stays at preflight, which says the stack was never touched.
func TestRestore_SettleCutShortStopsNothing(t *testing.T) {
	for _, k := range restoreKinds {
		t.Run(k.name, func(t *testing.T) {
			rig := newRestoreRig(t)
			rig.srv.opts.Cfg.InterruptedSettle = 30 * time.Second
			rig.srv.opts.Cfg.OperationTimeout = 400 * time.Millisecond
			rig.srv.startedAt = time.Now()
			rig.srv.startHazard = true
			var stages []journal.RestoreStage
			rig.onExec = func(string) {
				if rec := rig.onlyRecord(); rec != nil {
					stages = append(stages, rec.RestoreStage)
				}
			}
			healthProbed := false
			rig.onHealth = func() { healthProbed = true }

			op := rig.run(t, k.kind)
			if op.State != ops.StateFailed {
				t.Fatalf("op = %s(%s), want failed", op.State, op.FailureReason)
			}
			if got := strings.Join(rig.commands(), ","); got != "dryrun" {
				t.Errorf("commands = %s; nothing may be stopped or started before the window is over", got)
			}
			if out, state := stageOutput(op, "stop_stack"); state != ops.StateFailed || !strings.Contains(out, "nothing was changed") {
				t.Errorf("stop_stack = %s %q", state, out)
			}
			if healthProbed {
				t.Error("the health check probed a stack this operation never stopped")
			}
			if op.Result["restore_committed"] != false {
				t.Errorf("result.restore_committed = %v, want false", op.Result["restore_committed"])
			}
			for _, s := range stages {
				if s != journal.RestoreStagePreflight {
					t.Errorf("the record reached %q although nothing was stopped", s)
				}
			}
		})
	}
}

// TestRestore_RecoveryStartWaitsAfterACutStop: a `compose down` of this
// operation that ended in an error may still be running (killed through sudo,
// the CLI can go on sending requests). The best-effort `compose up` that
// follows waits out the window from that error instead of racing it.
func TestRestore_RecoveryStartWaitsAfterACutStop(t *testing.T) {
	const settle = 1 * time.Second
	for _, k := range restoreKinds {
		t.Run(k.name, func(t *testing.T) {
			rig, at := timedRestoreRig(t)
			rig.srv.opts.Cfg.InterruptedSettle = settle
			rig.srv.startedAt = time.Now()
			rig.fail[restoreCmdDown] = true

			op := rig.run(t, k.kind)
			if op.State != ops.StateFailed {
				t.Fatalf("op = %s(%s), want failed", op.State, op.FailureReason)
			}
			times := at()
			if got := strings.Join(rig.commands(), ","); got != "dryrun,down,up" {
				t.Fatalf("commands = %s", got)
			}
			if gap := times[restoreCmdUp] - times[restoreCmdDown]; gap < settle {
				t.Errorf("the recovery compose up ran %v after the failed compose down, inside the %v window", gap, settle)
			}
		})
	}
}

// TestRestore_NoWindowNoWait: with nothing in doubt (the previous process
// left no compose command unfinished, and none of this one was cut) the
// restore runs as it always did, without waiting.
func TestRestore_NoWindowNoWait(t *testing.T) {
	for _, k := range restoreKinds {
		t.Run(k.name, func(t *testing.T) {
			rig, at := timedRestoreRig(t)
			rig.srv.opts.Cfg.InterruptedSettle = 30 * time.Second
			rig.srv.startedAt = time.Now()
			rig.srv.startHazard = false
			op := rig.run(t, k.kind)
			if op.State != ops.StateSucceeded {
				t.Fatalf("op = %s(%s)", op.State, op.FailureReason)
			}
			times := at()
			if times[restoreCmdDown] > 5*time.Second || times[restoreCmdUp] > 5*time.Second {
				t.Errorf("waited with no hazard and no cut: down at %v, up at %v", times[restoreCmdDown], times[restoreCmdUp])
			}
		})
	}
}
