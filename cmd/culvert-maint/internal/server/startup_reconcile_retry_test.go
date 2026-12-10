package server

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
)

// retryRig: the startup reconcile ran while Docker was down and deferred the
// record; the retry waits are short.
func retryRig(t *testing.T, prepare func(r *reconRig)) *reconRig {
	t.Helper()
	r := dockerDownRig(t)
	r.srv.opts.Cfg.InterruptedSettle = 0
	if prepare != nil {
		prepare(r)
	}
	got := r.run(t)
	if got.Outcome != OutcomeDeferred || got.Reason != "docker_unavailable" {
		t.Fatalf("startup pass = %+v, want deferred/docker_unavailable", got)
	}
	r.srv.reconcileRetryFirst, r.srv.reconcileRetryMax = 40*time.Millisecond, 80*time.Millisecond
	return r
}

func (r *reconRig) setDockerDown(down bool) {
	r.world.mu.Lock()
	r.world.down = down
	r.world.mu.Unlock()
}

// runRetryUntil runs the retry worker until done reports true or the deadline.
func (r *reconRig) runRetryUntil(t *testing.T, d time.Duration, done func() bool) bool {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r.srv.startReconcileRetry(ctx)
	deadline := time.Now().Add(d)
	ok := false
	for time.Now().Before(deadline) {
		if done() {
			ok = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	r.srv.opWG.Wait()
	return ok
}

// TestReconcileRetry_DecidesOnceDockerAnswers: a record deferred because
// Docker did not answer at startup is decided in the same process once it
// does, exactly as the startup pass would have: here a tag ahead of a
// container still on the prior image is realigned and the record retired.
func TestReconcileRetry_DecidesOnceDockerAnswers(t *testing.T) {
	r := retryRig(t, func(r *reconRig) {
		r.world.pinned = cfgNew
		r.seed(t, journal.PhaseRestarting, nil)
	})
	// Still down for a while: retries make no change and no operation.
	time.Sleep(100 * time.Millisecond)
	go func() {
		time.Sleep(150 * time.Millisecond)
		r.setDockerDown(false)
	}()
	if !r.runRetryUntil(t, 5*time.Second, func() bool { return r.recordOnDisk(t) == nil }) {
		t.Fatalf("the deferred record was never decided: %+v", r.rt.Snapshot())
	}
	got, _ := r.rt.RecordFor(testOpULID)
	if got.Decision != "realign" || got.Outcome != OutcomeConverged {
		t.Errorf("retry result = %+v, want realign converged", got)
	}
	if want := []string{"tag:" + cfgOld}; !reflect.DeepEqual(r.world.calls(), want) {
		t.Errorf("mutating calls = %v, want %v (exactly one realign)", r.world.calls(), want)
	}
}

// TestReconcileRetry_KeepsTheAttributionForTheRetry: the startup pass that
// only deferred did not act on the command attribution, so the retry can
// still restore the prior image after a death inside the operation's own
// `compose up`. It is then used up: a later pass cannot act on it again.
func TestReconcileRetry_KeepsTheAttributionForTheRetry(t *testing.T) {
	r := retryRig(t, func(r *reconRig) {
		r.world.running, r.world.pinned = "", cfgNew
		r.seed(t, journal.PhaseRestarting, nil)
		r.srv.SetCommandAttribution(map[string]string{testOpULID: journal.MutationComposeUp})
		r.world.leftover = true
	})
	r.setDockerDown(false)
	if !r.runRetryUntil(t, 5*time.Second, func() bool { return r.recordOnDisk(t) == nil }) {
		t.Fatalf("not decided: %+v", r.rt.Snapshot())
	}
	got, _ := r.rt.RecordFor(testOpULID)
	if got.Decision != "restore_prior" || got.Outcome != OutcomeConverged {
		t.Errorf("retry result = %+v, want restore_prior converged", got)
	}
	if r.srv.takeCommandAttribution(testOpULID) != "" {
		t.Error("the attribution is still on offer after the retry acted on it")
	}
}

// TestReconcileRetry_YieldsToAnOperationHoldingTheLock: a retry never takes
// the maintenance lock from an operator's operation; it waits and tries again.
func TestReconcileRetry_YieldsToAnOperationHoldingTheLock(t *testing.T) {
	r := retryRig(t, func(r *reconRig) {
		r.world.pinned = cfgNew
		r.seed(t, journal.PhaseRestarting, nil)
	})
	r.setDockerDown(false)
	op, err := r.mgr.Begin(ops.KindUpgradeApply, "operator", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = r.mgr.Finish(op.ID, ops.StateSucceeded, "", nil)
	}()
	began := time.Now()
	if !r.runRetryUntil(t, 5*time.Second, func() bool { return r.recordOnDisk(t) == nil }) {
		t.Fatalf("not decided after the lock was released: %+v", r.rt.Snapshot())
	}
	if time.Since(began) < 300*time.Millisecond {
		t.Error("the retry ran while another operation held the lock")
	}
}

// TestReconcileRetry_SkipsARecordRetiredMeanwhile: a record an operator's
// later operation retired is not decided again.
func TestReconcileRetry_SkipsARecordRetiredMeanwhile(t *testing.T) {
	r := retryRig(t, func(r *reconRig) {
		r.world.pinned = cfgNew
		r.seed(t, journal.PhaseRestarting, nil)
	})
	if err := r.jnl.Remove(testOpULID); err != nil {
		t.Fatal(err)
	}
	r.setDockerDown(false)
	before := r.rt.Snapshot().OpID
	r.runRetryUntil(t, 400*time.Millisecond, func() bool { return false })
	if c := r.world.calls(); len(c) != 0 {
		t.Errorf("a retired record was acted on: %v", c)
	}
	if r.rt.Snapshot().OpID != before {
		t.Error("a reconcile operation was begun for nothing")
	}
}

// TestReconcileRetry_NoneWithoutADeferral: Docker answered at startup, so
// nothing is queued: a record that was reported stays reported, and no
// further reconcile runs in this process.
func TestReconcileRetry_NoneWithoutADeferral(t *testing.T) {
	r := newReconRig(t, true)
	r.world.running, r.world.pinned = cfgNew, cfgNew // target live, ungated: recovery_required
	r.seed(t, journal.PhaseRestarted, func(rec *journal.Record) { rec.TargetImageID = "sha256:" + cfgNew })
	if got := r.run(t); got.Outcome != OutcomeRecoveryRequired {
		t.Fatalf("startup pass = %+v", got)
	}
	r.srv.reconcileRetryFirst, r.srv.reconcileRetryMax = 20*time.Millisecond, 20*time.Millisecond
	before := r.rt.Snapshot().OpID
	r.runRetryUntil(t, 300*time.Millisecond, func() bool { return false })
	if r.rt.Snapshot().OpID != before {
		t.Error("a retry ran although nothing was deferred")
	}
}

// TestReconcileRetry_KeepsAnUnreadableRecordPending: a journal read that fails
// does not prove the record was retired. The record stays pending, and is
// decided once the journal reads again (Codex review on #2157).
func TestReconcileRetry_KeepsAnUnreadableRecordPending(t *testing.T) {
	r := retryRig(t, func(r *reconRig) {
		r.world.pinned = cfgNew
		r.seed(t, journal.PhaseRestarting, nil)
	})
	r.setDockerDown(false)
	path := filepath.Join(r.jnl.Dir(), testOpULID+".json")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.jnl.Read(testOpULID); err == nil {
		t.Fatal("a corrupt record reads without an error: the test proves nothing")
	}
	left := r.srv.retryDeferredReconcile([]string{testOpULID})
	if err := os.WriteFile(path, good, 0o600); err != nil { //nolint:gosec // the test's own journal directory, not caller input
		t.Fatal(err)
	}
	if !reflect.DeepEqual(left, []string{testOpULID}) {
		t.Fatalf("after an unreadable journal: pending = %v, want the record kept", left)
	}
	if c := r.world.calls(); len(c) != 0 {
		t.Errorf("acted while the record could not be read: %v", c)
	}
	if left = r.srv.retryDeferredReconcile(left); len(left) != 0 || r.recordOnDisk(t) != nil {
		t.Fatalf("once readable: pending = %v, record still on disk = %v", left, r.recordOnDisk(t) != nil)
	}
}
