package server

import (
	"context"
	"strings"
	"testing"

	"culvert-maint/internal/config"
	"culvert-maint/internal/journal"
	"culvert-maint/internal/runtimehealth"
)

// runtime_env_chaos132_test.go — CHAOS-132, the runtime-recovery half.
//
// `runtime_recovery = restore_last_gated` replaces the running proxy image
// after RuntimeRecoveryStreak consecutive `not_ready` samples, with no operator
// in the loop. Readiness fails closed on `clamav` (CHAOS-116) because a node
// that cannot reach the daemon must not serve unscanned traffic — but clamd is
// a SEPARATE CONTAINER with its own restart policy, its own OOM and a ~250 MB
// signature load, so no image change can cure it. With the minimum
// runtime_health_interval of one minute, three minutes of clamd being
// unreachable used to put back an older proxy, up to MaxRecoverAttempts times,
// leaving the node on an image the operator never installed and the actual
// fault untouched.
//
// These gates drive the real tick (observeOnce → keep → noteRuntimeSample →
// the trigger), so nothing here asserts on a hand-made sample.

// clamDownBody is the proxy's answer while the clamd container is down:
// measured on the proxy as 503 with clamav fail/critical/environment.
const clamDownBody = `{"status":"not_ready","checks":{` +
	`"clamav":{"status":"fail","detail":"ClamAV unreachable — see Security Scanning status in the admin UI","class":"critical","scope":"environment"},` +
	`"session_secret":{"status":"ok","class":"critical","scope":"image"}}}`

// imageDownBody is the control: the image itself cannot establish its signing
// secret. Nothing about this answer is outside the image.
const imageDownBody = `{"status":"not_ready","checks":{` +
	`"session_secret":{"status":"fail","detail":"uninitialised","class":"critical","scope":"image"}}}`

// withRecoveryTrigger arms the obsRig's runtime recovery so observeOnce's
// samples reach the trigger, and returns a function reporting whether a
// recovery is queued.
func withRecoveryTrigger(t *testing.T, r *obsRig) func() bool {
	t.Helper()
	jnl, err := journal.New(r.state)
	if err != nil {
		t.Fatalf("journal: %v", err)
	}
	r.srv.opts.Journal = jnl
	r.srv.opts.RuntimeRecovery = NewRuntimeRecoveryTracker()
	r.srv.opts.Cfg.RuntimeRecovery = config.RecoveryRestoreLastGated
	if !r.srv.runtimeRecoveryEnabled() {
		t.Fatal("the runtime recovery is not enabled on the rig: the gate below would pass for the wrong reason")
	}
	return func() bool {
		select {
		case <-r.srv.opts.RuntimeRecovery.kick:
			return true
		default:
			return false
		}
	}
}

// TestChaos132_ClamdOutageNeverTriggersARuntimeRecovery is the reproduction.
// On the pre-fix tree the third tick queues a recovery that tags and starts an
// older proxy image, which cannot bring clamd back.
func TestChaos132_ClamdOutageNeverTriggersARuntimeRecovery(t *testing.T) {
	r := newObsRig(t)
	queued := withRecoveryTrigger(t, r)
	r.ready.Store(503)
	r.body.Store(clamDownBody)

	for i := 1; i <= RuntimeRecoveryStreak+2; i++ {
		if out := r.srv.observeOnce(context.Background()); out != obsRecorded {
			t.Fatalf("tick %d: observeOnce = %s, want %s", i, out, obsRecorded)
		}
		smp := r.latest(t)
		if smp.State != runtimehealth.StateUnhealthy {
			t.Fatalf("tick %d: state = %q, want %q: the node IS unhealthy and the operator's signal must not soften", i, smp.State, runtimehealth.StateUnhealthy)
		}
		if smp.Reason != obsReasonNotReadyEnv {
			t.Fatalf("tick %d: reason = %q, want %q", i, smp.Reason, obsReasonNotReadyEnv)
		}
		if !strings.Contains(smp.Detail, "clamav") {
			t.Errorf("tick %d: detail %q does not name the failing row", i, smp.Detail)
		}
		if queued() {
			t.Fatalf("tick %d of a clamd outage queued a runtime recovery: putting back an older proxy image cannot start a daemon in another container, and the node is left on an image the operator never installed", i)
		}
		if got := r.srv.opts.RuntimeRecovery.Snapshot("x").NotReadyStreak; got != 0 {
			t.Fatalf("tick %d: streak = %d, want 0", i, got)
		}
	}
	// last_good is untouched: an unhealthy observation never writes it.
	if b := r.lastGoodBytes(t); b != "" {
		t.Fatalf("last_good written from an unhealthy sample: %s", b)
	}
}

// TestChaos132_AnImageFaultStillTriggersARuntimeRecovery is the negative
// control that keeps the fix from being a disablement: the recovery still fires
// at the same threshold for an answer that implicates the image.
func TestChaos132_AnImageFaultStillTriggersARuntimeRecovery(t *testing.T) {
	for name, body := range map[string]string{
		"an image-scoped critical row":     imageDownBody,
		"a critical row with no scope":     `{"checks":{"clamav":{"status":"fail","class":"critical"}}}`,
		"an environment AND an image row":  `{"checks":{"clamav":{"status":"fail","class":"critical","scope":"environment"},"startup":{"status":"fail","class":"critical","scope":"image"}}}`,
		"no body at all (503 alone)":       "",
		"a 503 that is not readiness JSON": "service unavailable",
	} {
		t.Run(name, func(t *testing.T) {
			r := newObsRig(t)
			queued := withRecoveryTrigger(t, r)
			r.ready.Store(503)
			r.body.Store(body)
			for i := 1; i <= RuntimeRecoveryStreak; i++ {
				if out := r.srv.observeOnce(context.Background()); out != obsRecorded {
					t.Fatalf("tick %d: observeOnce = %s", i, out)
				}
				if smp := r.latest(t); smp.Reason != obsReasonNotReady {
					t.Fatalf("tick %d: reason = %q, want %q", i, smp.Reason, obsReasonNotReady)
				}
			}
			if !queued() {
				t.Fatalf("%d not_ready samples did not queue a recovery: the fix must narrow what counts as evidence against the image, not switch the recovery off", RuntimeRecoveryStreak)
			}
		})
	}
}

// TestChaos132_AnEnvironmentSampleBreaksAnImageStreak: the streak is about one
// container and image, and a sample that does not implicate the image resets it
// like every other non-not_ready reason. Two image faults either side of a
// clamd blip must not add up to a trigger.
func TestChaos132_AnEnvironmentSampleBreaksAnImageStreak(t *testing.T) {
	r := newObsRig(t)
	queued := withRecoveryTrigger(t, r)
	r.ready.Store(503)
	for _, body := range []string{imageDownBody, imageDownBody, clamDownBody, imageDownBody, imageDownBody} {
		r.body.Store(body)
		if out := r.srv.observeOnce(context.Background()); out != obsRecorded {
			t.Fatalf("observeOnce = %s", out)
		}
		if queued() {
			t.Fatal("a broken streak queued a recovery")
		}
	}
	// The two image faults after the blip are a fresh, incomplete streak.
	if got := r.srv.opts.RuntimeRecovery.Snapshot("x").NotReadyStreak; got != 2 {
		t.Fatalf("streak = %d, want 2", got)
	}
}

// TestChaos132_AHealthyNodeStillGates is the other negative control: the fix
// touches only the attribution of a FAILURE, so a passing gate still gates and
// still becomes last_good.
func TestChaos132_AHealthyNodeStillGates(t *testing.T) {
	r := newObsRig(t)
	queued := withRecoveryTrigger(t, r)
	r.body.Store(`{"status":"ready","checks":{"clamav":{"status":"ok","class":"critical","scope":"environment"}}}`)
	if out := r.srv.observeOnce(context.Background()); out != obsRecordedAndGood {
		t.Fatalf("observeOnce = %s, want %s", out, obsRecordedAndGood)
	}
	if smp := r.latest(t); smp.State != runtimehealth.StateGated || smp.Reason != obsReasonGateOK {
		t.Fatalf("latest = %+v", smp)
	}
	if queued() {
		t.Fatal("a passing gate queued a recovery")
	}
}
