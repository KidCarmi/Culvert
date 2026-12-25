package server

import (
	"strings"
	"testing"

	"culvert-maint/internal/audit"
)

// resume_env_chaos132_test.go — CHAOS-132, the resumed-gate half.
//
// `resume_interrupted_gate` is on by default under converge (AGT-900), so after
// a host reboot that interrupted an upgrade at its gate, the next agent start
// runs that gate again — and a failure ARMS A ROLLBACK DURABLY
// (RollbackArmed on disk) and then tags and starts the prior image in the same
// start.
//
// The reboot is exactly when the gate is least able to tell a broken image from
// a cold dependency: Docker's restart policy does NOT honour the compose file's
// `depends_on: clamav: condition: service_healthy`, so the proxy answers while
// clamd is still loading the ~250 MB of signatures that docker-compose.yml's
// own healthcheck allows `start_period: 300s` for, against a probe budget of
// 30 s. The target then loses its gate to a daemon in another container, and
// the arming is durable, so even an agent that dies mid-way leaves the node
// committed to the older image.
//
// The fix changes nothing about PASSING: the gate did not pass, the target is
// not adopted and the start still reports recovery_required. It only refuses to
// COMMIT an image change on evidence that names nothing in the image.

// TestChaos132_ResumedGateArmsNoRollbackOverAnEnvironmentFault is the
// reproduction. On the pre-fix tree the result is finish_rollback_retag with
// [tag:prior up] and a durable RollbackArmed.
func TestChaos132_ResumedGateArmsNoRollbackOverAnEnvironmentFault(t *testing.T) {
	r := newReconRig(t, false) // the target answers 503
	r.enableResume()
	r.body.Store(clamDownBody) // …because clamd is down, and only because of that
	seedUngatedTT(t, r, 1, openTargetGate(1, 0))
	r.world.mu.Lock()
	// If the fix regressed and a rollback ran, the prior would answer ready
	// and the rollback would "succeed" — which is what makes the pre-fix
	// behaviour look like a clean recovery in the operation log.
	r.world.onUp = func() { r.ready.Store(true) }
	r.world.mu.Unlock()

	got := r.run(t)
	if got.Outcome != OutcomeRecoveryRequired || got.Reason != "resumed_gate_environment_not_ready" {
		t.Fatalf("result = %+v, want recovery_required/resumed_gate_environment_not_ready: the gate did not pass, and nothing may be committed on an answer that implicates no part of the image", got)
	}
	if c := r.world.calls(); len(c) != 0 {
		t.Fatalf("mutating docker calls = %v, want none: an older proxy image cannot start a daemon in another container", c)
	}
	rec := r.recordOnDisk(t)
	if rec == nil {
		t.Fatal("the record was removed: an ungated target must stay on file for the operator")
	}
	if rec.RollbackArmed {
		t.Fatal("rollback_armed was written durably: a later start would finish the rollback even though nothing ever implicated the image")
	}
	// The target is NOT adopted either: nothing here claims the gate passed.
	if rec.Phase == "" || got.DockerReconciled {
		t.Fatalf("record phase %q, DockerReconciled %v: the target must be neither adopted nor rolled back", rec.Phase, got.DockerReconciled)
	}
	if n := auditEntries(t, r, ":resumed"); n[audit.OutcomeFailed] != 0 {
		t.Errorf(":resumed failed entries = %v, want none: no gate result was committed", n)
	}
}

// TestChaos132_ResumedGateStillRollsBackAnImageFault is the negative control.
// Every answer that implicates the image, or that attributes nothing, keeps the
// behaviour TestResume_FailedGateFinishesTheRollbackInTheSameStart pins.
func TestChaos132_ResumedGateStillRollsBackAnImageFault(t *testing.T) {
	for name, body := range map[string]string{
		"an image-scoped critical row":    imageDownBody,
		"a critical row with no scope":    `{"checks":{"clamav":{"status":"fail","class":"critical"}}}`,
		"an environment AND an image row": `{"checks":{"clamav":{"status":"fail","class":"critical","scope":"environment"},"startup":{"status":"fail","class":"critical","scope":"image"}}}`,
		"no body at all (503 alone)":      "",
	} {
		t.Run(name, func(t *testing.T) {
			r := newReconRig(t, false)
			r.enableResume()
			r.body.Store(body)
			seedUngatedTT(t, r, 1, openTargetGate(1, 0))
			r.world.mu.Lock()
			r.world.onUp = func() { r.ready.Store(true); r.body.Store("") }
			r.world.mu.Unlock()
			got := r.run(t)
			if got.Decision != "finish_rollback_retag" || got.Outcome != OutcomeConverged {
				t.Fatalf("result = %+v, want the armed finish converged: the fix must narrow what an image change may be committed on, not stop rolling back a broken image", got)
			}
			if c := r.world.calls(); strings.Join(c, ",") != "tag:"+cfgOld+",up" {
				t.Errorf("mutating calls = %v, want [tag:prior up]", c)
			}
		})
	}
}

// TestChaos132_ResumedGatePassesUnchanged: a target that answers ready is
// adopted exactly as before, with or without an environment-scoped row present
// and healthy.
func TestChaos132_ResumedGatePassesUnchanged(t *testing.T) {
	r := newReconRig(t, true)
	r.enableResume()
	r.body.Store(`{"status":"ready","checks":{"clamav":{"status":"ok","class":"critical","scope":"environment"}}}`)
	seedUngatedTT(t, r, 1, openTargetGate(1, 0))
	got := r.run(t)
	if got.Decision != "resume_gate" || got.Outcome != OutcomeConverged {
		t.Fatalf("result = %+v, want resume_gate converged", got)
	}
	if c := r.world.calls(); len(c) != 0 {
		t.Errorf("mutating calls = %v, want none for an adopted target", c)
	}
}
