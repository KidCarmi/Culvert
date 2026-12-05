//go:build agt900_e2e

package main

// ADR-0063 qualification on real Docker (owner requirements 1-6):
//
//   - e2eRefusals: the operator-controlled refusals (D1, D6), reported as
//     REFUSAL (supported product behavior, requirement 6); e2eDeliberate: the
//     other deliberate refusals, which stay GAP so their owner-strict check is
//     visible (ADR-0063 item 6);
//   - assertVisibility: every kept record is reported by GET /v1/status
//     `recovery`, state_dir/recovery_status.json and `culvert-maint
//     --recovery-status` (AGT-011, requirement 1), on every converge restart
//     checked by assertConvergeObs that keeps a record recovery_required or
//     retires it, and on the abandoned pass of reconcile_deadline_abandoned,
//     with the main application never started (the README lists what it does
//     not cover);
//   - adversarial rows (ng_): stale gate evidence never reuses the original
//     operation's authority, a revalidation checkpoint is never laundered into
//     a fresh resume, the no-effect credit is bounded and is never granted
//     after a delayed Docker effect (requirement 2);
//   - provenance rows (pv_): the AGT-010 provenance transfer on adoption,
//     failed persistence and an audit failure after the commit
//     (requirements 3 and 4);
//   - downgrade rows (dg_): the base revision's agent on records and files an
//     ADR-0063 agent wrote (requirement 4).
//
// Negative controls for these rows are the ADR-0063 mutants in run.sh.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Reasons a row refuses (ADR-0063 owner direction). Only D1 and D6 are
// operator-controlled (e2eRefusals); the others stay GAP (e2eDeliberate).
const (
	refusalD1      = "D1 explicit operator hand-off: a start since the gate evidence ran without converge + resume_interrupted_gate in effect (resume chain broken), so that start may have handed the record to the operator"
	refusalD2      = "D2 deferred: the gate-run cap (2, across resumed and revalidated runs) is reached; no further gate on that evidence"
	refusalD6      = "D6 resume_interrupted_gate = false governs: the explicit override reports, never resumes"
	refusalOp      = "operator's partial action: nothing proves the agent moved the tag, so it is not attributed (AGT-900 boundary)"
	refusalEv      = "contradictory evidence: the recorded target id contradicts what Docker runs (ADR-0063 Phase 1 reason)"
	refusalNG      = "stale authority is never reused: a target that fails a FRESH gate on stale evidence is reported, never rolled back (ADR-0063 Phase 3b; D4, still open, designs any later authority)"
	refusalP2      = "P2 bound: a death before every Docker change is credited at most 3 times; the 5th begun attempt exhausts the record"
	refusalSettle  = "P2 scope: with no settle window nothing proves a dead process's commands are over, so no cut attempt is credited and the record exhausts at the cap"
	refusalJournal = "failed persistence: a resumed gate is never run without its durable checkpoint; the live target stays ungated until the journal is writable"
	refusalDG      = "downgrade: the base agent does not know ADR-0063 state (revalidation checkpoint, resume chain, no-effect marker) and reports; the upgraded agent then stays conservative"
)

// e2eRefusals maps every row expected to refuse under an OPERATOR-CONTROLLED
// decision (ADR-0063 item 6: an explicit `false` or `off` the operator set) to
// that decision. Its verdict is REFUSAL. A row listed here that does NOT
// refuse is a FAIL (a refusal was lifted).
var e2eRefusals = map[string]string{
	"rs_refused_after_another_start":       refusalD1,
	"rs_ckpt_refused_after_override_start": refusalD1,
	"ng_stale_after_off_start":             refusalD1,
	"cl_srb_gate_resume_off":               refusalD6,
	"restarted_at_health_gate_override":    refusalD6,
	"restarted_at_verify_override":         refusalD6,
	"rs_override_false_mode_absent":        refusalD6,
	"standalone_rb_up_done_override":       refusalD6,
	"up_done_unrecorded_override":          refusalD6,
}

// e2eDeliberate maps every row expected to refuse by design, but NOT under
// an operator-controlled decision, to its reason. ADR-0063 item 6 keeps the
// owner-strict check of such a row visible: its verdict is GAP (run.sh exit
// 3), with the reason recorded. A row listed here that does not gap is a
// FAIL. D2 is here, not in e2eRefusals: the owner decided the cap stays, but
// the cap is not something the operator controls.
var e2eDeliberate = map[string]string{
	"rs_resumed_gate_killed_exhausts":    refusalD2,
	"ng_revalidate_killed_exhausts":      refusalD2,
	"operator_retag_unarmed":             refusalOp,
	"ng_stale_operator_retag":            refusalOp,
	"rs_refused_target_id_mismatch":      refusalEv,
	"ng_stale_bad_target_reported":       refusalNG,
	"ng_revalidate_killed_not_laundered": refusalNG,
	"ng_noeffect_bounded":                refusalP2,
	"ng_noeffect_settle_off_charged":     refusalSettle,
	"pv_journal_unwritable_no_gate":      refusalJournal,
	"dg_revalidate_ckpt_base_agent":      refusalDG,
	"dg_noeffect_marker_base_agent":      refusalDG,
}

// ── AGT-011 visibility (requirement 1) ───────────────────────────────────────

type e2eRecoverySummary struct {
	State   string `json:"state"`
	Records []struct {
		OpID   string `json:"op_id"`
		Reason string `json:"reason"`
	} `json:"records"`
	JournalIDs []string `json:"journal_ids"`
}

// visibleAs summarizes what a recovery summary says about opID.
func (s *e2eRecoverySummary) visibleAs(opID string) string {
	for _, r := range s.Records {
		if r.OpID == opID {
			return fmt.Sprintf("%s op listed reason=%s", s.State, r.Reason)
		}
	}
	return s.State + " op not listed"
}

// assertVisibility: a record a converge restart keeps for the operator is
// reported, with its reason, by the status API, by the durable file the agent
// writes, and by --recovery-status (exit 2). A retired record leaves the
// summary clear. The base agent of a downgrade row has none of this.
//
// What this proves, and what it does not: the main application is never
// started by this harness, so every surface is read without it. Here they are
// read while the agent and Docker are up; the agent-down answer is exercised
// by vis_status_file_frozen, and the Docker-down answer only by the unit tests.
// --recovery-status runs as the harness user (root), also in sudoers mode, so
// the service user's read access to state_dir is not exercised here.
func (r *e2eRig) assertVisibility(res *e2eResult, opID string, x e2eExpect, reason string, o *restartObs) {
	if r.old {
		return
	}
	var want string
	switch {
	case x.state == "recovery_required":
		want = "recovery_required op listed reason=" + reason
	case x.retired:
		want = "clear op not listed"
	default:
		return
	}
	got := "<no recovery in status>"
	var st e2eRecoverySummary
	if raw, ok := o.raw["recovery"]; ok && json.Unmarshal(raw, &st) == nil {
		got = st.visibleAs(opID)
	}
	res.eq("AGT-011 status recovery", want, got)
	if r.statusFrozen {
		return
	}
	// The file is republished when the reconcile pass finishes.
	path := filepath.Join(r.state, "recovery_status.json")
	got = "<no recovery_status.json>"
	deadline := time.Now().Add(20 * time.Second)
	for {
		var f e2eRecoverySummary
		if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &f) == nil { // #nosec G304 -- harness-owned dir
			got = f.visibleAs(opID)
			covered := false
			for _, id := range f.JournalIDs {
				covered = covered || strings.HasPrefix(id, opID)
			}
			if x.state == "recovery_required" && !covered {
				got += " (journal_ids do not cover it)"
			}
		}
		if got == want || time.Now().After(deadline) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	res.eq("AGT-011 recovery_status.json", want, got)
	if x.state != "recovery_required" || o.proc == nil || o.proc.cfgPath == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, r.e.agentBin, "--recovery-status", "--config", o.proc.cfgPath).CombinedOutput() // #nosec G204 -- harness-built binary and config
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		code = -1
	}
	res.check("AGT-011 --recovery-status exits 2 and names the record", code == 2 && bytes.Contains(out, []byte(opID)),
		"exit 2, output names "+opID, fmt.Sprintf("exit %d: %s", code, firstLineWith(string(out), "recovery")))
}

// ── state changes between starts ─────────────────────────────────────────────

// operatorRecreate: `docker compose up -d --force-recreate` by hand (a new
// container of what the tag names).
func operatorRecreate(r *e2eRig, _ string) (string, error) {
	_, err := r.e.docker(r.e.composeArgs("up", "-d", "--force-recreate")...)
	return "operator ran `docker compose up -d --force-recreate`", err
}

// startOnceOff: one agent start with reconcile_on_startup = "off" sees the
// record (it only reports).
func startOnceOff(r *e2eRig, _ string) (string, error) {
	p := r.start("off", "2m")
	defer r.killProc(p)
	var v reconcileView
	if code, err := p.get("/v1/status", &v); code != 200 || err != nil {
		return "", fmt.Errorf("off-mode start: status %d %v", code, err)
	}
	if v.Reconcile != nil {
		return "", errors.New("an off-mode start ran a reconcile")
	}
	r.jcheck("after the off start")
	return "one start with reconcile_on_startup = \"off\" reported it", nil
}

// recreateOnPrior is a delayed Docker effect that leaves the same STATE CLASS
// (tag ahead on the target, the container on the prior) but a new container:
// the tag is moved to the prior, the project recreated, the tag moved back.
// Identical-looking Docker is not proof that nothing happened (requirement 2):
// the no-effect credit must be refused.
func recreateOnPrior(r *e2eRig, _ string) (string, error) {
	before := r.e.snap()
	if _, err := r.e.docker("tag", r.e.ref("prior"), e2ePinned); err != nil {
		return "", err
	}
	if _, err := r.e.docker(r.e.composeArgs("up", "-d", "--force-recreate")...); err != nil {
		return "", err
	}
	if _, err := r.e.docker("tag", r.e.ref("good"), e2ePinned); err != nil {
		return "", err
	}
	after := r.e.snap()
	if after.ContainerID == before.ContainerID || r.e.class(after.Image) != "prior" || r.e.class(after.Tag) != "good" {
		return "", fmt.Errorf("recreate did not give a new prior container under the good tag: %s", r.e.describe(after))
	}
	return "a delayed effect recreated the prior container (same tag-ahead state, new container id)", nil
}

// stopProxy is a delayed effect that leaves the same proxy container in
// another state (exited): its id is unchanged, so `compose ps -a` shows no
// new container and only the basis comparison (states) can tell.
func stopProxy(r *e2eRig, _ string) (string, error) {
	before := r.e.snap()
	if before.ContainerID == "" || before.Status != "running" {
		return "", fmt.Errorf("no running proxy to stop: %s", r.e.describe(before))
	}
	if _, err := r.e.docker("stop", before.ContainerID); err != nil {
		return "", err
	}
	after := r.e.snap()
	if after.ContainerID != before.ContainerID || after.Status != "exited" {
		return "", fmt.Errorf("stop did not leave the same container exited: %s", r.e.describe(after))
	}
	return "a delayed effect stopped the proxy (same container id, state exited)", nil
}

// rrKeepStatus is rrKeep with the proxy container left in status.
func rrKeepStatus(reason, tag, run, status string) e2eExpect {
	x := rrKeep(reason, tag, run)
	x.status = status
	return x
}

// leftoverCreated is a delayed Compose effect of a cut recreate: a container
// of the project that was created and never started (`compose ps -a` lists
// it, `compose ps` does not). The no-effect credit must be refused.
//
// It carries the running proxy's own Compose labels: `compose ps -a` lists
// only containers with Compose's config-hash label, which every container
// Compose creates has (measured on Compose v5.7.1: without it, the container
// is invisible to Compose and to the agent alike, which would model nothing).
// The verdict checks that it really is listed, so the row cannot silently go
// back to testing an invisible container.
func leftoverCreated(r *e2eRig, _ string) (string, error) {
	s := r.e.snap()
	if s.ContainerID == "" || s.Err != "" {
		return "", fmt.Errorf("no single proxy container to copy labels from: %s%s", r.e.describe(s), errSuffix(s.Err))
	}
	out, err := r.e.docker("inspect", "--format", "{{json .Config.Labels}}", s.ContainerID)
	if err != nil {
		return "", err
	}
	var labels map[string]string
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &labels); err != nil {
		return "", fmt.Errorf("proxy labels: %w", err)
	}
	if labels["com.docker.compose.config-hash"] == "" {
		return "", errors.New("the proxy container has no com.docker.compose.config-hash label")
	}
	labels["com.docker.compose.container-number"] = "2"
	labels[e2eInjectedLabel] = "leftover"
	args := []string{"create", "--name", r.e.project + "-proxy-leftover"}
	for k, v := range labels {
		args = append(args, "--label", k+"="+v)
	}
	if _, err := r.e.docker(append(args, r.e.ref("prior"))...); err != nil {
		return "", err
	}
	ps, err := r.e.docker(r.e.composeArgs("ps", "-a", "--format", "{{.Name}}")...)
	if err != nil {
		return "", fmt.Errorf("compose ps -a: %w", err)
	}
	if !strings.Contains(ps, r.e.project+"-proxy-leftover") {
		return "", fmt.Errorf("compose ps -a does not list the injected leftover: %q", ps)
	}
	return "a delayed effect left a created, never-started project container (compose ps -a lists it)", nil
}

// ── provenance (requirement 3) ───────────────────────────────────────────────

const e2eHealthOn = `runtime_health_interval = "1m"` + "\n"

func (r *e2eRig) installedPath() string { return filepath.Join(r.state, "health", "installed.json") }

// assertInstalled: installed.json carries exactly the provenance the retired
// record held (AGT-010 source = the original operation).
func assertInstalled(r *e2eRig, res *e2eResult, opID string) {
	var in struct {
		OpID            string `json:"op_id"`
		Kind            string `json:"kind"`
		Ref             string `json:"ref"`
		Digest          string `json:"digest"`
		ImageID         string `json:"image_id"`
		ReplacedImageID string `json:"replaced_image_id"`
		ReplacedRef     string `json:"replaced_ref"`
	}
	got := "<no installed.json>"
	if b, err := os.ReadFile(r.installedPath()); err == nil { // #nosec G304 -- harness-owned dir
		if json.Unmarshal(b, &in) != nil {
			got = "<unparsable installed.json>"
		} else {
			got = fmt.Sprintf("op=%s kind=%s image=%s ref=%v digest=%v replaced=%s replaced_ref=%v", in.OpID, in.Kind,
				r.e.roleOfID(in.ImageID), in.Ref == r.e.ref("good"), in.Digest == "sha256:"+r.e.dig["good"],
				r.e.roleOfID(in.ReplacedImageID), in.ReplacedRef == r.e.ref("prior"))
		}
	}
	want := fmt.Sprintf("op=%s kind=upgrades.apply image=good ref=true digest=true replaced=prior replaced_ref=true", opID)
	res.eq("D3 installed.json carries the retired record's provenance", want, got)
}

func assertNoInstalled(r *e2eRig, res *e2eResult, _ string) {
	_, err := os.Stat(r.installedPath())
	res.check("D3 no installed.json with the runtime health store off", os.IsNotExist(err), "absent", fmt.Sprint(err))
}

func postInstalled(r *e2eRig, res *e2eResult, opID string, _ *restartObs) {
	assertInstalled(r, res, opID)
}

// dropInstalled: the upgrade writes installed.json itself right after its
// `verified` phase write (noteInstalledBestEffort), and the polled kill at
// `verified` lands before or after that write. Removing the file recreates the
// state where it did not land, so only the adoption's transfer can write it.
func dropInstalled(r *e2eRig, _ string) (string, error) {
	if err := os.Remove(r.installedPath()); err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("remove installed.json: %w", err)
	}
	if statOK(r.installedPath()) {
		return "", errors.New("installed.json is still present")
	}
	return "installed.json absent before the restart (the upgrade's own write removed if it had landed)", nil
}

func postNoInstalled(r *e2eRig, res *e2eResult, opID string, _ *restartObs) {
	assertNoInstalled(r, res, opID)
}

func chattr(flag, path string) error {
	if out, err := exec.CommandContext(context.Background(), "chattr", flag, path).CombinedOutput(); err != nil {
		return fmt.Errorf("chattr %s %s: %w: %s", flag, path, err, out)
	}
	return nil
}

// restartConvergeImmutable is restartConverge with path made immutable
// while the reconcile is held at its first Docker read: after startup (an
// agent whose audit log is unwritable at startup refuses to start, which is
// correct but is not the failure under test) and before the reconcile's
// first write. Same method as caseAuditWriteFails.
func (r *e2eRig) restartConvergeImmutable(opID, path string) (restartObs, error) {
	var o restartObs
	o.before = r.e.snap()
	o.recBefore = r.record(opID)
	p := r.newProc("immutable", "converge", "2m")
	if err := os.WriteFile(filepath.Join(p.ctl, "block_on"), []byte("ps_before:1\n"), 0o600); err != nil {
		return o, err
	}
	r.startProc(p)
	r.a = p
	if !waitFile(filepath.Join(p.ctl, "blocked"), time.Minute) {
		return o, errors.New("the reconcile never reached its first read")
	}
	if err := chattr("+i", path); err != nil {
		return o, err
	}
	if err := os.WriteFile(filepath.Join(p.ctl, "release"), []byte("1\n"), 0o600); err != nil {
		return o, err
	}
	o.view, o.raw, o.err = p.waitReconcile(e2eReconcTO)
	r.observe(p, opID, &o)
	r.jcheck("after the failed write")
	return o, nil
}

// caseProvenanceFails: the passed resumed gate's provenance cannot be
// committed (failPath immutable: the store directory, or the audit log after
// the commit). The record must be kept (converged_not_retired), Docker
// unchanged; once writable, the next start retires it on the passed
// checkpoint (no second gate) with the provenance and exactly one entry.
func (e *e2eEnv) caseProvenanceFails(t *testing.T, name string, auditFails bool) {
	reason := "provenance_transfer_failed"
	what := "the runtime health store directory"
	if auditFails {
		reason, what = "target_gate_interrupted", "the audit log (after installed.json is committed)"
	}
	kept := xp("resume_gate", reason, []string{}, "good", "good", false, "recovery_required", "converged_not_retired")
	again := xResumed("gate_passed_not_retired")
	res := &e2eResult{name: name, expected: what + " immutable: " + kept.String() + "; writable again: " + again.String()}
	defer e.record(t, res)
	if err := e.reset(); err != nil {
		res.err = "reset: " + err.Error()
		return
	}
	r := newE2ERig(t, e, name)
	r.res = res
	r.cfgExtra += e2eHealthOn
	r.start("converge", "2m")
	opID, how, err := r.crash("good", "ready@up_after:1")
	if err != nil {
		res.err = "crash: " + err.Error()
		return
	}
	res.how = how
	path := filepath.Join(r.state, "health")
	if auditFails {
		path = filepath.Join(r.state, "audit.jsonl")
	}
	defer func() { _ = chattr("-i", path) }()
	res.prefix = "r1 "
	o, err := r.restartConvergeImmutable(opID, path)
	if err != nil {
		res.err = err.Error()
		return
	}
	res.how += "; " + filepath.Base(path) + " made immutable during the reconcile"
	r.assertConvergeObs(res, opID, kept, &o)
	if auditFails {
		assertInstalled(r, res, opID) // committed before the audit failed: record and file name one authority
	} else {
		_, serr := os.Stat(r.installedPath())
		res.check("D3 nothing committed", os.IsNotExist(serr), "no installed.json", fmt.Sprint(serr))
	}
	// attempts 2: the original gate (killed inside its probe) and the resumed one.
	r.assertCheckpointAt(res, opID, &e2eCkpt{step: "gate:target", result: "passed", image: "good", attempts: 2}, "D3 the pass is durable")
	r.killProc(r.a)
	if err := chattr("-i", path); err != nil {
		res.err = err.Error()
		return
	}
	res.prefix = "r2 "
	o = r.restartConverge(opID, "2m")
	r.assertConvergeObs(res, opID, again, &o)
	assertInstalled(r, res, opID)
	r.killProc(r.a)
	res.prefix = ""
	if o.err == nil && o.retired {
		r.assertQuietRestart(res, opID)
	}
}

// ── rows ─────────────────────────────────────────────────────────────────────

// e2eADR0063Converge: single-restart rows.
func e2eADR0063Converge() []e2eConverge {
	return []e2eConverge{
		// D1: an off start in between breaks the resume chain
		{name: "ng_stale_after_off_start", target: "good", point: "up_after:1", mutate: startOnceOff,
			expect: rrKeep("target_live_ungated", "good", "good"), ckpt: ckNone},
		// D3: a fresh resumed gate's adoption transfers the provenance ...
		{name: "pv_resume_adopt_transfers", target: "good", point: "ready@up_after:1", cfgExtra: e2eHealthOn,
			expect: xResumed("target_gate_interrupted"), ckpt: ckTargetOpen("good"), post: postInstalled},
		// ... and so does an adoption at `verified` (D3's third adoption path)
		{name: "pv_verified_adopt_transfers", target: "good", point: "verified", cfgExtra: e2eHealthOn, mutate: dropInstalled,
			expect: xp("adopt", "verified_target_live", []string{}, "good", "good", true, "done", ""), ckpt: ckTargetPass, post: postInstalled},
		// ... and creates none with the store off (no authority is expanded)
		{name: "pv_store_off_no_provenance", target: "good", point: "ready@up_after:1",
			expect: xResumed("target_gate_interrupted"), ckpt: ckTargetOpen("good"), post: postNoInstalled},
	}
}

// e2eADR0063KillSeqs: multi-start rows.
func e2eADR0063KillSeqs() []e2eKillSeq {
	failed := xp("resume_gate", "revalidated_gate_failed_unhealthy", []string{}, "good", "good", false, "recovery_required", "")
	failed.resumeFailed = true
	killedRead := e2eHold{point: "ps_before:2", attempts: 0, docker: "unchanged"}
	killedReval := e2eHold{point: "ready@ps_after:5", attempts: 0, docker: "unchanged"}
	return []e2eKillSeq{
		// stale evidence, a target that fails the fresh gate: nothing armed,
		// nothing rolled back, Docker unchanged, reported
		{name: "ng_stale_bad_target_reported", target: "good", crashAt: "up_after:1",
			holds: []e2eHold{killedRead}, preFinal: failReadyGood, final: failed, finalAttempts: 0,
			finalCkpt: &e2eCkpt{step: "gate:target:revalidate", result: "failed:unhealthy", image: "good"}},
		// an operator recreated the target by hand: revalidation adopts on a fresh gate
		{name: "ng_stale_operator_recreate", target: "good", crashAt: "up_after:1",
			holds: []e2eHold{killedRead}, preFinal: operatorRecreate, final: xResumed("target_gate_revalidated")},
		// an operator moved the tag: the unchanged boundary, no revalidation
		{name: "ng_stale_operator_retag", target: "good", crashAt: "up_after:1",
			holds: []e2eHold{killedRead}, preFinal: operatorRetag, final: rrKeep("tag_on_prior_rollback_unproven", "prior", "good")},
		// the revalidated gate itself killed twice: the gate-run cap ends it
		{name: "ng_revalidate_killed_exhausts", target: "good", crashAt: "up_after:1",
			holds: []e2eHold{killedRead, killedReval, killedReval},
			final: rrKeep("target_live_ungated", "good", "good"), finalAttempts: 0,
			finalCkpt: &e2eCkpt{step: "gate:target:revalidate", image: "good", attempts: 2}},
		// no laundering: a killed revalidation's checkpoint looks fresh at the
		// next start; it stays adopt-only, so a failing target is reported
		{name: "ng_revalidate_killed_not_laundered", target: "good", crashAt: "up_after:1",
			holds: []e2eHold{killedRead, killedReval}, preFinal: failReadyGood, final: failed, finalAttempts: 0,
			finalCkpt: &e2eCkpt{step: "gate:target:revalidate", result: "failed:unhealthy", image: "good", attempts: 2}},
		// requirement 2: the same tag-ahead state with a NEW container after
		// each cut attempt: never credited, so two charged attempts exhaust
		// (contrast repeat_tag_ahead_exhaust, which converges)
		{name: "ng_delayed_recreate_no_credit", target: "good", crashAt: "up_before:1",
			holds:   []e2eHold{heldUnchanged("tag_before:1", 1), heldUnchanged("tag_before:1", 2)},
			between: map[int]func(*e2eRig, string) (string, error){0: recreateOnPrior, 1: recreateOnPrior},
			final:   rrKeep("reconcile_exhausted", "good", "prior"), finalAttempts: 2},
		// requirement 2: the same container, another state (a delayed effect
		// stopped the proxy): `compose ps -a` lists no new id, so only the
		// basis comparison refuses the second credit (the first is refused
		// by the recreate). Negative control p2_credit_ignores_basis.
		{name: "ng_delayed_stop_no_credit", target: "good", crashAt: "up_before:1",
			holds:   []e2eHold{heldUnchanged("tag_before:1", 1), heldUnchanged("tag_before:1", 2)},
			between: map[int]func(*e2eRig, string) (string, error){0: recreateOnPrior, 1: stopProxy},
			final:   rrKeepStatus("reconcile_exhausted", "good", "prior", "exited"), finalAttempts: 2},
		// requirement 2: a created, never-started leftover (`compose ps -a`)
		{name: "ng_delayed_leftover_no_credit", target: "good", crashAt: "up_before:1",
			holds:   []e2eHold{heldUnchanged("tag_before:1", 1), heldUnchanged("tag_before:1", 2)},
			between: map[int]func(*e2eRig, string) (string, error){0: leftoverCreated},
			final:   rrKeep("reconcile_exhausted", "good", "prior"), finalAttempts: 2},
		// D3: a revalidated adoption transfers the provenance too
		{name: "pv_revalidate_adopt_transfers", target: "good", crashAt: "ready@up_after:1", cfgExtra: e2eHealthOn,
			holds: []e2eHold{killedRead}, final: xResumed("target_gate_revalidated"),
			post: func(r *e2eRig, res *e2eResult, opID string, _ *restartObs) { assertInstalled(r, res, opID) }},
		// downgrade: the base agent on an open revalidation checkpoint reports
		// (it resumes only gate:target), changes nothing; the ADR-0063 agent
		// started again stays conservative (the base agent counted interrupted_seen and carried resume_chain through unchanged: the chain is broken)
		{name: "dg_revalidate_ckpt_base_agent", target: "good", crashAt: "up_after:1",
			holds: []e2eHold{killedRead, killedReval}, oldFinal: true,
			final: rrKeep("target_live_ungated", "good", "good"), finalAttempts: 0,
			finalCkpt: &e2eCkpt{step: "gate:target:revalidate", image: "good"},
			post:      upgradeBack(rrKeep("target_live_ungated", "good", "good"))},
		// P2 scope: with the settle window off (interrupted_settle = "0s")
		// nothing proves the dead process's commands are over, so neither cut
		// attempt is credited and the record exhausts (contrast
		// repeat_rollback_exhaust, which converges with the default window).
		// Negative control p2_credit_ignores_settle.
		{name: "ng_noeffect_settle_off_charged", target: "bad", crashAt: "up_before:2", cfgExtra: "interrupted_settle = \"0s\"\n",
			holds: []e2eHold{heldUnchanged("up_before:1", 1), heldUnchanged("up_before:1", 2)},
			final: rrKeep("reconcile_exhausted", "prior", "bad"), finalAttempts: 2},
		// downgrade: a base-agent start between two cut attempts leaves no
		// provable no-effect marker: both stay charged, the record exhausts
		// (contrast repeat_rollback_exhaust, which converges)
		{name: "dg_noeffect_marker_base_agent", target: "bad", crashAt: "up_before:2",
			holds: []e2eHold{heldUnchanged("up_before:1", 1), heldUnchanged("up_before:1", 2)}, oldAt: map[int]bool{1: true},
			final: rrKeep("reconcile_exhausted", "prior", "bad"), finalAttempts: 2},
		// downgrade: installed.json the ADR-0063 agent committed is read, not
		// rewritten, by the base agent (same schema)
		{name: "dg_installed_read_by_base_agent", target: "good", crashAt: "ready@up_after:1", cfgExtra: e2eHealthOn,
			holds: []e2eHold{killedRead}, final: xResumed("target_gate_revalidated"), post: baseAgentKeepsInstalled},
	}
}

// heldUnchanged: a hold that leaves Docker unchanged with attempts begun.
func heldUnchanged(point string, attempts int) e2eHold { return e2eHold{point, attempts, "unchanged"} }

// upgradeBack starts the ADR-0063 agent again after a downgrade row's finals.
func upgradeBack(x e2eExpect) func(r *e2eRig, res *e2eResult, opID string, o *restartObs) {
	return func(r *e2eRig, res *e2eResult, opID string, _ *restartObs) {
		r.old = false
		res.prefix = "upgraded "
		o := r.restartConverge(opID, "2m")
		r.assertConvergeObs(res, opID, x, &o)
		r.killProc(r.a)
		res.prefix = ""
		res.how += "; then the ADR-0063 agent again"
	}
}

// baseAgentKeepsInstalled: after the adoption, the base agent starts with the
// runtime health store on: installed.json is byte-identical afterwards and
// the base agent changes nothing in Docker.
func baseAgentKeepsInstalled(r *e2eRig, res *e2eResult, opID string, _ *restartObs) {
	assertInstalled(r, res, opID)
	before, err := os.ReadFile(r.installedPath())
	if err != nil {
		res.err = "read installed.json: " + err.Error()
		return
	}
	if r.e.oldAgentBin == "" {
		res.err = "a downgrade row needs AGT900_OLD_AGENT_BIN (run.sh builds it)"
		return
	}
	snap := r.e.snap()
	r.old = true
	p := r.start("converge", "2m")
	r.old = false
	_, _, werr := p.waitReconcile(e2eReconcTO)
	time.Sleep(3 * time.Second)
	n := len(r.mutating(p))
	r.killProc(p)
	after, _ := os.ReadFile(r.installedPath())
	res.check("DG base agent reads installed.json unchanged", werr == nil && bytes.Equal(before, after), "byte-identical",
		fmt.Sprintf("identical=%v wait=%v", bytes.Equal(before, after), werr))
	res.eq("DG base agent changes nothing in Docker", "0 mutating, "+r.e.describe(snap), fmt.Sprintf("%d mutating, %s", n, r.e.describe(r.e.snap())))
	res.how += "; then the base agent with the store on"
}

// e2eADR0063Cases are registered after the closure rows.
func e2eADR0063Cases(t *testing.T, e *e2eEnv) []e2eNamedCase {
	var out []e2eNamedCase
	for _, c := range e2eADR0063Converge() {
		c := c
		out = append(out, e2eNamedCase{c.name, func() { e.runConvergeCase(t, c) }})
	}
	for _, s := range e2eADR0063KillSeqs() {
		s := s
		out = append(out, e2eNamedCase{s.name, func() { e.caseKillSeq(t, s) }})
	}
	return append(out,
		e2eNamedCase{"pv_store_unwritable_keeps_record", func() { e.caseProvenanceFails(t, "pv_store_unwritable_keeps_record", false) }},
		e2eNamedCase{"pv_audit_fails_after_commit", func() { e.caseProvenanceFails(t, "pv_audit_fails_after_commit", true) }},
	)
}
