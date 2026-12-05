//go:build agt900_e2e

package main

// ADR-0063 item 4 on real Docker, the cases the first qualification harness
// did not reach (independent review, M2):
//
//   - interrupted provenance transfer: the reconcile is SIGKILLed on entering
//     a step of the transfer (strace signal injection), not after it;
//   - an unwritable status file: recovery_status.json frozen stale, the CLI
//     must never answer clear for a record the summary does not cover;
//   - a death inside the reconcile's own `compose up`, held at the Docker
//     API (the apiCut interposer): the real Compose leftover and the moved
//     tag must not earn a no-effect credit;
//   - the settle window off (interrupted_settle = "0s"): nothing proves the
//     dead process's commands are over, so nothing is credited.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func e2eReq4Cases(t *testing.T, e *e2eEnv) []e2eNamedCase {
	return []e2eNamedCase{
		{"pv_killed_entering_audit", func() { e.caseProvenanceKilled(t, "pv_killed_entering_audit", "audit") }},
		{"pv_killed_entering_remove", func() { e.caseProvenanceKilled(t, "pv_killed_entering_remove", "remove") }},
		{"vis_status_file_frozen", func() { e.caseStatusFileFrozen(t, "vis_status_file_frozen") }},
		{"pv_journal_unwritable_no_gate", func() { e.caseJournalUnwritable(t, "pv_journal_unwritable_no_gate") }},
		{"ng_reconcile_cut_inside_up", func() { e.caseReconcileCutInsideUp(t, "ng_reconcile_cut_inside_up") }},
	}
}

// ── interrupted provenance transfer ──────────────────────────────────────────

// auditFileEntries counts op's agent:reconcile audit entries of kind suffix
// (":resumed", ":reconciled") with outcome, read from the file itself: the
// agent that wrote them is dead.
func (r *e2eRig) auditFileEntries(opID, suffix, outcome string) int {
	n := 0
	for _, line := range strings.Split(readFile(filepath.Join(r.state, "audit.jsonl")), "\n") {
		if strings.Contains(line, `"op_id":"`+opID+`"`) && strings.Contains(line, suffix+`"`) &&
			strings.Contains(line, `"outcome":"`+outcome+`"`) {
			n++
		}
	}
	return n
}

// killInsideTransfer starts a converge agent held at its first Docker read,
// attaches strace to every thread, and releases it. strace SIGKILLs the agent
// on ENTERING the first syscall of the step: the `:resumed` audit write
// ("audit": write on audit.jsonl, after installed.json is committed) or the
// record's unlink ("remove": after the audit entry). A fatal signal pending at
// syscall entry skips the syscall; the caller checks the durable state the
// kill left, so a kill on the wrong side of the step is a FAIL, never a PASS.
func (r *e2eRig) killInsideTransfer(opID, at string) error {
	p := r.newProc("pk", "converge", "2m")
	if err := os.WriteFile(filepath.Join(p.ctl, "block_on"), []byte("ps_before:1\n"), 0o600); err != nil {
		return err
	}
	r.startProc(p)
	r.a = p
	if !waitFile(filepath.Join(p.ctl, "blocked"), 2*time.Minute) {
		return errors.New("the reconcile never reached its first read")
	}
	path, set := filepath.Join(r.state, "audit.jsonl"), "write,writev,pwrite64"
	if at == "remove" {
		path, set = r.recordPath(opID), "unlink,unlinkat"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	pid := p.cmd.Process.Pid
	var serr lockedBuffer
	st := exec.CommandContext(ctx, "strace", "-f", "-qq", "-o", "/dev/null", "-p", strconv.Itoa(pid), // #nosec G204 -- harness-chosen arguments
		"-P", path, "-e", "trace="+set, "-e", "inject="+set+":signal=SIGKILL:when=1")
	st.Stderr = &serr
	if err := st.Start(); err != nil {
		return fmt.Errorf("strace: %w", err)
	}
	if !tracedAll(pid, 10*time.Second) {
		_ = st.Process.Kill()
		_ = st.Wait()
		return fmt.Errorf("strace did not attach to every thread: %s", serr.String())
	}
	if err := os.WriteFile(filepath.Join(p.ctl, "release"), []byte("1\n"), 0o600); err != nil {
		return err
	}
	werr := st.Wait() // strace exits when the tracee dies
	// strace exits when the tracee dies; an agent still alive after it means
	// strace stopped for another reason and the injected kill never fired.
	alive := procAlive(pid)
	r.killProc(p)
	if ctx.Err() != nil {
		return fmt.Errorf("the agent never reached the %s step (strace: %v %s)", at, werr, serr.String())
	}
	if alive {
		return fmt.Errorf("strace exited (%v %s) with the agent still running: no injected kill at the %s step", werr, serr.String(), at)
	}
	r.jcheck("after the kill inside the transfer")
	return nil
}

// procAlive reports whether pid is a live (not zombie) process.
func procAlive(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)) // #nosec G304 -- procfs
	if err != nil {
		return false
	}
	i := bytes.LastIndexByte(b, ')')
	return i >= 0 && i+2 < len(b) && b[i+2] != 'Z' && b[i+2] != 'X'
}

// tracedAll reports whether every thread of pid has a tracer.
func tracedAll(pid int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
		all := err == nil && len(tasks) > 0
		for _, tk := range tasks {
			b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/status", pid, tk.Name())) // #nosec G304 -- procfs
			all = all && bytes.Contains(b, []byte("TracerPid:")) && !bytes.Contains(b, []byte("TracerPid:\t0\n"))
		}
		if all {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// caseProvenanceKilled: the resumed gate passes and the transfer begins; the
// agent dies on entering the audit write (installed.json committed, no entry)
// or the record's unlink (entry written, record kept). The next start retires
// the record without a second gate, with the provenance and exactly one
// `:resumed` entry (ADR-0063 item 3 and item 4: a crash anywhere leaves the
// record or the committed file, or both, naming the same authority).
func (e *e2eEnv) caseProvenanceKilled(t *testing.T, name, at string) {
	reason, what := "gate_passed_not_retired", "SIGKILL entering the `:resumed` audit write (installed.json committed)"
	if at == "remove" {
		reason, what = "resumed_not_retired", "SIGKILL entering the record's unlink (`:resumed` entry written)"
	}
	again := xResumed(reason)
	res := &e2eResult{name: name, expected: what + "; then " + again.String()}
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
	if err := r.killInsideTransfer(opID, at); err != nil {
		res.err = err.Error()
		return
	}
	res.how += "; then the reconcile " + what
	// The audit kill fires on the first write to audit.jsonl after the attach.
	// When the agent took another branch first (a refusal inside the gate
	// window, audited at the end of its pass), that write was killed instead:
	// the scenario under test never happened, so nothing after it can be graded
	// against it. The unlink kill is filtered to the record's own path, so it
	// can only be the retirement: whatever state it finds is the agent's own
	// ordering, graded by the k1 checks (a retirement before the audit entry or
	// before the pass is a FAIL, never an ERROR).
	if at == "audit" {
		if why := r.killMissedBoundary(opID); why != "" {
			res.err = "the kill did not land at the audit step: " + why
			return
		}
	}
	res.prefix = "k1 "
	res.check("record kept", r.record(opID) != nil, "the record is on disk", fmt.Sprint(r.record(opID) != nil))
	wantEntries := 0
	if at == "remove" {
		wantEntries = 1
	}
	res.eq("`:resumed` entries left by the kill", strconv.Itoa(wantEntries), strconv.Itoa(r.auditFileEntries(opID, ":resumed", "succeeded")))
	assertInstalled(r, res, opID)
	r.assertCheckpointAt(res, opID, &e2eCkpt{step: "gate:target", result: "passed", image: "good", attempts: 2}, "the pass is durable")
	res.prefix = "r1 "
	o := r.restartConverge(opID, "2m")
	r.assertConvergeObs(res, opID, again, &o)
	assertInstalled(r, res, opID)
	res.eq("`:resumed` entries in all", "1", strconv.Itoa(o.audits["resumed:succeeded"]))
	r.killProc(r.a)
	res.prefix = ""
	if o.err == nil && o.retired {
		r.assertQuietRestart(res, opID)
	}
}

// killMissedBoundary says why the agent was not at the audit step when it
// died, or "" when it was: the resumed gate's pass is durable (the audit step
// follows it). The killed agent's last log lines say which branch it took.
func (r *e2eRig) killMissedBoundary(opID string) string {
	result := "no record"
	if rec := r.record(opID); rec != nil {
		result = "no checkpoint"
		if c, ok := rec["checkpoint"].(map[string]interface{}); ok {
			result = fmt.Sprintf("checkpoint %s result=%q", recStr(c, "step"), recStr(c, "result"))
			if recStr(c, "result") == "passed" {
				result = ""
			}
		}
	}
	if result == "" {
		return ""
	}
	tail := ""
	if r.a != nil && r.a.logs != nil {
		lines := strings.Split(strings.TrimSpace(r.a.logs.String()), "\n")
		if len(lines) > 6 {
			lines = lines[len(lines)-6:]
		}
		tail = "; agent log: " + strings.Join(lines, " | ")
	}
	return result + tail
}

// ── an unwritable journal ────────────────────────────────────────────────────

// caseJournalUnwritable: the journal directory is made immutable while the
// reconcile is held at its first Docker read, after the start's own counting.
// The resumed gate's checkpoint cannot be written ahead, so the gate is not
// run (a gate whose result could not be made durable would be run again by
// the next start without its count): resume_checkpoint_unwritable, Docker
// unchanged, the record still on disk. Once writable, the next start revalidates
// the gate (this start counted the record, so the evidence is stale) and adopts.
func (e *e2eEnv) caseJournalUnwritable(t *testing.T, name string) {
	kept := xp("resume_gate", "resume_checkpoint_unwritable", []string{}, "good", "good", false, "recovery_required", "")
	// r1 counted the record before the freeze, so the gate evidence is stale
	// at r2: revalidated (ADR-0063 Phase 3b), never reused.
	again := xResumed("target_gate_revalidated")
	res := &e2eResult{name: name, expected: "the journal directory immutable: " + kept.String() + "; writable again: " + again.String()}
	defer e.record(t, res)
	if err := e.reset(); err != nil {
		res.err = "reset: " + err.Error()
		return
	}
	r := newE2ERig(t, e, name)
	r.res = res
	r.start("converge", "2m")
	opID, how, err := r.crash("good", "ready@up_after:1")
	if err != nil {
		res.err = "crash: " + err.Error()
		return
	}
	res.how = how
	dir := filepath.Dir(r.recordPath(opID))
	defer func() { _ = chattr("-i", dir) }()
	res.prefix = "r1 "
	r.journalFrozen = true
	o, err := r.restartConvergeImmutable(opID, dir)
	if err != nil {
		res.err = err.Error()
		return
	}
	res.how += "; the journal directory made immutable during the reconcile"
	r.assertConvergeObs(res, opID, kept, &o)
	r.journalFrozen = false
	onDisk := "missing"
	if statOK(r.recordPath(opID)) {
		onDisk = "present"
	}
	res.eq("the record is kept", "present", onDisk)
	r.killProc(r.a)
	if err := chattr("-i", dir); err != nil {
		res.err = err.Error()
		return
	}
	res.prefix = "r2 "
	o = r.restartConverge(opID, "2m")
	r.assertConvergeObs(res, opID, again, &o)
	r.killProc(r.a)
	res.prefix = ""
	if o.err == nil && o.retired {
		r.assertQuietRestart(res, opID)
	}
}

// ── recovery_status.json frozen stale ────────────────────────────────────────

// caseStatusFileFrozen: the summary the agent published before an operation
// (clear, no record) is made immutable; the operation dies and the next start
// keeps the record. The agent cannot republish. GET /v1/status still reports
// it; `--recovery-status` must answer pending while the agent runs (the
// record is not covered by the stale summary) and recovery required once no
// agent accepts connections, never clear (ADR-0063 item 1 and item 4).
func (e *e2eEnv) caseStatusFileFrozen(t *testing.T, name string) {
	x := rrKeep("invalid_record_ref", "good", "prior")
	res := &e2eResult{name: name, expected: "recovery_status.json immutable (clear, published before the operation): " + x.String() +
		"; CLI pending (1) with the agent up, required (2) with it down"}
	defer e.record(t, res)
	if err := e.reset(); err != nil {
		res.err = "reset: " + err.Error()
		return
	}
	r := newE2ERig(t, e, name)
	r.res = res
	r.start("converge", "2m")
	path := filepath.Join(r.state, "recovery_status.json")
	if !waitFile(path, time.Minute) {
		res.err = "the agent never published recovery_status.json"
		return
	}
	before := readFile(path)
	defer func() { _ = chattr("-i", path) }()
	if err := chattr("+i", path); err != nil {
		res.err = err.Error()
		return
	}
	opID, how, err := r.crash("good", "up_before:1")
	if err != nil {
		res.err = "crash: " + err.Error()
		return
	}
	what, err := forgePriorRef(r, opID)
	if err != nil {
		res.err = err.Error()
		return
	}
	res.how = how + "; then " + what + "; recovery_status.json immutable since before the operation"
	r.statusFrozen = true
	res.prefix = "r1 "
	o := r.restartConverge(opID, "2m")
	r.assertConvergeObs(res, opID, x, &o)
	res.eq("FROZEN summary unchanged", before, readFile(path))
	code, out := r.recoveryStatusCLI(o.proc)
	res.check("FROZEN CLI with the agent up: pending, never clear", code == 1 && strings.Contains(out, "does not cover"),
		"exit 1, `record(s) the summary does not cover`", fmt.Sprintf("exit %d: %s", code, firstLineWith(out, "journal")))
	r.killProc(r.a)
	code, out = r.recoveryStatusCLI(o.proc)
	res.check("FROZEN CLI with the agent down: required", code == 2 && strings.Contains(out, "nobody will decide them"),
		"exit 2, `nobody will decide them`", fmt.Sprintf("exit %d: %s", code, firstLineWith(out, "journal")))
	res.prefix = ""
}

// recoveryStatusCLI runs `--recovery-status` with p's config.
func (r *e2eRig) recoveryStatusCLI(p *agentProc) (int, string) {
	if p == nil || p.cfgPath == "" {
		return -1, "no config"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, r.e.agentBin, "--recovery-status", "--config", p.cfgPath).CombinedOutput() // #nosec G204 -- harness-built binary and config
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return ee.ExitCode(), string(out)
	case err != nil:
		return -1, err.Error()
	}
	return 0, string(out)
}

// ── a death inside the reconcile's own compose up ────────────────────────────

// caseReconcileCutInsideUp: an upgrade dies inside its own `compose up`
// (Compose's created container left, no proxy running). The next start's
// reconcile restores the prior image: it moves the tag and runs `compose up`,
// and dies inside that `up` too (POST /containers/<id>/start held at the
// Docker API, process tree SIGKILLed): a real Compose leftover and a moved
// tag, from the agent's own cut attempt. That attempt must be charged, never
// credited, and the start after it must finish the restore: gated, verified,
// retired.
func (e *e2eEnv) caseReconcileCutInsideUp(t *testing.T, name string) {
	// The restore plan always retags to the recorded prior and then runs up,
	// also when the cut attempt already moved the tag (a no-op retag), as in
	// cl_upgrade_inside_up_restore_prior.
	x := xp("restore_prior", "stack_down_up_interrupted", []string{"tag:prior", "up"}, "prior", "prior", true, "done", "")
	x.tagThenUp = true
	res := &e2eResult{name: name, expected: "upgrade cut inside its up; reconcile cut inside its own up (attempts=1, not credited); then " + x.String()}
	defer e.record(t, res)
	if err := e.reset(); err != nil {
		res.err = "reset: " + err.Error()
		return
	}
	r := newE2ERig(t, e, name)
	r.res = res
	r.start("converge", "2m")
	opID, how, err := r.crashInsideUp(func(p *agentProc) (string, error) { return r.apply(p, "good") })
	if err != nil {
		res.err = "crash: " + err.Error()
		return
	}
	res.how = "upgrade " + how
	r.assertCutState(res, "good", "good")
	r.seq++
	p := r.newProc(fmt.Sprintf("a%d", r.seq), "converge", "2m")
	cut, err := r.newAPICut(p)
	if err != nil {
		res.err = "api cut: " + err.Error()
		return
	}
	r.startProc(p)
	r.a = p
	var id string
	select {
	case id = <-cut.hit:
	case <-time.After(5 * time.Minute):
		cut.close()
		res.err = "the reconcile's compose up never started the proxy; calls:\n" + strings.Join(p.calls(), "\n")
		return
	}
	n := killTree(p.cmd.Process.Pid)
	r.killProc(p)
	cut.close()
	r.jcheck("after the reconcile's cut")
	res.how += fmt.Sprintf("; then the reconcile killed inside its own compose up (POST /containers/%s/start held, %d processes SIGKILLed)", short(id), n)
	res.prefix = "k1 "
	cuts := r.mutating(p)
	res.eq("the cut attempt moved the tag and ran up", "[tag:prior,up]", "["+strings.Join(cuts, ",")+"]")
	// Counted directly: snap() describes one container and reports a second,
	// or a Docker error, only in Err, which must not read as "not running".
	running, perr := e.docker("ps", "-q", "--filter", "label=com.docker.compose.project="+e.project,
		"--filter", "label=com.docker.compose.service=proxy", "--filter", "status=running")
	res.check("no proxy running after the cut", perr == nil && strings.TrimSpace(running) == "",
		"0 running proxy containers", fmt.Sprintf("running=%q err=%v (%s)", strings.TrimSpace(running), perr, e.describe(e.snap())))
	rec := r.record(opID)
	res.eq("attempts after the cut", "1 begun, 1 open, 0 credited",
		fmt.Sprintf("%d begun, %d open, %d credited", recInt(rec, "reconcile_attempts"), recInt(rec, "reconcile_open"), recInt(rec, "reconcile_noeffect")))
	res.prefix = "r1 "
	o := r.restartConverge(opID, "2m")
	r.assertConvergeObs(res, opID, x, &o)
	res.check("the cut attempt was not credited", !strings.Contains(o.proc.logs.String(), "credited as an interruption"),
		"no `credited as an interruption` in the agent log", firstLineWith(o.proc.logs.String(), "credited"))
	// The durable record of the budget decision: a credit is written into the
	// `:reconciled` entry (credited_no_effect), so the log line is not the
	// only evidence.
	nRec, nCred := 0, 0
	for _, l := range strings.Split(readFile(filepath.Join(r.state, "audit.jsonl")), "\n") {
		if strings.Contains(l, `"op_id":"`+opID+`"`) && strings.Contains(l, `:reconciled"`) {
			nRec++
			if strings.Contains(l, `"credited_no_effect":true`) {
				nCred++
			}
		}
	}
	res.check("the cut attempt was not credited (audit)", nRec >= 1 && nCred == 0,
		">= 1 `:reconciled` entry, none credited_no_effect", fmt.Sprintf("%d entries, %d credited", nRec, nCred))
	r.killProc(r.a)
	res.prefix = ""
	if o.err == nil && o.retired {
		r.assertQuietRestart(res, opID)
	}
}

// statOK reports whether p exists.
func statOK(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
