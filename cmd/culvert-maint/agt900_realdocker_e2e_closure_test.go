//go:build agt900_e2e

package main

// agt900_realdocker_e2e_closure_test.go — the cl_ rows of the real-Docker e2e
// (test/agt900-e2e/run.sh, build tag agt900_e2e; the rig is
// agt900_realdocker_e2e_test.go's). They qualify the ADR-0062 closure on real
// Docker, in both execution modes and both image stores:
//
//   - gap 6: a standalone image rollback (POST /v1/rollbacks mode=image) journals
//     like an upgrade (standalone_rollback_journal.go) and a record past
//     `admitted` is decided as an upgrade record (reconcile_decision_v2.go). Each
//     crash point's expectation is the one of
//     TestStandaloneRollback_EveryCrashPointConverges; a legacy-shaped record
//     (still `admitted`, tag moved) is only reported
//     (TestStandaloneRollback_LegacyRecordStillOnlyReported);
//   - gap 8: restore and data rollback wait out the settle window before their
//     `compose down`, or end it early exactly as settle.go allows;
//   - the deferred-reconcile retry (startup_reconcile_retry.go): a record
//     deferred for docker_unavailable is decided again in the same agent
//     process once Docker answers, including the death-inside-up attribution
//     the deferral hands back;
//   - UPG-901 readiness classes in the agent's probe (internal/health) through
//     a real upgrade, with the fake proxy answering the classed /ready JSON;
//   - after every converged row, a second converge start changes nothing.
//
// The death inside the agent's own `compose up` is a real cut: the agent's
// docker calls go through a Docker API interposer (newAPICut) that forwards
// everything to the store's daemon except the POST /containers/<id>/start of
// the compose project's proxy container, which it holds; the harness then
// SIGKILLs the agent and every process below it (sudo, the shim, the docker
// CLI, the compose plugin), as the shipped unit's control-group kill does. The
// start never reaches dockerd, so Compose's recreate is left exactly where it
// was cut: the old container removed and its replacement `created` under the
// service's name, never started.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// clStandalone is one standalone-rollback crash row: an upgrade to good
// succeeded, then a rollback to prior (the other known-good image) is
// SIGKILLed at point.
type clStandalone struct {
	name   string
	point  string // a crashOp point, "verified" (polled) or "cut_up" (inside the rollback's compose up)
	phase  string // the record's phase right after the kill
	ckpt   *e2eCkpt
	resume e2eResume
	legacy bool // rewrite the record to the shape an agent before gap 6 leaves
	expect e2eExpect
}

func e2eClosureCases(t *testing.T, e *e2eEnv) []e2eNamedCase {
	srbPrior := standaloneX
	restore := standaloneX(xp("restore_prior", "stack_down_up_interrupted", []string{"tag:good", "up"}, "good", "good", true, "done", ""))
	restore.tagThenUp = true // restore_prior's plan: retag to the recorded prior, then `up`
	upRestore := xp("restore_prior", "stack_down_up_interrupted", []string{"tag:prior", "up"}, "prior", "prior", true, "done", "")
	upRestore.tagThenUp = true
	gateOpen := &e2eCkpt{step: "gate:target", image: "prior"}
	rows := []clStandalone{
		// (a) after the write-ahead barrier, before `docker tag`
		{name: "cl_srb_barrier_before_tag", point: "tag_before:1", phase: "restarting", ckpt: ckNone,
			expect: srbPrior(xp("noop", "already_on_prior", []string{}, "good", "good", true, "done", ""))},
		// (b) after `docker tag`, before `compose up`
		{name: "cl_srb_tag_moved_before_up", point: "up_before:1", phase: "restarting", ckpt: ckNone,
			expect: srbPrior(xp("realign", "tag_ahead_container_on_prior", []string{"tag:good"}, "good", "good", true, "done", ""))},
		// (c) inside its own `compose up`, Compose's created container left
		{name: "cl_srb_inside_own_up", point: "cut_up", phase: "restarting", ckpt: ckNone, expect: restore},
		// (d) inside the rollback's health gate: resume_interrupted_gate the
		// override false (reported), no key (#2162: on by default), true
		{name: "cl_srb_gate_resume_off", point: "ready@up_after:1", phase: "restarted", ckpt: gateOpen, resume: resumeOff,
			expect: srbPrior(rrKeep("target_live_ungated", "prior", "prior"))},
		{name: "cl_srb_gate_resume_default", point: "ready@up_after:1", phase: "restarted", ckpt: gateOpen,
			expect: srbPrior(xp("resume_gate", "target_gate_interrupted", []string{}, "prior", "prior", true, "done", ""))},
		{name: "cl_srb_gate_resume_on", point: "ready@up_after:1", phase: "restarted", ckpt: gateOpen, resume: resumeOn,
			expect: srbPrior(xp("resume_gate", "target_gate_interrupted", []string{}, "prior", "prior", true, "done", ""))},
		// (e) at `verified`, before the record's removal
		{name: "cl_srb_verified_adopt", point: "verified", phase: "verified",
			ckpt:   &e2eCkpt{step: "gate:target", result: "passed", image: "prior"},
			expect: srbPrior(xp("adopt", "verified_target_live", []string{}, "prior", "prior", true, "done", ""))},
		// (f) a legacy-shaped record: `admitted`, tag moved, no prior: reported
		{name: "cl_srb_legacy_admitted", point: "up_before:1", phase: "restarting", legacy: true,
			expect: srbPrior(rrKeep("rollback_target_partially_applied", "prior", "good"))},
	}
	out := make([]e2eNamedCase, 0, len(rows)+12)
	for _, c := range rows {
		c := c
		out = append(out, e2eNamedCase{c.name, func() { e.caseCLStandalone(t, c) }})
	}
	degraded, critical, advisory := e2eReadyDegraded, e2eReadyCritical, e2eReadyAdvisory
	out = append(out,
		e2eNamedCase{"cl_upgrade_inside_up_restore_prior", func() { e.caseCLUpgradeInsideUp(t, "cl_upgrade_inside_up_restore_prior", upRestore) }},
		e2eNamedCase{"cl_restore_waits_settle", func() { e.caseCLRestoreSettle(t, "cl_restore_waits_settle", false) }},
		e2eNamedCase{"cl_datarb_settle_early_end", func() { e.caseCLRestoreSettle(t, "cl_datarb_settle_early_end", true) }},
		e2eNamedCase{"cl_restore_deadline_config_refused", func() { e.caseCLSettleConfigRefused(t, "cl_restore_deadline_config_refused") }},
		e2eNamedCase{"cl_retry_realign", func() { e.caseCLRetry(t, "cl_retry_realign", retryTagAhead, xRealign) }},
		e2eNamedCase{"cl_retry_restore_prior", func() { e.caseCLRetry(t, "cl_retry_restore_prior", retryInsideUp, upRestore) }},
		e2eNamedCase{"cl_ready_degraded", func() {
			e.caseCLReady(t, "cl_ready_degraded", "200\n"+degraded, true, []string{"WARNING degraded: ca_expiry"}, []string{"update_check"})
		}},
		e2eNamedCase{"cl_ready_critical", func() {
			e.caseCLReady(t, "cl_ready_critical", "200\n"+critical, false, []string{"critical row(s) failing: policy_store"}, nil)
		}},
		e2eNamedCase{"cl_ready_advisory", func() {
			e.caseCLReady(t, "cl_ready_advisory", "200\n"+advisory, true, nil, []string{"WARNING", "update_check"})
		}},
		e2eNamedCase{"cl_ready_plain", func() {
			e.caseCLReady(t, "cl_ready_plain", "", true, []string{`ready_detail="200 200 OK after`}, []string{"WARNING", "critical row"})
		}},
	)
	return out
}

// ── the standalone rollback (gap 6) ──────────────────────────────────────────

// upgradeToGood: a fresh rig whose stack runs good after a successful upgrade,
// with a fresh converge agent started (empty journal) to take the rollback.
func (e *e2eEnv) upgradeToGood(t *testing.T, name string, res *e2eResult, resume e2eResume) (*e2eRig, error) {
	if err := e.reset(); err != nil {
		return nil, fmt.Errorf("reset: %w", err)
	}
	r := newE2ERig(t, e, name)
	r.res = res
	r.resume = resume
	p := r.start("converge", "2m")
	up, err := r.apply(p, "good")
	if err != nil {
		return nil, err
	}
	if op := p.waitOp(up, 4*time.Minute); op.State != "succeeded" {
		return nil, fmt.Errorf("the upgrade to good did not succeed: %s(%s)", op.State, op.FailureReason)
	}
	r.killProc(p)
	r.start("converge", "2m")
	return r, nil
}

func (r *e2eRig) beginRollbackToPrior(p *agentProc) (string, error) {
	return r.rollback(p, "image", "prior")
}

// crashRollback kills the rollback at point.
func (r *e2eRig) crashRollback(point string) (string, string, error) {
	switch point {
	case "verified":
		return r.crashOpOnVerified(r.beginRollbackToPrior)
	case "cut_up":
		return r.crashInsideUp(r.beginRollbackToPrior)
	}
	return r.crashOp(r.beginRollbackToPrior, point)
}

func (e *e2eEnv) caseCLStandalone(t *testing.T, c clStandalone) {
	res := &e2eResult{name: c.name, expected: fmt.Sprintf("rollback good->prior killed at %s (record %s); restart: %s", c.point, c.phase, c.expect)}
	if c.legacy {
		res.expected = "rollback killed at " + c.point + ", record rewritten to the pre-gap-6 shape (admitted, no prior); restart: " + c.expect.String()
	}
	if c.expect.retired {
		res.expected += "; second start: no change"
	}
	defer e.record(t, res)
	var r *e2eRig
	var opID, how string
	var err error
	for attempt := 1; attempt <= 6; attempt++ { // only the polled `verified` kill can miss
		res.checks = nil
		if r, err = e.upgradeToGood(t, c.name, res, c.resume); err != nil {
			res.err = err.Error()
			return
		}
		opID, how, err = r.crashRollback(c.point)
		if !errors.Is(err, errMissedWindow) {
			if attempt > 1 {
				how += fmt.Sprintf(", attempt %d", attempt)
			}
			break
		}
	}
	if err != nil {
		res.err = "crash: " + err.Error()
		return
	}
	res.how = "upgrade to good succeeded; rollback to prior " + how
	rec := r.record(opID)
	res.eq("crash record", "rollbacks.create/image/"+c.phase+" target=prior prior=good/good",
		fmt.Sprintf("%s/%s/%s target=%s prior=%s/%s", recStr(rec, "kind"), recStr(rec, "mode"), recStr(rec, "phase"),
			r.roleOfRef(recStr(rec, "target_ref")), e.roleOfID(recStr(rec, "prior_image_id")), r.roleOfRef(recStr(rec, "prior_ref"))))
	r.assertCheckpoint(res, opID, c.ckpt)
	if c.point == "cut_up" {
		r.assertCutState(res, "prior", "prior")
	}
	if c.legacy {
		note, lerr := r.legacyRecord(opID)
		if lerr != nil {
			res.err = "legacy: " + lerr.Error()
			return
		}
		res.how += "; then " + note
	}
	o := r.restartConverge(opID, "2m")
	r.assertConvergeObs(res, opID, c.expect, &o)
	r.assertOpAudit(res, opID, "rollbacks.create", c.expect)
	r.killProc(r.a)
	if c.expect.retired {
		r.assertQuietRestart(res, opID)
	}
}

// legacyRecord rewrites the record to what an agent before gap 6 leaves: phase
// admitted, the target only (no prior, no target id, no checkpoint, no intent).
// The phase history is reset for it: the rewrite stands for another agent.
func (r *e2eRig) legacyRecord(opID string) (string, error) {
	m := r.record(opID)
	if m == nil {
		return "", errors.New("no record")
	}
	keep := map[string]bool{"op_id": true, "kind": true, "mode": true, "actor": true, "started_at": true, "updated_at": true,
		"target_ref": true, "target_digest": true}
	out := map[string]interface{}{}
	var dropped []string
	for k, v := range m {
		if keep[k] {
			out[k] = v
		} else if k != "phase" {
			dropped = append(dropped, k)
		}
	}
	out["phase"] = "admitted"
	sort.Strings(dropped)
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(r.recordPath(opID), b, 0o600); err != nil {
		return "", err
	}
	if r.e.mode == modeSudoers {
		_ = os.Chown(r.recordPath(opID), r.e.uid, r.e.gid)
	}
	delete(r.hist, opID)
	return "record rewritten to phase admitted without " + strings.Join(dropped, ","), nil
}

// crashOpOnVerified is crashOnVerified for any operation.
func (r *e2eRig) crashOpOnVerified(begin func(p *agentProc) (string, error)) (string, string, error) {
	p := r.a
	opID, err := begin(p)
	if err != nil {
		return "", "", err
	}
	path := r.recordPath(opID)
	needle := []byte(`"phase": "verified"`)
	deadline := time.Now().Add(4 * time.Minute)
	nextOpCheck := time.Now()
	for time.Now().Before(deadline) {
		b, rerr := os.ReadFile(path) // #nosec G304 -- harness-owned dir
		if rerr == nil && strings.Contains(string(b), string(needle)) {
			_ = p.cmd.Process.Signal(syscall.SIGKILL)
			r.killProc(p)
			if m := r.record(opID); m != nil && recStr(m, "phase") == "verified" && recStr(m, "terminal_outcome") == "" { // not yet ended (slice 1)
				r.jcheck("after the crash")
				return opID, "SIGKILL on journal phase verified (polled)", nil
			}
			return opID, "", errMissedWindow
		}
		if time.Now().After(nextOpCheck) {
			nextOpCheck = time.Now().Add(100 * time.Millisecond)
			var op opView
			if code, _ := p.get("/v1/operations/"+opID, &op); code == http.StatusOK && (op.State == "succeeded" || op.State == "failed") {
				r.killProc(p)
				return opID, "", errMissedWindow
			}
		}
	}
	return opID, "", errors.New("never reached phase verified")
}

// assertOpAudit: the interrupted op's own audit trail. One `started`, one
// failed(agent_restart_interrupted), and for a retired record exactly one
// succeeded `:reconciled` (or `:resumed`) entry of the reconcile; a kept one
// has none.
func (r *e2eRig) assertOpAudit(res *e2eResult, opID, kind string, x e2eExpect) {
	var trail []string
	started, interrupted, reconciled, resumed := 0, 0, 0, 0
	for _, l := range strings.Split(readFile(filepath.Join(r.state, "audit.jsonl")), "\n") {
		var ev struct {
			Actor         string `json:"actor"`
			Kind          string `json:"kind"`
			Outcome       string `json:"outcome"`
			OpID          string `json:"op_id"`
			FailureReason string `json:"failure_reason"`
		}
		if json.Unmarshal([]byte(l), &ev) != nil || ev.OpID != opID {
			continue
		}
		trail = append(trail, ev.Kind+":"+ev.Outcome)
		switch {
		case ev.Kind == kind && ev.Outcome == "started":
			started++
		case ev.Kind == kind && ev.Outcome == "failed" && ev.FailureReason == "agent_restart_interrupted":
			interrupted++
		case ev.Kind == kind+":reconciled" && ev.Outcome == "succeeded" && ev.Actor == AuditActorReconcileForE2E:
			reconciled++
		case ev.Kind == kind+":resumed" && ev.Outcome == "succeeded" && ev.Actor == AuditActorReconcileForE2E:
			resumed++
		}
	}
	want := "started=1 interrupted=1 reconciled=0 resumed=0"
	switch {
	case x.retired && x.decision == "resume_gate":
		want = "started=1 interrupted=1 reconciled=0 resumed=1"
	case x.retired:
		want = "started=1 interrupted=1 reconciled=1 resumed=0"
	}
	got := fmt.Sprintf("started=%d interrupted=%d reconciled=%d resumed=%d", started, interrupted, reconciled, resumed)
	if got != want {
		got += " (" + strings.Join(trail, " ") + ")"
	}
	res.check("audit trail of the op", strings.HasPrefix(got, want) && len(got) == len(want), want, got)
}

// AuditActorReconcileForE2E is server.AuditActorReconcile.
const AuditActorReconcileForE2E = "agent:reconcile"

// journalDigest names every record file and its content.
func (r *e2eRig) journalDigest() string {
	ents, _ := os.ReadDir(filepath.Join(r.state, "reconcile"))
	var parts []string
	for _, en := range ents {
		if !strings.HasSuffix(en.Name(), ".json") {
			continue
		}
		sum := sha256.Sum256([]byte(readFile(filepath.Join(r.state, "reconcile", en.Name()))))
		parts = append(parts, en.Name()+"="+hex.EncodeToString(sum[:4]))
	}
	if len(parts) == 0 {
		return "<empty>"
	}
	return strings.Join(parts, ",")
}

// reconciledEntries counts every `:reconciled` / `:resumed` audit line of opID.
func (r *e2eRig) reconciledEntries(opID string) int {
	n := 0
	for _, l := range strings.Split(readFile(filepath.Join(r.state, "audit.jsonl")), "\n") {
		if strings.Contains(l, `"op_id":"`+opID+`"`) && (strings.Contains(l, `:reconciled"`) || strings.Contains(l, `:resumed"`)) {
			n++
		}
	}
	return n
}

// assertQuietRestart (E): after a converged record, one more converge start
// makes no Docker mutation, leaves the journal as it was and audits nothing
// more for the op.
func (r *e2eRig) assertQuietRestart(res *e2eResult, opID string) {
	e := r.e
	res.prefix = "E "
	defer func() { res.prefix = "" }()
	before, jb, ab := e.snap(), r.journalDigest(), r.reconciledEntries(opID)
	p := r.start("converge", "2m")
	v, _, err := p.waitReconcile(e2eReconcTO)
	if err != nil {
		res.check("second start: reconcile finished", false, "finished", err.Error())
		r.killProc(p)
		return
	}
	after := e.snap()
	st := v.Reconcile.State + fmt.Sprintf(" %d record(s)", len(v.Reconcile.Records))
	res.eq("second start: docker changes", "[]", "["+strings.Join(r.mutating(p), ",")+"]")
	res.check("second start: Docker unchanged", after.ContainerID == before.ContainerID && after.Image == before.Image &&
		after.Tag == before.Tag && after.Status == before.Status, e.describe(before)+" id="+short(before.ContainerID),
		e.describe(after)+" id="+short(after.ContainerID))
	res.eq("second start: journal unchanged", jb, r.journalDigest())
	res.eq("second start: reconcile", "done 0 record(s)", st)
	res.eq("second start: audit entries of the op", strconv.Itoa(ab), strconv.Itoa(r.reconciledEntries(opID)))
	if len(p.calls()) > 0 {
		r.privCheck(res, p, "second start")
	}
	r.jcheck("after the second start")
	r.killProc(p)
}

// ── the cut inside `compose up` ──────────────────────────────────────────────

// apiCut is a Docker API interposer for one agent process: everything is
// forwarded to the store's daemon, except POST /containers/<id>/start of the
// project's proxy container, which is held and never forwarded.
type apiCut struct {
	sock, ctlFile, project string
	ln                     net.Listener
	srv                    *http.Server
	real                   *http.Client
	hit                    chan string
	done                   chan struct{}
	closeOnce              sync.Once
}

var startPathRE = regexp.MustCompile(`^(/v[0-9.]+)?/containers/([^/]+)/start$`)

func (r *e2eRig) newAPICut(p *agentProc) (*apiCut, error) {
	realSock := strings.TrimPrefix(r.e.host, "unix://")
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", realSock)
	}
	tr := &http.Transport{DialContext: dial, DisableCompression: true}
	c := &apiCut{sock: filepath.Join(r.dir, "api-"+filepath.Base(p.ctl)+".sock"), ctlFile: filepath.Join(p.ctl, "api_sock"),
		project: r.e.project, real: &http.Client{Transport: tr, Timeout: 20 * time.Second},
		hit: make(chan string, 1), done: make(chan struct{})}
	ln, err := net.Listen("unix", c.sock)
	if err != nil {
		return nil, err
	}
	c.ln = ln
	rp := &httputil.ReverseProxy{
		Director:      func(q *http.Request) { q.URL.Scheme, q.URL.Host = "http", "docker" },
		Transport:     tr,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
	}
	c.srv = &http.Server{ReadHeaderTimeout: 30 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if c.holdProxyStart(q) {
			return
		}
		rp.ServeHTTP(w, q)
	})}
	go func() { _ = c.srv.Serve(ln) }()
	if err := os.WriteFile(c.ctlFile, []byte(c.sock+"\n"), 0o600); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

// holdProxyStart holds a start of the proxy container until its client is gone
// (killed with the agent) or the cut is closed. It never forwards it.
func (c *apiCut) holdProxyStart(q *http.Request) bool {
	m := startPathRE.FindStringSubmatch(q.URL.Path)
	if q.Method != http.MethodPost || m == nil || !c.isProxy(q.Context(), m[2]) {
		return false
	}
	select {
	case c.hit <- m[2]:
	default:
	}
	select {
	case <-q.Context().Done():
	case <-c.done:
	}
	return true
}

func (c *apiCut) isProxy(ctx context.Context, id string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/"+id+"/json", http.NoBody)
	if err != nil {
		return false
	}
	resp, err := c.real.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	var v struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if json.NewDecoder(resp.Body).Decode(&v) != nil {
		return false
	}
	return v.Config.Labels["com.docker.compose.service"] == "proxy" && v.Config.Labels["com.docker.compose.project"] == c.project &&
		v.Config.Labels["com.docker.compose.oneoff"] != "True"
}

func (c *apiCut) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = os.Remove(c.ctlFile)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.srv.Shutdown(ctx)
		_ = c.srv.Close()
		_ = os.Remove(c.sock)
	})
}

// descendantsOf lists every process below root.
func descendantsOf(root int) []int {
	ents, _ := os.ReadDir("/proc")
	parent := map[int]int{}
	for _, en := range ents {
		pid, err := strconv.Atoi(en.Name())
		if err != nil {
			continue
		}
		st := readFile("/proc/" + en.Name() + "/stat")
		i := strings.LastIndexByte(st, ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(st[i+1:])
		if len(f) < 2 {
			continue
		}
		if ppid, err := strconv.Atoi(f[1]); err == nil {
			parent[pid] = ppid
		}
	}
	var out []int
	for pid := range parent {
		q := parent[pid]
		for hops := 0; q > 1 && hops < 64; hops++ {
			if q == root {
				out = append(out, pid)
				break
			}
			q = parent[q]
		}
	}
	return out
}

// killTree is the unit's control-group kill: freeze the agent and every process
// below it, then SIGKILL them all.
func killTree(root int) int {
	for round := 0; round < 3; round++ {
		for _, pid := range append([]int{root}, descendantsOf(root)...) {
			_ = syscall.Kill(pid, syscall.SIGSTOP)
		}
	}
	all := append([]int{root}, descendantsOf(root)...)
	for _, pid := range all {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	return len(all)
}

// crashInsideUp begins the operation on the rig's agent with its docker calls
// through an apiCut, and kills the agent (and its process tree) the moment its
// `compose up` asks dockerd to start the recreated proxy container.
func (r *e2eRig) crashInsideUp(begin func(p *agentProc) (string, error)) (string, string, error) {
	p := r.a
	cut, err := r.newAPICut(p)
	if err != nil {
		return "", "", fmt.Errorf("api cut: %w", err)
	}
	defer cut.close()
	opID, err := begin(p)
	if err != nil {
		return "", "", err
	}
	var id string
	select {
	case id = <-cut.hit:
	case <-time.After(5 * time.Minute):
		return opID, "", fmt.Errorf("the agent's compose up never started the proxy; calls:\n%s\nagent:\n%s", strings.Join(p.calls(), "\n"), p.logs.String())
	}
	upRunning := false
	for _, l := range p.calls() {
		if composeSub(strings.Fields(l)) == "up" {
			upRunning = true
		}
	}
	n := killTree(p.cmd.Process.Pid)
	r.killProc(p)
	cut.close()
	r.jcheck("after the crash")
	if !upRunning {
		return opID, "", errors.New("the held start did not come from the agent's compose up")
	}
	return opID, fmt.Sprintf("killed inside its own compose up (POST /containers/%s/start held, %d processes SIGKILLed)", short(id), n), nil
}

// assertCutState: what the cut leaves. No proxy container runs; Compose's
// replacement is `created` on the image the operation was moving to; the tag
// is on it.
func (r *e2eRig) assertCutState(res *e2eResult, tag, created string) {
	s := r.e.snap()
	res.eq("Docker after the cut", fmt.Sprintf("tag=%s run=%s(created)", tag, created), r.e.describe(s)+errSuffix(s.Err))
}

func errSuffix(s string) string {
	if s == "" {
		return ""
	}
	return " err=" + s
}

// caseCLUpgradeInsideUp: an upgrade killed inside its own `compose up`
// (ADR-0062 slice 4's positive case, on real Docker): the next converge start
// restores the prior image, gated and verified, and retires the record.
func (e *e2eEnv) caseCLUpgradeInsideUp(t *testing.T, name string, x e2eExpect) {
	res := &e2eResult{name: name, expected: "upgrade killed inside its compose up (created container left); restart: " + x.String() + "; second start: no change"}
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
	o := r.restartConverge(opID, "2m")
	r.assertConvergeObs(res, opID, x, &o)
	r.assertOpAudit(res, opID, "upgrades.apply", x)
	r.killProc(r.a)
	r.assertQuietRestart(res, opID)
}

// ── restore and data rollback wait out the settle window (gap 8) ─────────────

const clSettle = 45 * time.Second

// caseCLRestoreSettle: an earlier agent process died with a `compose up`
// unfinished (its marker names exactly `compose up`), then an off-mode agent
// with interrupted_settle = 45s starts and is asked for a restore.
//
//	dataRollback=false: restore.commit with the proxy running. `compose down`
//	  must not run before the window has passed (start + 45s): no early end,
//	  because a running proxy may be the container a stale stop names.
//	dataRollback=true: data rollback with the proxy stopped. The window may be
//	  ended early (settle.go onlyPredecessorPending: the marker names only
//	  `compose up`, and two reads show no proxy container): `compose down`
//	  runs before the window, after the early-end note.
//
// In both, the read-only preflight runs before the wait, and the restore then
// completes (the fake cli restores nothing).
func (e *e2eEnv) caseCLRestoreSettle(t *testing.T, name string, dataRollback bool) {
	exp := fmt.Sprintf("marker names compose up; restore.commit, proxy running: dry-run before, compose down >= %s after the agent start (no early end), op succeeded", clSettle)
	if dataRollback {
		exp = fmt.Sprintf("marker names compose up; data rollback, proxy stopped: early end (2 reads, no proxy), compose down < %s after start, op succeeded", clSettle)
	}
	res := &e2eResult{name: name, expected: exp}
	defer e.record(t, res)
	r, err := e.upgradeToGood(t, name, res, resumeDefault)
	if err != nil {
		res.err = err.Error()
		return
	}
	// A standalone rollback to prior killed after its `compose up` returned and
	// before the agent saw it: its marker (only `compose up`) stays on disk.
	_, how, err := r.crashOp(r.beginRollbackToPrior, "up_after:1")
	if err != nil {
		res.err = "crash: " + err.Error()
		return
	}
	res.how = "upgrade to good, then a rollback to prior " + how
	marker := readFile(filepath.Join(r.state, "mutation", "pending.json"))
	var mk struct {
		Commands []string `json:"commands"`
	}
	_ = json.Unmarshal([]byte(marker), &mk)
	res.eq("marker left by the dead agent", "[compose up]", "["+strings.Join(mk.Commands, ",")+"]")
	if dataRollback {
		s := e.snap()
		if _, err := e.docker("stop", s.ContainerID); err != nil {
			res.err = err.Error()
			return
		}
		res.how += "; proxy container stopped"
	}
	r.cfgExtra = fmt.Sprintf("interrupted_settle = %q\n", clSettle.String())
	p := r.newProc("rs", "off", "2m")
	r.cfgExtra = ""
	if err := os.WriteFile(filepath.Join(p.ctl, "block_on"), []byte("down_before:1\n"), 0o600); err != nil {
		res.err = err.Error()
		return
	}
	t0 := time.Now()
	r.startProc(p)
	r.a = p
	var opID string
	if dataRollback {
		opID, err = r.rollback(p, "data", "")
	} else {
		var op opView
		code, perr := p.post("/v1/restores/commit", map[string]interface{}{"path": "/backup/agt900-e2e.tar.gz", "mode": "full"}, &op)
		if perr != nil || code != http.StatusAccepted {
			err = fmt.Errorf("restore: HTTP %d %v", code, perr)
		}
		opID = op.OpID
	}
	if err != nil {
		res.err = err.Error()
		return
	}
	var tDry, tDown time.Duration
	deadline := time.Now().Add(4 * time.Minute)
	for time.Now().Before(deadline) {
		if tDry == 0 {
			for _, l := range p.calls() {
				if strings.Contains(l, " --restore ") && !strings.Contains(l, "--confirm") {
					tDry = time.Since(t0)
				}
			}
		}
		if _, err := os.Stat(filepath.Join(p.ctl, "blocked")); err == nil {
			tDown = time.Since(t0)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if tDown == 0 {
		res.err = "compose down was never reached; calls:\n" + strings.Join(p.calls(), "\n")
		return
	}
	if err := os.WriteFile(filepath.Join(p.ctl, "release"), []byte("1\n"), 0o600); err != nil {
		res.err = err.Error()
		return
	}
	op := p.waitOp(opID, 5*time.Minute)
	logs := r.opLogs(p, opID)
	after := e.snap()
	res.observed = fmt.Sprintf("dry-run at %s, compose down at %s after start; op %s(%s); %s", tDry.Round(100*time.Millisecond),
		tDown.Round(100*time.Millisecond), op.State, op.FailureReason, e.describe(after))
	res.check("read-only preflight before the wait", tDry > 0 && tDry < clSettle && tDry < tDown, fmt.Sprintf("dry-run < %s", clSettle), tDry.String())
	if dataRollback {
		res.check("compose down after the early end", tDown < clSettle && strings.Contains(logs, "settle: no proxy container is running"),
			fmt.Sprintf("down < %s, stop_stack notes `settle: no proxy container is running`", clSettle),
			fmt.Sprintf("down at %s, note present=%v", tDown, strings.Contains(logs, "settle: no proxy container is running")))
	} else {
		res.check("compose down not inside the settle window", tDown >= clSettle && strings.Contains(logs, "settle: waited"),
			fmt.Sprintf("down >= %s after start, stop_stack notes `settle: waited`", clSettle),
			fmt.Sprintf("down at %s, note present=%v", tDown, strings.Contains(logs, "settle: waited")))
	}
	var seq []string
	for _, l := range p.calls() {
		f := strings.Fields(l)
		switch sub := composeSub(f); {
		case sub == "down" || sub == "up":
			seq = append(seq, sub)
		case sub == "run" && strings.Contains(l, "--confirm"):
			seq = append(seq, "commit")
		}
	}
	res.eq("stop / commit / start", "[down,commit,up]", "["+strings.Join(seq, ",")+"]")
	res.eq("op", "succeeded()", op.State+"("+op.FailureReason+")")
	res.eq("Docker after", "tag=prior run=prior(running,ready)", e.describe(after))
	r.privCheck(res, p, "restore")
	r.jcheck("after the restore")
	r.killProc(p)
}

// opLogs is GET /v1/operations/<id>/logs.
func (r *e2eRig) opLogs(p *agentProc, opID string) string {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://agent/v1/operations/"+opID+"/logs", http.NoBody)
	if err != nil {
		return ""
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// caseCLSettleConfigRefused: "a restore whose deadline ends inside the window"
// needs an operation deadline shorter than what is left of the window, and the
// window starts no later than the operation. config.parseInterruptedSettle
// refuses interrupted_settle >= operation_timeout, so on a validly configured
// agent the deadline always ends after the window. This row shows the agent
// refusing such a configuration at start (exit non-zero, naming the setting,
// no Docker call); the in-window deadline itself is unit evidence
// (TestRestore_SettleCutShortStopsNothing, internal/server).
func (e *e2eEnv) caseCLSettleConfigRefused(t *testing.T, name string) {
	res := &e2eResult{name: name, expected: "operation_timeout 60s, interrupted_settle 75s: the agent refuses to start, names interrupted_settle, no docker call"}
	defer e.record(t, res)
	r := newE2ERig(t, e, name)
	r.res = res
	r.opTimeout = "60s"
	r.cfgExtra = "interrupted_settle = \"75s\"\n"
	p := r.newProc("cfg", "converge", "2m")
	if err := p.cmd.Start(); err != nil {
		res.err = err.Error()
		return
	}
	exited := make(chan error, 1)
	go func() { exited <- p.cmd.Wait() }()
	var werr error
	select {
	case werr = <-exited:
	case <-time.After(30 * time.Second):
		_ = p.cmd.Process.Kill()
		werr = <-exited
		res.check("agent refuses the configuration", false, "exits", "still running after 30s")
	}
	out := p.logs.String()
	res.observed = fmt.Sprintf("exit=%v output=%q", werr, strings.TrimSpace(out))
	res.check("agent exits non-zero", werr != nil, "non-zero exit", fmt.Sprint(werr))
	res.check("refusal names interrupted_settle and operation_timeout", strings.Contains(out, "interrupted_settle") && strings.Contains(out, "operation_timeout"),
		"names both settings", out)
	res.eq("docker calls", "0", strconv.Itoa(len(p.calls())))
}

// ── the deferred-reconcile retry ─────────────────────────────────────────────

// caseCLRetry: Docker is unreachable when a converge agent starts on a record
// that needs a change (the private dockerd is stopped). The startup pass
// defers (docker_unavailable) and changes nothing; dockerd is started again;
// the SAME agent process decides the record again in a reconcile.startup
// retry operation and converges it exactly once, without a restart.
//
//	retryTagAhead: the upgrade was killed with the tag ahead (realign).
//	retryInsideUp: the upgrade was killed inside its own compose up (created
//	  container left, nothing running): restore_prior, which needs the
//	  death-inside-up attribution the deferral handed back.
//	retryGate: the upgrade was killed inside its health gate (restarted, an
//	  open gate:target checkpoint): the retry resumes that gate (#2162:
//	  resume_interrupted_gate is on by default), exactly once.
func (e *e2eEnv) caseCLRetry(t *testing.T, name string, kind e2eRetryKind, x e2eExpect) {
	insideUp := kind == retryInsideUp
	res := &e2eResult{name: name, expected: "dockerd stopped at start: defer/docker_unavailable, no change; dockerd back: the same process retries (reconcile.startup retry) -> " +
		x.String() + "; second start: no change"}
	defer e.record(t, res)
	daemonDown := false
	defer func() {
		if daemonDown {
			_ = e.daemon(e.dockerdStart)
		}
	}()
	if err := e.reset(); err != nil {
		res.err = "reset: " + err.Error()
		return
	}
	r := newE2ERig(t, e, name)
	r.res = res
	r.start("converge", "2m")
	var opID, how string
	var err error
	switch kind {
	case retryInsideUp:
		opID, how, err = r.crashInsideUp(func(p *agentProc) (string, error) { return r.apply(p, "good") })
	case retryGate:
		opID, how, err = r.crash("good", "ready@up_after:1")
	default:
		opID, how, err = r.crash("good", "up_before:1")
	}
	if err != nil {
		res.err = "crash: " + err.Error()
		return
	}
	res.how = "upgrade " + how
	if insideUp {
		r.assertCutState(res, "good", "good")
	}
	var o restartObs
	o.before = e.snap()
	o.recBefore = r.record(opID)
	if err := e.daemon(e.dockerdStop); err != nil {
		res.err = err.Error()
		return
	}
	daemonDown = true
	res.how += "; dockerd stopped, agent started"
	p := r.start("converge", "2m")
	pid := p.cmd.Process.Pid
	v1, _, err := p.waitReconcile(4 * time.Minute)
	if err != nil {
		res.err = err.Error()
		return
	}
	op1 := v1.Reconcile.OpID
	res.prefix = "d "
	res.eq("docker down: reconcile", "deferred defer/docker_unavailable:deferred", v1.Reconcile.State+" "+recordOf(v1, opID))
	res.eq("docker down: docker changes", "[]", "["+strings.Join(r.mutating(p), ",")+"]")
	rec := r.record(opID)
	_, counted := rec["reconcile_attempts"]
	res.check("docker down: record kept, no attempt counted", rec != nil && !counted, "kept, no reconcile_attempts",
		fmt.Sprintf("kept=%v attempts=%v", rec != nil, rec["reconcile_attempts"]))
	r.jcheck("after the deferral (dockerd down)")
	if err := e.daemon(e.dockerdStart); err != nil {
		res.err = err.Error()
		return
	}
	daemonDown = false
	if !insideUp {
		if err := e.waitReady(90 * time.Second); err != nil {
			res.err = "after dockerd start: " + err.Error()
			return
		}
	}
	back := e.snap()
	res.check("dockerd back: Docker as before", back.Image == o.before.Image && back.Tag == o.before.Tag && back.ContainerID == o.before.ContainerID &&
		back.Status == o.before.Status, e.describe(o.before), e.describe(back))
	res.how += "; dockerd started again after the deferral"
	// The retry: first wake 30s after the startup pass, doubling to 5m.
	// One status read per poll, decoded twice: the typed view decides, and the
	// raw object keeps the fields assertVisibility reads (`recovery`) from the
	// same snapshot.
	var v2 reconcileView
	var raw2 map[string]json.RawMessage
	deadline := time.Now().Add(7 * time.Minute)
	for time.Now().Before(deadline) {
		v2, raw2 = reconcileView{}, nil
		if code, _ := p.get("/v1/status", &raw2); code == http.StatusOK && decodeRaw(raw2, &v2) == nil && v2.Reconcile != nil &&
			v2.Reconcile.OpID != op1 && v2.Reconcile.State != "in_progress" && v2.Reconcile.State != "not_started" {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	res.prefix = ""
	if v2.Reconcile == nil || v2.Reconcile.OpID == op1 {
		res.check("retry ran in the same process", false, "a second reconcile.startup operation", "none within 7m")
		o.view = v2
		r.observe(p, opID, &o)
		res.observed = fmt.Sprintf("no retry; record %s; actions=[%s]", recordOf(v1, opID), strings.Join(o.mutating, ","))
		r.killProc(p)
		return
	}
	o.view, o.raw = v2, raw2
	r.observe(p, opID, &o)
	alive := p.cmd.ProcessState == nil && syscall.Kill(pid, 0) == nil
	res.check("retry ran in the same process", alive && v2.Reconcile.OpID != op1, "same pid, a second reconcile.startup operation",
		fmt.Sprintf("pid %d alive=%v first=%s retry=%s", pid, alive, short(op1), short(v2.Reconcile.OpID)))
	r.jcheck("after the retry")
	r.assertConvergeObs(res, opID, x, &o)
	res.observed += fmt.Sprintf(" [startup pass %s deferred, retry %s]", short(op1), short(v2.Reconcile.OpID))
	r.assertRetryAudit(res, op1, v2.Reconcile.OpID)
	r.assertOpAudit(res, opID, "upgrades.apply", x)
	r.killProc(p)
	if x.retired {
		r.assertQuietRestart(res, opID)
	}
}

// e2eRetryKind is the interrupted record a caseCLRetry row defers and retries.
type e2eRetryKind int

const (
	retryTagAhead e2eRetryKind = iota
	retryInsideUp
	retryGate
)

// assertRetryAudit: the startup pass is audited started -> failed
// (recovery_required: deferred), the retry as its own reconcile.startup
// operation with params.retry, started -> succeeded.
func (r *e2eRig) assertRetryAudit(res *e2eResult, first, retry string) {
	got := map[string][]string{}
	retryParam := false
	for _, l := range strings.Split(readFile(filepath.Join(r.state, "audit.jsonl")), "\n") {
		var ev struct {
			Kind          string                 `json:"kind"`
			Outcome       string                 `json:"outcome"`
			OpID          string                 `json:"op_id"`
			FailureReason string                 `json:"failure_reason"`
			Params        map[string]interface{} `json:"params"`
		}
		if json.Unmarshal([]byte(l), &ev) != nil || ev.Kind != "reconcile.startup" || (ev.OpID != first && ev.OpID != retry) {
			continue
		}
		s := ev.Outcome
		if ev.FailureReason != "" {
			s += "(" + ev.FailureReason + ")"
		}
		got[ev.OpID] = append(got[ev.OpID], s)
		if ev.OpID == retry && ev.Outcome == "started" && ev.Params["retry"] == true {
			retryParam = true
		}
	}
	res.eq("audit: startup pass", "started,failed(recovery_required)", strings.Join(got[first], ","))
	res.eq("audit: retry operation", "started,succeeded retry=true", strings.Join(got[retry], ",")+" retry="+strconv.FormatBool(retryParam))
}

// ── UPG-901 readiness classes through a real upgrade ─────────────────────────

// caseCLReady: an upgrade to good while good's /ready answers classed (a file
// in /ctl; "" = the plain-text body the fake proxy always served). ok: the
// upgrade succeeds (tag and container on good); else the gate fails and the
// inline rollback puts the prior back. want/notWant are substrings of the
// operation log.
func (e *e2eEnv) caseCLReady(t *testing.T, name, classed string, ok bool, want, notWant []string) {
	exp := "op succeeded, tag=good run=good"
	if !ok {
		exp = "op failed(health_failed) + inline rollback succeeded, tag=prior run=prior"
	}
	if len(want) > 0 {
		exp += "; log has " + strings.Join(want, " & ")
	}
	if len(notWant) > 0 {
		exp += "; log lacks " + strings.Join(notWant, " & ")
	}
	res := &e2eResult{name: name, expected: exp}
	defer e.record(t, res)
	if err := e.reset(); err != nil {
		res.err = "reset: " + err.Error()
		return
	}
	r := newE2ERig(t, e, name)
	r.res = res
	if classed != "" {
		if err := os.WriteFile(e.ctlFile("ready_classed_good"), []byte(classed), 0o644); err != nil { // #nosec G306 -- read by the fake proxy in its container
			res.err = err.Error()
			return
		}
		defer func() { _ = os.Remove(e.ctlFile("ready_classed_good")) }()
		res.how = "good's /ready answers " + strings.SplitN(classed, "\n", 2)[0] + " with the classed JSON"
	} else {
		res.how = "good's /ready answers the plain-text body"
	}
	p := r.start("converge", "2m")
	opID, err := r.apply(p, "good")
	if err != nil {
		res.err = err.Error()
		return
	}
	op := p.waitOp(opID, 5*time.Minute)
	logs := r.opLogs(p, opID)
	s := e.snap()
	detail := ""
	if i := strings.Index(logs, "ready_detail="); i >= 0 {
		detail = logs[i:min(len(logs), i+200)]
		if j := strings.Index(detail, " health="); j > 0 {
			detail = detail[:j]
		}
	}
	res.observed = fmt.Sprintf("op %s(%s) rollback_succeeded=%v %s; %s", op.State, op.FailureReason, op.Result["rollback_succeeded"], e.describe(s), detail)
	if ok {
		res.eq("op", "succeeded()", op.State+"("+op.FailureReason+")")
		res.eq("docker", "tag=good run=good(running,ready)", e.describe(s))
	} else {
		res.eq("op", "failed(health_failed)", op.State+"("+op.FailureReason+")")
		res.eq("inline rollback", "true", fmt.Sprint(op.Result["rollback_succeeded"]))
		res.eq("docker", "tag=prior run=prior(running,ready)", e.describe(s))
	}
	for _, w := range want {
		res.check("log has "+w, strings.Contains(logs, w), w, detail)
	}
	for _, w := range notWant {
		res.check("log lacks "+w, !strings.Contains(logs, w), "absent", detail)
	}
	res.eq("journal", "<empty>", r.journalDigest())
	r.privCheck(res, p, "upgrade")
	r.killProc(p)
}

// decodeRaw decodes a status object already read as raw fields into v.
func decodeRaw(raw map[string]json.RawMessage, v any) error {
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
