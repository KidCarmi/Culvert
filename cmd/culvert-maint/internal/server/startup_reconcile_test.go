package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"culvert-maint/internal/audit"
	"culvert-maint/internal/auth"
	"culvert-maint/internal/config"
	"culvert-maint/internal/health"
	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
	"culvert-maint/internal/runner"
)

// reconWorld is a small stateful Docker model for the startup reconcile: which
// image the proxy runs, where the fixed tag is, and which images are local
// (cfgOld <-> digOld, cfgNew <-> digNew). onPS runs before the n-th
// `compose ps` answers, so a test can change the world between the reads.
type reconWorld struct {
	mu       sync.Mutex
	running  string // image id hex; "" = no proxy container
	pinned   string
	mutating []string
	tagRefs  []string // the exact reference of every `docker tag`
	failed   map[*exec.Cmd]bool
	psCount  int
	onPS     func(n int)
	upStale  bool // `compose up` exits 0 without recreating the proxy
	// priorRefGone: the prior's registry reference no longer resolves locally
	// (an operator removed it); the image stays under the fixed tag.
	priorRefGone bool
	// failCmd ("tag" or "up") makes that command fail without effect;
	// failedCalls counts how often it was issued.
	failCmd     string
	failedCalls int
	down        bool   // Docker does not answer: every command fails
	onUp        func() // called while `up` runs (outside the lock)
	onDown      func() // called while `down` runs (outside the lock)
	// wrongDigest, when set, is an image id whose `image inspect` reports a
	// digest it does not carry (models a running image that is not the pinned
	// target although its id matches the record).
	wrongDigest string
	// upNoop: this many `up` calls exit 0 having only tidied up, as Compose
	// does after a recreate interrupted between its stop and its delete.
	upNoop int
	// onTag is called (under the world's lock) right after a `docker tag`.
	onTag func(w *reconWorld)
	// recreated counts the proxy recreates of `compose up` (ADR-0068 Phase 2).
	// With newIDOnRecreate the proxy container's id changes with each, as a
	// real recreate's does (opt-in: the runtime-recovery tests predate it and
	// follow one container across a recovery).
	recreated       int
	newIDOnRecreate bool
	// others: further project containers both `compose ps` and `compose ps -a`
	// list (a JSON object each, e.g. clamav).
	others []string
	// leftover: `compose ps -a` lists a "created" proxy container, what a
	// death inside `compose up` leaves behind. Any `up` consumes it (a full
	// one recreates, a tidy-only one removes it).
	leftover bool
	// psAllFail: `compose ps -a` fails (an install whose sudoers file does
	// not allow it); psAllCount counts how often it was issued.
	psAllFail  bool
	psAllCount int
	// oneOffRun: `compose ps -a` also lists a "created" one-off of the proxy
	// service, what a `compose run` without --rm whose start failed leaves;
	// `compose down` does not remove it.
	oneOffRun bool
	// priorEpochLabels: the prior image (cfgOld) carries data-epoch labels
	// 1..priorEpochMax (slice 6a); priorEpochMax 0 means 1.
	priorEpochLabels bool
	priorEpochMax    int
	// targetEpochLabels: cfgNew carries labels 1..1 too (a recovery whose
	// restore image is cfgNew).
	targetEpochLabels bool
	// dataEpoch: what `cli --print-data-epoch` reports (0: the command fails,
	// as on an image that predates it or an install without its sudoers line).
	dataEpoch  int
	epochReads int
}

func (w *reconWorld) idFor(ref string) string {
	switch {
	case ref == "culvert/proxy:pinned":
		return w.pinned
	case strings.HasPrefix(ref, "sha256:"):
		return strings.TrimPrefix(ref, "sha256:")
	case strings.HasSuffix(ref, "@sha256:"+digOld) && !w.priorRefGone:
		return cfgOld
	case strings.HasSuffix(ref, "@sha256:"+digNew):
		return cfgNew
	}
	return ""
}

func digestOf(id string) string {
	if id == cfgOld {
		return digOld
	}
	return digNew
}

// reportedDigest is the digest `image inspect` reports for id: its own, or
// imgOther for the wrongDigest image. Called with w.mu held.
func (w *reconWorld) reportedDigest(id string) string {
	if w.wrongDigest != "" && id == w.wrongDigest {
		return imgOther
	}
	return digestOf(id)
}

// answerDataEpoch answers `culvert --print-data-epoch` (slice 6a); a zero
// dataEpoch is a read that fails. Called with w.mu held.
func (w *reconWorld) answerDataEpoch(cmd *exec.Cmd) {
	w.epochReads++
	if w.dataEpoch == 0 {
		w.failed[cmd] = true
		return
	}
	_, _ = fmt.Fprintf(cmd.Stdout, `{"schema":1,"epoch":%d,"marker_present":%v,"build_min":1,"build_max":%d}`+"\n",
		w.dataEpoch, w.dataEpoch > 1, w.dataEpoch)
}

// answerImageInspect answers `docker image inspect ref`; the prior image
// carries data-epoch labels [1, priorEpochMax or 1] when priorEpochLabels is
// set. Called with w.mu held.
func (w *reconWorld) answerImageInspect(cmd *exec.Cmd, ref string) {
	id := w.idFor(ref)
	if id == "" {
		w.failed[cmd] = true
		return
	}
	labels := `null`
	if (w.priorEpochLabels && id == cfgOld) || (w.targetEpochLabels && id == cfgNew) {
		hi := w.priorEpochMax
		if hi == 0 {
			hi = 1
		}
		labels = fmt.Sprintf(`{"io.culvert.data-epoch.min":"1","io.culvert.data-epoch.max":"%d"}`, hi)
	}
	_, _ = cmd.Stdout.Write([]byte(`[{"Id":"sha256:` + id + `","RepoDigests":["` + repo + `@sha256:` + w.reportedDigest(id) +
		`"],"Config":{"Labels":` + labels + `}}]`))
}

func (w *reconWorld) start(cmd *exec.Cmd) error {
	args := cmd.Args
	has := func(tok string) bool { return argvHas(args, tok) }
	if has("ps") {
		w.mu.Lock()
		w.psCount++
		n, hook := w.psCount, w.onPS
		w.mu.Unlock()
		if hook != nil {
			hook(n)
		}
	}
	if has("down") {
		w.mu.Lock()
		hook := w.onDown
		w.mu.Unlock()
		if hook != nil {
			hook()
		}
	}
	if has("up") {
		w.mu.Lock()
		hook := w.onUp
		w.mu.Unlock()
		if hook != nil {
			hook()
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.down {
		// Docker does not answer: every command fails. An attempted mutation
		// is still recorded, so a test can assert that none was even tried.
		for _, m := range []string{"tag", "up", "down"} {
			if has(m) {
				w.mutating = append(w.mutating, m+":attempted-while-docker-down")
			}
		}
		w.failed[cmd] = true
		return nil
	}
	if w.failCmd != "" && has(w.failCmd) && !has("ps") && !has("inspect") {
		w.failedCalls++
		w.failed[cmd] = true
		return nil
	}
	switch {
	case has("--print-data-epoch"):
		w.answerDataEpoch(cmd)
	case has("ps") && has("-a"):
		w.answerPSAll(cmd)
	case has("ps"):
		w.answerPS(cmd)
	case has("{{json .Image}}"):
		_, _ = cmd.Stdout.Write([]byte(`"sha256:` + w.running + `"`))
	case has("image") && has("inspect"):
		w.answerImageInspect(cmd, args[len(args)-1])
	case has("tag"):
		w.mutating = append(w.mutating, "tag:"+w.idFor(args[len(args)-2]))
		w.tagRefs = append(w.tagRefs, args[len(args)-2])
		w.pinned = w.idFor(args[len(args)-2])
		if w.onTag != nil {
			w.onTag(w)
		}
	case has("up"):
		w.mutating = append(w.mutating, "up")
		w.leftover = false
		if w.upNoop > 0 {
			w.upNoop--
			break
		}
		if !w.upStale {
			if w.running != w.pinned {
				w.recreated++
			}
			w.running = w.pinned
		}
	}
	return nil
}

// answerPS answers `compose ps` (called under the world's lock): the running
// proxy and the other listed services.
func (w *reconWorld) answerPS(cmd *exec.Cmd) {
	var lines []string
	if w.running != "" {
		lines = append(lines, `{"Service":"proxy","State":"running","ID":"`+w.proxyID()+`"}`)
	}
	lines = append(lines, w.others...)
	_, _ = cmd.Stdout.Write([]byte(strings.Join(lines, "\n")))
}

// answerPSAll answers `compose ps -a` (called under the world's lock): the
// running proxy and the "created" leftover, or a failure with psAllFail.
func (w *reconWorld) answerPSAll(cmd *exec.Cmd) {
	w.psAllCount++
	if w.psAllFail {
		w.failed[cmd] = true
		return
	}
	var lines []string
	if w.running != "" {
		lines = append(lines, `{"Service":"proxy","State":"running","ID":"`+w.proxyID()+`"}`)
	}
	lines = append(lines, w.others...)
	if w.leftover {
		lines = append(lines, `{"Service":"proxy","State":"created","ID":"0123456789ab","Labels":"com.docker.compose.oneoff=False,com.docker.compose.service=proxy"}`)
	}
	if w.oneOffRun {
		lines = append(lines, `{"Service":"proxy","State":"created","ID":"d0c4cf477b2d","Name":"culvert-proxy-run-33918bcd22bd","Labels":"com.docker.compose.oneoff=True,com.docker.compose.service=proxy"}`)
	}
	_, _ = cmd.Stdout.Write([]byte(strings.Join(lines, "\n")))
}

// proxyID is the proxy container's id: abcdef012345 until `up` recreates it.
func (w *reconWorld) proxyID() string {
	if w.recreated == 0 || !w.newIDOnRecreate {
		return "abcdef012345"
	}
	return fmt.Sprintf("abcdef%06x", w.recreated)
}

func (w *reconWorld) wait(cmd *exec.Cmd) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failed[cmd] {
		return errors.New("No such image")
	}
	return nil
}

func (w *reconWorld) calls() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.mutating...)
}

type reconRig struct {
	srv   *Server
	jnl   *journal.Journal
	mgr   *ops.Manager
	al    *audit.Logger
	world *reconWorld
	rt    *ReconcileTracker
	opts  Options       // to build the next agent process's server (restart)
	ready *atomic.Bool  // what /ready answers
	body  *atomic.Value // the /ready body, ready or not (string; empty: none)
}

// restart models the next agent start on the same state_dir, audit log and
// Docker: the old server is closed (its instance lock released) and a new one,
// with a fresh in-memory op manager and reconcile tracker, is built.
func (r *reconRig) restart(t *testing.T) {
	t.Helper()
	_ = r.srv.Close()
	r.mgr = ops.NewManager(nil)
	r.opts.Ops = r.mgr
	srv, err := New(r.opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	r.srv, r.rt = srv, NewReconcileTracker()
}

func newReconRig(t *testing.T, ready bool) *reconRig {
	t.Helper()
	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "audit.jsonl")
	al, err := audit.New(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := auth.NewPolicy([]string{strconv.Itoa(os.Geteuid())})
	if err != nil {
		t.Fatal(err)
	}
	jnl, err := journal.New(tmp)
	if err != nil {
		t.Fatal(err)
	}
	rn, err := runner.New(runner.Options{ComposeProjectDir: tmp, ComposeFile: "docker-compose.yml", StageTimeout: 5 * time.Second,
		ProxyRepo: repo, DockerBinary: "/usr/bin/docker",
		EnvAllow: []string{runner.EnvCulvertBackupPassphrase}, EnvOverlayOnly: []string{runner.EnvCulvertBackupPassphrase}})
	if err != nil {
		t.Fatal(err)
	}
	w := &reconWorld{running: cfgOld, pinned: cfgOld, failed: map[*exec.Cmd]bool{}}
	rn.SetExecHooksForTest(w.start, w.wait)
	rdy := &atomic.Bool{}
	rdy.Store(ready)
	body := &atomic.Value{}
	body.Store("")
	hs := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		if !rdy.Load() {
			rw.WriteHeader(http.StatusServiceUnavailable)
			// The body of a REFUSAL matters too (CHAOS-132): its failing
			// critical rows and their scopes are what an autonomous image
			// change is attributed to. Empty, as every test before that
			// one left it, is a 503 judged by its code alone.
			_, _ = rw.Write([]byte(body.Load().(string)))
			return
		}
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte(body.Load().(string)))
	}))
	t.Cleanup(hs.Close)
	hu, _ := url.Parse(hs.URL)
	mgr := ops.NewManager(nil)
	opts := Options{
		Cfg: &config.Config{ComposeProjectDir: tmp, ComposeFile: "docker-compose.yml", SocketPath: filepath.Join(tmp, "s.sock"),
			StateDir: tmp, PrivilegeMode: config.PrivilegeSudoers, OperationTimeout: 30 * time.Second, StageTimeout: 5 * time.Second, ProxyRepo: repo},
		Auth: pol, Audit: al, Ops: mgr, Status: &fakeStatus{}, StateDir: tmp, AuditPath: auditPath, Journal: jnl, Runner: rn,
		HealthProbeFactory: func() health.Probe {
			return health.Probe{BaseURL: hu, HealthPath: "/health", ReadyPath: "/ready", Budget: 300 * time.Millisecond, PollInterval: 50 * time.Millisecond}
		},
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(); _ = al.Close() })
	return &reconRig{srv: srv, jnl: jnl, mgr: mgr, al: al, world: w, rt: NewReconcileTracker(), opts: opts, ready: rdy, body: body}
}

// seed writes an interrupted upgrade record from cfgOld (digOld) to cfgNew (digNew).
func (r *reconRig) seed(t *testing.T, phase journal.Phase, mod func(*journal.Record)) {
	t.Helper()
	now := time.Now().UTC()
	rec := journal.Record{OpID: testOpULID, Kind: ops.KindUpgradeApply, Phase: phase, Actor: "cp", StartedAt: now, UpdatedAt: now,
		TargetRef: repo + "@sha256:" + digNew, TargetDigest: digNew, PriorRef: repo + "@sha256:" + digOld, PriorDigest: digOld,
		PriorImageID: "sha256:" + cfgOld}
	if mod != nil {
		mod(&rec)
	}
	if err := r.jnl.Write(rec); err != nil {
		t.Fatal(err)
	}
}

// run prepares and runs the reconcile synchronously (no socket needed).
func (r *reconRig) run(t *testing.T) ReconcileRecord {
	t.Helper()
	r.srv.PrepareStartupReconcile(r.rt)
	r.srv.mu.Lock()
	work := r.srv.startupWork
	r.srv.startupWork = nil
	r.srv.mu.Unlock()
	if work == nil {
		t.Fatalf("no reconcile work armed (state %s)", r.rt.Snapshot().State)
	}
	work()
	got, ok := r.rt.RecordFor(testOpULID)
	if !ok {
		t.Fatalf("no reconcile result for the record: %+v", r.rt.Snapshot())
	}
	return got
}

func (r *reconRig) recordOnDisk(t *testing.T) *journal.Record {
	t.Helper()
	rec, found, err := r.jnl.Read(testOpULID)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		return nil
	}
	return rec
}

// TestStartupReconcile_RealignConvergesAndRetires: tag ahead, container on the
// prior image: one retag to the prior ref, verified by id, audited, retired.
func TestStartupReconcile_RealignConvergesAndRetires(t *testing.T) {
	r := newReconRig(t, true)
	r.world.pinned = cfgNew
	r.seed(t, journal.PhaseRestarting, nil)
	got := r.run(t)
	if got.Outcome != OutcomeConverged || !got.DockerReconciled || got.Decision != "realign" {
		t.Fatalf("result = %+v", got)
	}
	if c := r.world.calls(); len(c) != 1 || c[0] != "tag:"+cfgOld {
		t.Errorf("mutating calls = %v, want exactly [tag:prior]", c)
	}
	if r.recordOnDisk(t) != nil {
		t.Error("record not retired after verified convergence")
	}
	if op := r.mgr.Get(r.rt.Snapshot().OpID); op == nil || op.State != ops.StateSucceeded {
		t.Errorf("reconcile op = %+v, want succeeded", op)
	}
}

// TestStartupReconcile_AuditFailureKeepsRecord: retirement needs the audit
// entry first. With the audit log failing, Docker converges but the record
// stays, and the outcome says so.
func TestStartupReconcile_AuditFailureKeepsRecord(t *testing.T) {
	for name, pinned := range map[string]string{"realign": cfgNew, "noop": cfgOld} {
		t.Run(name, func(t *testing.T) {
			r := newReconRig(t, true)
			r.world.pinned = pinned
			r.seed(t, journal.PhaseRestarting, nil)
			_ = r.al.Close() // every later audit write fails
			got := r.run(t)
			if got.Outcome != OutcomeConvergedNotRetired {
				t.Fatalf("outcome = %q, want %q (%+v)", got.Outcome, OutcomeConvergedNotRetired, got)
			}
			rec := r.recordOnDisk(t)
			if rec == nil {
				t.Fatal("record removed although the audit entry could not be written")
			}
			if rec.ReconcileOutcome != OutcomeConvergedNotRetired {
				t.Errorf("record outcome = %q", rec.ReconcileOutcome)
			}
			if op := r.mgr.Get(r.rt.Snapshot().OpID); op == nil || op.FailureReason != string(ops.ReasonRecoveryRequired) {
				t.Errorf("reconcile op = %+v, want failed(recovery_required)", op)
			}
		})
	}
}

// TestStartupReconcile_WriteAheadFailureMeansNoAction: the attempt is
// persisted before any Docker change; when that write fails, nothing changes.
func TestStartupReconcile_WriteAheadFailureMeansNoAction(t *testing.T) {
	r := newReconRig(t, true)
	r.world.pinned = cfgNew
	r.seed(t, journal.PhaseRestarting, nil)
	dir := r.jnl.Dir()
	r.world.onPS = func(n int) {
		if n == 2 { // the record's fact read: the record is already in memory
			if err := os.Rename(dir, dir+".gone"); err != nil {
				t.Errorf("rename: %v", err)
			}
		}
	}
	got := r.run(t)
	if got.Outcome != OutcomeRecoveryRequired || got.Reason != "journal_write_failed" {
		t.Errorf("result = %+v, want recovery_required/journal_write_failed", got)
	}
	if c := r.world.calls(); len(c) != 0 {
		t.Errorf("Docker changed without a durable attempt: %v", c)
	}
}

// TestStartupReconcile_DockerChangedBeforeActionIsNotActedOn: the decision is
// re-checked against a fresh read right before acting (TOCTOU).
func TestStartupReconcile_DockerChangedBeforeActionIsNotActedOn(t *testing.T) {
	r := newReconRig(t, true)
	r.world.pinned = cfgNew
	r.seed(t, journal.PhaseRestarting, nil)
	r.world.onPS = func(n int) {
		if n == 3 { // the pre-action re-read
			r.world.mu.Lock()
			r.world.pinned = cfgOld // someone else moved the tag back
			r.world.mu.Unlock()
		}
	}
	got := r.run(t)
	if got.Outcome != OutcomeRecoveryRequired || got.Reason != "docker_changed_before_action" {
		t.Errorf("result = %+v", got)
	}
	if c := r.world.calls(); len(c) != 0 {
		t.Errorf("acted on a stale decision: %v", c)
	}
	if rec := r.recordOnDisk(t); rec == nil || rec.ReconcileAttempts != 1 {
		t.Errorf("record = %+v, want kept with the write-ahead attempt counted", rec)
	}
}

// TestStartupReconcile_TargetLiveUngatedIsReportedOnly: A6/A7 under converge:
// the ungated target is neither adopted nor restarted.
func TestStartupReconcile_TargetLiveUngatedIsReportedOnly(t *testing.T) {
	r := newReconRig(t, true)
	r.world.running, r.world.pinned = cfgNew, cfgNew
	r.seed(t, journal.PhaseRestarted, func(rec *journal.Record) { rec.TargetImageID = "sha256:" + cfgNew })
	got := r.run(t)
	if got.Outcome != OutcomeRecoveryRequired || got.Reason != "target_live_ungated" {
		t.Errorf("result = %+v", got)
	}
	if c := r.world.calls(); len(c) != 0 {
		t.Errorf("mutating calls = %v", c)
	}
	if r.recordOnDisk(t) == nil {
		t.Error("record retired although nothing converged")
	}
	if !r.rt.RecoveryRequired() {
		t.Error("tracker does not report recovery_required")
	}
}

// TestStartupReconcile_VerifiedAdoptNeedsReady: A10. Adopt is a no-mutation
// verdict that still needs a fresh ReadyOK.
func TestStartupReconcile_VerifiedAdoptNeedsReady(t *testing.T) {
	for _, ready := range []bool{true, false} {
		t.Run(strconv.FormatBool(ready), func(t *testing.T) {
			r := newReconRig(t, ready)
			r.world.running, r.world.pinned = cfgNew, cfgNew
			r.seed(t, journal.PhaseVerified, func(rec *journal.Record) { rec.TargetImageID = "sha256:" + cfgNew })
			got := r.run(t)
			if ready && (got.Decision != "adopt" || got.Outcome != OutcomeConverged || r.recordOnDisk(t) != nil) {
				t.Errorf("ready: result = %+v, want adopt converged and retired", got)
			}
			if !ready && (got.Reason != "verified_target_not_ready" || r.recordOnDisk(t) == nil) {
				t.Errorf("not ready: result = %+v, want recovery_required kept", got)
			}
			if c := r.world.calls(); len(c) != 0 {
				t.Errorf("adopt changed Docker: %v", c)
			}
		})
	}
}

// TestStartupReconcile_FinishArmedRollback: R2. The tag is on the prior image,
// the container still on the target, and the record proves the rollback was
// armed: `up`, gate, verify, retire. Unhealthy prior: kept, recovery_required.
func TestStartupReconcile_FinishArmedRollback(t *testing.T) {
	for _, ready := range []bool{true, false} {
		t.Run(strconv.FormatBool(ready), func(t *testing.T) {
			r := newReconRig(t, ready)
			r.world.running, r.world.pinned = cfgNew, cfgOld
			r.seed(t, journal.PhaseRestarted, func(rec *journal.Record) { rec.RollbackArmed = true })
			got := r.run(t)
			if c := r.world.calls(); len(c) != 1 || c[0] != "up" {
				t.Fatalf("mutating calls = %v, want exactly [up]", c)
			}
			if ready && (got.Outcome != OutcomeConverged || !got.DockerReconciled || r.recordOnDisk(t) != nil) {
				t.Errorf("result = %+v, want converged and retired", got)
			}
			if !ready && (got.Outcome != OutcomeRecoveryRequired || got.Reason != "prior_not_ready" || r.recordOnDisk(t) == nil) {
				t.Errorf("result = %+v, want recovery_required/prior_not_ready, kept", got)
			}
		})
	}
}

// TestStartupReconcile_SecondInstanceSkips: the instance lock is held by
// another holder: no op is begun and nothing is decided.
func TestStartupReconcile_SecondInstanceSkips(t *testing.T) {
	r := newReconRig(t, true)
	r.world.pinned = cfgNew
	r.seed(t, journal.PhaseRestarting, nil)
	held, err := r.jnl.LockReconcile()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Release() }()
	r.srv.PrepareStartupReconcile(r.rt)
	if st := r.rt.Snapshot().State; st != ReconcileSkippedInstance {
		t.Errorf("state = %q, want %q", st, ReconcileSkippedInstance)
	}
	if r.srv.startupWork != nil || r.mgr.Holder() != nil {
		t.Error("a reconcile was armed although another instance holds the lock")
	}
}

// TestStartupReconcile_ExhaustedAttemptsReportOnly: the persisted cap holds
// across starts; a forged negative count is treated as exhausted.
func TestStartupReconcile_ExhaustedAttemptsReportOnly(t *testing.T) {
	for _, n := range []int{maxReconcileAttempts, -1} {
		r := newReconRig(t, true)
		r.world.pinned = cfgNew
		r.seed(t, journal.PhaseRestarting, func(rec *journal.Record) { rec.ReconcileAttempts = n })
		got := r.run(t)
		if got.Reason != "reconcile_exhausted" || len(r.world.calls()) != 0 {
			t.Errorf("attempts=%d: result = %+v calls=%v", n, got, r.world.calls())
		}
	}
}
