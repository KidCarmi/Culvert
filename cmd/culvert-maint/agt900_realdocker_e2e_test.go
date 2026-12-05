//go:build agt900_e2e

package main

// agt900_realdocker_e2e_test.go — the opt-in startup reconcile
// (reconcile_on_startup = "converge", contract AGT-900) against a REAL Docker
// daemon. Driven by test/agt900-e2e/run.sh, which builds a TLS registry, three
// FROM-scratch proxy images (prior / good / bad, the last one never ready) and
// a private dockerd per image store, then runs this test once per store. It is
// behind the agt900_e2e build tag: no plain go build / vet / test compiles it.
//
// It mirrors the kill points of startup_crash_recovery_test.go and
// startup_reconcile_converge_test.go, but nothing is modelled: the agent's
// `docker` is a pass-through shim in front of the real CLI. The shim records
// every invocation and can hold one at a named point ("<cmd>_before:<n>" or
// "<cmd>_after:<n>", counted per agent process), which is how a SIGKILL lands
// at a known place deterministically. The kill inside the health gate stalls
// the fake proxy's /ready instead. The only kill point that has no Docker call
// to hold on to is the window between the journal's `verified` write and the
// record's retirement; it is hit by polling the journal and SIGKILLing on
// sight (retried), and reported as such.
//
// Every converge case is checked twice: against the expectation of the
// fake-Docker suite for the same kill point, and against the AGT-900
// invariants evaluated on real Docker state (`docker inspect` of the
// container, the image id the fixed tag resolves to, /ready).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"culvert-maint/internal/journal"
)

const (
	e2eProject  = "agt900"
	e2ePinned   = "culvert/proxy:pinned"
	e2eReconcTO = 4 * time.Minute
	// e2eWrapper is runner.ComposeCLIWrapperPath, the root-owned wrapper the
	// packaged sudoers file grants (sudoers mode only).
	e2eWrapper = "/usr/local/libexec/culvert-maint/compose-cli"
)

// Execution modes (run.sh --mode).
const (
	// modeRoot: the agent runs as root with privilege_mode docker_group_lab and
	// a per-process `docker` shim first on its PATH (the original harness).
	modeRoot = "root"
	// modeSudoers: the production path. The agent runs as the unprivileged
	// culvert-maint user that packaging/culvert-maint/install.sh created in a
	// private mount namespace, with privilege_mode sudoers: every Docker call is
	// `sudo -n` through the packaged sudoers file and compose-cli wrapper that
	// install.sh rendered. The shim is bind-mounted over /usr/bin/docker (the
	// path the sudoers rules and the wrapper name) inside that namespace only.
	modeSudoers = "sudoers"
)

// e2eEnv is one store's run, from run.sh.
type e2eEnv struct {
	store, host, realDocker, repo, ca, proj, port string
	dockerdStart, dockerdStop, agentBin, results  string
	// oldAgentBin (ADR-0063 downgrade rows): the agent of the base revision,
	// AGT900_OLD_AGENT_BIN; empty when not built.
	oldAgentBin string
	// repeatTag names the trial of a repeated run (AGT900_REPEAT > 1,
	// ADR-0063 requirement 5): "#2" is a row's second trial.
	repeatTag string
	logs      string
	dig       map[string]string // role -> bare manifest digest
	id        map[string]string // role -> local image id (bare hex)
	only      *regexp.Regexp
	// mode is modeRoot or modeSudoers. project is the compose project name
	// (the label the proxy container carries). override is the bare
	// compose_override_file every agent process is configured with ("" = none)
	// and overrideOrig its pristine content, restored by reset.
	mode, project, override, overrideOrig string
	uid, gid                              int // the agent's credentials in sudoers mode
}

func loadE2EEnv(t *testing.T) *e2eEnv {
	t.Helper()
	if os.Getenv("AGT900_E2E") != "1" {
		t.Skip("run through test/agt900-e2e/run.sh")
	}
	e := &e2eEnv{
		store: os.Getenv("AGT900_STORE"), host: os.Getenv("AGT900_DOCKER_HOST"),
		realDocker: os.Getenv("AGT900_REAL_DOCKER"), repo: os.Getenv("AGT900_REPO"),
		ca: os.Getenv("AGT900_CA"), proj: os.Getenv("AGT900_PROJECT"), port: os.Getenv("AGT900_PROXY_PORT"),
		dockerdStart: os.Getenv("AGT900_DOCKERD_START"), dockerdStop: os.Getenv("AGT900_DOCKERD_STOP"),
		agentBin: os.Getenv("AGT900_AGENT_BIN"), results: os.Getenv("AGT900_RESULTS"), logs: os.Getenv("AGT900_LOGS"),
		oldAgentBin: os.Getenv("AGT900_OLD_AGENT_BIN"),
		dig: map[string]string{
			"prior": os.Getenv("AGT900_DIGEST_PRIOR"), "good": os.Getenv("AGT900_DIGEST_GOOD"), "bad": os.Getenv("AGT900_DIGEST_BAD"),
		},
		id: map[string]string{},
	}
	for k, v := range map[string]string{"AGT900_STORE": e.store, "AGT900_DOCKER_HOST": e.host, "AGT900_REAL_DOCKER": e.realDocker,
		"AGT900_REPO": e.repo, "AGT900_PROJECT": e.proj, "AGT900_PROXY_PORT": e.port, "AGT900_RESULTS": e.results} {
		if v == "" {
			t.Fatalf("%s is not set", k)
		}
	}
	if e.agentBin == "" {
		e.agentBin = agentBinary(t)
	}
	if c := os.Getenv("AGT900_CASES"); c != "" {
		e.only = regexp.MustCompile(c)
	}
	e.loadMode(t)
	if err := os.MkdirAll(filepath.Join(e.proj, "ctl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if tp := os.Getenv("AGT900_COMPOSE_TEMPLATE"); tp != "" {
		tmpl, err := os.ReadFile(tp) // #nosec G304 -- harness input
		if err != nil {
			t.Fatalf("compose template: %v", err)
		}
		compose := strings.ReplaceAll(string(tmpl), "@@PROXY_PORT@@", e.port)
		if err := os.WriteFile(e.composeFile(), []byte(compose), 0o644); err != nil {
			t.Fatal(err)
		}
	} else if _, err := os.Stat(e.composeFile()); err != nil {
		t.Fatalf("no compose template and no rendered compose file: %v", err)
	}
	if e.override != "" {
		b, err := os.ReadFile(filepath.Join(e.proj, e.override)) // #nosec G304 -- harness-rendered
		if err != nil {
			t.Fatalf("compose override: %v", err)
		}
		e.overrideOrig = string(b)
	}
	// Local image id of each role, as the daemon reports it (classic store: the
	// config digest; containerd store: the registry index digest).
	for _, role := range []string{"prior", "good", "bad"} {
		if _, err := e.docker("pull", "-q", e.ref(role)); err != nil {
			t.Fatalf("pull %s: %v", role, err)
		}
		out, err := e.docker("image", "inspect", "--format", "{{.Id}}", e.ref(role))
		if err != nil {
			t.Fatalf("inspect %s: %v", role, err)
		}
		e.id[role] = e2eNormID(strings.TrimSpace(out))
	}
	t.Logf("agt900 store=%s repo=%s ids prior=%.12s good=%.12s bad=%.12s", e.store, e.repo, e.id["prior"], e.id["good"], e.id["bad"])
	return e
}

// loadMode reads the execution mode. In sudoers mode it also writes the
// global shim into the file run.sh bind-mounted over /usr/bin/docker.
func (e *e2eEnv) loadMode(t *testing.T) {
	t.Helper()
	e.mode, e.project, e.override = os.Getenv("AGT900_MODE"), os.Getenv("AGT900_COMPOSE_PROJECT"), os.Getenv("AGT900_COMPOSE_OVERRIDE")
	if e.mode == "" {
		e.mode = modeRoot
	}
	if e.project == "" {
		e.project = e2eProject
	}
	if e.mode != modeSudoers {
		return
	}
	var err error
	if e.uid, err = strconv.Atoi(os.Getenv("AGT900_AGENT_UID")); err != nil || e.uid == 0 {
		t.Fatalf("sudoers mode needs a non-root AGT900_AGENT_UID, got %q", os.Getenv("AGT900_AGENT_UID"))
	}
	if e.gid, err = strconv.Atoi(os.Getenv("AGT900_AGENT_GID")); err != nil || e.gid == 0 {
		t.Fatalf("sudoers mode needs a non-root AGT900_AGENT_GID, got %q", os.Getenv("AGT900_AGENT_GID"))
	}
	shim := os.Getenv("AGT900_SHIM")
	if shim == "" {
		t.Fatal("sudoers mode needs AGT900_SHIM (the file bind-mounted over /usr/bin/docker)")
	}
	// Truncate-and-write keeps the inode, so the bind mount serves the new body.
	body := strings.NewReplacer("__CTL__", "auto", "__HOST__", e.host, "__CA__", e.ca, "__REAL__", e.realDocker).Replace(e2eShim)
	if err := os.WriteFile(shim, []byte(body), 0o755); err != nil { // #nosec G306 -- must be executable by root via sudo
		t.Fatalf("write the global shim: %v", err)
	}
}

// composeArgs is `compose -f <file> [-f <override>] <args...>`: the files the
// agent's own recreate uses.
func (e *e2eEnv) composeArgs(args ...string) []string {
	out := []string{"compose", "-f", e.composeFile()}
	if e.override != "" {
		out = append(out, "-f", filepath.Join(e.proj, e.override))
	}
	return append(out, args...)
}

func (e *e2eEnv) composeFile() string    { return filepath.Join(e.proj, "docker-compose.yml") }
func (e *e2eEnv) ref(role string) string { return e.repo + "@sha256:" + e.dig[role] }
func (e *e2eEnv) ctlFile(n string) string {
	return filepath.Join(e.proj, "ctl", n)
}

// docker runs the REAL docker CLI against the store's daemon (never the shim).
func (e *e2eEnv) docker(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.realDocker, args...)
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "DOCKER_HOST=" + e.host}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return string(out), fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

func (e *e2eEnv) daemon(script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sh", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", filepath.Base(script), err, out)
	}
	return nil
}

// ready reports whether the published proxy answers /ready with 2xx now.
func (e *e2eEnv) ready() bool {
	c := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{Proxy: nil}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:"+e.port+"/ready", http.NoBody)
	if err != nil {
		return false
	}
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

// reset puts Docker in the pre-upgrade state: the proxy runs the prior image
// under the fixed tag, the target images are not local (the upgrade pulls).
func (e *e2eEnv) reset() error {
	_, _ = e.docker(e.composeArgs("down", "--remove-orphans")...)
	for _, f := range []string{"hang_ready", "ready_hit", "fail_ready_prior", "fail_ready_good", "fail_ready_bad",
		"ready_classed_prior", "ready_classed_good", "ready_classed_bad"} {
		_ = os.Remove(e.ctlFile(f))
	}
	// A case may have edited the override (ok_stale pins an image in it).
	if e.override != "" {
		if err := os.WriteFile(filepath.Join(e.proj, e.override), []byte(e.overrideOrig), 0o644); err != nil {
			return err
		}
	}
	_ = os.Remove(filepath.Join(e.proj, e2eOkStaleOverride))
	if _, err := e.docker("image", "inspect", e.ref("prior")); err != nil {
		if _, err := e.docker("pull", "-q", e.ref("prior")); err != nil {
			return err
		}
	}
	if _, err := e.docker("tag", e.ref("prior"), e2ePinned); err != nil {
		return err
	}
	for _, role := range []string{"good", "bad"} {
		_, _ = e.docker("image", "rm", e.ref(role))
		if _, err := e.docker("image", "inspect", e.ref(role)); err == nil {
			return fmt.Errorf("could not remove the %s image", role)
		}
	}
	if _, err := e.docker(e.composeArgs("up", "-d")...); err != nil {
		return err
	}
	return e.waitReady(90 * time.Second)
}

func (e *e2eEnv) waitReady(d time.Duration) error {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if e.ready() {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("the proxy did not answer /ready")
}

// dockerSnap is what real Docker says about the proxy and the fixed tag.
type dockerSnap struct {
	ContainerID string // full id, "" = no proxy container
	Image       string // bare image id the container runs
	Status      string // .State.Status
	Tag         string // bare image id culvert/proxy:pinned resolves to
	Ready       bool
	Err         string
}

// e2eInjectedLabel marks a container the harness itself created to model a
// delayed Docker effect (leftoverCreated). The agent sees it like any other
// project container; the harness's snapshot of "the proxy" skips it.
const e2eInjectedLabel = "io.culvert.e2e.injected"

// withoutInjected drops harness-injected containers from ids. An unreadable
// listing keeps ids unchanged (the snapshot then reports the ambiguity).
func (e *e2eEnv) withoutInjected(ids []string) []string {
	out, err := e.docker("ps", "-aq", "--no-trunc", "--filter", "label="+e2eInjectedLabel)
	if err != nil {
		return ids
	}
	inj := make(map[string]bool)
	for _, id := range strings.Fields(out) {
		inj[id] = true
	}
	kept := ids[:0:0]
	for _, id := range ids {
		if !inj[id] {
			kept = append(kept, id)
		}
	}
	return kept
}

func (e *e2eEnv) snap() dockerSnap {
	var s dockerSnap
	out, err := e.docker("ps", "-aq", "--no-trunc", "--filter", "label=com.docker.compose.project="+e.project,
		"--filter", "label=com.docker.compose.service=proxy")
	if err != nil {
		s.Err = err.Error()
		return s
	}
	ids := strings.Fields(out)
	if len(ids) > 1 {
		ids = e.withoutInjected(ids)
	}
	if len(ids) > 0 {
		if len(ids) > 1 {
			s.Err = fmt.Sprintf("%d proxy containers", len(ids))
		}
		out, err = e.docker("inspect", "--format", "{{.Id}}|{{.Image}}|{{.State.Status}}", ids[0])
		if err != nil {
			s.Err = err.Error()
			return s
		}
		f := strings.Split(strings.TrimSpace(out), "|")
		if len(f) == 3 {
			s.ContainerID, s.Image, s.Status = f[0], e2eNormID(f[1]), f[2]
		}
	}
	if out, err = e.docker("image", "inspect", "--format", "{{.Id}}", e2ePinned); err == nil {
		s.Tag = e2eNormID(strings.TrimSpace(out))
	}
	if s.Status == "running" {
		s.Ready = e.ready()
	}
	return s
}

// class names an image id: prior / good / bad / none / other.
func (e *e2eEnv) class(id string) string {
	if id == "" {
		return "none"
	}
	for _, role := range []string{"prior", "good", "bad"} {
		if id == e.id[role] {
			return role
		}
	}
	return "other:" + id[:min(12, len(id))]
}

func (e *e2eEnv) describe(s dockerSnap) string {
	r := ""
	if s.Ready {
		r = ",ready"
	}
	return fmt.Sprintf("tag=%s run=%s(%s%s)", e.class(s.Tag), e.class(s.Image), s.Status, r)
}

// ── the agent ────────────────────────────────────────────────────────────────

// lockedBuffer is a bytes.Buffer safe for the exec copier and a reader.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// e2eShim is the agent's `docker`: log, optionally hold, then the real CLI.
//
// Root mode: one copy per agent process, first on that process's PATH, with
// its control directory compiled in. Sudoers mode: ONE copy bind-mounted over
// /usr/bin/docker in the private mount namespace (CTL=auto). sudo resets the
// environment, so the shim finds the agent that called it by walking its
// parent chain (shim <- sudo [<- sudo monitor] <- agent) to the process whose
// argv holds `--config <dir>/<tag>.toml`; its control directory is
// <dir>/ctl-<tag>. It also records the privilege context of every call
// (priv.log, one line per calls.log line): its own uid and sudo's SUDO_UID and
// SUDO_COMMAND, i.e. which sudoers rule (a direct docker rule or the
// compose-cli wrapper) ran it.
const e2eShim = `#!/bin/sh
# Pass-through docker for the AGT-900 real-Docker e2e. Every argv is logged; a
# call can be held at "<key>_before:<n>" or "<key>_after:<n>" (key = the compose
# subcommand, else the docker subcommand; "any" counts every call; n counts per
# agent process) until the harness kills the agent or releases it. The real CLI
# talks to the store's private daemon and trusts the e2e registry's certificate.
C='__CTL__'
if [ "$C" = auto ]; then
  C=
  p=$PPID
  while [ -n "$p" ] && [ "$p" -gt 1 ]; do
    cfg=$(tr '\0' '\n' < "/proc/$p/cmdline" 2>/dev/null | sed -n '/^--config$/{n;p;q;}')
    case "$cfg" in
      */*.toml) C="${cfg%/*}/ctl-$(basename "$cfg" .toml)"; break ;;
    esac
    p=$(sed -n 's/^PPid:[[:space:]]*//p' "/proc/$p/status" 2>/dev/null)
  done
  [ -n "$C" ] && [ -d "$C" ] || C=
fi
DOCKER_HOST='__HOST__'; export DOCKER_HOST
SSL_CERT_FILE='__CA__'; export SSL_CERT_FILE
[ -n "$C" ] || exec '__REAL__' "$@"
# api_sock: the harness's Docker API interposer for this agent (a cut inside
# compose up, agt900_realdocker_e2e_closure_test.go); it forwards everything else.
if [ -f "$C/api_sock" ]; then DOCKER_HOST="unix://$(cat "$C/api_sock")"; export DOCKER_HOST; fi
echo "$*" >> "$C/calls.log"
printf 'uid=%s sudo_uid=%s sudo_cmd=%s\targv=%s\n' "$(id -u)" "${SUDO_UID:-}" "${SUDO_COMMAND:-}" "$*" >> "$C/priv.log"
key() {
  [ "$1" = compose ] || { echo "$1"; return; }
  shift
  while [ $# -gt 0 ]; do
    case "$1" in
      -f|--file|--profile|-p|--project-name|--env-file|--project-directory) shift 2 ;;
      -*) shift ;;
      *) echo "$1"; return ;;
    esac
  done
}
k=$(key "$@")
# The agent runs docker concurrently (a /v1/status read during a reconcile), so
# the per-agent counters are read and replaced under one lock. Unlocked, two
# calls could interleave their writes and leave e.g. "1\n7" in a counter: sh
# then exits 2 ("Illegal number") on that call and on every later call, which
# the agent sees as Docker failing. flock is released by the kernel if a shim
# is killed holding it; a counter that is still not a number fails loudly.
blk() {
  exec 9>>"$C/shim.lock"; flock 9
  n=$(cat "$C/count.$1" 2>/dev/null || echo 0)
  case "$n" in ''|*[!0-9]*) echo "e2e shim: corrupt counter count.$1: $n" >&2; exit 97 ;; esac
  n=$((n+1)); echo "$n" > "$C/count.$1.tmp"; mv "$C/count.$1.tmp" "$C/count.$1"
  flock -u 9; exec 9>&-
  if [ -f "$C/block_on" ] && [ "$(cat "$C/block_on")" = "$1:$n" ]; then
    echo $$ > "$C/blocked.tmp"; mv "$C/blocked.tmp" "$C/blocked"
    i=0
    while [ ! -f "$C/release" ] && [ $i -lt 12000 ]; do sleep 0.05; i=$((i+1)); done
    rm -f "$C/release" "$C/blocked" "$C/block_on"
  fi
}
blk any_before
blk "${k}_before"
'__REAL__' "$@"
rc=$?
blk "${k}_after"
exit $rc
`

// agentProc is one running agent process with its own shim.
type agentProc struct {
	cmd    *exec.Cmd
	logs   *lockedBuffer
	sock   string
	ctl    string
	client *http.Client
	// cfgPath is this process's config (ADR-0063: --recovery-status reads it).
	cfgPath string
}

// e2eRig is one case: a state_dir and at most two agent processes.
type e2eRig struct {
	t     *testing.T
	e     *e2eEnv
	name  string
	dir   string
	state string
	a     *agentProc
	alive []*agentProc
	seq   int
	res   *e2eResult         // where jcheck reports
	hist  map[string]e2eHist // journal fields last seen, per record
	// statusFrozen: recovery_status.json was made immutable by the row; the
	// row asserts the CLI's stale-file answer itself (assertVisibility then
	// checks only GET /v1/status).
	statusFrozen bool
	// journalFrozen: the journal directory is immutable for this restart, so
	// the kept record cannot carry the reconcile's outcome.
	journalFrozen bool
	// cfgExtra is appended to every agent config of this rig (a case-specific
	// compose_override_file in root mode).
	cfgExtra string
	// old: agents this rig starts from now on are the base revision's
	// (ADR-0063 downgrade rows, e2eEnv.oldAgentBin).
	old bool
	// resume: what this rig's agent configs say about resume_interrupted_gate
	// (ADR-0062 slice 7). The zero value writes no key: since #2162 that is ON
	// under converge (config.resolveResumeInterrupted). A case may change it
	// for one restart.
	resume e2eResume
	// omitMode: converge agents of this rig are written WITHOUT
	// reconcile_on_startup (absent = the default, converge).
	omitMode bool
	// forgedTID, if set, is the role whose image id the harness itself wrote
	// into the record's target_image_id (a forged record): J then expects it.
	forgedTID string
	// opTimeout replaces the operation_timeout of the rig's agent configs
	// ("" = 15m).
	opTimeout string
}

// e2eResume is the resume_interrupted_gate setting written into an agent
// config: no key (the mode's default), an explicit true, or the operator's
// explicit false override.
type e2eResume int

const (
	resumeDefault e2eResume = iota // no key: on under converge since #2162
	resumeOn                       // resume_interrupted_gate = true
	resumeOff                      // resume_interrupted_gate = false (the override)
)

func (v e2eResume) String() string {
	switch v {
	case resumeOn:
		return "resume_interrupted_gate = true"
	case resumeOff:
		return "resume_interrupted_gate = false"
	}
	return "no resume_interrupted_gate key"
}

// effective: whether a converge agent with this setting resumes
// (config.resolveResumeInterrupted: absent is true under converge).
func (v e2eResume) effective() bool { return v != resumeOff }

func newE2ERig(t *testing.T, e *e2eEnv, name string) *e2eRig {
	t.Helper()
	dir, err := os.MkdirTemp("", "a9-")
	if err != nil {
		t.Fatal(err)
	}
	if e.mode == modeSudoers {
		// Like /var/lib/culvert-maint: the service user owns its state, socket
		// directory and (here) the rig directory around them.
		if err := os.Chown(dir, e.uid, e.gid); err != nil {
			t.Fatal(err)
		}
	}
	r := &e2eRig{t: t, e: e, name: name, dir: dir, state: filepath.Join(dir, "state"), hist: map[string]e2eHist{}}
	t.Cleanup(func() {
		for _, p := range r.alive {
			r.killProc(p)
		}
		_ = os.RemoveAll(dir)
	})
	return r
}

// newProc prepares (not starts) an agent process with its own socket, shim
// and config. mode is "converge" or "off".
func (r *e2eRig) newProc(tag, mode, stageTimeout string) *agentProc {
	r.t.Helper()
	p := &agentProc{sock: filepath.Join(r.dir, tag+".sock"), ctl: filepath.Join(r.dir, "ctl-"+tag)}
	bin := filepath.Join(r.dir, "bin-"+tag)
	for _, d := range []string{p.ctl, bin} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			r.t.Fatal(err)
		}
	}
	opTimeout := "15m"
	if r.opTimeout != "" {
		opTimeout = r.opTimeout
	}
	privMode := "docker_group_lab"
	if r.e.mode == modeSudoers {
		privMode = "sudoers" // the global shim is bind-mounted over /usr/bin/docker
	} else {
		shim := strings.NewReplacer("__CTL__", p.ctl, "__HOST__", r.e.host, "__CA__", r.e.ca, "__REAL__", r.e.realDocker).Replace(e2eShim)
		if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(shim), 0o700); err != nil { // #nosec G306 -- must be executable
			r.t.Fatal(err)
		}
	}
	cfg := fmt.Sprintf(`compose_project_dir = %q
compose_file = "docker-compose.yml"
socket_path = %q
state_dir = %q
privilege_mode = %q
health_base_url = "http://127.0.0.1:%s"
operation_timeout = %q
stage_timeout = %q
allowed_backup_dir = "/backup"
image_allowlist = '^%s(:[A-Za-z0-9._-]+|@sha256:[a-f0-9]{64})$'
proxy_repo = %q
allow_peers = [%q]
`, r.e.proj, p.sock, r.state, privMode, r.e.port, opTimeout, stageTimeout, regexp.QuoteMeta(r.e.repo), r.e.repo, strconv.Itoa(os.Geteuid()))
	// The mode is always written (since converge became the default, an
	// "off" agent needs the explicit override), except for a rig that proves
	// the absent mode (omitMode, converge only).
	if mode != "converge" || !r.omitMode {
		cfg += fmt.Sprintf("reconcile_on_startup = %q\n", mode)
	}
	// resume_interrupted_gate is tri-state (#2162): no key (the mode's
	// default), or an explicit value, written whatever the mode so that an
	// explicit true with "off" reaches the agent (which must refuse it).
	switch r.resume {
	case resumeOn:
		cfg += "resume_interrupted_gate = true\n"
	case resumeOff:
		cfg += "resume_interrupted_gate = false\n"
	}
	if r.e.override != "" {
		cfg += fmt.Sprintf("compose_override_file = %q\n", r.e.override)
	}
	cfg += r.cfgExtra
	cfgPath := filepath.Join(r.dir, tag+".toml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o640); err != nil {
		r.t.Fatal(err)
	}
	p.cfgPath = cfgPath
	agentBin := r.e.agentBin
	if r.old {
		agentBin = r.e.oldAgentBin // a downgrade row: the base revision's agent
	}
	p.cmd = exec.CommandContext(context.Background(), agentBin, "--config", cfgPath) // #nosec G204 -- harness-built binary and config
	p.cmd.Env = []string{"PATH=" + bin + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C.UTF-8"}
	if r.e.mode == modeSudoers {
		// Like the systemd unit: User=culvert-maint, Group=culvert-maint, no
		// supplementary group (in particular not `docker`), config 0640
		// root:culvert-maint, HOME = the service user's home.
		if err := os.Chown(cfgPath, 0, r.e.gid); err != nil {
			r.t.Fatal(err)
		}
		p.cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/var/lib/culvert-maint", "LANG=C.UTF-8"}
		p.cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(r.e.uid), Gid: uint32(r.e.gid), Groups: []uint32{}}} // #nosec G115 -- small positive ids from id(1)
	}
	p.logs = &lockedBuffer{}
	p.cmd.Stdout, p.cmd.Stderr = p.logs, p.logs
	p.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", p.sock)
		}}}
	return p
}

// start launches p and waits until it serves.
func (r *e2eRig) startProc(p *agentProc) {
	r.t.Helper()
	ents, _ := os.ReadDir(p.ctl)
	for _, en := range ents { // counts are per agent process
		if strings.HasPrefix(en.Name(), "count.") {
			_ = os.Remove(filepath.Join(p.ctl, en.Name()))
		}
	}
	if err := p.cmd.Start(); err != nil {
		r.t.Fatalf("start agent: %v", err)
	}
	r.alive = append(r.alive, p)
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if code, _ := p.get("/v1/health", nil); code == http.StatusOK {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	r.t.Fatalf("agent did not serve; output:\n%s", p.logs.String())
}

// start replaces the rig's main agent with a fresh process.
func (r *e2eRig) start(mode, stageTimeout string) *agentProc {
	r.t.Helper()
	r.seq++ // a fresh socket, shim and call log per process
	p := r.newProc(fmt.Sprintf("a%d", r.seq), mode, stageTimeout)
	r.startProc(p)
	r.a = p
	return p
}

// killProc is the crash: SIGKILL, plus the shim the agent was held in (the
// kernel reparents it rather than killing it).
func (r *e2eRig) killProc(p *agentProc) {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGKILL)
	_, _ = p.cmd.Process.Wait()
	if b, err := os.ReadFile(filepath.Join(p.ctl, "blocked")); err == nil { // #nosec G304 -- harness-owned dir
		if pid, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil && pid > 1 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	for _, f := range []string{"blocked", "block_on", "release"} {
		_ = os.Remove(filepath.Join(p.ctl, f))
	}
	for i, q := range r.alive {
		if q == p {
			r.alive = append(r.alive[:i], r.alive[i+1:]...)
			break
		}
	}
	if r.e.logs != "" {
		_ = os.WriteFile(filepath.Join(r.e.logs, fmt.Sprintf("%s-%s-%s.log", strings.NewReplacer("/", "_", ":", "_").Replace(r.e.store), r.name, filepath.Base(p.sock))),
			[]byte(p.logs.String()+"\n--- calls ---\n"+readFile(filepath.Join(p.ctl, "calls.log"))), 0o600)
	}
}

func readFile(p string) string {
	b, err := os.ReadFile(p) // #nosec G304 -- harness-owned paths
	if err != nil {
		return ""
	}
	return string(b)
}

func (p *agentProc) get(path string, out interface{}) (int, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://agent"+path, http.NoBody)
	if err != nil {
		return 0, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if out != nil {
		if derr := json.NewDecoder(resp.Body).Decode(out); derr != nil {
			return resp.StatusCode, derr
		}
	}
	return resp.StatusCode, nil
}

func (p *agentProc) post(path string, body map[string]interface{}, out interface{}) (int, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://agent"+path, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode, nil
}

func (p *agentProc) calls() []string {
	var out []string
	for _, l := range strings.Split(readFile(filepath.Join(p.ctl, "calls.log")), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// mutating renders every state-changing docker call p issued: anything that is
// not compose ps, (container) inspect, image inspect or manifest inspect.
// Tags and pulls are named by the role of their source reference.
func (r *e2eRig) mutating(p *agentProc) []string {
	out := []string{}
	for _, l := range p.calls() {
		f := strings.Fields(l)
		sub := composeSub(f)
		switch {
		case sub == "ps":
		case f[0] == "inspect":
		case len(f) > 1 && (f[0] == "image" || f[0] == "manifest") && f[1] == "inspect":
		case len(f) == 3 && f[0] == "tag" && f[2] == e2ePinned:
			out = append(out, "tag:"+r.roleOfRef(f[1]))
		case len(f) == 2 && f[0] == "pull":
			out = append(out, "pull:"+r.roleOfRef(f[1]))
		case sub != "":
			out = append(out, sub)
		default:
			out = append(out, l)
		}
	}
	return out
}

// composeSub is the compose subcommand of a logged argv ("" when the call is
// not `docker compose`), skipping the global options and their values exactly
// like the shim's key().
func composeSub(f []string) string {
	if len(f) == 0 || f[0] != "compose" {
		return ""
	}
	for i := 1; i < len(f); i++ {
		switch a := f[i]; {
		case a == "-f" || a == "--file" || a == "--profile" || a == "-p" || a == "--project-name" ||
			a == "--env-file" || a == "--project-directory":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return a
		}
	}
	return ""
}

// privCheck (sudoers mode) checks the privilege context the shim recorded for
// every Docker call p made: the call ran as root via sudo, invoked by the
// agent's own unprivileged uid, through the sudoers rule the packaging assigns
// it: the compose-cli wrapper for the argv-varying calls (container inspect,
// pull, tag) and a direct /usr/bin/docker rule for everything else.
func (r *e2eRig) privCheck(res *e2eResult, p *agentProc, label string) {
	if r.e.mode != modeSudoers || res == nil {
		return
	}
	calls := p.calls()
	var priv []string
	for _, l := range strings.Split(readFile(filepath.Join(p.ctl, "priv.log")), "\n") {
		if strings.TrimSpace(l) != "" {
			priv = append(priv, l)
		}
	}
	var probs []string
	if len(priv) != len(calls) {
		probs = append(probs, fmt.Sprintf("%d calls but %d privilege lines", len(calls), len(priv)))
	}
	wrapped, direct := 0, 0
	// Each priv.log line carries its own argv (concurrent calls, e.g. a status
	// poll beside the reconcile, may interleave differently in the two logs).
	for i := range priv {
		ctx, argv, _ := strings.Cut(priv[i], "\targv=")
		f := strings.Fields(argv)
		// The wrapper's subcommands: inspect-image, pull, tag, and the cli
		// backup/restore/cleanup runs (only the fixed --list-backups run has a
		// direct rule).
		viaWrapper := len(f) > 0 && (f[0] == "tag" || f[0] == "pull" || f[0] == "inspect" ||
			(composeSub(f) == "run" && !strings.Contains(argv, "--list-backups")))
		wantCmd := "sudo_cmd=/usr/bin/docker " + argv
		if viaWrapper {
			wantCmd = "sudo_cmd=" + e2eWrapper + " "
			switch f[0] {
			case "tag", "pull":
				wantCmd += f[0] + " " + strings.Join(f[1:], " ")
			case "inspect":
				wantCmd += "inspect-image " + f[len(f)-1]
			}
		}
		wantID := fmt.Sprintf("uid=0 sudo_uid=%d ", r.e.uid)
		// a direct rule: SUDO_COMMAND is exactly /usr/bin/docker <argv>; the
		// wrapper: SUDO_COMMAND is the wrapper and its subcommand.
		if !strings.HasPrefix(ctx, wantID) || (viaWrapper && !strings.HasPrefix(ctx[len(wantID):], wantCmd)) ||
			(!viaWrapper && ctx[len(wantID):] != wantCmd) {
			probs = append(probs, fmt.Sprintf("call %q ran as %q", argv, ctx))
			continue
		}
		if viaWrapper {
			wrapped++
		} else {
			direct++
		}
	}
	got := fmt.Sprintf("%d calls: %d via a direct docker rule, %d via the compose-cli wrapper; all as root from uid %d", len(calls), direct, wrapped, r.e.uid)
	if len(probs) > 0 {
		got = strings.Join(probs, "; ")
	}
	res.check("P "+label+": sudo -n via the packaged rules", len(probs) == 0 && len(calls) > 0,
		"every call: root via sudo from the agent uid, through its sudoers rule", got)
	// The agent itself never ran as root.
	if p.cmd != nil && p.cmd.Process != nil {
		st := readFile(fmt.Sprintf("/proc/%d/status", p.cmd.Process.Pid))
		if st != "" {
			uidLine := ""
			for _, l := range strings.Split(st, "\n") {
				if strings.HasPrefix(l, "Uid:") {
					uidLine = strings.Join(strings.Fields(l)[1:], " ")
				}
			}
			want := strings.TrimSpace(strings.Repeat(strconv.Itoa(r.e.uid)+" ", 4))
			res.eq("P "+label+": agent process uid (real effective saved fs)", want, uidLine)
		}
	}
}

func (r *e2eRig) roleOfRef(ref string) string {
	for _, role := range []string{"prior", "good", "bad"} {
		if ref == r.e.ref(role) {
			return role
		}
	}
	return ref
}

func (r *e2eRig) apply(p *agentProc, role string) (string, error) {
	var op opView
	code, err := p.post("/v1/upgrades/apply", map[string]interface{}{"image_ref": r.e.ref(role)}, &op)
	if err != nil || code != http.StatusAccepted {
		return "", fmt.Errorf("apply: HTTP %d %v", code, err)
	}
	return op.OpID, nil
}

// rollback starts POST /v1/rollbacks: mode "image" re-pins to role's digest;
// mode "data" restores the fake backup the cli service lists.
func (r *e2eRig) rollback(p *agentProc, mode, role string) (string, error) {
	body := map[string]interface{}{"mode": mode}
	if mode == "image" {
		body["image_ref"] = r.e.ref(role)
	} else {
		body["filename"] = "agt900-e2e.tar.gz"
	}
	var op opView
	code, err := p.post("/v1/rollbacks", body, &op)
	if err != nil || code != http.StatusAccepted {
		return "", fmt.Errorf("rollback %s: HTTP %d %v", mode, code, err)
	}
	return op.OpID, nil
}

// waitOp polls an operation until it is terminal.
func (p *agentProc) waitOp(opID string, d time.Duration) opView {
	var op opView
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		op = opView{}
		if code, _ := p.get("/v1/operations/"+opID, &op); code == http.StatusOK && (op.State == "succeeded" || op.State == "failed") {
			return op
		}
		time.Sleep(200 * time.Millisecond)
	}
	return op
}

func (r *e2eRig) recordPath(opID string) string {
	return filepath.Join(r.state, "reconcile", opID+".json")
}

func (r *e2eRig) record(opID string) map[string]interface{} {
	raw := readFile(r.recordPath(opID))
	if raw == "" {
		return nil
	}
	m := map[string]interface{}{}
	if json.Unmarshal([]byte(raw), &m) != nil {
		return nil
	}
	return m
}

func recStr(m map[string]interface{}, k string) string {
	s, _ := m[k].(string) //nolint:errcheck // absent → ""
	return s
}

// waitFile polls for a file.
func waitFile(path string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// crash drives a real upgrade to target role and kills the agent at point:
//
//	"<key>:<n>"          hold that docker call, then SIGKILL
//	"ready@<key>:<n>"    hold that call, stall /ready, release, SIGKILL once
//	                     the agent's health probe hits /ready
//	"verified"           SIGKILL as soon as the journal says phase verified
//
// It returns the op id and how the kill was made.
func (r *e2eRig) crash(target, point string) (string, string, error) {
	if point == "verified" {
		return r.crashOnVerified(target)
	}
	return r.crashOp(func(p *agentProc) (string, error) { return r.apply(p, target) }, point)
}

// crashOp is crash for any operation: begin starts it on the held agent and
// returns its op id.
func (r *e2eRig) crashOp(begin func(p *agentProc) (string, error), point string) (string, string, error) {
	p := r.a
	switch {
	case strings.HasPrefix(point, "ready@"):
		if err := os.WriteFile(filepath.Join(p.ctl, "block_on"), []byte(strings.TrimPrefix(point, "ready@")+"\n"), 0o600); err != nil {
			return "", "", err
		}
	default:
		if err := os.WriteFile(filepath.Join(p.ctl, "block_on"), []byte(point+"\n"), 0o600); err != nil {
			return "", "", err
		}
	}
	opID, err := begin(p)
	if err != nil {
		return "", "", err
	}
	if !waitFile(filepath.Join(p.ctl, "blocked"), 150*time.Second) {
		return opID, "", fmt.Errorf("the operation never reached %s; calls:\n%s\nagent:\n%s", point, strings.Join(p.calls(), "\n"), p.logs.String())
	}
	how := "held at " + point
	if strings.HasPrefix(point, "ready@") {
		_ = os.Remove(r.e.ctlFile("ready_hit"))
		if err := os.WriteFile(r.e.ctlFile("hang_ready"), []byte("1\n"), 0o644); err != nil {
			return opID, "", err
		}
		if err := os.WriteFile(filepath.Join(p.ctl, "release"), []byte("1\n"), 0o600); err != nil {
			return opID, "", err
		}
		if !waitFile(r.e.ctlFile("ready_hit"), 60*time.Second) {
			return opID, "", fmt.Errorf("the health probe never reached /ready after %s", point)
		}
		how = "killed inside the health probe after " + strings.TrimPrefix(point, "ready@")
	}
	r.killProc(p)
	_ = os.Remove(r.e.ctlFile("hang_ready"))
	_ = os.Remove(r.e.ctlFile("ready_hit"))
	r.jcheck("after the crash")
	return opID, how, nil
}

// crashOnVerified SIGKILLs the agent the moment the journal record reaches
// phase `verified` (there is no Docker call in that window to hold). If the
// op retired the record first, it reports errMissedWindow.
var errMissedWindow = errors.New("the op finished before the kill landed")

func (r *e2eRig) crashOnVerified(target string) (string, string, error) {
	p := r.a
	opID, err := r.apply(p, target)
	if err != nil {
		return "", "", err
	}
	path := r.recordPath(opID)
	needle := []byte(`"phase": "verified"`)
	deadline := time.Now().Add(120 * time.Second)
	nextOpCheck := time.Now()
	for time.Now().Before(deadline) {
		b, rerr := os.ReadFile(path) // #nosec G304 -- harness-owned dir
		if rerr == nil && bytes.Contains(b, needle) {
			_ = p.cmd.Process.Signal(syscall.SIGKILL) // first, before anything else
			r.killProc(p)
			// A record that already carries the operation's terminal outcome
			// (ADR-0062 slice 1) is past the window: the op ENDED, and the
			// next start removes the record as an ended op's, not a reconcile.
			if m := r.record(opID); m != nil && recStr(m, "phase") == "verified" && recStr(m, "terminal_outcome") == "" {
				r.jcheck("after the crash")
				return opID, "SIGKILL on journal phase verified (polled)", nil
			}
			return opID, "", errMissedWindow
		}
		if time.Now().After(nextOpCheck) { // the record may already be gone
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

// reconcileFinished polls GET /v1/status until the reconcile is no longer
// running.
func (p *agentProc) waitReconcile(d time.Duration) (reconcileView, map[string]json.RawMessage, error) {
	deadline := time.Now().Add(d)
	var v reconcileView
	for time.Now().Before(deadline) {
		v = reconcileView{}
		if code, _ := p.get("/v1/status", &v); code == http.StatusOK && v.Reconcile != nil &&
			v.Reconcile.State != "in_progress" && v.Reconcile.State != "not_started" {
			raw := map[string]json.RawMessage{}
			_, _ = p.get("/v1/status", &raw)
			return v, raw, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return v, nil, fmt.Errorf("the reconcile did not finish; last %+v", v.Reconcile)
}

type e2eAudit struct {
	Events []struct {
		OpID    string `json:"op_id"`
		Kind    string `json:"kind"`
		Actor   string `json:"actor"`
		Outcome string `json:"outcome"`
	} `json:"events"`
}

// reconciledAudits counts `<kind>:reconciled` entries for opID by outcome.
func (p *agentProc) reconciledAudits(opID string) map[string]int {
	var av e2eAudit
	_, _ = p.get("/v1/audit?limit=1000", &av)
	n := map[string]int{}
	for _, ev := range av.Events {
		if ev.OpID != opID || ev.Actor != "agent:reconcile" {
			continue
		}
		switch {
		case strings.HasSuffix(ev.Kind, ":reconciled"):
			n[ev.Outcome]++
		case strings.HasSuffix(ev.Kind, ":resumed"):
			// ADR-0062 slice 7: a resumed gate is audited under its own kind.
			n[ev.Outcome]++
			n["resumed:"+ev.Outcome]++
		}
	}
	return n
}

// ── results ──────────────────────────────────────────────────────────────────

type e2eCheck struct {
	name, want, got string
	ok              bool
	gap             bool // an owner-requested property the AGT-900 contract does not promise
	// refusable: a gap that a deliberate, owner-decided refusal is expected to
	// leave failing (ADR-0063 owner requirement 6): the hand-off of a live,
	// ungated target to the operator. Only such a gap can make a row REFUSAL.
	refusable bool
}

type e2eResult struct {
	name, how, expected, observed string
	checks                        []e2eCheck
	err                           string
	prefix                        string // names the restart a check belongs to
	// refusal is the owner decision a row's refusal is supported by
	// (e2eRefusals, ADR-0063 owner requirement 6); empty for a row that must
	// not refuse.
	refusal string
	// deliberate is the reason a row is EXPECTED to GAP: a deliberate refusal
	// that is not operator-controlled (e2eDeliberate). ADR-0063 item 6 keeps
	// its owner-strict check visible, so it stays a GAP; a row listed there
	// that does NOT gap is a FAIL (the refusal was lifted silently).
	deliberate string
}

func (res *e2eResult) check(name string, ok bool, want, got string) {
	res.checks = append(res.checks, e2eCheck{name: res.prefix + name, want: want, got: got, ok: ok})
}

func (res *e2eResult) eq(name, want, got string) { res.check(name, want == got, want, got) }

// gapCheck records an owner-requested property that is stricter than the
// AGT-900 contract. A violation is reported as GAP, never hidden as PASS.
func (res *e2eResult) gapCheck(name string, ok bool, want, got string) {
	res.checks = append(res.checks, e2eCheck{name: res.prefix + name, want: want, got: got, ok: ok, gap: true})
}

// hasFailedContract: a contract (non-gap) check failed.
func hasFailedContract(res *e2eResult) bool {
	for _, c := range res.checks {
		if !c.ok && !c.gap {
			return true
		}
	}
	return false
}

// refusableGap is a gapCheck that a declared refusal accounts for.
func (res *e2eResult) refusableGap(name string, ok bool, want, got string) {
	res.checks = append(res.checks, e2eCheck{name: res.prefix + name, want: want, got: got, ok: ok, gap: true, refusable: true})
}

// verdict: FAIL means a contract check failed. ERROR means the harness could
// not evaluate the case (setup, crash or mutate step failed, a polled kill
// missed its window, or nothing was checked) and no contract check failed.
// The two are kept apart so --negative-control counts only FAIL as a caught
// mutant: an infrastructure failure must never certify a negative control.
// Otherwise:
//   - GAP: an owner-requested property failed that no declared refusal
//     accounts for;
//   - REFUSAL (ADR-0063 owner requirement 6): only refusable gaps failed and
//     the row declares the owner decision its refusal is supported by. It is
//     supported product behavior, not debt; the contract checks of the row
//     (record kept, reason, Docker unchanged, visibility) all passed;
//   - a row that declares a refusal and does NOT refuse is a FAIL: a refusal
//     the owner decided on was lifted, which is a contract change that must
//     be made deliberately (in e2eRefusals), never observed silently; the
//     same holds for a row declared to gap (e2eDeliberate) that does not;
//   - PASS.
func (res *e2eResult) verdict() string {
	gap, refused := false, false
	for _, c := range res.checks {
		switch {
		case !c.ok && !c.gap:
			return "FAIL"
		case !c.ok && c.refusable && res.refusal != "":
			refused = true
		case !c.ok:
			gap = true
		}
	}
	if res.err != "" || len(res.checks) == 0 {
		return "ERROR"
	}
	switch {
	case gap:
		return "GAP"
	case res.deliberate != "":
		return "FAIL"
	case res.refusal != "" && !refused:
		return "FAIL"
	case refused:
		return "REFUSAL"
	}
	return "PASS"
}

func (e *e2eEnv) record(t *testing.T, res *e2eResult) {
	t.Helper()
	if res.refusal == "" {
		res.refusal = e2eRefusals[res.name]
	}
	if res.deliberate == "" {
		res.deliberate = e2eDeliberate[res.name]
	}
	verdict := res.verdict()
	var bad []string
	if res.err != "" {
		bad = append(bad, "error: "+res.err)
	}
	switch verdict {
	case "REFUSAL":
		bad = append(bad, "REFUSAL supported by "+res.refusal)
	case "GAP":
		if res.deliberate != "" {
			bad = append(bad, "deliberate refusal, not operator-controlled (ADR-0063 item 6 keeps it visible): "+res.deliberate)
		}
	case "FAIL":
		if (res.refusal != "" || res.deliberate != "") && res.err == "" && !hasFailedContract(res) {
			bad = append(bad, "declared refusal ("+res.refusal+res.deliberate+") not observed: the row no longer refuses")
		}
	}
	for _, c := range res.checks {
		if !c.ok {
			tag := ""
			switch {
			case c.gap && c.refusable && res.refusal != "":
				tag = "REFUSED "
			case c.gap:
				tag = "GAP "
			}
			bad = append(bad, fmt.Sprintf("%s%s: want %s, got %s", tag, c.name, c.want, c.got))
		}
	}
	obs := res.observed
	if res.how != "" {
		obs += " [" + res.how + "]"
	}
	clean := func(s string) string { return strings.NewReplacer("\t", " ", "\n", " ").Replace(s) }
	line := strings.Join([]string{e.store, res.name + e.repeatTag, clean(res.expected), clean(obs), verdict, clean(strings.Join(bad, ";;"))}, "\t") + "\n"
	f, err := os.OpenFile(e.results, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, _ = f.WriteString(line)
		_ = f.Close()
	}
	t.Logf("agt900 %s %-32s %s | expected %s | observed %s", verdict, res.name+e.repeatTag, e.store, res.expected, obs)
	for _, c := range res.checks {
		mark := "ok  "
		switch {
		case !c.ok && c.gap && c.refusable && res.refusal != "":
			mark = "REFU"
		case !c.ok && c.gap:
			mark = "GAP "
		case !c.ok:
			mark = "FAIL"
		}
		t.Logf("agt900     %s %-28s want %-40s got %s", mark, c.name, c.want, c.got)
	}
	if verdict == "FAIL" || verdict == "ERROR" {
		t.Errorf("%s: %s", res.name, strings.Join(bad, "; "))
	}
}

// ── converge cases ───────────────────────────────────────────────────────────

// e2eExpect is what converge must do at one kill point: the fake-Docker
// suite's expectation (convergeExpect) for the same point.
type e2eExpect struct {
	decision, reason string
	actions          []string // the restart's state-changing docker calls ("tag:prior", "up")
	tag, run         string   // roles after the reconcile
	retired          bool
	state            string // reconcile state: done / recovery_required / deferred
	outcome          string // per-record outcome, when it is not implied (converged_not_retired)

	// status is the proxy container's state after the reconcile ("" = running).
	status string
	// pre is the role that ran before the interrupted operation ("" = prior;
	// "good" for a standalone rollback, which starts from an upgraded stack),
	// and targets the roles the operation was moving TO ("" = good and bad).
	// The invariants are evaluated relative to them.
	pre     string
	targets []string
	// tagThenUp lets I1 accept `up` right after this restart's own `tag:<pre>`
	// (a converge that retags and then restarts the prior image). No current
	// expectation sets it; see xTTArmed.
	tagThenUp bool
	// resumeFailed: this restart resumed the gate (ADR-0062 slice 7), the gate
	// failed, and the rollback was finished in the same start.
	resumeFailed bool
}

// xp builds an expectation with the defaults for the optional fields.
func xp(decision, reason string, actions []string, tag, run string, retired bool, state, outcome string) e2eExpect {
	return e2eExpect{decision: decision, reason: reason, actions: actions, tag: tag, run: run, retired: retired, state: state, outcome: outcome}
}

func (x e2eExpect) preRole() string {
	if x.pre == "" {
		return "prior"
	}
	return x.pre
}

func (x e2eExpect) isTarget(role string) bool {
	if len(x.targets) == 0 {
		return role == "good" || role == "bad"
	}
	for _, t := range x.targets {
		if t == role {
			return true
		}
	}
	return false
}

func (x e2eExpect) wantStatus() string {
	if x.status == "" {
		return "running"
	}
	return x.status
}

func (x e2eExpect) String() string {
	s := fmt.Sprintf("%s/%s actions=[%s] tag=%s run=%s retired=%v", x.decision, x.reason, strings.Join(x.actions, ","), x.tag, x.run, x.retired)
	if x.status != "" {
		s += " status=" + x.status
	}
	return s
}

// e2eConverge is one kill-point case.
type e2eConverge struct {
	name   string
	target string // good | bad
	point  string
	// mutate, if set, changes the state after the crash and before the restart
	// (simulating an operator, or a journal the kill could not reach).
	mutate func(r *e2eRig, opID string) (string, error)
	expect e2eExpect
	// ckpt, if set, is what the record's gate checkpoint (ADR-0062 slice 3b)
	// must hold right after the kill, before any mutation or restart: the
	// evidence slice 7 will resume from.
	ckpt *e2eCkpt
	// resume: the rig's resume_interrupted_gate setting (default: no key).
	resume e2eResume
	// omitMode: write no reconcile_on_startup (absent = converge).
	omitMode bool
	// post, if set, adds row-specific checks after the converge restart.
	post func(r *e2eRig, res *e2eResult, opID string, o *restartObs)
	// cfgExtra (ADR-0063), if set, is appended to every agent config of the
	// row (e.g. runtime_health_interval, for the provenance transfer).
	cfgExtra string
}

// e2eCkpt is an expected gate checkpoint. image is the role ("good", "bad",
// "prior") whose id the checkpoint must name. absent: no checkpoint key.
type e2eCkpt struct {
	step, result, image string
	absent              bool
	attempts            int // 0 = 1
}

var (
	ckNone       = &e2eCkpt{absent: true}
	ckTargetOpen = func(role string) *e2eCkpt { return &e2eCkpt{step: "gate:target", image: role} }
	ckTargetPass = &e2eCkpt{step: "gate:target", result: "passed", image: "good"}
	ckTargetFail = &e2eCkpt{step: "gate:target", result: "failed:unhealthy", image: "bad"}
	ckPriorOpen  = &e2eCkpt{step: "gate:prior", image: "prior"}
)

func (c *e2eCkpt) String() string {
	if c.absent {
		return "absent"
	}
	return fmt.Sprintf("%s result=%q attempts=%d image=%s", c.step, c.result, max(c.attempts, 1), c.image)
}

// roleOfID names the harness image an id (sha256:<hex> or bare) belongs to.
func (e *e2eEnv) roleOfID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if id == "" {
		return "none"
	}
	for _, role := range []string{"prior", "good", "bad"} {
		if e.id[role] != "" && e.id[role] == id {
			return role
		}
	}
	return "unknown:" + id[:min(12, len(id))]
}

// assertCheckpoint compares the on-disk record's gate checkpoint with want.
func (r *e2eRig) assertCheckpoint(res *e2eResult, opID string, want *e2eCkpt) {
	r.assertCheckpointAt(res, opID, want, "CKPT gate checkpoint at the kill (ADR-0062 slice 3b)")
}

// convergedOnGated (I2): the converged image is the pre-operation image, a
// target the journal proved verified (adopt), or a target whose interrupted
// gate this start ran again and passed (resume_gate, with its proof).
func convergedOnGated(img, pre, run, decision, phase string, resumedProof bool) bool {
	switch {
	case img == pre:
		return true
	case img != run:
		return false
	case decision == "adopt":
		return phase == "verified"
	case decision == "resume_gate":
		return (phase == "restarted" || phase == "restarting") && resumedProof
	}
	return false
}

// passedCheckpointOn reports whether the record's gate checkpoint is a
// passed target gate (or revalidation) of exactly image, run by THIS start:
// its epoch is the record's interrupted_seen, which this start raised before
// it ran the gate. A pass an earlier start recorded (stale evidence) is not
// accepted here; that is what the resume chain decides, and its rows check
// it against the expectation table.
func (r *e2eRig) passedCheckpointOn(opID, image string) bool {
	rec := r.record(opID)
	if rec == nil || image == "" {
		return false
	}
	c, ok := rec["checkpoint"].(map[string]interface{})
	if !ok {
		return false
	}
	step := recStr(c, "step")
	return (step == "gate:target" || step == "gate:target:revalidate") && recStr(c, "result") == "passed" &&
		e2eNormID(recStr(c, "image_id")) == e2eNormID(image) && recInt(c, "epoch") == recInt(rec, "interrupted_seen")
}

func (r *e2eRig) assertCheckpointAt(res *e2eResult, opID string, want *e2eCkpt, name string) {
	if want == nil {
		return
	}
	got := "no record"
	if rec := r.record(opID); rec != nil {
		got = "absent"
		if c, ok := rec["checkpoint"].(map[string]interface{}); ok {
			got = fmt.Sprintf("%s result=%q attempts=%v image=%s",
				recStr(c, "step"), recStr(c, "result"), c["attempts"], r.e.roleOfID(recStr(c, "image_id")))
		}
	}
	res.check(name, got == want.String(), want.String(), got)
}

func noop(dec, reason string) e2eExpect {
	return xp(dec, reason, []string{}, "prior", "prior", true, "done", "")
}

func rrKeep(reason, tag, run string) e2eExpect {
	return xp("recovery_required", reason, []string{}, tag, run, false, "recovery_required", "")
}

// ┌──────────────────────────────────────────────────────────────────────────┐
// │ RETARGET POINT — the T/T-armed rollback (case rb_armed_before_tag).      │
// └──────────────────────────────────────────────────────────────────────────┘
// The agent was killed after it durably armed the inline rollback
// (rollback_armed) and before that rollback's `docker tag`: the tag and the
// container are both on the failed-gate target ("T/T armed"). The current
// converge reports it (recovery_required/rollback_armed_target_live) and
// changes nothing, so the failed-gate image keeps running (OWNER-ungated GAP).
//
// A pending change makes converge FINISH that rollback instead: retag to the
// recorded prior, `compose up`, a fresh health gate, verify. When it lands,
// replace ONLY this value, with tagThenUp so I1 accepts the `up` that follows
// the restart's own retag, e.g.
//
//	xTTArmed = e2eExpect{decision: "finish_rollback", reason: "<the new reason>",
//		actions: []string{"tag:prior", "up"}, tag: "prior", run: "prior",
//		retired: true, state: "done", tagThenUp: true}
//
// Nothing else in the harness encodes the T/T-armed expectation.
var xTTArmed = e2eExpect{decision: "finish_rollback_retag", reason: "rollback_armed_tag_not_moved",
	actions: []string{"tag:prior", "up"}, tag: "prior", run: "prior",
	retired: true, state: "done", tagThenUp: true}

func e2eConvergeCases() []e2eConverge {
	return []e2eConverge{
		// the eight kill points of killPoints() / convergeExpect
		{name: "admitted_at_capture", target: "good", point: "ps_before:1", expect: noop("noop", "safe_boundary_unchanged"), ckpt: ckNone},
		{name: "captured_at_resolve", target: "good", point: "manifest_before:1", expect: noop("noop", "safe_boundary_unchanged"), ckpt: ckNone},
		{name: "resolved_at_pull", target: "good", point: "pull_before:1", expect: noop("noop", "safe_boundary_unchanged"), ckpt: ckNone},
		{name: "barrier_before_tag", target: "good", point: "tag_before:1", expect: noop("noop", "already_on_prior"), ckpt: ckNone},
		{name: "tag_moved_before_up", target: "good", point: "up_before:1",
			expect: xp("realign", "tag_ahead_container_on_prior", []string{"tag:prior"}, "prior", "prior", true, "done", ""), ckpt: ckNone},
		// #2162: resume_interrupted_gate is on by default under converge, so
		// these three no longer report the live target: the restart resumes
		// its gate and adopts it (reconcile_decision_v2.go adoptV2 ->
		// reconcile_resume.go resumeGateV2), the fake-Docker suite's
		// convergeExpect. The override false keeps the old report (the
		// *_override rows, convergeExpectResumeOff).
		{name: "up_done_unrecorded", target: "good", point: "up_after:1", expect: xResumed("target_gate_not_begun"), ckpt: ckNone},
		{name: "restarted_at_health_gate", target: "good", point: "ready@up_after:1", expect: xResumed("target_gate_interrupted"), ckpt: ckTargetOpen("good")},
		{name: "restarted_at_verify", target: "good", point: "ps_before:3", expect: xResumed("target_gate_interrupted"), ckpt: ckTargetOpen("good")},
		{name: "up_done_unrecorded_override", target: "good", point: "up_after:1", resume: resumeOff,
			expect: rrKeep("target_live_ungated", "good", "good"), ckpt: ckNone},
		{name: "restarted_at_health_gate_override", target: "good", point: "ready@up_after:1", resume: resumeOff,
			expect: rrKeep("target_live_ungated", "good", "good"), ckpt: ckTargetOpen("good")},
		{name: "restarted_at_verify_override", target: "good", point: "ps_before:3", resume: resumeOff,
			expect: rrKeep("target_live_ungated", "good", "good"), ckpt: ckTargetOpen("good")},
		// A10: killed after the durable `verified` write, before retirement
		{name: "verified_adopt", target: "good", point: "verified",
			expect: xp("adopt", "verified_target_live", []string{}, "good", "good", true, "done", ""), ckpt: ckTargetPass},
		{name: "verified_target_not_ready_now", target: "good", point: "verified", mutate: stallReady,
			expect: rrKeep("verified_target_not_ready", "good", "good")},
		// inline rollback of a target that failed its health gate (bad: /ready 503)
		{name: "rb_armed_before_tag", target: "bad", point: "tag_before:2", expect: xTTArmed, ckpt: ckTargetFail}, // RETARGET POINT: see xTTArmed
		{name: "rb_tag_moved_before_up", target: "bad", point: "up_before:2",
			expect: xp("finish_rollback", "rollback_interrupted", []string{"up"}, "prior", "prior", true, "done", ""), ckpt: ckTargetFail},
		{name: "rb_up_done", target: "bad", point: "up_after:2", expect: xArmedOnPrior, ckpt: ckTargetFail},
		{name: "rb_in_rollback_health", target: "bad", point: "ready@up_after:2", expect: xArmedOnPrior, ckpt: ckPriorOpen},
		{name: "rb_at_rollback_verify", target: "bad", point: "ps_before:3", expect: xArmedOnPrior, ckpt: ckPriorOpen},
		// the same Docker state as rb_tag_moved_before_up, but an operator moved
		// the tag: nothing proves the agent did, so it is only reported
		{name: "operator_retag_unarmed", target: "good", point: "up_after:1", mutate: operatorRetag,
			expect: rrKeep("tag_on_prior_rollback_unproven", "prior", "good")},
		// a record whose prior reference fails the repo binding is never acted on
		{name: "forged_prior_ref", target: "good", point: "up_before:1", mutate: forgePriorRef,
			expect: rrKeep("invalid_record_ref", "good", "prior")},
	}
}

func stallReady(r *e2eRig, _ string) (string, error) {
	return "/ready stalled during the restart", os.WriteFile(r.e.ctlFile("hang_ready"), []byte("1\n"), 0o644)
}

func operatorRetag(r *e2eRig, _ string) (string, error) {
	_, err := r.e.docker("tag", r.e.ref("prior"), e2ePinned)
	return "operator ran `docker tag <prior> " + e2ePinned + "`", err
}

func forgePriorRef(r *e2eRig, opID string) (string, error) {
	path := r.recordPath(opID)
	raw := readFile(path)
	forged := strings.Replace(raw, `"prior_ref": "`+r.e.repo+"@", `"prior_ref": "`+r.e.repo+"-evil@", 1)
	if forged == raw {
		return "", errors.New("record has no prior_ref to forge")
	}
	return "journal prior_ref rewritten to another repository", os.WriteFile(path, []byte(forged), 0o600)
}

// restartObs is everything observed around one converge restart.
type restartObs struct {
	before, after dockerSnap
	recBefore     map[string]interface{}
	view          reconcileView
	raw           map[string]json.RawMessage
	mutating      []string
	allCalls      []string
	opState       string
	recOpState    string
	retired       bool
	audits        map[string]int
	recAfter      map[string]interface{}
	err           error
	proc          *agentProc // the restarted agent (for the privilege-path check)
}

// restartConverge snapshots Docker, starts a converge agent and observes.
func (r *e2eRig) restartConverge(opID, stageTimeout string) restartObs {
	var o restartObs
	o.before = r.e.snap()
	o.recBefore = r.record(opID)
	p := r.start("converge", stageTimeout)
	o.view, o.raw, o.err = p.waitReconcile(e2eReconcTO)
	r.observe(p, opID, &o)
	r.jcheck(fmt.Sprintf("after restart %d", r.seq))
	return o
}

func (r *e2eRig) observe(p *agentProc, opID string, o *restartObs) {
	_ = os.Remove(r.e.ctlFile("hang_ready"))
	o.proc = p
	o.after = r.e.snap()
	o.mutating = r.mutating(p)
	o.allCalls = p.calls()
	var op opView
	if code, _ := p.get("/v1/operations/"+opID, &op); code == http.StatusOK {
		o.opState = op.State + "(" + op.FailureReason + ")"
	}
	if o.view.Reconcile != nil && o.view.Reconcile.OpID != "" {
		var rop opView
		if code, _ := p.get("/v1/operations/"+o.view.Reconcile.OpID, &rop); code == http.StatusOK {
			o.recOpState = rop.Kind + ":" + rop.State + "(" + rop.FailureReason + ")"
		}
	}
	o.recAfter = r.record(opID)
	o.retired = o.recAfter == nil
	o.audits = p.reconciledAudits(opID)
}

// assertConvergeObs checks one restart against x and the AGT-900 invariants.
func (r *e2eRig) assertConvergeObs(res *e2eResult, opID string, x e2eExpect, o *restartObs) {
	e := r.e
	if o.err != nil {
		res.err = o.err.Error()
		return
	}
	var rec struct{ Decision, Reason, Outcome string }
	if v := o.view.Reconcile; v != nil && len(v.Records) == 1 && v.Records[0].OpID == opID {
		rec.Decision, rec.Reason, rec.Outcome = v.Records[0].Decision, v.Records[0].Reason, v.Records[0].Outcome
	}
	state := ""
	if o.view.Reconcile != nil {
		state = o.view.Reconcile.State
	}
	res.observed = fmt.Sprintf("%s/%s actions=[%s] tag=%s run=%s retired=%v", rec.Decision, rec.Reason, strings.Join(o.mutating, ","),
		e.class(o.after.Tag), e.class(o.after.Image), o.retired)
	// expectation (the fake-Docker suite's table for this kill point)
	res.eq("decision", x.decision+"/"+x.reason, rec.Decision+"/"+rec.Reason)
	res.eq("docker commands", "["+strings.Join(x.actions, ",")+"]", "["+strings.Join(o.mutating, ",")+"]")
	res.eq("tag after", x.tag, e.class(o.after.Tag))
	res.eq("container after", x.run+"("+x.wantStatus()+")", e.class(o.after.Image)+"("+o.after.Status+")")
	res.eq("record retired", strconv.FormatBool(x.retired), strconv.FormatBool(o.retired))
	res.eq("reconcile state", x.state, state)
	if x.outcome != "" {
		res.eq("record outcome", x.outcome, rec.Outcome)
	}
	wantOp := "reconcile.startup:succeeded()"
	if x.state != "done" {
		wantOp = "reconcile.startup:failed(recovery_required)"
	}
	res.eq("reconcile op", wantOp, o.recOpState)
	if x.state == "recovery_required" || x.state == "done" {
		got := "<absent>"
		if o.view.RecoveryRequired != nil {
			got = strconv.FormatBool(*o.view.RecoveryRequired)
		}
		res.eq("status.recovery_required", strconv.FormatBool(x.state == "recovery_required"), got)
	}
	r.assertVisibility(res, opID, x, rec.Reason, o)
	r.assertInvariants(res, opID, x, rec.Decision, rec.Outcome, o)
}

// assertInvariants: AGT-900 / AGT-004 / AGT-005 on real Docker state,
// independent of the expectation table.
func (r *e2eRig) assertInvariants(res *e2eResult, opID string, x e2eExpect, decision, outcome string, o *restartObs) {
	e := r.e
	converged := outcome == "converged"
	// Docker-converged: converged_not_retired changed Docker and verified it,
	// but could not retire the record (its audit write failed).
	dockerConverged := converged || outcome == "converged_not_retired"
	// keptPass: converged_not_retired after a resumed gate (ADR-0063 Phase 3a:
	// its provenance or its audit entry could not be committed). The agent
	// then writes no `:resumed` entry; its proof that the gate passed is the
	// durable checkpoint, which must name exactly the image now running.
	keptPass := outcome == "converged_not_retired" && decision == "resume_gate" &&
		r.passedCheckpointOn(opID, o.after.Image)
	// accepted: a target this start accepted as gated, by the journal's proof
	// (adopt) or by running its interrupted gate again (resume_gate, slice 7).
	accepted := (converged && (decision == "adopt" || decision == "resume_gate")) || keptPass
	pre := x.preRole() // the image that ran before the interrupted operation
	// I1: the only Docker changes a reconcile may make: tag to the recorded
	// prior reference; `up` only with the tag already on the prior image. Never
	// pull, down, or a tag to anything else.
	okCmds, retagged := true, false
	for _, m := range o.mutating {
		switch {
		case m == "tag:"+pre:
			retagged = true
		case m == "up" && (o.before.Tag == e.id[pre] || (x.tagThenUp && retagged)):
		default:
			okCmds = false
		}
	}
	res.check("I1 only permitted docker changes", okCmds, "tag:"+pre+" | up(tag already "+pre+")", "["+strings.Join(o.mutating, ",")+"]")
	// I2: a converged record leaves tag and container on the same image, running
	// and ready: the prior image, or a target the journal proved verified.
	sameState := o.after.Tag == o.after.Image && o.after.Status == "running" && o.after.Ready && e.class(o.after.Image) == pre
	if dockerConverged {
		phase := recStr(o.recBefore, "phase")
		ok := o.after.Tag == o.after.Image && o.after.Status == "running" && o.after.Ready &&
			convergedOnGated(e.class(o.after.Image), pre, x.run, decision, phase, o.audits["resumed:succeeded"] == 1 || keptPass)
		res.check("I2 converged = same image, gated, ready", ok, "tag==run, running, ready, "+pre+"|verified target|resumed target",
			fmt.Sprintf("%s phase_before=%s", e.describe(o.after), phase))
	} else {
		// I3: anything else changes nothing in Docker. The one exception is a
		// Docker-changing decision (realign / finish_rollback) whose step AFTER
		// the change failed (e.g. the daemon went away before the verify): the
		// contract's other disjunct then still has to hold, i.e. tag and
		// container both on the pre-change image, running and ready.
		same := o.after.ContainerID == o.before.ContainerID && o.after.Image == o.before.Image &&
			o.after.Status == o.before.Status && o.after.Tag == o.before.Tag
		mutDecision := decision == "realign" || decision == "finish_rollback"
		name, want := "I3 not converged = Docker unchanged", e.describe(o.before)+" id="+short(o.before.ContainerID)
		if mutDecision {
			name, want = "I3 failed action = Docker unchanged or on "+pre, want+" | tag=run="+pre+"(running,ready)"
		}
		res.check(name, same || (mutDecision && sameState), want, e.describe(o.after)+" id="+short(o.after.ContainerID))
	}
	// I4: an image that never passed the gate (any target) is never STARTED by
	// the reconcile: if a target runs afterwards, the reconcile ran no `up` and
	// the container is the one that was there before.
	if img := e.class(o.after.Image); x.isTarget(img) {
		started := false
		for _, m := range o.mutating {
			if m == "up" {
				started = true
			}
		}
		ok := !started && o.after.ContainerID == o.before.ContainerID &&
			(accepted || outcome == "recovery_required")
		res.check("I4 no ungated image started", ok, "no up, same container, adopt|resume_gate|recovery_required",
			fmt.Sprintf("up=%v same_container=%v decision=%s outcome=%s", started, o.after.ContainerID == o.before.ContainerID, decision, outcome))
		// OWNER (stricter than the contract, which only forbids STARTING one):
		// no image that has not passed its health gate is left running.
		// A resumed gate (ADR-0062 slice 7) gated it in this start.
		gated := accepted || recStr(o.recBefore, "phase") == "verified"
		res.refusableGap("OWNER no ungated image left running", gated, "no ungated target running after the reconcile",
			fmt.Sprintf("%s runs (phase %s, outcome %s; already running before this restart: %v)",
				img, recStr(o.recBefore, "phase"), outcome, o.before.ContainerID == o.after.ContainerID))
	}
	// I5: the image that failed its health gate is never left running by a
	// reconcile that reports success.
	if e.class(o.after.Image) == "bad" {
		res.check("I5 failed-gate image not accepted", outcome != "converged", "outcome != converged", outcome)
	}
	r.assertResume(res, x, decision, converged, o)
	// I6: the interrupted op is never flipped.
	res.eq("I6 interrupted op", "failed(agent_restart_interrupted)", o.opState)
	// I7: retired iff converged, and only after an audit entry.
	res.check("I7 retired iff converged", o.retired == converged, "retired="+strconv.FormatBool(converged), "retired="+strconv.FormatBool(o.retired))
	switch {
	case o.retired:
		// AGT-005: never retired without its audit entry (FAIL). Exactly one entry
		// is the owner's stricter item-3 property (GAP): the agent writes the
		// audit entry and then removes the record, so a kill between the two is
		// audited again by the next start.
		n := o.audits["succeeded"]
		res.check("I7 audit before retire", n >= 1, ">= 1 succeeded", fmt.Sprintf("%d succeeded", n))
		res.gapCheck("OWNER exactly one audit entry per retirement", n == 1, "1 succeeded", fmt.Sprintf("%d succeeded", n))
	case o.recAfter != nil && r.journalFrozen:
		// The journal could not be written: the outcome reaches the operator
		// through status, recovery_status.json and the CLI (assertVisibility);
		// the record must show that nothing was written after the failure.
		res.eq("fault held: kept record unchanged (journal unwritable)", recStr(o.recBefore, "reconcile_outcome"), recStr(o.recAfter, "reconcile_outcome"))
	case o.recAfter != nil:
		res.eq("I7 kept record carries outcome", outcome, recStr(o.recAfter, "reconcile_outcome"))
	}
	// AGT-004: no pull at startup in any mode.
	for _, c := range o.allCalls {
		if strings.HasPrefix(c, "pull ") {
			res.check("AGT-004 no pull at startup", false, "no pull", c)
		}
	}
	r.privCheck(res, o.proc, "restart")
}

func short(id string) string { return id[:min(12, len(id))] }

func (e *e2eEnv) want(name string) bool { return e.only == nil || e.only.MatchString(name) }

// runConvergeCase runs one kill-point case.
func (e *e2eEnv) runConvergeCase(t *testing.T, c e2eConverge) {
	res := &e2eResult{name: c.name, expected: c.expect.String()}
	defer e.record(t, res)
	if err := e.reset(); err != nil {
		res.err = "reset: " + err.Error()
		return
	}
	var r *e2eRig
	var opID, how string
	var err error
	for attempt := 1; attempt <= 6; attempt++ { // only the polled `verified` kill can miss
		if attempt > 1 {
			if err = e.reset(); err != nil {
				res.err = "reset: " + err.Error()
				return
			}
		}
		r = newE2ERig(t, e, c.name)
		r.res = res
		r.resume = c.resume
		r.omitMode = c.omitMode
		r.cfgExtra += c.cfgExtra
		r.start("converge", "2m")
		opID, how, err = r.crash(c.target, c.point)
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
	res.how = how
	r.assertCheckpoint(res, opID, c.ckpt)
	if c.mutate != nil {
		note, merr := c.mutate(r, opID)
		if merr != nil {
			res.err = "mutate: " + merr.Error()
			return
		}
		res.how += "; then " + note
	}
	o := r.restartConverge(opID, "2m")
	r.assertConvergeObs(res, opID, c.expect, &o)
	if c.name == "forged_prior_ref" {
		forged := false
		for _, l := range o.allCalls {
			if strings.Contains(l, "-evil@") {
				forged = true
			}
		}
		res.check("forged ref never reaches docker", !forged, "absent from argv", strconv.FormatBool(forged))
	}
	if c.post != nil {
		c.post(r, res, opID, &o)
	}
	r.killProc(r.a)
	if c.expect.retired && o.retired && o.err == nil {
		r.assertQuietRestart(res, opID) // E: a second converge start changes nothing
	}
}

// ── special cases ────────────────────────────────────────────────────────────

// caseControl: an uninterrupted upgrade, as a baseline of the real flow.
func (e *e2eEnv) caseControl(t *testing.T, name, target string) {
	want := "op succeeded, tag=good run=good, journal empty"
	if target == "bad" {
		want = "op failed(health) + rollback succeeded, tag=prior run=prior, journal empty"
	}
	res := &e2eResult{name: name, expected: want}
	defer e.record(t, res)
	if err := e.reset(); err != nil {
		res.err = "reset: " + err.Error()
		return
	}
	r := newE2ERig(t, e, name)
	p := r.start("converge", "2m")
	opID, err := r.apply(p, target)
	if err != nil {
		res.err = err.Error()
		return
	}
	var op opView
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		op = opView{}
		if code, _ := p.get("/v1/operations/"+opID, &op); code == http.StatusOK && (op.State == "succeeded" || op.State == "failed") {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	s := e.snap()
	ents, _ := os.ReadDir(filepath.Join(r.state, "reconcile"))
	nrec := 0
	for _, en := range ents {
		if strings.HasSuffix(en.Name(), ".json") {
			nrec++
		}
	}
	res.observed = fmt.Sprintf("op %s(%s) rollback_succeeded=%v %s journal=%d", op.State, op.FailureReason, op.Result["rollback_succeeded"], e.describe(s), nrec)
	t.Logf("agt900 %s docker calls:\n    %s", name, strings.Join(p.calls(), "\n    "))
	if target == "good" {
		res.eq("op", "succeeded", op.State)
		res.eq("docker", "tag=good run=good(running,ready)", e.describe(s))
	} else {
		res.eq("op", "failed", op.State)
		res.eq("rollback_succeeded", "true", fmt.Sprint(op.Result["rollback_succeeded"]))
		res.eq("docker", "tag=prior run=prior(running,ready)", e.describe(s))
	}
	res.eq("journal records", "0", strconv.Itoa(nrec))
	r.privCheck(res, p, "upgrade")
	r.killProc(p)
}

// e2eHold is one restart whose reconcile is SIGKILLed at a point:
// "<key>:<n>" / "ready@<key>:<n>" as in crash, or "audit" (polled: the
// moment the record's `:reconciled` audit entry is on disk).
type e2eHold struct {
	point    string
	attempts int    // reconcile_attempts the record must hold after the kill
	docker   string // "unchanged" (vs before this restart) or "tag=<role> run=<role>"
}

// e2eKillSeq: crash an upgrade, then kill the reconcile at each hold in turn
// (one restart per hold), then restart to completion `finals` times. Every
// completed restart must match final; attempts must persist across restarts.
type e2eKillSeq struct {
	name, target, crashAt string
	holds                 []e2eHold
	final                 e2eExpect
	finals                int
	finalAttempts         int // reconcile_attempts of a kept record after the finals
	resume                e2eResume
	// finalCkpt, if set, is the record's gate checkpoint after the finals.
	finalCkpt *e2eCkpt
	// ADR-0063 qualification:
	//   - between[i], if set, changes the state after hold i (0-based) and
	//     before the next start (an operator, a delayed effect, the target's
	//     health); preFinal after the last hold, before the finals;
	//   - oldAt[i]: hold i runs the base revision's agent; oldFinal: the
	//     finals do (downgrade rows);
	//   - cfgExtra is appended to every agent config of the row;
	//   - post adds row-specific checks after the last final.
	between  map[int]func(r *e2eRig, opID string) (string, error)
	preFinal func(r *e2eRig, opID string) (string, error)
	oldAt    map[int]bool
	oldFinal bool
	cfgExtra string
	post     func(r *e2eRig, res *e2eResult, opID string, o *restartObs)
}

func (s e2eKillSeq) expected() string {
	var hs []string
	for _, h := range s.holds {
		hs = append(hs, fmt.Sprintf("kill@%s->attempts=%d,docker %s", h.point, h.attempts, h.docker))
	}
	n := s.finals
	if n == 0 {
		n = 1
	}
	return fmt.Sprintf("%s; then %dx %s", strings.Join(hs, "; "), n, s.final)
}

var (
	xRealign = xp("realign", "tag_ahead_container_on_prior", []string{"tag:prior"}, "prior", "prior", true, "done", "")
	xFinish  = xp("finish_rollback", "rollback_interrupted", []string{"up"}, "prior", "prior", true, "done", "")
	xOnPrior = noop("noop", "already_on_prior")
	// xArmedOnPrior: the agent died with the inline rollback durably armed and
	// Docker already on prior (armed P/P). #2051 confirms the prior with a fresh
	// probe before retiring, under its own reason.
	xArmedOnPrior = noop("noop", "armed_rollback_prior_ready")
)

// caseKillSeq runs s, retrying from scratch if a polled kill missed its window.
func (e *e2eEnv) caseKillSeq(t *testing.T, s e2eKillSeq) {
	res := &e2eResult{name: s.name, expected: s.expected()}
	defer e.record(t, res)
	for attempt := 1; attempt <= 6; attempt++ {
		res.checks, res.err, res.how, res.prefix = nil, "", "", ""
		err := e.runKillSeq(t, s, res)
		if !errors.Is(err, errMissedWindow) {
			if err != nil {
				res.err = err.Error()
			}
			if attempt > 1 {
				res.how += fmt.Sprintf(" (attempt %d)", attempt)
			}
			return
		}
	}
	res.err = "the polled kill missed its window 6 times"
}

func (e *e2eEnv) runKillSeq(t *testing.T, s e2eKillSeq, res *e2eResult) error {
	if err := e.reset(); err != nil {
		return fmt.Errorf("reset: %w", err)
	}
	if (s.oldFinal || len(s.oldAt) > 0) && e.oldAgentBin == "" {
		return errors.New("a downgrade row needs AGT900_OLD_AGENT_BIN (run.sh builds it)")
	}
	r := newE2ERig(t, e, s.name)
	r.res = res
	r.resume = s.resume
	r.cfgExtra += s.cfgExtra
	r.start("converge", "2m")
	opID, how, err := r.crash(s.target, s.crashAt)
	if err != nil {
		return fmt.Errorf("crash: %w", err)
	}
	res.how = how
	for i, h := range s.holds {
		res.prefix = fmt.Sprintf("k%d ", i+1)
		before := e.snap()
		r.old = s.oldAt[i]
		p := r.newProc(fmt.Sprintf("h%d", i+1), "converge", "2m")
		r.old = false
		if h.point != "audit" {
			if err := os.WriteFile(filepath.Join(p.ctl, "block_on"), []byte(strings.TrimPrefix(h.point, "ready@")+"\n"), 0o600); err != nil {
				return err
			}
		}
		r.startProc(p)
		r.a = p
		if h.point == "audit" {
			if err := r.killOnReconciledAudit(p, opID); err != nil {
				return err
			}
		} else {
			if !waitFile(filepath.Join(p.ctl, "blocked"), 2*time.Minute) {
				return fmt.Errorf("the reconcile never reached %s; calls:\n%s", h.point, strings.Join(p.calls(), "\n"))
			}
			if i == 0 {
				var conflict struct {
					Holder struct {
						Kind string `json:"kind"`
					} `json:"holder_op"`
				}
				code, _ := p.post("/v1/upgrades/apply", map[string]interface{}{"image_ref": e.ref("good")}, &conflict)
				res.eq("apply during reconcile", "409 reconcile.startup", fmt.Sprintf("%d %s", code, conflict.Holder.Kind))
				var v reconcileView
				_, _ = p.get("/v1/status", &v)
				st := "<none>"
				if v.Reconcile != nil {
					st = v.Reconcile.State
				}
				res.eq("status during reconcile", "in_progress", st)
			}
			if strings.HasPrefix(h.point, "ready@") {
				_ = os.Remove(e.ctlFile("ready_hit"))
				if err := os.WriteFile(e.ctlFile("hang_ready"), []byte("1\n"), 0o644); err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(p.ctl, "release"), []byte("1\n"), 0o600); err != nil {
					return err
				}
				if !waitFile(e.ctlFile("ready_hit"), 60*time.Second) {
					return fmt.Errorf("the reconcile's probe never reached /ready after %s", h.point)
				}
			}
			r.killProc(p)
			_ = os.Remove(e.ctlFile("hang_ready"))
			_ = os.Remove(e.ctlFile("ready_hit"))
		}
		r.jcheck(fmt.Sprintf("after reconcile kill %d", i+1))
		held := e.snap()
		if h.docker == "unchanged" {
			res.check("Docker after the kill", held.Image == before.Image && held.Tag == before.Tag && held.ContainerID == before.ContainerID,
				"unchanged: "+e.describe(before), e.describe(held))
		} else {
			res.eq("Docker after the kill", h.docker, fmt.Sprintf("tag=%s run=%s", e.class(held.Tag), e.class(held.Image)))
		}
		res.eq("attempts after the kill", strconv.Itoa(h.attempts), strconv.Itoa(recInt(r.record(opID), "reconcile_attempts")))
		res.how += "; reconcile killed at " + h.point
		if s.oldAt[i] {
			res.how += " (base agent)"
		}
		if f := s.between[i]; f != nil {
			what, berr := f(r, opID)
			if berr != nil {
				return fmt.Errorf("after hold %d: %w", i+1, berr)
			}
			res.how += "; then " + what
		}
	}
	if s.preFinal != nil {
		what, perr := s.preFinal(r, opID)
		if perr != nil {
			return fmt.Errorf("preFinal: %w", perr)
		}
		res.how += "; then " + what
	}
	r.old = s.oldFinal
	defer func() { r.old = false }()
	n := s.finals
	if n == 0 {
		n = 1
	}
	var o restartObs
	for k := 0; k < n; k++ {
		res.prefix = fmt.Sprintf("r%d ", k+1)
		o = r.restartConverge(opID, "2m")
		r.assertConvergeObs(res, opID, s.final, &o)
		r.killProc(r.a)
	}
	res.prefix = ""
	if m := r.record(opID); m != nil {
		res.eq("attempts at the end", strconv.Itoa(s.finalAttempts), strconv.Itoa(recInt(m, "reconcile_attempts")))
	}
	if s.finalCkpt != nil {
		r.assertCheckpointAt(res, opID, s.finalCkpt, "CKPT gate checkpoint at the end")
	}
	if s.post != nil && o.err == nil {
		s.post(r, res, opID, &o)
	}
	if s.final.retired && o.retired && o.err == nil {
		r.assertQuietRestart(res, opID) // E: a second converge start changes nothing
	}
	return nil
}

// killOnReconciledAudit SIGKILLs p as soon as the record's `:reconciled`
// audit entry is on disk, i.e. after the verify and the audit write and before
// (or after) the record's removal. A kill that lands after the removal is a
// missed window.
func (r *e2eRig) killOnReconciledAudit(p *agentProc, opID string) error {
	path := filepath.Join(r.state, "audit.jsonl")
	want := []byte(`"op_id":"` + opID + `"`)
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(path) // #nosec G304 -- harness-owned dir
		for _, line := range bytes.Split(b, []byte("\n")) {
			if bytes.Contains(line, want) && bytes.Contains(line, []byte(`:reconciled"`)) {
				_ = p.cmd.Process.Signal(syscall.SIGKILL)
				r.killProc(p)
				if r.record(opID) == nil {
					return errMissedWindow
				}
				return nil
			}
		}
	}
	return errors.New("no `:reconciled` audit entry appeared")
}

// caseAuditWriteFails: the reconcile's audit write fails (audit.jsonl made
// immutable while the reconcile is held at its first Docker read). Docker is
// realigned and verified, but the record must be KEPT (converged_not_retired):
// a record is never retired without its audit entry. Once the audit log is
// writable again, the next start retires it with exactly one entry.
func (e *e2eEnv) caseAuditWriteFails(t *testing.T, name string) {
	x1 := xp("realign", "tag_ahead_container_on_prior", []string{"tag:prior"}, "prior", "prior", false, "recovery_required", "converged_not_retired")
	res := &e2eResult{name: name, expected: "audit unwritable: " + x1.String() + " outcome=converged_not_retired; audit writable again: " + xOnPrior.String()}
	defer e.record(t, res)
	if err := e.reset(); err != nil {
		res.err = "reset: " + err.Error()
		return
	}
	r := newE2ERig(t, e, name)
	r.res = res
	r.start("converge", "2m")
	opID, how, err := r.crash("good", "up_before:1")
	if err != nil {
		res.err = "crash: " + err.Error()
		return
	}
	res.how = how + "; audit.jsonl made immutable during the reconcile"
	auditPath := filepath.Join(r.state, "audit.jsonl")
	defer func() { _ = exec.CommandContext(context.Background(), "chattr", "-i", auditPath).Run() }()
	var o restartObs
	o.before = e.snap()
	o.recBefore = r.record(opID)
	p := r.newProc("immutable", "converge", "2m")
	if err := os.WriteFile(filepath.Join(p.ctl, "block_on"), []byte("ps_before:1\n"), 0o600); err != nil {
		res.err = err.Error()
		return
	}
	r.startProc(p)
	r.a = p
	if !waitFile(filepath.Join(p.ctl, "blocked"), time.Minute) {
		res.err = "the reconcile never reached its first read"
		return
	}
	if out, err := exec.CommandContext(context.Background(), "chattr", "+i", auditPath).CombinedOutput(); err != nil {
		res.err = fmt.Sprintf("chattr +i: %v %s", err, out)
		return
	}
	if err := os.WriteFile(filepath.Join(p.ctl, "release"), []byte("1\n"), 0o600); err != nil {
		res.err = err.Error()
		return
	}
	res.prefix = "r1 "
	o.view, o.raw, o.err = p.waitReconcile(e2eReconcTO)
	r.observe(p, opID, &o)
	r.jcheck("after the failed audit")
	r.assertConvergeObs(res, opID, x1, &o)
	r.killProc(p)
	if out, err := exec.CommandContext(context.Background(), "chattr", "-i", auditPath).CombinedOutput(); err != nil {
		res.err = fmt.Sprintf("chattr -i: %v %s", err, out)
		return
	}
	res.prefix = "r2 "
	o2 := r.restartConverge(opID, "2m")
	r.assertConvergeObs(res, opID, xOnPrior, &o2)
	res.prefix = ""
	r.killProc(r.a)
}

// caseDockerDown: Docker cannot be read at start (its daemon is stopped):
// defer, nothing changed, no attempt counted, record kept; once the daemon is
// back the next start converges. With second=true a second agent process is
// started on the same state_dir while the first holds the instance lock.
func (e *e2eEnv) caseDockerDown(t *testing.T, name string, second bool) {
	x := xp("realign", "tag_ahead_container_on_prior", []string{"tag:prior"}, "prior", "prior", true, "done", "")
	exp := "dockerd stopped: deferred, no attempt, record kept, no docker change; dockerd back: " + x.String()
	if second {
		exp = "instance 2 on the same state_dir: refuses to start (instance lock, ADR-0062), no socket, no docker change, record kept; after both die: " + x.String()
	}
	res := &e2eResult{name: name, expected: exp}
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
	opID, how, err := r.crash("good", "up_before:1")
	if err != nil {
		res.err = "crash: " + err.Error()
		return
	}
	res.how = how + "; dockerd stopped"
	before := e.snap()
	if err := e.daemon(e.dockerdStop); err != nil {
		res.err = err.Error()
		return
	}
	daemonDown = true
	p1 := r.start("converge", "5s")
	v, _, err := p1.waitReconcile(e2eReconcTO)
	if err != nil {
		res.err = err.Error()
		return
	}
	outcome := ""
	if len(v.Reconcile.Records) == 1 {
		outcome = v.Reconcile.Records[0].Decision + "/" + v.Reconcile.Records[0].Reason + ":" + v.Reconcile.Records[0].Outcome
	}
	res.eq("docker down: reconcile", "deferred defer/docker_unavailable:deferred", v.Reconcile.State+" "+outcome)
	res.eq("docker down: docker changes", "[]", "["+strings.Join(r.mutating(p1), ",")+"]")
	rec := r.record(opID)
	res.check("docker down: record kept", rec != nil, "kept", fmt.Sprint(rec != nil))
	_, counted := rec["reconcile_attempts"]
	res.check("docker down: no attempt counted", !counted, "no reconcile_attempts", fmt.Sprint(rec["reconcile_attempts"]))
	r.jcheck("after the deferral (dockerd down)")
	if err := e.daemon(e.dockerdStart); err != nil {
		res.err = err.Error()
		return
	}
	daemonDown = false
	if err := e.waitReady(90 * time.Second); err != nil {
		res.err = "after dockerd restart: " + err.Error()
		return
	}
	back := e.snap()
	res.check("dockerd back: Docker as before", back.Image == before.Image && back.Tag == before.Tag && back.ContainerID == before.ContainerID,
		e.describe(before), e.describe(back))
	if second {
		e.checkSecondInstanceRefuses(r, res, opID, back)
	}
	r.killProc(p1)
	o := r.restartConverge(opID, "2m")
	r.assertConvergeObs(res, opID, x, &o)
	r.killProc(r.a)
}

// caseOffMode: AGT-004 negative control. With the explicit "off" override the restart
// changes nothing in Docker, keeps the record and reports it.
func (e *e2eEnv) caseOffMode(t *testing.T, name, target, point string) {
	res := &e2eResult{name: name, expected: "no docker change, no reconcile in status, op failed(agent_restart_interrupted), record kept"}
	defer e.record(t, res)
	if err := e.reset(); err != nil {
		res.err = "reset: " + err.Error()
		return
	}
	r := newE2ERig(t, e, name)
	r.res = res
	r.start("off", "2m")
	opID, how, err := r.crash(target, point)
	if err != nil {
		res.err = "crash: " + err.Error()
		return
	}
	res.how = how
	before := e.snap()
	p := r.start("off", "2m")
	time.Sleep(5 * time.Second)
	after := e.snap()
	raw := map[string]json.RawMessage{}
	_, _ = p.get("/v1/status", &raw)
	_, hasReconcile := raw["reconcile"]
	var v reconcileView
	_, _ = p.get("/v1/status", &v)
	var op opView
	_, _ = p.get("/v1/operations/"+opID, &op)
	res.observed = fmt.Sprintf("docker calls=[%s] %s", strings.Join(r.mutating(p), ","), e.describe(after))
	res.eq("docker changes", "[]", "["+strings.Join(r.mutating(p), ",")+"]")
	res.check("Docker unchanged", after.ContainerID == before.ContainerID && after.Image == before.Image && after.Tag == before.Tag,
		e.describe(before), e.describe(after))
	res.check("no reconcile in status", !hasReconcile, "absent", fmt.Sprint(hasReconcile))
	res.eq("op", "failed(agent_restart_interrupted)", op.State+"("+op.FailureReason+")")
	res.check("record kept", r.record(opID) != nil, "kept", fmt.Sprint(r.record(opID) != nil))
	listed := false
	for _, i := range v.Interrupted {
		if i.OpID == opID && !i.DockerReconciled {
			listed = true
		}
	}
	res.check("listed in interrupted_operations", listed, "listed, docker_reconciled=false", fmt.Sprint(listed))
	r.jcheck("after the off-mode restart")
	// ADR-0062 (owner decision 2): the instance lock is held in every mode.
	res.check("off-mode agent holds the instance lock", instanceLockHeld(r.state), "held", fmt.Sprint(instanceLockHeld(r.state)))
	r.killProc(p)
}

// checkSecondInstanceRefuses starts a second agent on the same state_dir
// while the first holds the instance lock. Since ADR-0062 (owner decision 2)
// it must refuse to start: exit non-zero naming the lock, bind no socket,
// change nothing in Docker and keep the record.
func (e *e2eEnv) checkSecondInstanceRefuses(r *e2eRig, res *e2eResult, opID string, back dockerSnap) {
	p2 := r.newProc("second", "converge", "2m")
	if err := p2.cmd.Start(); err != nil {
		res.err = "start instance 2: " + err.Error()
		return
	}
	exited := make(chan error, 1)
	go func() { exited <- p2.cmd.Wait() }()
	var werr error
	select {
	case werr = <-exited:
	case <-time.After(30 * time.Second):
		_ = p2.cmd.Process.Kill()
		werr = <-exited
		res.check("instance 2 refuses to start", false, "exits", "still running after 30s")
	}
	res.check("instance 2 exits non-zero", werr != nil, "non-zero exit", fmt.Sprint(werr))
	res.check("instance 2 names the instance lock", strings.Contains(p2.logs.String(), "instance lock"),
		"refusal names the instance lock", p2.logs.String())
	_, sockErr := os.Stat(p2.sock)
	res.check("instance 2 binds no socket", os.IsNotExist(sockErr), "no socket", fmt.Sprint(sockErr))
	res.eq("instance 2 docker changes", "[]", "["+strings.Join(r.mutating(p2), ",")+"]")
	now := e.snap()
	res.check("instance 2: Docker unchanged", now.Image == back.Image && now.Tag == back.Tag && now.ContainerID == back.ContainerID,
		e.describe(back), e.describe(now))
	res.check("instance 2: record kept", r.record(opID) != nil, "kept", fmt.Sprint(r.record(opID) != nil))
	r.jcheck("after instance 2")
	res.how += "; instance 2 started while instance 1 held the lock and refused to start"
}

// instanceLockHeld reports whether a live agent holds stateDir's instance
// lock (a probe flock from this process is refused).
func instanceLockHeld(stateDir string) bool {
	j, err := journal.New(stateDir)
	if err != nil {
		return false
	}
	l, err := j.LockReconcile()
	if err == nil {
		_ = l.Release()
		return false
	}
	return errors.Is(err, journal.ErrLockHeld)
}

// TestAGT900RealDocker is the e2e entry point (one image store per run).
func TestAGT900RealDocker(t *testing.T) {
	e := loadE2EEnv(t)
	type named struct {
		name string
		run  func()
	}
	all := []named{
		{"control_good_upgrade", func() { e.caseControl(t, "control_good_upgrade", "good") }},
		{"control_bad_upgrade_rolls_back", func() { e.caseControl(t, "control_bad_upgrade_rolls_back", "bad") }},
	}
	for _, c := range e2eConvergeCases() {
		c := c
		all = append(all, named{c.name, func() { e.runConvergeCase(t, c) }})
	}
	all = append(all,
		named{"audit_write_fails_keeps_record", func() { e.caseAuditWriteFails(t, "audit_write_fails_keeps_record") }},
	)
	for _, s := range e2eKillSeqs() {
		s := s
		all = append(all, named{s.name, func() { e.caseKillSeq(t, s) }})
	}
	for _, c := range e2eResumeCases() {
		c := c
		all = append(all, named{c.name, func() { e.runConvergeCase(t, c) }})
	}
	for _, s := range e2eResumeKillSeqs() {
		s := s
		all = append(all, named{s.name, func() { e.caseKillSeq(t, s) }})
	}
	all = append(all,
		named{"rs_config_true_with_off_refused", func() { e.caseResumeConfigRefused(t, "rs_config_true_with_off_refused") }},
		// dockerd down at start with a gate-interrupted record: deferred, then
		// the in-process retry resumes the gate (closure file, caseCLRetry)
		named{"rs_dockerd_down_retry_resumes", func() {
			e.caseCLRetry(t, "rs_dockerd_down_retry_resumes", retryGate, xResumed("target_gate_interrupted"))
		}},
	)
	all = append(all,
		named{"docker_unavailable_defers", func() { e.caseDockerDown(t, "docker_unavailable_defers", false) }},
		named{"second_instance_skips", func() { e.caseDockerDown(t, "second_instance_skips", true) }},
		named{"off_mode_tag_ahead", func() { e.caseOffMode(t, "off_mode_tag_ahead", "good", "up_before:1") }},
		named{"off_mode_target_live", func() { e.caseOffMode(t, "off_mode_target_live", "good", "up_after:1") }},
	)
	// Outstanding recovery cases (agt900_realdocker_e2e_recovery_test.go).
	for _, c := range e2eRecoveryCases(t, e) {
		all = append(all, named{c.name, c.run})
	}
	for _, c := range e2eRuntimeHealthCases(t, e) {
		all = append(all, named(c))
	}
	for _, c := range e2eRuntimeRecoveryCases(t, e) {
		all = append(all, named(c))
	}
	// ADR-0062 closure: gaps 6 and 8, the deferred-reconcile retry, UPG-901
	// readiness classes (agt900_realdocker_e2e_closure_test.go).
	for _, c := range e2eClosureCases(t, e) {
		all = append(all, named(c))
	}
	// ADR-0063 qualification (agt900_realdocker_e2e_adr0063_test.go).
	for _, c := range e2eADR0063Cases(t, e) {
		all = append(all, named(c))
	}
	// ADR-0063 item 4 (agt900_realdocker_e2e_req4_test.go).
	for _, c := range e2eReq4Cases(t, e) {
		all = append(all, named(c))
	}
	// AGT900_REPEAT runs every selected row that many times (repeated
	// crash-boundary trials, ADR-0063 requirement 5); each trial is its own
	// result row, "<name>#<k>".
	repeat := 1
	if v, err := strconv.Atoi(os.Getenv("AGT900_REPEAT")); err == nil && v > 1 {
		repeat = v
	}
	// AGT900_SHARD="k/n" (0 <= k < n) runs only the k-th of n interleaved
	// slices of the selected rows, so a long suite runs as complete,
	// disjoint chunks.
	shardK, shardN := 0, 1
	if v := os.Getenv("AGT900_SHARD"); v != "" {
		if _, err := fmt.Sscanf(v, "%d/%d", &shardK, &shardN); err != nil || shardN < 1 || shardK < 0 || shardK >= shardN {
			t.Fatalf("AGT900_SHARD %q: want k/n with 0 <= k < n", v)
		}
	}
	names := make([]string, 0, len(all))
	var plan []named
	selected := 0
	for _, c := range all {
		names = append(names, c.name)
		if !e.want(c.name) {
			continue
		}
		selected++
		if (selected-1)%shardN == shardK {
			plan = append(plan, c)
		}
	}
	// The plan is logged before anything runs, so an aggregation of shards can
	// check that every selected row has a result (a shard that died early, or
	// one that never ran, is visible as missing rows, not as a smaller total).
	planned := make([]string, len(plan))
	for i := range plan {
		planned[i] = plan[i].name
	}
	t.Logf("agt900 PLAN shard %d/%d: %d of %d selected rows, x%d: %s", shardK, shardN, len(plan), selected, repeat, strings.Join(planned, " "))
	ran := 0
	for _, c := range plan {
		ran++
		for k := 1; k <= repeat; k++ {
			if repeat > 1 {
				e.repeatTag = fmt.Sprintf("#%d", k)
			}
			c.run()
		}
	}
	e.repeatTag = ""
	sort.Strings(names)
	if ran == 0 {
		t.Fatalf("AGT900_CASES matched no case; cases: %s", strings.Join(names, " "))
	}
	_, _ = e.docker(e.composeArgs("down", "--remove-orphans")...)
}

// e2eNormID strips a sha256: prefix.
func e2eNormID(s string) string { return strings.TrimPrefix(s, "sha256:") }

// ── durable journal consistency ──────────────────────────────────────────────

var e2ePhaseOrder = map[string]int{"admitted": 0, "captured": 1, "resolved": 2, "pulled": 3, "restarting": 4, "restarted": 5, "verified": 6}

// e2eHist is what jcheck last saw of one record.
type e2eHist struct {
	phase, attempts, seen int
	noeffect              int // ADR-0063 Phase 2
	retired               bool
}

func recInt(m map[string]interface{}, k string) int {
	f, _ := m[k].(float64) //nolint:errcheck // absent → 0
	return int(f)
}

// jcheck reads the journal directory and audit.jsonl directly (not through
// the agent) and records one check: every record file parses and names its
// own op; nothing but the lock and the journal's own temp files is there;
// phase, attempts and start counts never go backwards and attempts stay within
// the cap; a record's image ids are the real ones; a record at a safe phase
// agrees with Docker (tag and container on the prior image); a retired record
// has exactly one `:reconciled` succeeded audit entry and a kept one has none;
// an interruption is audited at most once.
func (r *e2eRig) jcheck(label string) {
	if r.res == nil {
		return
	}
	var probs []string
	dir := filepath.Join(r.state, "reconcile")
	ents, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		probs = append(probs, "readdir: "+err.Error())
	}
	snap := r.e.snap()
	present := map[string]map[string]interface{}{}
	fences := map[string]bool{}
	temps := 0
	for _, en := range ents {
		n := en.Name()
		switch {
		case n == ".lock":
		case strings.HasPrefix(n, ".journal-") && strings.HasSuffix(n, ".tmp"):
			temps++ // a write the kill interrupted; never read as a record
		case n == e2eSchemaFence+".json" || n == e2eIntentFence+".json":
			// A downgrade fence, not an operation (journal.List skips both by
			// name). It must be a fence record; the intent fence is checked
			// against the records' open intents below.
			m := map[string]interface{}{}
			if err := json.Unmarshal([]byte(readFile(filepath.Join(dir, n))), &m); err != nil || recStr(m, "phase") != "schema_fence" {
				probs = append(probs, n+" is not a fence record")
			}
			if n == e2eSchemaFence+".json" {
				probs = append(probs, "first-generation schema fence present (no newer agent ran here)")
			}
			fences[strings.TrimSuffix(n, ".json")] = true
		case strings.HasSuffix(n, ".json"):
			id := strings.TrimSuffix(n, ".json")
			m := map[string]interface{}{}
			if err := json.Unmarshal([]byte(readFile(filepath.Join(dir, n))), &m); err != nil {
				probs = append(probs, n+" does not parse: "+err.Error())
				continue
			}
			present[id] = m
			probs = append(probs, r.checkRecord(id, m, snap)...)
		default:
			probs = append(probs, "unexpected file "+n)
		}
	}
	probs = append(probs, intentFenceProblems(label, present, fences[e2eIntentFence])...)
	for id, h := range r.hist {
		if _, ok := present[id]; !ok && !h.retired {
			h.retired = true
			r.hist[id] = h
		}
	}
	auditProbs, auditGaps := r.checkAudit(present)
	probs = append(probs, auditProbs...)
	got := fmt.Sprintf("%d record(s), %d temp file(s); %s", len(present), temps, r.e.describe(snap))
	if len(probs) > 0 {
		got = strings.Join(probs, "; ")
	}
	r.res.check("J "+label, len(probs) == 0, "journal parses, monotonic, matches Docker, retired only with an audit entry", got)
	r.res.gapCheck("OWNER J "+label+": audit 1:1", len(auditGaps) == 0, "kept: at most 1 `:reconciled` entry; retired: exactly 1", strings.Join(auditGaps, "; "))
}

// The journal's downgrade fences (journal/schema.go, journal/intent.go): files
// in the journal directory that are not operations.
const (
	e2eSchemaFence = "00000000000000000000000000"
	e2eIntentFence = "00000000000000000000000001"
)

// intentFenceProblems: the intent fence (ADR-0062 slice 3, #2103) is up for as
// long as any record holds an open command intent, so an older agent never
// starts on one. An open intent without the fence is always wrong. A fence
// with no open intent is #2103's stated residual (a kill between "intent
// removed" and "fence removed") and is allowed only right after the crash:
// the next start releases it.
func intentFenceProblems(label string, present map[string]map[string]interface{}, fenced bool) []string {
	open := 0
	for _, m := range present {
		if _, ok := m["intent"]; ok {
			open++
		}
	}
	switch {
	case open > 0 && !fenced:
		return []string{fmt.Sprintf("%d open command intent(s) without the intent fence", open)}
	case open == 0 && fenced && label != "after the crash":
		return []string{"intent fence left up with no open intent"}
	}
	return nil
}

func (r *e2eRig) checkRecord(id string, m map[string]interface{}, snap dockerSnap) []string {
	e := r.e
	var probs []string
	bad := func(f string, a ...interface{}) { probs = append(probs, short(id)+": "+fmt.Sprintf(f, a...)) }
	if recStr(m, "op_id") != id {
		bad("op_id %q differs from the file name", recStr(m, "op_id"))
	}
	if recStr(m, "kind") == "" {
		bad("no kind")
	}
	phase, ok := e2ePhaseOrder[recStr(m, "phase")]
	if !ok {
		bad("invalid phase %q", recStr(m, "phase"))
	}
	att, seen := recInt(m, "reconcile_attempts"), recInt(m, "interrupted_seen")
	noe := recInt(m, "reconcile_noeffect") // ADR-0063 Phase 2
	if h, had := r.hist[id]; had {
		if h.retired {
			bad("a retired record reappeared")
		}
		if phase < h.phase {
			bad("phase went backwards (%d -> %d)", h.phase, phase)
		}
		if att < h.attempts {
			bad("reconcile_attempts went backwards (%d -> %d)", h.attempts, att)
		}
		if seen < h.seen {
			bad("interrupted_seen went backwards (%d -> %d)", h.seen, seen)
		}
		if noe < h.noeffect {
			bad("reconcile_noeffect went backwards (%d -> %d)", h.noeffect, noe)
		}
	}
	r.hist[id] = e2eHist{phase: phase, attempts: att, seen: seen, noeffect: noe}
	// ADR-0063 Phase 2: the cap is on EFFECTIVE attempts (begun - credited);
	// credits are at most 3, so at most 5 are ever begun. Amended, not removed.
	switch {
	case noe < 0 || noe > att:
		bad("reconcile_noeffect %d outside [0, reconcile_attempts %d]", noe, att)
	case att-noe > 2:
		bad("effective reconcile attempts %d above the cap 2", att-noe)
	case noe > 3:
		bad("reconcile_noeffect %d above the credit cap 3", noe)
	case att > 5:
		bad("reconcile_attempts %d above the absolute bound 5", att)
	}
	// prior_image_id is the image that ran before the operation: for an
	// upgrade the prior image; for a standalone image rollback (ADR-0062 gap
	// 6), which starts from an upgraded stack, the image its prior_ref names.
	priorRole := "prior"
	if recStr(m, "kind") == "rollbacks.create" {
		priorRole = r.roleOfRef(recStr(m, "prior_ref"))
	}
	if v := e2eNormID(recStr(m, "prior_image_id")); v != "" && v != e.id[priorRole] {
		bad("prior_image_id %.12s is not the %s image (prior_ref %s)", v, priorRole, recStr(m, "prior_ref"))
	}
	if v := e2eNormID(recStr(m, "target_image_id")); v != "" {
		role := r.roleOfRef(recStr(m, "target_ref"))
		if r.forgedTID != "" {
			role = r.forgedTID // the harness forged it (rs_refused_target_id_mismatch)
		}
		if v != e.id[role] {
			bad("target_image_id %.12s is not the %s image", v, role)
		}
	}
	if m["rollback_armed"] == true && phase < e2ePhaseOrder["restarting"] {
		bad("rollback_armed at a safe phase")
	}
	// The write-ahead barrier precedes every tag move: at a safe phase Docker
	// must still be on the prior image (not checkable while the daemon is down).
	// Only an upgrade writes phases; a rollbacks.create record stays at
	// `admitted` whatever it did, so its phase proves nothing.
	if snap.Err == "" && ok && phase < e2ePhaseOrder["restarting"] && recStr(m, "kind") == "upgrades.apply" {
		if snap.Tag != e.id["prior"] || (snap.Image != "" && snap.Image != e.id["prior"]) {
			bad("phase %s but Docker is %s", recStr(m, "phase"), e.describe(snap))
		}
	}
	// ADR-0062 gap 6: a standalone image rollback past `admitted` writes the
	// same fail-closed barrier before its tag move, so at captured/pulled the
	// tag and the container are still on the image its record names as prior.
	// (At `admitted` it may be a record of an agent before gap 6: no claim.)
	if pid := e2eNormID(recStr(m, "prior_image_id")); snap.Err == "" && ok && pid != "" && recStr(m, "kind") == "rollbacks.create" &&
		phase > e2ePhaseOrder["admitted"] && phase < e2ePhaseOrder["restarting"] {
		if snap.Tag != pid || (snap.Image != "" && snap.Image != pid) {
			bad("rollback at phase %s (prior %s) but Docker is %s", recStr(m, "phase"), e.class(pid), e.describe(snap))
		}
	}
	return probs
}

// checkAudit returns contract problems (a record retired with no audit entry, an
// unparsable line, an interruption marked audited with no entry) and owner-strict gaps (a
// kept record audited as reconciled more than once, a retirement or an interruption audited
// twice). A kept record with ONE entry is the crash window between the audit and the removal.
func (r *e2eRig) checkAudit(present map[string]map[string]interface{}) (probs, gaps []string) {
	reconciled, interrupted := map[string]int{}, map[string]int{}
	for i, line := range strings.Split(readFile(filepath.Join(r.state, "audit.jsonl")), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev struct {
			Actor         string `json:"actor"`
			Kind          string `json:"kind"`
			Outcome       string `json:"outcome"`
			OpID          string `json:"op_id"`
			FailureReason string `json:"failure_reason"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			probs = append(probs, fmt.Sprintf("audit line %d does not parse", i+1))
			continue
		}
		if ev.Actor == "agent:reconcile" && ev.Outcome == "succeeded" &&
			(strings.HasSuffix(ev.Kind, ":reconciled") || strings.HasSuffix(ev.Kind, ":resumed")) {
			reconciled[ev.OpID]++
		}
		if ev.Outcome == "failed" && ev.FailureReason == "agent_restart_interrupted" {
			interrupted[ev.OpID]++
		}
	}
	for id, h := range r.hist {
		switch {
		case h.retired && reconciled[id] == 0:
			probs = append(probs, fmt.Sprintf("%s retired with no `:reconciled` audit entry", short(id)))
		case h.retired && reconciled[id] > 1:
			gaps = append(gaps, fmt.Sprintf("%s retired with %d `:reconciled` audit entries", short(id), reconciled[id]))
		case !h.retired && reconciled[id] > 1:
			// One entry on a KEPT record is the expected state of a kill between
			// retire()'s fsynced audit write and the record removal (AGT-005
			// orders audit before removal). Exactly-once is then judged when the
			// next start retires it: the "retired with N entries" rule above.
			gaps = append(gaps, fmt.Sprintf("%s kept but already audited as reconciled %d times", short(id), reconciled[id]))
		}
		if interrupted[id] > 1 {
			gaps = append(gaps, fmt.Sprintf("%s interruption audited %d times", short(id), interrupted[id]))
		}
		if m := present[id]; m != nil && m["interrupt_audited"] == true && interrupted[id] == 0 {
			probs = append(probs, fmt.Sprintf("%s interrupt_audited but %d audit entries", short(id), interrupted[id]))
		}
	}
	return probs, gaps
}

// e2eKillSeqs: crashes inside the reconcile itself (item 1) and repeated
// restarts on one record (item 2). Reconcile call numbering (per process):
// its Docker reads are ps:1 (wait for Docker), ps:2 (facts), ps:3 (TOCTOU
// re-read after the write-ahead attempt), then the action (tag:1 or up:1),
// then ps:4 (verify); each read is compose ps + inspect + 1 or 4 image
// inspects, so image:13 is the verify's last read.
//
// #2162: with resume_interrupted_gate on (the default), the FIRST start after
// a death inside `compose up` (crash at up_before:1, attributed) with the
// proxy running also reads `compose ps -a` (startup_reconcile.go
// readUpEvidence: read when resume is on and the container runs) in its fact
// read and in each TOCTOU re-read, both counted as `ps`: wait ps:1, facts
// ps:2 + ps:3 (-a), write-ahead, TOCTOU ps:4 + ps:5 (-a), tag:1, verify ps:6
// (no -a). The realign holds below are numbered for that; image counts are
// unchanged (ps -a inspects no image).
func e2eKillSeqs() []e2eKillSeq {
	unchanged := func(point string, attempts int) e2eHold { return e2eHold{point, attempts, "unchanged"} }
	onPrior := func(point string, attempts int) e2eHold { return e2eHold{point, attempts, "tag=prior run=prior"} }
	return []e2eKillSeq{
		// item 1, realign (tag ahead, container on prior)
		{name: "rc_after_writeahead", target: "good", crashAt: "up_before:1",
			holds: []e2eHold{unchanged("ps_before:4", 1)}, final: xRealign}, // #2162: ps:3 is now the facts' `ps -a`
		{name: "kill_in_reconcile_tag", target: "good", crashAt: "up_before:1",
			holds: []e2eHold{unchanged("tag_before:1", 1)}, final: xRealign},
		{name: "rc_after_tag_before_verify", target: "good", crashAt: "up_before:1",
			holds: []e2eHold{onPrior("ps_before:6", 1)}, final: xOnPrior}, // #2162: the verify is ps:6
		{name: "rc_in_verify_last_read", target: "good", crashAt: "up_before:1",
			holds: []e2eHold{onPrior("image_after:13", 1)}, final: xOnPrior},
		{name: "rc_after_audit_before_retire", target: "good", crashAt: "up_before:1",
			holds: []e2eHold{onPrior("audit", 1)}, final: xOnPrior},
		// item 1, finish_rollback (armed, tag already on prior, bad target running)
		{name: "kill_in_reconcile_up", target: "bad", crashAt: "up_before:2",
			holds: []e2eHold{unchanged("up_before:1", 1)}, final: xFinish},
		{name: "kill_in_reconcile_after_up", target: "bad", crashAt: "up_before:2",
			holds: []e2eHold{onPrior("up_after:1", 1)}, final: xArmedOnPrior},
		{name: "rc_in_post_up_probe", target: "bad", crashAt: "up_before:2",
			holds: []e2eHold{onPrior("ready@up_after:1", 1)}, final: xArmedOnPrior},
		{name: "rc_fr_in_verify_last_read", target: "bad", crashAt: "up_before:2",
			holds: []e2eHold{onPrior("image_after:13", 1)}, final: xArmedOnPrior},
		// item 2, repeated restarts on one record
		// ADR-0063 Phase 2: both kills cut an attempt before its Docker change
		// (the project and the tag unchanged after the full settle window, the
		// write-ahead still open): credited as interruptions, so the third
		// start acts and converges.
		{name: "repeat_tag_ahead_exhaust", target: "good", crashAt: "up_before:1",
			holds: []e2eHold{unchanged("tag_before:1", 1), unchanged("tag_before:1", 2)},
			final: xRealign},
		{name: "repeat_rollback_exhaust", target: "bad", crashAt: "up_before:2",
			holds: []e2eHold{unchanged("up_before:1", 1), unchanged("up_before:1", 2)},
			final: xFinish},
		// ADR-0063 Phase 2: a death before the Docker change at every start is
		// credited at most three times: at most 2 + 3 attempts begun, then the
		// record is reported (the failed image is left, and reported).
		{name: "ng_noeffect_bounded", target: "bad", crashAt: "up_before:2",
			holds: []e2eHold{{"up_before:1", 1, "unchanged"}, {"up_before:1", 2, "unchanged"}, {"up_before:1", 3, "unchanged"},
				{"up_before:1", 4, "unchanged"}, {"up_before:1", 5, "unchanged"}},
			final: rrKeep("reconcile_exhausted", "prior", "bad"), finals: 2, finalAttempts: 5},
		{name: "repeat_mixed_then_converge", target: "good", crashAt: "up_before:1",
			holds: []e2eHold{unchanged("ps_before:2", 0), unchanged("tag_before:1", 1), unchanged("ps_before:2", 1)},
			final: xRealign},
		// ADR-0063 Phase 3b: both killed starts ran converge with resume in
		// effect (resume chain intact) and Compose shows no never-started
		// container: the stale gate is run afresh, adopt-only, and passes.
		{name: "repeat_rr_stable", target: "good", crashAt: "up_after:1",
			holds: []e2eHold{unchanged("ps_before:2", 0), unchanged("image_before:3", 0)},
			final: xResumed("target_gate_revalidated")},
	}
}

// ── forward resumption (ADR-0062 slice 7) ────────────────────────────────────

// assertResume: what a resumed gate must leave in the audit log. Resumed and
// passed: exactly one succeeded `:resumed` entry and no `:reconciled` one.
// Resumed and failed: one failed `:resumed` entry (the rollback that follows
// is audited as reconciled). A rig without resume_interrupted_gate never
// writes a `:resumed` entry.
func (r *e2eRig) assertResume(res *e2eResult, x e2eExpect, decision string, converged bool, o *restartObs) {
	ok, fail := o.audits["resumed:succeeded"], o.audits["resumed:failed"]
	got := fmt.Sprintf("resumed succeeded=%d failed=%d, all succeeded=%d", ok, fail, o.audits["succeeded"])
	switch {
	case !r.resume.effective():
		res.check("S7 no :resumed entry with the override false", ok == 0 && fail == 0, "none", got)
	case decision == "resume_gate" && converged:
		res.check("S7 resumed gate audited once as :resumed", ok == 1 && fail == 0 && o.audits["succeeded"] == 1,
			"resumed succeeded=1 failed=0, all succeeded=1", got)
	case x.resumeFailed:
		res.check("S7 failed resumed gate audited", fail == 1 && ok == 0, "resumed failed=1 succeeded=0", got)
	default:
		res.check("S7 no gate resumed", ok == 0 && fail == 0, "none", got)
	}
}

func xResumed(reason string) e2eExpect {
	return xp("resume_gate", reason, []string{}, "good", "good", true, "done", "")
}

// failReadyGood: the target, which answered /ready when it was started, now
// fails it; the prior image is unaffected.
func failReadyGood(r *e2eRig, _ string) (string, error) {
	return "the target's /ready now answers 503", os.WriteFile(r.e.ctlFile("fail_ready_good"), []byte("1\n"), 0o644) // #nosec G306 -- read by the fake proxy inside its container, which runs as another uid
}

// startOnceWithOverride: one start with the operator's override
// resume_interrupted_gate = false sees the record (it reports it); then the
// override is removed (no key: the default, on). That start counted
// interrupted_seen, so the gate's evidence is no longer the next start's:
// the config-migration case of an appliance that ran with the override (or a
// build where resume was off) and is restarted on the default.
func startOnceWithOverride(r *e2eRig, _ string) (string, error) {
	r.resume = resumeOff
	p := r.start("converge", "2m")
	v, _, err := p.waitReconcile(e2eReconcTO)
	r.killProc(p)
	r.resume = resumeDefault
	if err != nil {
		return "", err
	}
	got := "<none>"
	if v.Reconcile != nil && len(v.Reconcile.Records) == 1 {
		got = v.Reconcile.Records[0].Decision + "/" + v.Reconcile.Records[0].Reason
	}
	if got != "recovery_required/target_live_ungated" {
		return "", fmt.Errorf("the start with the override decided %s", got)
	}
	r.jcheck("after the override start")
	return "one start with resume_interrupted_gate = false reported it, then the key was removed (default on)", nil
}

// The fake proxy's classed /ready bodies (contract UPG-901), shared with the
// cl_ready_ rows.
const (
	e2eReadyDegraded = `{"status":"ready","uptime":"1m","version":"good","checks":{"policy_store":{"status":"ok","class":"critical"},` +
		`"ca_expiry":{"status":"fail","detail":"expires in 3d","class":"degraded"},"update_check":{"status":"fail","class":"advisory"}}}`
	e2eReadyCritical = `{"status":"ready","uptime":"1m","version":"good","checks":{"policy_store":{"status":"fail","class":"critical"},` +
		`"ca_expiry":{"status":"ok","class":"degraded"}}}`
	e2eReadyAdvisory = `{"status":"ready","uptime":"1m","version":"good","checks":{"policy_store":{"status":"ok","class":"critical"},` +
		`"update_check":{"status":"fail","class":"advisory"}}}`
)

// classedReadyGood: after the crash, the target's /ready answers 200 with the
// classed body (first line the status code), so the RESUMED gate reads it.
func classedReadyGood(body, what string) func(r *e2eRig, _ string) (string, error) {
	return func(r *e2eRig, _ string) (string, error) {
		return "the target's /ready now answers 200 with " + what, os.WriteFile(r.e.ctlFile("ready_classed_good"), []byte("200\n"+body), 0o644) // #nosec G306 -- read by the fake proxy in its container
	}
}

// forgeTargetID rewrites the record's target_image_id (recorded at
// `restarted`) to the prior image's id: the recorded id no longer names the
// image the container and the tag are on.
func forgeTargetID(r *e2eRig, opID string) (string, error) {
	path := r.recordPath(opID)
	raw := readFile(path)
	re := regexp.MustCompile(`"target_image_id": "(sha256:)?[a-f0-9]{64}"`)
	m := re.FindStringSubmatch(raw)
	if m == nil {
		return "", errors.New("record has no target_image_id to forge")
	}
	forged := re.ReplaceAllString(raw, `"target_image_id": "`+m[1]+r.e.id["prior"]+`"`)
	if err := os.WriteFile(path, []byte(forged), 0o600); err != nil {
		return "", err
	}
	if r.e.mode == modeSudoers {
		_ = os.Chown(path, r.e.uid, r.e.gid)
	}
	r.forgedTID = "prior"
	return "journal target_image_id rewritten to the prior image's id", nil
}

// assertDegradedWarning (UPG-901): a gate that passes with a failing degraded
// row records a warning ("a failing degraded row reported as nothing (no
// warning)" is a forbidden transition). Since #2163 the reconcile carries it
// on the record's result: GET /v1/status reconcile.records[i].warnings and
// the reconcile.startup op's result.reconciled[i].warnings, both exactly
// ["readiness degraded: ca_expiry"], plus one agent log line. The failing
// ADVISORY row (update_check) is only listed by the proxy, never warned about.
func assertDegradedWarning(r *e2eRig, res *e2eResult, opID string, o *restartObs) {
	const want = `["readiness degraded: ca_expiry"]`
	type rec struct {
		OpID     string   `json:"source_op_id"`
		Warnings []string `json:"warnings"`
	}
	warningsOf := func(list []rec) string {
		for _, x := range list {
			if x.OpID == opID {
				b, _ := json.Marshal(x.Warnings)
				return string(b)
			}
		}
		return "<record not listed>"
	}
	var st struct {
		OpID    string `json:"op_id"`
		Records []rec  `json:"records"`
	}
	got := "<no reconcile in status>"
	if raw, ok := o.raw["reconcile"]; ok && json.Unmarshal(raw, &st) == nil {
		got = warningsOf(st.Records)
	}
	res.eq("UPG-901 status reconcile.records[].warnings", want, got)
	got = "<no reconcile op>"
	if o.view.Reconcile != nil && o.view.Reconcile.OpID != "" {
		var op struct {
			Result struct {
				Reconciled []rec `json:"reconciled"`
			} `json:"result"`
		}
		if code, _ := o.proc.get("/v1/operations/"+o.view.Reconcile.OpID, &op); code == http.StatusOK {
			got = warningsOf(op.Result.Reconciled)
		}
		line := fmt.Sprintf("WARNING op %s: record %s passed readiness with failing degraded rows: [\"ca_expiry\"]", o.view.Reconcile.OpID, opID)
		logs := o.proc.logs.String()
		res.check("UPG-901 agent log warns about the degraded row", strings.Contains(logs, line), line, firstLineWith(logs, "WARNING op"))
		res.check("UPG-901 advisory row not warned about", !strings.Contains(firstLineWith(logs, "WARNING op"), "update_check") &&
			!strings.Contains(got, "update_check"), "update_check absent from the warning", firstLineWith(logs, "WARNING op"))
	}
	res.eq("UPG-901 reconcile op result.reconciled[].warnings", want, got)
}

// firstLineWith returns the first line of s containing sub ("<none>" if none).
func firstLineWith(s, sub string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			return l
		}
	}
	return "<none>"
}

// e2eResumeCases: forward resumption with the default (#2162: no key is on
// under converge), the explicit true, the override false, a gate that fails
// when resumed (503, and 200 with a failing critical row), one that passes
// with a failing degraded row, and the stale-evidence refusals.
func e2eResumeCases() []e2eConverge {
	xFailed := xTTArmed
	xFailed.resumeFailed = true
	return []e2eConverge{
		// explicit true: the three record-and-report kill points of slice 3b
		// (their default-key twins are up_done_unrecorded and restarted_at_*)
		{name: "rs_not_begun", target: "good", point: "up_after:1", resume: resumeOn,
			expect: xResumed("target_gate_not_begun"), ckpt: ckNone},
		{name: "rs_at_health_gate", target: "good", point: "ready@up_after:1", resume: resumeOn,
			expect: xResumed("target_gate_interrupted"), ckpt: ckTargetOpen("good")},
		{name: "rs_at_verify", target: "good", point: "ps_before:3", resume: resumeOn,
			expect: xResumed("target_gate_interrupted"), ckpt: ckTargetOpen("good")},
		// default: the resumed gate fails (503) -> #2051's T/T-armed finish in the same start
		{name: "rs_gate_fails_rolls_back", target: "good", point: "ready@up_after:1", mutate: failReadyGood,
			expect: xFailed, ckpt: ckTargetOpen("good")},
		// default: the resumed gate fails on a failing CRITICAL row (UPG-901)
		{name: "rs_resumed_ready_critical_rolls_back", target: "good", point: "ready@up_after:1",
			mutate: classedReadyGood(e2eReadyCritical, "a failing critical row (policy_store)"),
			expect: xFailed, ckpt: ckTargetOpen("good")},
		// default: the resumed gate passes with failing degraded and advisory
		// rows: adopted, and the degraded row recorded as a warning (UPG-901)
		{name: "rs_resumed_ready_degraded", target: "good", point: "ready@up_after:1",
			mutate: classedReadyGood(e2eReadyDegraded, "failing degraded (ca_expiry) and advisory (update_check) rows"),
			expect: xResumed("target_gate_interrupted"), ckpt: ckTargetOpen("good"), post: assertDegradedWarning},
		// stale evidence: a start with the override in between (no checkpoint:
		// interrupted_seen != 1, reconcile_resume.go resumeGateV2)
		{name: "rs_refused_after_another_start", target: "good", point: "up_after:1", mutate: startOnceWithOverride,
			expect: rrKeep("target_live_ungated", "good", "good"), ckpt: ckNone},
		// stale evidence, config migration: an open gate checkpoint first seen
		// by an agent with the override, then started on the default: the
		// epoch moved (checkpoint epoch != interrupted_seen-1)
		{name: "rs_ckpt_refused_after_override_start", target: "good", point: "ready@up_after:1", mutate: startOnceWithOverride,
			expect: rrKeep("target_live_ungated", "good", "good"), ckpt: ckTargetOpen("good")},
		// the recorded id names another image than the one container and tag run
		{name: "rs_refused_target_id_mismatch", target: "good", point: "ready@up_after:1", mutate: forgeTargetID,
			expect: rrKeep("recorded_target_id_contradicts_docker", "good", "good"), ckpt: ckTargetOpen("good")}, // ADR-0063 Phase 1: reason only
		// the override false with reconcile_on_startup absent (= converge):
		// the reconcile runs and reports
		{name: "rs_override_false_mode_absent", target: "good", point: "up_after:1", resume: resumeOff, omitMode: true,
			expect: rrKeep("target_live_ungated", "good", "good"), ckpt: ckNone},
	}
}

// e2eResumeKillSeqs: the resumed gate itself is SIGKILLed while it probes
// /ready (held at the fresh read it makes after writing its checkpoint, then
// killed once its probe reaches /ready), and a start killed before deciding.
func e2eResumeKillSeqs() []e2eKillSeq {
	held := e2eHold{point: "ready@ps_after:3", attempts: 0, docker: "unchanged"}
	return []e2eKillSeq{
		// an interrupted original plus one resumption: the cap is reached
		{name: "rs_resumed_gate_killed_exhausts", target: "good", crashAt: "ready@up_after:1",
			holds: []e2eHold{held}, final: rrKeep("target_live_ungated", "good", "good"), finals: 2, finalAttempts: 0,
			finalCkpt: &e2eCkpt{step: "gate:target", image: "good", attempts: 2}},
		// a gate that never began gets a second run
		{name: "rs_not_begun_killed_then_resumed", target: "good", crashAt: "up_after:1",
			holds: []e2eHold{held}, final: xResumed("target_gate_interrupted")},
		// stale evidence: a default start killed in its fact read (before it
		// decided anything) counted interrupted_seen; the open checkpoint's
		// epoch is then no longer interrupted_seen-1 at the next start. ADR-0063
		// Phase 3b (was rs_ckpt_refused_after_killed_start): that start ran
		// converge with resume in effect (chain intact), so the gate is
		// revalidated, adopt-only, and passes.
		{name: "rs_ckpt_revalidated_after_killed_start", target: "good", crashAt: "ready@up_after:1",
			holds: []e2eHold{{point: "ps_before:2", attempts: 0, docker: "unchanged"}},
			final: xResumed("target_gate_revalidated")},
	}
}

// caseResumeConfigRefused: an explicit resume_interrupted_gate = true with
// reconcile_on_startup = "off" is refused at startup
// (config.resolveResumeInterrupted): exit non-zero naming both settings, no
// socket, no Docker call.
func (e *e2eEnv) caseResumeConfigRefused(t *testing.T, name string) {
	res := &e2eResult{name: name, expected: "resume_interrupted_gate = true with reconcile_on_startup = \"off\": the agent refuses to start, names both settings, no docker call"}
	defer e.record(t, res)
	r := newE2ERig(t, e, name)
	r.res = res
	r.resume = resumeOn
	p := r.newProc("cfg", "off", "2m")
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
	res.check("refusal names resume_interrupted_gate and reconcile_on_startup",
		strings.Contains(out, "resume_interrupted_gate") && strings.Contains(out, "reconcile_on_startup"), "names both settings", out)
	_, sockErr := os.Stat(p.sock)
	res.check("binds no socket", os.IsNotExist(sockErr), "no socket", fmt.Sprint(sockErr))
	res.eq("docker calls", "0", strconv.Itoa(len(p.calls())))
}
