// Package server hosts the agent's JSON-over-HTTP/1.1 API on a Unix
// domain socket. D1.6a exposes only the read-only foundation surface;
// every state-changing path returns 404 by design and remains 404 until
// the slice that adds it.
//
// Transport (D1.6 plan § 4.3): UDS only, mode 0660, owner
// culvert-maint:culvert-maint. No TCP listener, no 0.0.0.0 option.
//
// Auth (§ 4.4): SO_PEERCRED gate via internal/auth. Peers not on the
// allowlist are rejected with HTTP 403.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oklog/ulid/v2"

	"culvert-maint/internal/audit"
	"culvert-maint/internal/auth"
	"culvert-maint/internal/config"
	"culvert-maint/internal/health"
	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
	"culvert-maint/internal/runner"
	"culvert-maint/internal/runtimehealth"
)

// Version is the agent version string. Overridable at link time:
// `go build -ldflags "-X culvert-maint/internal/server.Version=v0.1.0"`
var Version = "dev"

// StatusProvider returns a snapshot of the operator-facing status payload
// (compose project state, agent posture flags, etc.). The Status package
// implements this; Server consumes it through the interface so the
// server has no docker-compose knowledge.
type StatusProvider interface {
	Snapshot(ctx context.Context) (Status, error)
}

// Status is the JSON shape of GET /v1/status.
type Status struct {
	AgentVersion      string `json:"agent_version"`
	PrivilegeMode     string `json:"privilege_mode"`
	PrivilegeWarning  string `json:"privilege_warning,omitempty"`
	ComposeProjectDir string `json:"compose_project_dir"`
	ComposeFile       string `json:"compose_file"`
	// ComposeOverrideConfigured is true when compose_override_file is set, i.e.
	// the agent-driven recreate carries a second `-f` (the opt-in socket
	// override) so the CP↔agent connection survives an update. When false, an
	// update-triggered recreate will drop any override-supplied socket wiring.
	// EXPOSED here (and in apply/rollback op params) for a CP/GUI consumer to
	// warn operators BEFORE dispatching on an un-migrated host; that CP-side
	// surfacing is a follow-up slice. The reactive agent_unreachable_after_update
	// classification already covers the post-facto case end-to-end.
	ComposeOverrideConfigured bool                   `json:"compose_override_configured"`
	ComposeStackUp            bool                   `json:"compose_stack_up"`
	ComposeServices           []ServiceStatus        `json:"compose_services"`
	ComposeError              string                 `json:"compose_error,omitempty"`
	RunningImage              *RunningImage          `json:"running_image,omitempty"`
	LockHeldBy                *ops.Op                `json:"lock_held_by,omitempty"`
	LastOperationKind         string                 `json:"last_operation_kind,omitempty"`
	LastOperationOpID         string                 `json:"last_operation_op_id,omitempty"`
	LastOperationState        string                 `json:"last_operation_state,omitempty"`
	Extra                     map[string]interface{} `json:"extra,omitempty"`

	// InterruptedOperations lists the journaled operations (upgrades, rollbacks,
	// restores) a previous agent process left unfinished, read from the
	// crash-recovery journal on every request — so the list outlives the
	// in-memory operation record and any number of restarts. An entry leaves it
	// only when a later image change succeeds or, for an interrupted restore,
	// when a later restore does (journal_retire.go). Absent when there are none.
	InterruptedOperations []InterruptedOperation `json:"interrupted_operations,omitempty"`
	// InterruptedOperationsError is set when the journal could not be read for
	// this request. The list is then unknown, not empty.
	InterruptedOperationsError string `json:"interrupted_operations_error,omitempty"`
	// PinnedTag is what the fixed proxy tag resolves to now, and whether the
	// running container is on that image. Always reported: an interrupted
	// operation is not the only way the two come apart (see
	// status.addPinnedTag).
	PinnedTag *PinnedTagStatus `json:"pinned_tag,omitempty"`

	// RecoveryRequired and Reconcile are set only when reconcile_on_startup =
	// "converge" (absent otherwise, so the "off" payload is unchanged).
	// RecoveryRequired is true when the startup reconcile left a record that
	// needs an operator; Reconcile is what the reconcile did, per record.
	RecoveryRequired *bool            `json:"recovery_required,omitempty"`
	Reconcile        *ReconcileStatus `json:"reconcile,omitempty"`

	// RuntimeHealth is what the runtime health observer last saw (ADR-0062
	// slice 5). Set only when runtime_health_interval is on.
	RuntimeHealth *RuntimeHealthStatus `json:"runtime_health,omitempty"`

	// RuntimeRecovery is the runtime recovery's state (ADR-0062 slice 6).
	// Set only when runtime_recovery is on.
	RuntimeRecovery *RuntimeRecoveryStatus `json:"runtime_recovery,omitempty"`

	// Policy is the agent's recovery policy as this process runs it: for each
	// of the four recovery policy keys, what config.toml set, the effective
	// value and where it came from (owner decision D3, read-only). Always set
	// by the production provider; absent from an agent that predates it.
	Policy *PolicyStatus `json:"policy,omitempty"`

	// Recovery is what an operator must act on, in every mode (ADR-0068
	// Phase 1, AGT-011): the same summary the agent writes to
	// state_dir/recovery_status.json and warns about in its log.
	Recovery *RecoverySummary `json:"recovery,omitempty"`
}

// RuntimeHealthStatus reports the runtime health evidence. State is one of
// gated, ungated, unhealthy, unknown or stale (runtimehealth.Classify): the
// latest sample as it relates to the image running now. Like RunningImage it
// carries image ids and digests only, never a container id.
type RuntimeHealthStatus struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	// ObservedAt and ImageID describe the latest kept sample; absent when
	// there is none.
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	ImageID    string     `json:"image_id,omitempty"`
	Detail     string     `json:"detail,omitempty"`
	// IntervalSeconds is the configured sampling interval.
	IntervalSeconds int64 `json:"interval_seconds"`
	// Error says why the evidence could not be read: State is then unknown.
	Error string `json:"error,omitempty"`
	// LastGood is the last image the production gate passed with its
	// container and image unchanged across the probe. Absent when there is
	// none. No unhealthy, unknown or stale observation removes it.
	LastGood      *RuntimeLastGood `json:"last_good,omitempty"`
	LastGoodError string           `json:"last_good_error,omitempty"`
}

// RuntimeLastGood is the last-known-good image.
type RuntimeLastGood struct {
	ImageID  string    `json:"image_id"`
	Ref      string    `json:"ref"`
	Digest   string    `json:"digest"`
	PassedAt time.Time `json:"passed_at"`
	Gate     string    `json:"gate"`
}

// PinnedTagStatus is the live state of the fixed proxy tag
// (culvert/proxy:pinned) — the image the next `docker compose up` starts.
type PinnedTagStatus struct {
	// ImageID is the image the tag resolves to. Empty when it could not be read.
	ImageID string `json:"image_id,omitempty"`
	// MatchesRunning compares ImageID with the running container's image. Nil
	// when either side could not be read; false means a recreate of the proxy
	// would change the image it runs.
	MatchesRunning *bool `json:"matches_running,omitempty"`
	// Error says why ImageID is empty.
	Error string `json:"error,omitempty"`
}

// ServiceStatus describes one compose service from `docker compose ps`.
type ServiceStatus struct {
	Name  string `json:"name"`
	State string `json:"state"`
	Image string `json:"image,omitempty"`
}

// RunningImage is the digest-only identity of the image the `proxy`
// container is ACTUALLY running, captured best-effort for GET /v1/status
// (P1.1). It is OPTIONAL: absent (the field is nil/omitted) whenever the
// stack is down or the best-effort capture did not complete. Its absence
// is never an error and never changes the status response code — the
// digest is an enrichment, never a status precondition.
//
// Digest-only and release-agnostic by design: it carries content digests
// only, never tags, release ids, versions, or any image metadata
// (Config.Env, labels). The Control Plane uses RepoDigests to derive
// "Current"/"already current" by reverse-mapping the running digest to a
// release; the agent itself stays release-unaware (D1.6d §3.1).
type RunningImage struct {
	// ImageID is the running container's image *config* digest
	// (sha256:<64hex>) — bound to the running container, immune to a
	// moving tag. Authoritative for "what is actually running" locally,
	// but NOT directly comparable to a registry/manifest-list digest.
	ImageID string `json:"image_id,omitempty"`
	// RepoDigests are the running image's registry references
	// (repo@sha256:<64hex>). May be empty for a locally-built image that
	// was never pushed/pulled — a legitimate state, not a failure. This
	// is the field the CP reverse-maps to a release; note a single-arch
	// repo digest can differ from a multi-arch manifest-LIST digest, a
	// reconciliation the CP owns.
	RepoDigests []string `json:"repo_digests,omitempty"`
}

// Options configures Server.
type Options struct {
	Cfg       *config.Config
	Auth      *auth.Policy
	Audit     *audit.Logger
	Ops       *ops.Manager
	Status    StatusProvider
	StateDir  string // for /v1/operations/{id}/logs
	AuditPath string // for GET /v1/audit

	// OpDrainTimeout bounds how long Serve waits, on shutdown, for in-flight
	// orchestrator goroutines (state-changing ops) to finish before returning —
	// so an interrupted restore/upgrade is not abandoned with the stack down.
	// Zero ⇒ DefaultOpDrainTimeout. Tests set a short value.
	OpDrainTimeout time.Duration

	// MaxConcurrentReadOnlyOps caps concurrently-executing READ-ONLY ops
	// (upgrades.check), which are not serialized by the maintenance lock. Beyond
	// it, admission returns 429 so a flood cannot spawn unbounded root docker
	// subprocesses. Zero ⇒ DefaultMaxConcurrentReadOnlyOps.
	MaxConcurrentReadOnlyOps int

	// Journal is the crash-recovery op journal (RISK-022). May be nil in tests
	// that don't exercise journaling; the production constructor wires a real one.
	// When set, journaled ops (upgrades.apply / rollbacks.create) record their
	// admission and have their record retired at terminal time.
	Journal *journal.Journal
	// InstanceLock is the state_dir instance lock main took before anything
	// else (ADR-0062). The server owns it from New on and releases it on
	// Close; the startup reconcile reuses it instead of locking again. Nil in
	// tests that do not exercise it: the reconcile then takes the lock itself.
	InstanceLock *journal.ReconcileLock

	// Runner is the command runner used by D1.6b handlers. May be
	// nil only in unit tests that exercise non-D1.6b paths; the
	// production constructor in main wires a real *runner.Runner.
	Runner *runner.Runner

	// HealthProbeFactory builds a fresh health.Probe per restore
	// operation. May be nil in tests that don't exercise restore.
	HealthProbeFactory func() health.Probe

	// RuntimeHealth is the runtime health evidence store (ADR-0062 slice 5).
	// The observer runs only when it is set, HealthProbeFactory and Runner
	// are set, and Cfg.RuntimeHealthInterval is positive.
	RuntimeHealth *runtimehealth.Store
	// RuntimeRecovery is the runtime recovery's state (ADR-0062 slice 6). The
	// recovery runs only when it is set, runtime_recovery is on and the
	// observer runs; the status provider reads the same tracker.
	RuntimeRecovery *RuntimeRecoveryTracker
}

// DefaultOpDrainTimeout is the shutdown drain window for in-flight orchestrator
// goroutines when Options.OpDrainTimeout is unset. Chosen to fit comfortably
// inside a typical systemd TimeoutStopSec (90s) so the drain completes before
// SIGKILL; an op that exceeds it is left for journal-based recovery on restart.
const DefaultOpDrainTimeout = 30 * time.Second

// DefaultMaxConcurrentReadOnlyOps caps concurrent read-only ops when
// Options.MaxConcurrentReadOnlyOps is unset. 8 leaves ample headroom for normal
// CP polling while bounding a hostile flood to a handful of docker subprocesses.
const DefaultMaxConcurrentReadOnlyOps = 8

// Server is the agent's HTTP server. Construct with New, run with
// Serve.
type Server struct {
	opts Options

	// startedAt is when this agent process's server was built. The settle
	// window is counted from it (settle.go).
	startedAt time.Time
	// mutationCutAt is the last time a compose up/down of this process ended
	// in an error; the settle window restarts from it (settle.go).
	mutationCutAt atomic.Pointer[time.Time]
	// mutations is the durable marker of a compose up/down in flight;
	// startHazard is whether the previous agent process may have left one
	// unfinished; startSettled is set once Docker showed that it is over
	// (settle.go, mutation.go). settlePoll is how often Docker is asked.
	mutations *journal.MutationLog
	// attribution: op id → the docker command the previous agent process
	// died inside, as THIS start found it (main.go takeCommandIntents), until
	// the startup reconcile takes it. Guarded by attributionMu.
	attributionMu sync.Mutex
	attribution   map[string]string

	// failGen / clearedGen: whether a command intent's close could not be
	// written and is being retried (Server.staleIntents in mutation.go).
	// intentRetryEvery is the retry period (0: default).
	failGen            atomic.Uint64
	clearedGen         atomic.Uint64
	sweepMu            sync.Mutex // one sweep at a time
	intentRetryRunning atomic.Bool
	intentRetryEvery   time.Duration
	intentRetryStop    chan struct{}
	intentRetryMu      sync.Mutex    // guards intentRetryDone and the start/stop decision
	intentRetryDone    chan struct{} // closed when the loop last started has ended
	intentRetryOnce    sync.Once
	// intentRetryExitHook, when set (tests only), runs as the retry loop ends,
	// between its last check and marking itself stopped.
	intentRetryExitHook func()
	// intentSweepClearHook, when set (tests only), runs in a sweep that closed
	// everything, just before it publishes that.
	intentSweepClearHook func()

	startHazard  bool
	startOnlyUp  bool // a readable marker was found and names only `compose up`
	startSettled atomic.Bool
	settlePoll   time.Duration
	// startMarkerLive: the marker found at start named a compose command and
	// this process has not cleared it yet (the `up` retry's trigger).
	startMarkerLive atomic.Bool
	// everCut: a compose up/down of this process ended in an error. From then
	// on this process never removes the marker (mutation.go).
	everCut atomic.Bool

	// opWG tracks in-flight orchestrator goroutines so shutdown can drain them
	// (T2.4) instead of abandoning a state-changing op mid-flight.
	opWG           sync.WaitGroup
	opDrainTimeout time.Duration

	// opSem bounds concurrently-executing READ-ONLY ops (T2.3). Buffered to
	// MaxConcurrentReadOnlyOps; a non-blocking send at admission returns 429 when
	// full. State-changing ops bypass it (the maintenance lock already caps them
	// at one).
	opSem chan struct{}

	mu       sync.Mutex
	listener net.Listener
	httpSrv  *http.Server

	// Startup reconcile (startup_reconcile.go). All nil unless
	// PrepareStartupReconcile ran (reconcile_on_startup = "converge").
	// startupWork is started by Serve once the listener is bound;
	// reconcileLock is the instance flock, held until Close.
	reconcileTracker *ReconcileTracker
	reconcileLock    *journal.ReconcileLock
	startupWork      func()
	// reconcileRetry carries the records a startup reconcile deferred for
	// docker_unavailable to the retry worker (startup_reconcile_retry.go). nil
	// unless the converge reconcile was prepared; the waits are fields so tests
	// can shorten them.
	reconcileRetry      chan []string
	reconcileRetryFirst time.Duration
	reconcileRetryMax   time.Duration

	// observer is the runtime health observer's state (runtime_observer.go).
	observer runtimeObserver

	// policy is the remote recovery-policy overlay as this process knows it
	// (policy_state.go): PUT /v1/policy writes it, GET /v1/status reports it.
	policy *PolicyState
}

// New constructs a Server. Returns an error if any required option is
// nil.
func New(opts Options) (*Server, error) {
	if opts.Cfg == nil {
		return nil, errors.New("server: Cfg required")
	}
	if opts.Auth == nil {
		return nil, errors.New("server: Auth required")
	}
	if opts.Audit == nil {
		return nil, errors.New("server: Audit required")
	}
	if opts.Ops == nil {
		return nil, errors.New("server: Ops required")
	}
	if opts.Status == nil {
		return nil, errors.New("server: Status required")
	}
	if opts.StateDir == "" {
		return nil, errors.New("server: StateDir required")
	}
	if opts.AuditPath == "" {
		return nil, errors.New("server: AuditPath required")
	}
	drain := opts.OpDrainTimeout
	if drain <= 0 {
		drain = DefaultOpDrainTimeout
	}
	maxRO := opts.MaxConcurrentReadOnlyOps
	if maxRO <= 0 {
		maxRO = DefaultMaxConcurrentReadOnlyOps
	}
	// A state directory that cannot be written must not stop the agent from
	// coming up (same rule as the journal's interrupted marks in main). The
	// log is usable either way: the start counts as hazardous and compose
	// up/down are refused for as long as their marker cannot be written.
	mutations, atOpen, err := journal.OpenMutationLog(opts.StateDir)
	if err != nil {
		log.Printf("culvert-maint: WARN: the mutation marker could not be set up; treating this start as following an unfinished compose command, and compose up/down will be refused until the state directory is writable")
	}
	srv := &Server{
		intentRetryStop: make(chan struct{}),
		opts:            opts, startedAt: time.Now(), opDrainTimeout: drain, opSem: make(chan struct{}, maxRO),
		mutations: mutations, startHazard: atOpen.Pending, startOnlyUp: atOpen.OnlyUp, settlePoll: defaultSettlePoll,
		reconcileLock: opts.InstanceLock,
		policy:        NewPolicyState(opts.Cfg),
	}
	srv.startMarkerLive.Store(atOpen.NamesCommand)
	return srv, nil
}

// acquireReadOnlySlot reserves an execution slot for a read-only op without
// blocking. Returns a release func and true when a slot was granted, or false
// when the agent is at capacity (caller returns 429). State-changing ops must
// not call this — they are serialized by the maintenance lock.
func (s *Server) acquireReadOnlySlot() (release func(), ok bool) {
	select {
	case s.opSem <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-s.opSem }) }, true
	default:
		return nil, false
	}
}

// goOp launches an orchestrator goroutine tracked by opWG, so shutdown can
// drain it. All async op flows MUST spawn through this rather than a bare `go`,
// or drainOps cannot see them. run is the flow body (typically ops.Run under an
// OperationTimeout context).
func (s *Server) goOp(run func()) {
	s.opWG.Add(1)
	go func() {
		defer s.opWG.Done()
		run()
	}()
}

// drainOps waits for tracked orchestrator goroutines to finish, bounded by
// opDrainTimeout. Returns true if all drained, false if the deadline elapsed
// with ops still running (they are left for journal-based recovery on the next
// start). Instant when nothing is in flight.
func (s *Server) drainOps() bool {
	done := make(chan struct{})
	go func() {
		s.opWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(s.opDrainTimeout):
		return false
	}
}

// listen creates the UDS listener with mode 0660. Removes a stale
// socket file at the path if present.
func listen(path string) (net.Listener, error) {
	// /run is system-managed (0755 typically); mkdir is best-effort
	// for non-/run socket paths in tests. Mode 0750 is fine for any
	// non-/run path the operator points us at.
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("server: mkdir socket parent: %w", err)
	}
	// Refuse symlinks at the socket path entirely — even a symlink
	// pointing to a real socket could be a redirect to an
	// attacker-controlled endpoint. Lstat (not Stat) so the symlink
	// itself shows up.
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("server: socket path %q is a symlink; refusing to remove or follow", path)
		}
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("server: socket path %q exists and is not a socket; refusing to remove", path)
		}
		// Stale socket from a prior run — safe to remove.
		if rerr := os.Remove(path); rerr != nil {
			return nil, fmt.Errorf("server: remove stale socket: %w", rerr)
		}
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, fmt.Errorf("server: listen %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o660); err != nil { //nolint:gosec // 0660 is the documented socket mode
		_ = ln.Close()
		return nil, fmt.Errorf("server: chmod socket: %w", err)
	}
	return ln, nil
}

// Serve binds the UDS, installs the HTTP handler, and serves until ctx
// is cancelled or the listener errors.
func (s *Server) Serve(ctx context.Context) error {
	ln, err := listen(s.opts.Cfg.SocketPath)
	if err != nil {
		return err
	}

	mux := s.routes()
	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connContextKey{}, c)
		},
	}

	s.mu.Lock()
	s.listener = ln
	s.httpSrv = httpSrv
	work := s.startupWork
	s.startupWork = nil
	s.mu.Unlock()
	if work != nil {
		// The socket is bound, so the API answers while the startup work runs;
		// goOp makes it part of the shutdown drain like any op.
		s.goOp(work)
	}
	// The runtime health observer stops before the drain on either exit path
	// below, so the drain never waits on it.
	obsCtx, stopObserver := context.WithCancel(ctx)
	defer stopObserver()
	s.startRuntimeObserver(obsCtx)
	s.startRuntimeRecovery(obsCtx)
	s.startReconcileRetry(obsCtx)

	// Shutdown on ctx done. The shutdown grace timer must be detached
	// from ctx (which is already cancelled when this fires), so we
	// build a fresh background context with a short bound. The
	// goroutine has the ctx parameter in scope only to await
	// cancellation; the Shutdown call itself uses its own context.
	// shutdownDone closes once Shutdown has RETURNED (all in-flight handlers
	// finished), which the drain below waits on.
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	drain := func() {
		stopObserver()
		if !s.drainOps() {
			log.Printf("culvert-maint: shutdown drain deadline (%s) elapsed with ops still running; leaving for restart recovery", s.opDrainTimeout)
		}
	}

	err = httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		// Graceful shutdown. net/http returns ErrServerClosed from Serve as soon as
		// Shutdown is CALLED — before active handlers finish. A POST handler
		// admitting a state-changing op could still be running and call goOp after
		// a premature drain snapshotted an empty WaitGroup. Shutdown only returns
		// once those handlers have finished, so wait for shutdownDone first: by then
		// every admitted op is tracked and drainOps sees the full set. (The 5s
		// Shutdown bound is ample — admission handlers return 202 promptly; the work
		// runs in the orchestrator goroutine drainOps waits on.)
		<-shutdownDone
		drain()
		return nil
	}
	// Abnormal listener error (ctx not cancelled): the shutdown goroutine is still
	// blocked on ctx.Done(), so do NOT wait on shutdownDone (would deadlock).
	// Best-effort drain and surface the error.
	drain()
	return err
}

// Close stops the server and removes the socket file. Safe to call
// multiple times.
func (s *Server) Close() error {
	// Stop the intent retry loop and make one last attempt to say "that
	// command returned" before the process goes.
	s.intentRetryMu.Lock()
	s.intentRetryOnce.Do(func() {
		if s.intentRetryStop != nil {
			close(s.intentRetryStop)
		}
	})
	done := s.intentRetryDone
	s.intentRetryMu.Unlock()
	// Wait for a loop that was started: nothing of it may touch the journal
	// after this function has released the instance lock. No new loop can
	// start once the stop channel is closed.
	if done != nil {
		<-done
	}
	s.sweepStaleIntents()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.httpSrv != nil {
		_ = s.httpSrv.Close()
		s.httpSrv = nil
	}
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}
	_ = os.Remove(s.opts.Cfg.SocketPath)
	if s.reconcileLock != nil {
		_ = s.reconcileLock.Release()
		s.reconcileLock = nil
	}
	return nil
}

// routes installs the D1.6a route set. Future endpoints are explicitly
// 404'd here so a stray client request never falls through to the
// catch-all. Every /v1/* path is authenticated — including the explicit
// 404 endpoints — so an unauthorised peer cannot enumerate the surface
// (peer gets 403, never 404).
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/health", s.withAuth(s.handleHealth))
	mux.HandleFunc("GET /v1/status", s.withAuth(s.handleStatus))
	mux.HandleFunc("GET /v1/audit", s.withAuth(s.handleAudit))
	mux.HandleFunc("GET /v1/operations/", s.withAuth(s.handleOperationsRouter))

	// Backup / restore / cleanup operation endpoints.
	mux.HandleFunc("POST /v1/backups", s.withAuth(s.handleBackupCreate))
	mux.HandleFunc("GET /v1/backups", s.withAuth(s.handleBackupList))
	mux.HandleFunc("POST /v1/restores/dryrun", s.withAuth(s.handleRestoreDryRun))
	mux.HandleFunc("POST /v1/restores/commit", s.withAuth(s.handleRestoreCommit))
	mux.HandleFunc("POST /v1/cleanups", s.withAuth(s.handleCleanup))

	// Upgrade check (read-only) + apply (destructive) + image rollback (D1.6c).
	mux.HandleFunc("POST /v1/upgrades/check", s.withAuth(s.handleUpgradeCheck))
	mux.HandleFunc("POST /v1/upgrades/apply", s.withAuth(s.handleUpgradeApply))
	mux.HandleFunc("POST /v1/rollbacks", s.withAuth(s.handleRollback))

	// Recovery-policy write path (owner decision D3, milestone 2): the four
	// recovery policy keys into the overlay the next start applies.
	mux.HandleFunc("PUT /v1/policy", s.withAuth(s.handlePolicyPut))

	// Authenticated catch-all under /v1/* so unknown /v1 paths get a
	// peer-rejection rather than leaking that the path doesn't exist.
	mux.HandleFunc("/v1/", s.withAuth(func(w http.ResponseWriter, r *http.Request, _ auth.PeerInfo) {
		s.notFound(w, r)
	}))

	// Anything outside /v1/* is unauthenticated 404 — these aren't
	// agent endpoints at all.
	mux.HandleFunc("/", s.notFound)

	return mux
}

// withAuth wraps a handler with the SO_PEERCRED gate. Unauthorised
// peers get 403 with no body (no leak about which UIDs are allowed).
func (s *Server) withAuth(h func(w http.ResponseWriter, r *http.Request, peer auth.PeerInfo)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// http.Server gives us the underlying conn via context.
		conn, ok := r.Context().Value(connContextKey{}).(net.Conn)
		if !ok || conn == nil {
			http.Error(w, "{\"error\":\"forbidden\"}", http.StatusForbidden)
			return
		}
		peer, err := auth.Peer(conn)
		if err != nil {
			http.Error(w, "{\"error\":\"forbidden\"}", http.StatusForbidden)
			return
		}
		if err := s.opts.Auth.Allow(peer); err != nil {
			http.Error(w, "{\"error\":\"forbidden\"}", http.StatusForbidden)
			return
		}
		h(w, r, peer)
	}
}

type connContextKey struct{}

// handleHealth responds with a small JSON document.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request, _ auth.PeerInfo) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":        "ok",
		"agent_version": Version,
	})
}

// handleStatus delegates to the StatusProvider.
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, _ auth.PeerInfo) {
	st, err := s.opts.Status.Snapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "status_provider_failed"})
		return
	}
	if st.AgentVersion == "" {
		st.AgentVersion = Version
	}
	if st.Policy != nil {
		s.policy.Decorate(st.Policy)
	}
	writeJSON(w, http.StatusOK, st)
}

// handleAudit returns the most recent N events. ?limit=N (default 100, max 1000).
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, _ auth.PeerInfo) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			http.Error(w, "{\"error\":\"invalid_limit\"}", http.StatusBadRequest)
			return
		}
		if n > 1000 {
			n = 1000
		}
		limit = n
	}
	events, err := audit.Recent(s.opts.AuditPath, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit_read_failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"events": events, "count": len(events)})
}

// handleOperationsRouter dispatches /v1/operations/{id} and
// /v1/operations/{id}/logs.
func (s *Server) handleOperationsRouter(w http.ResponseWriter, r *http.Request, _ auth.PeerInfo) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/operations/")
	if rest == "" {
		s.notFound(w, r)
		return
	}
	if strings.HasSuffix(rest, "/logs") {
		opID := strings.TrimSuffix(rest, "/logs")
		s.handleOperationLogs(w, r, opID)
		return
	}
	s.handleOperationGet(w, r, rest)
}

func (s *Server) handleOperationGet(w http.ResponseWriter, _ *http.Request, opID string) {
	if !validOpID(opID) {
		http.Error(w, "{\"error\":\"invalid_op_id\"}", http.StatusBadRequest)
		return
	}
	// GetRecorded also answers for a keyed op known only to the durable
	// idempotency store (admitted by an earlier agent process).
	op := s.opts.Ops.GetRecorded(opID)
	if op == nil {
		http.Error(w, "{\"error\":\"op_not_found\"}", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, op)
}

func (s *Server) handleOperationLogs(w http.ResponseWriter, _ *http.Request, opID string) {
	if !validOpID(opID) {
		http.Error(w, "{\"error\":\"invalid_op_id\"}", http.StatusBadRequest)
		return
	}
	logPath := filepath.Join(s.opts.StateDir, "operations", opID+".log")
	f, err := os.Open(logPath) // #nosec G304 G703 -- opID validated to ULID via validOpID, joined under StateDir
	if err != nil {
		if os.IsNotExist(err) {
			http.Error(w, "{\"error\":\"log_not_found\"}", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "log_read_failed"})
		return
	}
	defer func() { _ = f.Close() }()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = copyStream(w, f)
}

// notFound is the catch-all for unknown paths.
func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	http.Error(w, fmt.Sprintf(`{"error":"not_found","path":%q}`, r.URL.Path), http.StatusNotFound)
}

// validOpID accepts only canonical ULIDs (26 chars,
// Base32-Crockford alphabet, no lowercase, no I/L/O/U). Uses
// ulid.ParseStrict so the surface for path-injection in logs is
// bound to exactly the IDs the agent itself emits.
func validOpID(s string) bool {
	if len(s) != 26 {
		return false
	}
	if _, err := ulid.ParseStrict(s); err != nil {
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, body interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}
