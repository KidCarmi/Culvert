// culvert-maint is the host-side Maintenance Agent for Culvert.
//
// D1.6a foundation slice:
//   - reads /etc/culvert-maint/config.toml (or path from --config)
//   - listens on a Unix domain socket (default /run/culvert-maint/culvert-maint.sock)
//   - exposes the read-only API (/v1/health, /v1/status, /v1/audit,
//     /v1/operations/{id}, /v1/operations/{id}/logs)
//   - every state-changing endpoint (/v1/backups, /v1/restores/*, etc.)
//     returns HTTP 404 in this slice
//
// See roadmap/D1.6-maintenance-agent-implementation-plan.md for the
// staged scope of D1.6b–d.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"culvert-maint/internal/audit"
	"culvert-maint/internal/auth"
	"culvert-maint/internal/config"
	"culvert-maint/internal/health"
	"culvert-maint/internal/idem"
	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
	"culvert-maint/internal/runner"
	"culvert-maint/internal/runtimehealth"
	"culvert-maint/internal/server"
	"culvert-maint/internal/status"
)

func main() {
	var (
		configPath = flag.String("config", "/etc/culvert-maint/config.toml", "Path to config.toml")
		printVer   = flag.Bool("version", false, "Print version and exit")
		recStatus  = flag.Bool("recovery-status", false,
			"Print whether an operator must act on an interrupted or failed operation, from state_dir alone "+
				"(no Docker or main application needed), and exit 0 clear, 1 pending, 2 recovery required, 3 unknown")
	)
	// A flag error exits 64 (EX_USAGE), never 2: --recovery-status gives 2 its
	// own meaning ("recovery required") for monitoring.
	flag.CommandLine.Init(os.Args[0], flag.ContinueOnError)
	if err := flag.CommandLine.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(64)
	}
	// CHAOS-122: the flag package stops at the first non-flag token and silently
	// drops every flag after it. For this agent the flag that would be dropped
	// is --config, so a mangled argv runs the PRIVILEGED maintenance agent
	// against the DEFAULT config path instead of the operator's — a different
	// journal, a different compose path and a different allowlist, chosen
	// silently. The agent takes no positional operands, so any tail is refused
	// before the config is read or the socket is bound.
	// Only the first token and the discarded flag NAMES are echoed: a value in
	// the tail may be a credential, and the journal collects stderr.
	if flag.NArg() > 0 {
		log.Fatalf("culvert-maint: unexpected argument(s) beginning with %q (discarded after it, values redacted: %q); "+
			"this agent takes flags only, and the flag package discards every flag after a non-flag token "+
			"(--config selects the config, journal and allowlist). Nothing was started.",
			flag.Arg(0), redactArgValues(flag.Args()[1:]))
	}

	if *printVer {
		fmt.Println(server.Version)
		return
	}
	if *recStatus {
		os.Exit(recoveryStatusCLI(*configPath, os.Stdout))
	}

	if err := run(*configPath); err != nil {
		log.Fatalf("culvert-maint: %v", err)
	}
}

// newRunner builds the command runner from config.
//
// EnvAllow: CULVERT_BACKUP_PASSPHRASE is the encrypted backup/restore
// overlay. It is overlay-only (D1.6c privilege hardening): the agent only
// ever sets it via an explicit per-call overlay (the passphrase value read
// from the request's passphrase_ref), NEVER from the agent's ambient
// process env — so an ambient value can never leak onto a compose call
// that did not explicitly forward it. The sudo boundary is independently
// scoped per-command (env_keep via Defaults!<alias> in
// packaging/sudoers/culvert-maint).
//
// P1.4: the proxy image is NO LONGER selected by an env var. Image
// selection is bound at the sudo boundary via a repo-bound `docker pull
// <ProxyRepo>@sha256:<digest>` + retag to the fixed `culvert/proxy:pinned`
// tag, so CULVERT_PROXY_IMAGE and its env_keep are gone.
func newRunner(cfg *config.Config) (*runner.Runner, error) {
	return runner.New(runner.Options{
		ComposeProjectDir:   cfg.ComposeProjectDir,
		ComposeFile:         cfg.ComposeFile,
		ComposeOverrideFile: cfg.ComposeOverrideFile,
		UseSudo:             cfg.PrivilegeMode == config.PrivilegeSudoers,
		StageTimeout:        cfg.StageTimeout,
		ProxyRepo:           cfg.ProxyRepo,
		EnvAllow:            []string{runner.EnvCulvertBackupPassphrase},
		EnvOverlayOnly:      []string{runner.EnvCulvertBackupPassphrase},
	})
}

func run(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	// Per § 4.5: surface a WARN line whenever docker_group_lab is active.
	if cfg.PrivilegeMode == config.PrivilegeDockerGroupLab {
		log.Printf("WARN: privilege_mode=docker_group_lab — effectively root-equivalent; not for production")
	}

	// Advisory pre-flight: the runner chdir's into ComposeProjectDir BEFORE
	// sudo, so if this service identity cannot traverse it, every operation
	// fails at chdir before sudo is reached. Warn loudly but do NOT fail
	// closed — the real authority boundary is sudoers + the actual compose run.
	if err := dirTraversable(cfg.ComposeProjectDir); err != nil {
		log.Printf("WARN: compose_project_dir %q is not traversable by this user (%v) — "+
			"operations will fail at chdir before sudo. Ensure it is 0750 root:culvert-maint "+
			"(or world-searchable) and every ancestor is searchable.", cfg.ComposeProjectDir, err)
	}

	pol, err := auth.NewPolicy(cfg.AllowPeers)
	if err != nil {
		return fmt.Errorf("auth policy: %w", err)
	}

	instLock, err := prepareStateDir(cfg.StateDir, cfg.LogRetentionDays)
	if err != nil {
		return err
	}
	defer func() { _ = instLock.Release() }()

	auditPath := filepath.Join(cfg.StateDir, "audit.jsonl")
	al, err := audit.New(auditPath)
	if err != nil {
		return err
	}
	defer func() { _ = al.Close() }()

	// Idempotency-cache TTL is the larger of operation_timeout and
	// 24h: an operator retrying an in-flight or recently-completed op
	// MUST hit the dedupe path; anything older than that is almost
	// certainly fresh-intent retry that we want to admit as new work.
	idempTTL := ops.DefaultIdempCacheTTL
	if cfg.OperationTimeout > idempTTL {
		idempTTL = cfg.OperationTimeout
	}
	mgr := ops.NewManagerWithTTL(nil, idempTTL)
	initIdempotency(cfg.StateDir, mgr, idempTTL)

	jnl, diedIn, err := initJournalFor(cfg, mgr, al)
	if err != nil {
		return err
	}

	r, err := newRunner(cfg)
	if err != nil {
		return fmt.Errorf("runner: %w", err)
	}

	stp, err := status.New(cfg, mgr, r)
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}
	stp.WithJournal(jnl).WithDiedInCommand(diedIn)

	srv, err := newServer(cfg, pol, al, mgr, stp, r, auditPath, jnl, instLock, openRuntimeHealth(cfg, stp))
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	defer func() { _ = srv.Close() }()

	rt := armStartupReconcile(cfg, stp, srv, diedIn)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	startBackgroundLoops(ctx, cfg, mgr, stp, rt)

	log.Printf("culvert-maint: listening on %s (privilege_mode=%s)", cfg.SocketPath, cfg.PrivilegeMode)
	if err := srv.Serve(ctx); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	log.Printf("culvert-maint: shutdown")
	return nil
}

// initIdempotency opens the durable idempotency store (internal/idem) under
// state_dir and hands it to the manager, so a keyed request that already
// finished is answered from its record after a restart instead of running
// again, and one that was interrupted is reported as outcome unknown.
//
// Unlike the journal this does NOT stop the agent when it fails. A store that
// cannot be opened is replaced by one that refuses every keyed admission
// (503 idempotency_store_unavailable): the agent still serves status, reads
// and un-keyed requests, and never runs a keyed request it cannot record.
// Opening runs no docker command.
func initIdempotency(stateDir string, mgr *ops.Manager, ttl time.Duration) {
	store, err := idem.Open(stateDir, idem.Options{TTL: ttl, Logf: log.Printf})
	if err != nil {
		log.Printf("culvert-maint: WARN: idempotency store could not be opened (%v) — "+
			"requests that carry an idempotency_key are refused until this is fixed; other requests are served", err)
		store = idem.Unavailable(err)
	}
	mgr.SetIdempotencyStore(store)
}

// prepareStateDir creates state_dir and its operations directory, then takes
// the instance lock: one agent per state_dir, in every mode (ADR-0062, owner
// decision 2). The lock is taken before anything under state_dir is read,
// repaired or rewritten and before the socket is bound, so a second agent
// stops here instead of admitting operations beside the first one or
// replacing its socket. The server keeps the lock (the converge reconcile
// reuses it) and releases it on Close; the kernel drops it if this process
// dies. Holding the lock, it then sweeps expired op logs
// (sweepOpLogsAtStartup) before anything else writes to state_dir.
func prepareStateDir(stateDir string, retentionDays int) (*journal.ReconcileLock, error) {
	if err := os.MkdirAll(stateDir, 0o750); err != nil { //nolint:gosec // documented mode
		return nil, fmt.Errorf("mkdir state_dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(stateDir, "operations"), 0o750); err != nil { //nolint:gosec // documented mode
		return nil, fmt.Errorf("mkdir operations: %w", err)
	}
	lock, err := lockInstance(stateDir)
	if err != nil {
		return nil, err
	}
	sweepOpLogsAtStartup(stateDir, retentionDays)
	return lock, nil
}

// errInstanceLocked is returned by lockInstance when another live process
// holds the instance lock of the same state_dir.
var errInstanceLocked = errors.New("another culvert-maint process holds the instance lock")

// lockInstance takes the exclusive instance lock of stateDir
// (<state_dir>/reconcile/.lock). It fails closed: a lock that is held, or
// that cannot be taken at all, stops the agent.
func lockInstance(stateDir string) (*journal.ReconcileLock, error) {
	jnl, err := journal.New(stateDir)
	if err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	lock, err := jnl.LockReconcile()
	switch {
	case errors.Is(err, journal.ErrLockHeld):
		return nil, fmt.Errorf("%w on state_dir %s (%s): refusing to start, so two agents never admit operations, "+
			"rewrite the journal or replace each other's socket", errInstanceLocked, stateDir, filepath.Join(jnl.Dir(), ".lock"))
	case err != nil:
		return nil, fmt.Errorf("instance lock on state_dir %s: %w", stateDir, err)
	}
	return lock, nil
}

// initJournal opens the crash-recovery journal (RISK-022) and reports every op
// that was in flight at the last stop. It reads the journal FAIL-CLOSED: a
// corrupt record means we cannot tell whether a destructive op was interrupted,
// so the agent refuses to serve rather than silently ignore it.
//
// What startup does with a record, and all it does (ADR-0061):
//   - marks the op failed(agent_restart_interrupted) with what the journal
//     knows about how far it got, so GET /v1/operations/{id} answers;
//   - writes ONE audit entry for the interruption, the first time the record
//     is found;
//   - counts the start in the record.
//
// A record whose operation did not die but ENDED (it carries a terminal outcome,
// ADR-0062 slice 1) is finished instead: see startupRecord. That is the only
// record startup removes, and only when the operation succeeded or proved its
// end state safe, after its terminal audit entry is on file.
//
// It runs no docker command and removes no record of an interrupted operation. Docker is not consulted, so
// an unreachable daemon cannot delay or fail startup, and a record stays — and
// is reported again by every later start and by GET /v1/status — until a later
// image change succeeds or, for an interrupted restore, a later restore does
// (server/journal_retire.go). The same holds for every journaled kind: an
// interrupted restore.commit or data rollback is reported here exactly like an
// interrupted upgrade, and its stack is not started. Acting on a record at boot
// is the separate, opt-in reconcile (reconcile_on_startup = "converge",
// server/startup_reconcile.go), which runs only after this report is complete.
//
// diedIn is what this start, and only this start, may conclude about command
// attribution (journal/intent.go): op id → the docker command the previous
// agent process died inside. It lives in this process's memory and nowhere
// else.
// initJournalFor is initJournal for the loaded configuration: the resume
// chain advances only on a start whose configuration is eligible
// (resumeChainEligible, ADR-0063 Phase 3b, owner decision D1).
func initJournalFor(cfg *config.Config, mgr *ops.Manager, al *audit.Logger) (*journal.Journal, map[string]string, error) {
	return initJournal(cfg.StateDir, mgr, al, cfg.ProxyRepo, resumeChainEligible(cfg))
}

func initJournal(stateDir string, mgr *ops.Manager, al *audit.Logger, proxyRepo string, chainEligible bool) (jnl *journal.Journal, diedIn map[string]string, err error) {
	jnl, err = journal.New(stateDir)
	if err != nil {
		return nil, nil, fmt.Errorf("journal: %w", err)
	}
	recs, err := jnl.List()
	if err != nil {
		return nil, nil, fmt.Errorf("journal: refusing to serve — %w", err)
	}
	// First, and before anything is audited, reported or counted: take every
	// open command intent, durably.
	diedIn, err = takeCommandIntents(jnl, al.Path(), recs)
	if err != nil {
		return nil, nil, fmt.Errorf("journal: refusing to serve — %w", err)
	}
	now := time.Now().UTC()
	orphans := make([]ops.InterruptedOp, 0, len(recs))
	for i := range recs {
		if o, report := startupRecord(jnl, al, &recs[i], proxyRepo, chainEligible, now); report {
			orphans = append(orphans, o)
		}
	}
	if n := mgr.MarkAllInterrupted(orphans); n > 0 {
		log.Printf("culvert-maint: %d operation(s) left a journal record at a prior stop — marked failed (agent_restart_interrupted, "+
			"or the operation's own reason when it ended with a state it could not prove safe); "+
			"Docker was NOT changed. See GET /v1/status interrupted_operations.", n)
	}
	return jnl, diedIn, nil
}

// takeCommandIntents removes every open command intent from the journal and
// returns the ones that are evidence of a death inside the command.
//
// This is the one startup write that is NOT best-effort. "A start has looked"
// has to be on disk before this start says anything: otherwise it would
// report the interruption, an operator could react to the report (stop the
// stack, say), and the next start would find the same intent and take it for
// new. So a start that cannot remove an intent does not happen: nothing has
// been audited, counted or reported yet, and the agent exits. systemd starts
// it again; the first start that can write is the first start. With a state
// directory that cannot be written the agent could have run no operation
// anyway, only reported.
//
// All intents are taken before the first is acted on in any way, so a refusal
// leaves no audit entry behind for some other record.
//
// An intent is not evidence of a death when the operation is known to have
// ENDED: its record carries a terminal outcome, or the audit log holds its
// terminal entry (which is written only after every stage returned). The
// intent is then one whose close could not be written; it is removed like any
// other and attributed to nothing.
func takeCommandIntents(jnl *journal.Journal, auditPath string, recs []journal.Record) (map[string]string, error) {
	diedIn := map[string]string{}
	// A record a newer agent wrote cannot be rewritten by this build. Refuse
	// before taking anything, so that no other record has had its intent
	// removed by a start that then does not serve.
	for i := range recs {
		if recs[i].Intent != nil && recs[i].FromNewerAgent() {
			return nil, fmt.Errorf("op %s holds an open command intent (%q): the agent was killed inside a docker compose command, and the journal record was written by a newer agent version that this version may not change; start that version (or a later one) again: %w",
				recs[i].OpID, recs[i].Intent.Command, journal.ErrNewerSchema)
		}
	}
	for i := range recs {
		rec := &recs[i]
		if rec.Intent == nil {
			continue
		}
		ended := operationEnded(auditPath, rec)
		command, attributed, _ := rec.TakeIntent()
		if ended {
			attributed, rec.Cut.Attributed = false, false
		}
		if werr := jnl.Write(*rec); werr != nil {
			// command is content of a file; quoted, never interpreted. Records
			// before this one have already had their intent removed: their
			// attribution is lost with this start (a recovery, never a wrong one).
			return nil, fmt.Errorf("op %s holds an open command intent (%q): the agent was killed inside a docker compose command, and that cannot be recorded in its journal record (is %s writable, and is there space?): %w",
				rec.OpID, command, jnl.Dir(), werr)
		}
		if attributed {
			diedIn[rec.OpID] = command
		}
	}
	// Every intent has been taken: the fence that kept older agent versions
	// from starting on one can go.
	jnl.ReleaseIntentFence()
	return diedIn, nil
}

// operationEnded reports whether rec's operation reached its end in the
// process that ran it. It does not change rec. When the audit log cannot be
// read the answer is "ended": attributing nothing is the safe side.
func operationEnded(auditPath string, rec *journal.Record) bool {
	if rec.TerminalOutcome != "" {
		return true
	}
	if _, err := audit.FindTerminal(auditPath, rec.OpID, rec.Kind); err != nil {
		return true
	}
	probe := *rec
	server.AdoptAuditedTerminal(auditPath, &probe)
	return probe.TerminalOutcome != ""
}

// startupRecord is the per-record startup work. A record whose operation ENDED
// (ADR-0062 slice 1: it carries a terminal outcome, written before the
// operation's terminal audit entry) is finished: its terminal entry is written
// if the audit log lacks it, then it is removed when the operation succeeded or
// proved its end state safe, and otherwise kept and reported with the
// operation's real failure reason — never with a second, interrupted, entry.
// Every other record is an interrupted operation (reportInterrupted). report
// is false for a record that is not to be marked as a failed operation.
//
// Docker is not consulted on either path. Removing an ended operation's
// record here is the end of that operation's own terminal sequence, not a
// reconcile: its audit entry is on file first (AGT-004 amendment).
func startupRecord(jnl *journal.Journal, al *audit.Logger, rec *journal.Record, proxyRepo string, chainEligible bool, now time.Time) (ops.InterruptedOp, bool) {
	server.AdoptAuditedTerminal(al.Path(), rec)
	if rec.TerminalOutcome != "" {
		if o, report, handled := server.SettleTerminalAtStartup(jnl, al, rec, proxyRepo, maxInterruptedSeen); handled {
			return o, report
		}
	}
	return reportInterrupted(jnl, al, rec, proxyRepo, chainEligible, now), true
}

// armStartupReconcile wires the startup reconcile (contract AGT-900; the
// default since the ADR-0062 closure). With the explicit "off" it does nothing and startup changes nothing in Docker
// (AGT-004). With "converge", initJournal has already marked and audited every
// interrupted op; the reconcile is a separate op that takes the instance lock
// and the maintenance lock here and starts its work once Serve has bound the
// socket.
//
// diedIn is what this start concluded about command attribution; only the
// reconcile acts on it (status shows its own copy).
func armStartupReconcile(cfg *config.Config, stp *status.Provider, srv *server.Server, diedIn map[string]string) *server.ReconcileTracker {
	if cfg.ReconcileOnStartup != config.ReconcileConverge {
		return nil
	}
	srv.SetCommandAttribution(diedIn)
	rt := server.NewReconcileTracker()
	stp.WithReconcile(rt)
	srv.PrepareStartupReconcile(rt)
	return rt
}

// startBackgroundLoops starts the agent's housekeeping loops: the op-log
// retention sweep and the recovery-status publisher. Both end with ctx.
func startBackgroundLoops(ctx context.Context, cfg *config.Config, mgr *ops.Manager, stp *status.Provider, rt *server.ReconcileTracker) {
	startOpLogRetention(ctx, cfg.StateDir, cfg.LogRetentionDays, mgr.IsRunning)
	startRecoveryPublisher(ctx, stp, cfg.StateDir, rt, func() bool { return mgr.Holder() != nil })
}

// startRecoveryPublisher publishes the recovery summary (ADR-0063 Phase 1,
// AGT-011) to state_dir/recovery_status.json and the log at once, whenever a
// reconcile pass finishes (rt, converge only) and every
// status.RecoveryPublishInterval, until ctx ends. It reads the journal and the
// tracker only and writes only that file.
func startRecoveryPublisher(ctx context.Context, stp *status.Provider, stateDir string, rt *server.ReconcileTracker, busy func() bool) {
	pub := status.NewRecoveryPublisher(stp, stateDir).WithBusy(busy)
	if rt != nil {
		rt.SetOnFinish(pub.Kick)
	}
	go pub.Run(ctx)
}

// Exit codes of --recovery-status, as monitoring plugins read them (0 OK, 1
// WARNING, 2 CRITICAL, 3 UNKNOWN).
const (
	recoveryExitClear    = 0
	recoveryExitPending  = 1
	recoveryExitRequired = 2
	recoveryExitUnknown  = 3
)

// recoveryStatusCLI is `culvert-maint --recovery-status`: what an operator
// must act on, read from state_dir alone. It needs neither Docker nor the main
// application and writes nothing: the summary the agent last published, a
// read-only listing of the journal's records, and whether the agent's socket
// accepts a connection (no request is sent). A record the summary does not
// cover is an operation that began since (agent running: pending) or a record
// no running agent will decide (required). Exit 0 clear, 1 pending, 2
// recovery required, 3 unknown.
func recoveryStatusCLI(configPath string, out io.Writer) int {
	cfg, err := config.Load(configPath)
	if err != nil {
		_, _ = fmt.Fprintf(out, "recovery status: unknown (config: %v)\n", err)
		return recoveryExitUnknown
	}
	ids, jerr := status.JournalRecordIDs(cfg.StateDir)
	f, ferr := status.ReadRecoveryFile(filepath.Join(cfg.StateDir, status.RecoveryStatusFile))
	return printRecoveryStatus(out, f, ferr, ids, jerr, func() bool { return agentSocketAccepts(cfg.SocketPath) })
}

// agentSocketAccepts reports whether something accepts a connection on the
// agent's socket. Nothing is sent.
func agentSocketAccepts(path string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// printRecoveryStatus renders the CLI answer and its exit code.
func printRecoveryStatus(out io.Writer, f *status.RecoveryFile, ferr error, ids []string, jerr error, agentUp func() bool) int {
	if jerr != nil {
		_, _ = fmt.Fprintf(out, "recovery status: unknown (the journal directory could not be read: %v)\n", jerr)
		return recoveryExitUnknown
	}
	if ferr != nil {
		if len(ids) == 0 {
			_, _ = fmt.Fprintf(out, "recovery status: clear (no journal record; no published summary: %v)\n", ferr)
			return recoveryExitClear
		}
		return uncoveredVerdict(out, len(ids), fmt.Sprintf("no readable summary (%v)", ferr), agentUp)
	}
	printRecoverySummary(out, f)
	if len(ids) == 0 {
		if f.State != server.RecoveryClear {
			_, _ = fmt.Fprintln(out, "  the journal holds no record now: nothing is left to act on")
		}
		return recoveryExitClear
	}
	switch f.State {
	case server.RecoveryRequiredState:
		return recoveryExitRequired
	case server.RecoveryUnknown:
		return recoveryExitUnknown
	}
	if n := uncovered(ids, f); n > 0 {
		return uncoveredVerdict(out, n, "record(s) the summary does not cover", agentUp)
	}
	if f.State == server.RecoveryPending {
		return recoveryExitPending
	}
	return recoveryExitClear
}

// uncovered counts the journal records f was not computed over.
func uncovered(ids []string, f *status.RecoveryFile) int {
	if f.JournalIDsTruncated {
		return len(ids) // the list was cut: nothing is known to be covered
	}
	seen := make(map[string]bool, len(f.JournalIDs))
	for _, id := range f.JournalIDs {
		seen[id] = true
	}
	n := 0
	for _, id := range ids {
		if !seen[id] {
			n++
		}
	}
	return n
}

func uncoveredVerdict(out io.Writer, n int, what string, agentUp func() bool) int {
	if agentUp() {
		_, _ = fmt.Fprintf(out, "  %d journal %s: the agent is running, so an operation began since its last summary (it republishes within seconds while one runs)\n", n, what)
		return recoveryExitPending
	}
	_, _ = fmt.Fprintf(out, "  %d journal %s and no agent accepts connections: nobody will decide them; start the agent or see the journal\n", n, what)
	return recoveryExitRequired
}

func printRecoverySummary(out io.Writer, f *status.RecoveryFile) {
	_, _ = fmt.Fprintf(out, "recovery status: %s (mode %s, %d record(s), published %s by agent %s",
		f.State, f.Mode, f.Count, f.WrittenAt.Format(time.RFC3339), f.AgentVersion)
	if f.ObservedReadiness != "" {
		_, _ = fmt.Fprintf(out, ", running proxy observed %s", f.ObservedReadiness)
		if f.ObservedAt != nil {
			_, _ = fmt.Fprintf(out, " at %s", f.ObservedAt.Format(time.RFC3339))
		}
	}
	_, _ = fmt.Fprintln(out, ")")
	for i := range f.Records {
		e := &f.Records[i]
		_, _ = fmt.Fprintf(out, "  op %s kind %s outcome %s decision %s reason %s%s\n", e.OpID, e.Kind, dash(e.Outcome),
			dash(e.Decision), dash(e.Reason), terminalSuffix(e.TerminalOutcome))
	}
	if f.Truncated {
		_, _ = fmt.Fprintf(out, "  ... %d more\n", f.Count-len(f.Records))
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func terminalSuffix(t string) string {
	if t == "" {
		return ""
	}
	return " (ended " + t + ")"
}

// maxInterruptedSeen caps the per-record start counter. Reaching it means the
// agent has been restarted that many times with the record outstanding; the
// count stops, the reporting does not.
const maxInterruptedSeen = 1_000_000

// resumeChainEligible: this start runs the converge reconcile with
// resume_interrupted_gate in effect (ADR-0063 Phase 3b, owner decision D1:
// a start that does not may have handed the record to the operator, and the
// revalidation never adopts past it).
func resumeChainEligible(cfg *config.Config) bool {
	return cfg.ReconcileOnStartup == config.ReconcileConverge && cfg.ResumeInterruptedGate
}

// reportInterrupted does the per-record startup work and returns the op
// descriptor to mark. Every write here is best-effort: a full or read-only
// state_dir must not stop the agent from coming up and saying, in memory, what
// it found.
//
// Ordering: the audit entry is written before the record that remembers it; the
// other order could lose it. A crash between the two used to repeat the entry
// at the next start. Since ADR-0062 slice 1 the next start first looks the
// entry up (server.AdoptAuditedTerminal) and does not write it twice.
func reportInterrupted(jnl *journal.Journal, al *audit.Logger, rec *journal.Record, proxyRepo string, chainEligible bool, now time.Time) ops.InterruptedOp {
	if rec.InterruptedAt == nil {
		rec.InterruptedAt = &now
	}
	if rec.ResumeChain > rec.InterruptedSeen {
		// No writer of this build produces a chain above the count: the value
		// was corrupted or edited by hand. It must never read as intact, now
		// or after the count catches up, so it is broken for good.
		rec.ResumeChain = -1
	}
	if rec.InterruptedSeen < maxInterruptedSeen {
		// ADR-0063 Phase 3b: the resume chain advances in the SAME write as
		// the count, and only while unbroken (equal to the count before it).
		if chainEligible && rec.ResumeChain == rec.InterruptedSeen {
			rec.ResumeChain++
		}
		rec.InterruptedSeen++
	} else {
		// At the cap the count stops, so an ineligible start would leave no
		// trace: the chain is broken for good instead.
		rec.ResumeChain = -1
	}
	desc := server.DescribeInterrupted(rec, proxyRepo)
	actor := desc.Actor
	if actor == "" {
		actor = server.AuditActorStartup
	}
	if !rec.InterruptAudited {
		if err := al.Write(audit.Event{
			Actor:         actor,
			OpID:          rec.OpID,
			Kind:          desc.Kind,
			Params:        desc.AuditParams(),
			Outcome:       audit.OutcomeFailed,
			OutcomeAt:     rec.InterruptedAt,
			FailureReason: string(ops.ReasonAgentRestartInterrupted),
		}); err != nil {
			log.Printf("culvert-maint: WARN: could not audit interrupted op %s (will retry at the next start): %v", rec.OpID, err)
		} else {
			rec.InterruptAudited = true
		}
	}
	if err := jnl.Write(*rec); err != nil {
		log.Printf("culvert-maint: WARN: could not update the journal record of interrupted op %s: %v", rec.OpID, err)
	}
	log.Printf("culvert-maint: interrupted op %s kind=%s journal_phase=%s docker_state=%s starts_seen=%d",
		rec.OpID, desc.Kind, desc.JournalPhase, desc.DockerState, rec.InterruptedSeen)
	return ops.InterruptedOp{
		OpID:    rec.OpID,
		Kind:    desc.Kind,
		Actor:   actor,
		Started: rec.StartedAt,
		Result:  desc.ResultMap(),
	}
}

// newServer wires the agent HTTP server from its already-constructed
// dependencies. Extracted from run() to keep that function within the funlen
// budget; no behavior change.
func newServer(cfg *config.Config, pol *auth.Policy, al *audit.Logger, mgr *ops.Manager, stp server.StatusProvider, r *runner.Runner, auditPath string, jnl *journal.Journal, lock *journal.ReconcileLock, rh runtimeEvidence) (*server.Server, error) {
	return server.New(server.Options{
		RuntimeHealth:   rh.store,
		RuntimeRecovery: rh.recovery,
		InstanceLock:    lock,
		Cfg:             cfg,
		Auth:            pol,
		Audit:           al,
		Ops:             mgr,
		Status:          stp,
		StateDir:        cfg.StateDir,
		AuditPath:       auditPath,
		Journal:         jnl,
		Runner:          r,
		HealthProbeFactory: func() health.Probe {
			return health.Probe{
				BaseURL:    cfg.HealthBaseURL,
				HealthPath: cfg.HealthPath,
				ReadyPath:  cfg.ReadyPath,
				// Defaults applied by Probe.withDefaults.
			}
		},
	})
}

// runtimeEvidence is the runtime health store and, when runtime_recovery is
// on, the recovery's tracker (both nil when off).
type runtimeEvidence struct {
	store    *runtimehealth.Store
	recovery *server.RuntimeRecoveryTracker
}

// openRuntimeHealth opens the runtime health evidence store when
// runtime_health_interval is on (ADR-0062 slice 5) and has the status report
// it. Like the idempotency store, a store that cannot be opened does not stop
// the agent: the observer then does not run, and status says nothing about
// runtime health, exactly as when it is off. Without the store there is no
// runtime recovery either (slice 6): its trigger and its evidence are there.
func openRuntimeHealth(cfg *config.Config, stp *status.Provider) runtimeEvidence {
	if cfg.RuntimeHealthInterval <= 0 {
		return runtimeEvidence{}
	}
	st, err := runtimehealth.Open(cfg.StateDir)
	if err != nil {
		log.Printf("culvert-maint: WARN: the runtime health store could not be opened, so the observer does not run: %q", err.Error())
		return runtimeEvidence{}
	}
	stp.WithRuntimeHealth(st, cfg.RuntimeHealthInterval)
	log.Printf("culvert-maint: runtime health observer on, every %s", cfg.RuntimeHealthInterval)
	ev := runtimeEvidence{store: st}
	if cfg.RuntimeRecovery == config.RecoveryRestoreLastGated {
		ev.recovery = server.NewRuntimeRecoveryTracker()
		stp.WithRuntimeRecovery(ev.recovery, string(cfg.RuntimeRecovery))
		log.Printf("culvert-maint: runtime recovery on (%s)", cfg.RuntimeRecovery)
	}
	return ev
}

// opLogRetentionInterval is how often the per-op transcript sweep runs after the
// startup sweep. A day is ample for a retention measured in days; the sweep is
// cheap (one readdir + stat per file).
const opLogRetentionInterval = 24 * time.Hour

// sweepOpLogsAtStartup runs the immediate LogRetentionDays sweep of the per-op
// transcripts. run calls it right after taking the instance lock, before the
// audit log, the idempotency store and the journal are opened: a start that
// one of those refuses (a full disk is the usual cause) has then still freed
// its own expired logs, and the next restart can succeed. No op can be in
// flight yet (the lock is held, nothing is admitted), so there is no live-op
// guard. retentionDays <= 0 disables it (defensive; config validation already
// enforces > 0).
func sweepOpLogsAtStartup(stateDir string, retentionDays int) {
	if retentionDays <= 0 {
		return
	}
	maxAge := time.Duration(retentionDays) * 24 * time.Hour
	if removed := ops.SweepOpLogs(stateDir, maxAge, time.Now(), nil); removed > 0 {
		log.Printf("culvert-maint: op-log retention swept %d file(s) older than %d day(s)", removed, retentionDays)
	}
}

// startOpLogRetention runs the periodic LogRetentionDays sweep until ctx is
// cancelled (the startup sweep is sweepOpLogsAtStartup). retentionDays <= 0
// disables it.
func startOpLogRetention(ctx context.Context, stateDir string, retentionDays int, isRunning func(opID string) bool) {
	if retentionDays <= 0 {
		return
	}
	maxAge := time.Duration(retentionDays) * 24 * time.Hour
	go func() {
		t := time.NewTicker(opLogRetentionInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if removed := ops.SweepOpLogs(stateDir, maxAge, time.Now(), isRunning); removed > 0 {
					log.Printf("culvert-maint: op-log retention swept %d file(s)", removed)
				}
			}
		}
	}()
}

// redactArgValues keeps each flag NAME in an argv tail and replaces every value
// — a token that is not a flag, or the part of `-flag=value` after "=" — with
// <value>, so a refusal says what was discarded without printing a secret.
func redactArgValues(args []string) string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if len(a) < 2 || a[0] != '-' {
			out = append(out, "<value>")
			continue
		}
		if name, _, ok := strings.Cut(a, "="); ok {
			a = name + "=<value>"
		}
		out = append(out, a)
	}
	return strings.Join(out, " ")
}
