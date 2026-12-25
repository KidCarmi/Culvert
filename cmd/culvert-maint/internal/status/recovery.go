package status

// Agent-side recovery visibility (ADR-0068 Phase 1, owner requirement 1,
// contract AGT-011): what an operator must act on is reported without the
// main application, which runs in the very proxy container whose image may be
// the ungated or failed one. Three channels, one value
// (server.BuildRecoverySummary):
//
//   - GET /v1/status `recovery` (Snapshot);
//   - state_dir/recovery_status.json, rewritten atomically by every publish, so
//     it can be read with the agent, Docker and the main application all down
//     (`culvert-maint --recovery-status`);
//   - a journald WARNING per kept record at every publish while recovery is
//     required, so syslog forwarding carries it off the appliance.
//
// Every channel reads the journal and the reconcile tracker only: no Docker
// call, nothing written to the journal, nothing decided.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"culvert-maint/internal/config"
	"culvert-maint/internal/server"
)

// RecoveryStatusFile is the durable summary's name under state_dir.
const RecoveryStatusFile = "recovery_status.json"

// recoveryFileSchema is the file's schema version.
const recoveryFileSchema = 1

// maxRecoveryFileBytes bounds what a reader accepts.
const maxRecoveryFileBytes = 64 << 10

// RecoveryFile is the durable summary.
type RecoveryFile struct {
	Schema       int       `json:"schema"`
	WrittenAt    time.Time `json:"written_at"`
	AgentVersion string    `json:"agent_version"`
	// JournalIDs are the journal records this summary was computed over,
	// reported or deliberately left out (an operation of this process still
	// running, or one ended safe that startup is cleaning up). A reader that
	// finds a record not among them knows the summary does not cover it.
	// At most maxCoveredIDs; JournalIDsTruncated says the list was cut.
	JournalIDs          []string `json:"journal_ids"`
	JournalIDsTruncated bool     `json:"journal_ids_truncated,omitempty"`
	server.RecoverySummary
}

// maxCoveredIDs bounds RecoveryFile.JournalIDs.
const maxCoveredIDs = 256

// fenceNames are the journal's schema fences (journal.List skips exactly these).
var fenceNames = map[string]bool{"00000000000000000000000000.json": true, "00000000000000000000000001.json": true}

// addRecovery fills Status.Recovery. Called last by Snapshot, after
// addInterrupted and addReconcile, so it summarizes exactly what the rest of
// the status says.
func (p *Provider) addRecovery(st *server.Status, rt *server.ReconcileTracker) {
	if p.journal == nil {
		return
	}
	sum := server.BuildRecoverySummary(p.cfg.ReconcileOnStartup == config.ReconcileConverge,
		st.InterruptedOperations, st.InterruptedOperationsError != "", rt, st.RecoveryRequired)
	st.Recovery = &sum
}

// RecoverySnapshot is the summary from the journal and the tracker alone (no
// Docker read): addInterrupted reports the running image as unknown without
// one, which the summary does not use.
func (p *Provider) RecoverySnapshot() server.RecoverySummary {
	var st server.Status
	rt := p.frozenReconcile()
	p.addInterrupted(&st)
	p.addReconcile(&st, rt)
	p.addRecovery(&st, rt)
	if st.Recovery == nil {
		return server.RecoverySummary{State: server.RecoveryUnknown, Records: []server.RecoveryEntry{}}
	}
	return *st.Recovery
}

// RecoveryPublisher writes the durable summary and the journald warning.
type RecoveryPublisher struct {
	p         *Provider
	path      string
	stateDir  string
	every     time.Duration
	busyEvery time.Duration
	busy      func() bool
	now       func() time.Time
	logf      func(string, ...interface{})
	warnf     func(string, ...interface{}) // at warning priority (journalWarnf)
	kick      chan struct{}

	mu        sync.Mutex
	lastErr   string // the last write error logged, to log a persisting one once
	lastState string
}

// RecoveryPublishInterval is how often the summary is republished (and the
// warning repeated) without a change; RecoveryPublishBusyInterval while an
// operation holds the maintenance lock, so a record it writes is covered soon.
const (
	RecoveryPublishInterval     = 5 * time.Minute
	RecoveryPublishBusyInterval = 15 * time.Second
)

// NewRecoveryPublisher publishes p's summary to state_dir/recovery_status.json.
func NewRecoveryPublisher(p *Provider, stateDir string) *RecoveryPublisher {
	return &RecoveryPublisher{p: p, path: filepath.Join(stateDir, RecoveryStatusFile), stateDir: stateDir,
		every: RecoveryPublishInterval, busyEvery: RecoveryPublishBusyInterval, busy: func() bool { return false },
		now: time.Now, logf: log.Printf, warnf: journalWarnf, kick: make(chan struct{}, 1)}
}

// WithBusy sets what says an operation holds the maintenance lock. Returns r.
func (r *RecoveryPublisher) WithBusy(busy func() bool) *RecoveryPublisher {
	r.busy = busy
	return r
}

// Kick asks for a publish now (a reconcile pass finished). Never blocks.
func (r *RecoveryPublisher) Kick() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// Run publishes at once, on every Kick, every interval, and every busy interval
// while an operation holds the lock and once more after it, until ctx ends. The
// lock is looked at every busy interval, so an operation that begins between
// two regular publishes is covered (and one that ended needing an operator is
// reported) without waiting for the next. A temp file a crash left between
// create and rename is swept first.
func (r *RecoveryPublisher) Run(ctx context.Context) {
	sweepRecoveryTemps(r.stateDir)
	r.Publish()
	last, wasBusy := time.Now(), false
	tick := time.NewTicker(min(r.busyEvery, r.every))
	defer tick.Stop()
	for {
		kicked := false
		select {
		case <-ctx.Done():
			return
		case <-r.kick:
			kicked = true
		case <-tick.C:
		}
		busy := r.busy()
		if kicked || busy || wasBusy || time.Since(last) >= r.every {
			r.Publish()
			last = time.Now()
		}
		wasBusy = busy
	}
}

// sweepRecoveryTemps removes leftovers of WriteRecoveryFile cut between its
// create and its rename. Best-effort.
func sweepRecoveryTemps(dir string) {
	ms, _ := filepath.Glob(filepath.Join(dir, ".recovery-*.tmp"))
	for _, m := range ms {
		_ = os.Remove(m)
	}
}

// Publish writes the file and, while recovery is required, warns. A write that
// fails is logged (once per distinct error) and retried at the next publish;
// it never stops the agent and never changes what the agent decides.
func (r *RecoveryPublisher) Publish() server.RecoverySummary {
	ids, idsErr := JournalRecordIDs(r.stateDir) // listed before the summary: never claims a record it did not see
	sum := r.p.RecoverySnapshot()
	f := RecoveryFile{Schema: recoveryFileSchema, WrittenAt: r.now().UTC(), AgentVersion: server.Version, RecoverySummary: sum,
		JournalIDs: []string{}}
	if idsErr == nil {
		if len(ids) > maxCoveredIDs {
			ids, f.JournalIDsTruncated = ids[:maxCoveredIDs], true
		}
		f.JournalIDs = ids
	}
	err := WriteRecoveryFile(r.path, &f)
	r.mu.Lock()
	switch key := stableErrKey(err); {
	case err != nil && key != r.lastErr:
		r.warnf("culvert-maint: WARN: the recovery status file could not be written (it is retried; GET /v1/status and this log still report it): %q", err.Error())
		r.lastErr = key
	case err == nil && r.lastErr != "":
		r.logf("culvert-maint: the recovery status file is written again")
		r.lastErr = ""
	}
	changed := sum.State != r.lastState
	r.lastState = sum.State
	r.mu.Unlock()
	switch sum.State {
	case server.RecoveryRequiredState, server.RecoveryUnknown:
		r.warn(&sum)
	case server.RecoveryClear:
		if changed {
			r.logf("culvert-maint: recovery status: clear (no journal record needs an operator)")
		}
	}
	return sum
}

func (r *RecoveryPublisher) warn(sum *server.RecoverySummary) {
	if sum.State == server.RecoveryUnknown {
		r.warnf("culvert-maint: WARNING recovery_status=unknown: the crash-recovery journal could not be read; see GET /v1/status")
		return
	}
	r.warnf("culvert-maint: WARNING recovery_status=recovery_required records=%d mode=%s observed_readiness=%q: an operator must act; see GET /v1/status interrupted_operations or `culvert-maint --recovery-status`",
		sum.Count, sum.Mode, sum.ObservedReadiness)
	for i := range sum.Records {
		e := &sum.Records[i]
		r.warnf("culvert-maint: WARNING recovery_required op=%q kind=%q outcome=%q reason=%q terminal=%q",
			e.OpID, e.Kind, e.Outcome, e.Reason, e.TerminalOutcome)
	}
}

// journalWarnf logs at WARNING priority. Under systemd with stderr connected
// to the journal (JOURNAL_STREAM set), it writes one line prefixed "<4>",
// which journald stores at priority 4 (SyslogLevelPrefix=, on by default), so
// a warning-and-above forward or `journalctl -p warning` carries it without
// the main application. Elsewhere it is an ordinary log line.
func journalWarnf(format string, args ...interface{}) {
	writeWarn(os.Stderr, os.Getenv("JOURNAL_STREAM") != "", log.Printf, format, args...)
}

// writeWarn: one write per line, so the prefix starts the line journald reads.
func writeWarn(w io.Writer, journal bool, fallback func(string, ...interface{}), format string, args ...interface{}) {
	if !journal {
		fallback(format, args...)
		return
	}
	line := strings.ReplaceAll(fmt.Sprintf(format, args...), "\n", " ")
	_, _ = io.WriteString(w, "<4>"+line+"\n")
}

// WriteRecoveryFile writes f atomically and durably: temp file, fsync,
// rename, directory fsync. A reader sees the old file or the new one.
func WriteRecoveryFile(path string, f *RecoveryFile) error {
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("recovery status: marshal: %w", err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".recovery-*.tmp")
	if err != nil {
		return fmt.Errorf("recovery status: create temp: %w", err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("recovery status: write: %w", err)
	}
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("recovery status: chmod: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("recovery status: fsync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("recovery status: close: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("recovery status: rename: %w", err)
	}
	d, err := os.Open(dir) // #nosec G304 -- the agent-owned state directory
	if err != nil {
		return fmt.Errorf("recovery status: open dir: %w", err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("recovery status: fsync dir: %w", err)
	}
	return nil
}

// ErrRecoveryFileMissing is returned when no summary was ever written (or it
// was removed).
var ErrRecoveryFileMissing = errors.New("recovery status file not found")

// ReadRecoveryFile reads and validates the durable summary.
func ReadRecoveryFile(path string) (*RecoveryFile, error) {
	fh, err := os.Open(path) // #nosec G304 -- state_dir from the agent's own config
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrRecoveryFileMissing
	}
	if err != nil {
		return nil, fmt.Errorf("recovery status: open: %w", err)
	}
	defer func() { _ = fh.Close() }()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(fh, maxRecoveryFileBytes+1)); err != nil {
		return nil, fmt.Errorf("recovery status: read: %w", err)
	}
	if buf.Len() > maxRecoveryFileBytes {
		return nil, errors.New("recovery status: file too large")
	}
	var f RecoveryFile
	dec := json.NewDecoder(&buf)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("recovery status: parse: %w", err)
	}
	if f.Schema != recoveryFileSchema {
		return nil, fmt.Errorf("recovery status: schema %d, this build reads %d", f.Schema, recoveryFileSchema)
	}
	switch f.State {
	case server.RecoveryClear, server.RecoveryRequiredState, server.RecoveryPending, server.RecoveryUnknown:
	default:
		return nil, errors.New("recovery status: unknown state")
	}
	return &f, nil
}

// JournalRecordIDs lists the operation records in state_dir/reconcile without
// opening the journal (which creates directories): a read-only directory
// listing that skips exactly the schema fences, temp files and anything that
// is not a <26 characters>.json name, sorted.
func JournalRecordIDs(stateDir string) ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(stateDir, "reconcile"))
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("journal directory: %w", err)
	}
	ids := []string{}
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || fenceNames[name] || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") ||
			len(name) != 26+len(".json") {
			continue
		}
		ids = append(ids, strings.TrimSuffix(name, ".json"))
	}
	return ids, nil
}

// stableErrKey names a write failure without its paths (the temp file's name
// is random), so a failure that persists is logged once.
func stableErrKey(err error) string {
	if err == nil {
		return ""
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Op + ": " + pe.Err.Error()
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Op + ": " + le.Err.Error()
	}
	return err.Error()
}
