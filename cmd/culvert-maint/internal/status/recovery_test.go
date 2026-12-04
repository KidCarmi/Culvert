package status

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"culvert-maint/internal/config"
	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
	"culvert-maint/internal/server"
)

const recTestOp = "01ARZ3NDEKTSV4RRFFQ69G5FAV"

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) logf(format string, a ...interface{}) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(format, a...))
	l.mu.Unlock()
}

func (l *logSink) count(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

func seedInterrupted(t *testing.T, jnl *journal.Journal) {
	t.Helper()
	now := time.Now().UTC()
	if err := jnl.Write(journal.Record{OpID: recTestOp, Kind: ops.KindUpgradeApply, Phase: journal.PhaseRestarted,
		StartedAt: now, UpdatedAt: now, InterruptedAt: &now, InterruptedSeen: 1}); err != nil {
		t.Fatal(err)
	}
}

func newTestPublisher(p *Provider, dir string, sink *logSink) *RecoveryPublisher {
	pub := NewRecoveryPublisher(p, dir)
	pub.logf, pub.warnf = sink.logf, sink.logf
	pub.now = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	return pub
}

// The summary is derived from the journal and the tracker only: under "off"
// every interrupted record is the operator's; under converge the tracker
// decides, and a record it has not decided yet is pending.
func TestRecoverySnapshot_ModesAndStates(t *testing.T) {
	p, jnl := providerWithJournal(t)
	p.cfg.ReconcileOnStartup = config.ReconcileOff
	if s := p.RecoverySnapshot(); s.State != server.RecoveryClear || s.Count != 0 || s.Mode != "off" {
		t.Fatalf("empty journal: %+v", s)
	}
	seedInterrupted(t, jnl)
	if s := p.RecoverySnapshot(); s.State != server.RecoveryRequiredState || s.Count != 1 || s.Records[0].Outcome != server.OutcomeReported {
		t.Fatalf("off with a record: %+v", s)
	}
	p.cfg.ReconcileOnStartup = config.ReconcileConverge
	p.WithReconcile(server.NewReconcileTracker())
	if s := p.RecoverySnapshot(); s.State != server.RecoveryPending || s.Mode != "converge" {
		t.Fatalf("converge, not decided yet: %+v", s)
	}
}

// Owner requirement 1 / AGT-011: the summary needs no Docker. The provider's
// docker binary always fails here; the snapshot must not call it at all.
func TestRecoverySnapshot_ReadsNoDocker(t *testing.T) {
	p := newProvider(t, failingBin(t), config.PrivilegeDockerGroupLab)
	jnl, err := journal.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p.WithJournal(jnl)
	seedInterrupted(t, jnl)
	if s := p.RecoverySnapshot(); s.State != server.RecoveryRequiredState || s.Count != 1 {
		t.Fatalf("snapshot with Docker unusable: %+v", s)
	}
}

// Owner requirement 4, failed persistence: a state_dir that cannot take the
// file never stops publishing (status and log still report), the error is
// logged once while it persists, and the file is written again once it can be.
func TestRecoveryPublisher_FailedPersistenceIsLoggedOnceAndRecovers(t *testing.T) {
	p, jnl := providerWithJournal(t)
	p.cfg.ReconcileOnStartup = config.ReconcileOff
	seedInterrupted(t, jnl)
	dir := filepath.Join(t.TempDir(), "not-yet") // cannot be written into until it exists
	sink := &logSink{}
	pub := newTestPublisher(p, dir, sink)
	for range 3 {
		if s := pub.Publish(); s.State != server.RecoveryRequiredState {
			t.Fatalf("state = %s, want recovery_required even when the file cannot be written", s.State)
		}
	}
	if n := sink.count("could not be written"); n != 1 {
		t.Errorf("write error logged %d times, want once while it persists", n)
	}
	if n := sink.count("WARNING recovery_required op="); n != 3 {
		t.Errorf("record warning logged %d times, want at every publish (3)", n)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	pub.Publish()
	if sink.count("written again") != 1 {
		t.Error("recovery of the file not logged")
	}
	f, err := ReadRecoveryFile(filepath.Join(dir, RecoveryStatusFile))
	if err != nil {
		t.Fatal(err)
	}
	if f.State != server.RecoveryRequiredState || f.Count != 1 || f.Records[0].OpID != recTestOp || f.Schema != 1 {
		t.Errorf("file = %+v", f)
	}
}

// The file is replaced atomically, readable only by its group, and no temp
// file is left behind.
func TestWriteRecoveryFile_AtomicAndPrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, RecoveryStatusFile)
	for _, st := range []string{server.RecoveryRequiredState, server.RecoveryClear} {
		f := &RecoveryFile{Schema: 1, WrittenAt: time.Now().UTC(), RecoverySummary: server.RecoverySummary{State: st, Mode: "converge", Records: []server.RecoveryEntry{}}}
		if err := WriteRecoveryFile(path, f); err != nil {
			t.Fatal(err)
		}
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want 0640", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("dir holds %d entries, want only the file", len(ents))
	}
	if f, err := ReadRecoveryFile(path); err != nil || f.State != server.RecoveryClear {
		t.Errorf("read back = %+v, %v; want the last write", f, err)
	}
}

func TestReadRecoveryFile_RefusesWhatItCannotTrust(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, RecoveryStatusFile)
	if _, err := ReadRecoveryFile(path); err != ErrRecoveryFileMissing {
		t.Errorf("missing: %v", err)
	}
	for name, body := range map[string]string{
		"schema":  `{"schema":2,"state":"clear"}`,
		"state":   `{"schema":1,"state":"fine"}`,
		"garbage": `not json`,
		"large":   `{"schema":1,"state":"clear","x":"` + strings.Repeat("a", maxRecoveryFileBytes) + `"}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadRecoveryFile(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The journald warning repeats while recovery is required and says "clear"
// once when it ends.
func TestRecoveryPublisher_WarnsWhileRequiredAndSaysClearOnce(t *testing.T) {
	p, jnl := providerWithJournal(t)
	p.cfg.ReconcileOnStartup = config.ReconcileOff
	dir := t.TempDir()
	sink := &logSink{}
	pub := newTestPublisher(p, dir, sink)
	pub.Publish()
	if sink.count("WARNING") != 0 || sink.count("clear") != 1 {
		t.Fatalf("clean start logged %q", sink.lines)
	}
	seedInterrupted(t, jnl)
	pub.Publish()
	pub.Publish()
	if n := sink.count("WARNING recovery_status=recovery_required records=1"); n != 2 {
		t.Errorf("summary warning %d times, want 2", n)
	}
	if err := jnl.Remove(recTestOp); err != nil {
		t.Fatal(err)
	}
	pub.Publish()
	pub.Publish()
	if n := sink.count("recovery status: clear"); n != 2 {
		t.Errorf("clear logged %d times, want once at start and once at the transition", n)
	}
}

func TestJournalRecordIDs_SkipsExactlyTheFencesAndTemps(t *testing.T) {
	dir := t.TempDir()
	if ids, err := JournalRecordIDs(dir); err != nil || len(ids) != 0 {
		t.Fatalf("no journal dir: %v %v", ids, err)
	}
	rd := filepath.Join(dir, "reconcile")
	if err := os.MkdirAll(rd, 0o750); err != nil {
		t.Fatal(err)
	}
	// 00000000000000000000000002 is a valid ULID name, not a fence (review of
	// #2186): it must be listed.
	for _, n := range []string{recTestOp + ".json", "00000000000000000000000000.json", "00000000000000000000000001.json",
		"00000000000000000000000002.json", ".tmp-x.json", "notes.txt", "short.json"} {
		if err := os.WriteFile(filepath.Join(rd, n), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := JournalRecordIDs(dir)
	if err != nil || strings.Join(ids, ",") != "00000000000000000000000002,"+recTestOp {
		t.Errorf("ids = %v %v", ids, err)
	}
}

// The file is replaced, never rewritten in place: a reader holding the old
// one keeps a complete file (review of #2186: a plain os.WriteFile passed the
// earlier test).
func TestWriteRecoveryFile_ReplacesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), RecoveryStatusFile)
	f := &RecoveryFile{Schema: 1, RecoverySummary: server.RecoverySummary{State: server.RecoveryClear, Records: []server.RecoveryEntry{}}}
	if err := WriteRecoveryFile(path, f); err != nil {
		t.Fatal(err)
	}
	held, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	before, _ := held.Stat()
	f.State = server.RecoveryRequiredState
	if err := WriteRecoveryFile(path, f); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Error("the file was rewritten in place: a concurrent reader could see a partial file")
	}
	old, _ := os.ReadFile(held.Name()) // the path now names the new file
	if !strings.Contains(string(old), "recovery_required") {
		t.Errorf("new content not at the path: %s", old)
	}
}

// Run publishes at once, again on Kick, and sweeps a temp file a crash left.
func TestRecoveryPublisher_RunPublishesAtStartOnKickAndSweeps(t *testing.T) {
	p, jnl := providerWithJournal(t)
	p.cfg.ReconcileOnStartup = config.ReconcileOff
	dir := filepath.Dir(jnl.Dir()) // state_dir: the journal and the file share it
	leak := filepath.Join(dir, ".recovery-123.tmp")
	if err := os.WriteFile(leak, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sink := &logSink{}
	pub := newTestPublisher(p, dir, sink)
	pub.every = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { pub.Run(ctx); close(done) }()
	waitFor(t, func() bool { _, err := ReadRecoveryFile(filepath.Join(dir, RecoveryStatusFile)); return err == nil })
	if _, err := os.Stat(leak); !os.IsNotExist(err) {
		t.Error("the leaked temp file was not swept")
	}
	seedInterrupted(t, jnl)
	pub.Kick()
	waitFor(t, func() bool {
		f, err := ReadRecoveryFile(filepath.Join(dir, RecoveryStatusFile))
		return err == nil && f.State == server.RecoveryRequiredState && len(f.JournalIDs) == 1
	})
	cancel()
	<-done
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

// failingBin is a docker stand-in that records any call and fails.
func failingBin(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "called")
	bin := filepath.Join(dir, "docker")
	script := "#!/bin/sh\ntouch " + marker + "\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { // #nosec G306 -- test fixture
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := os.Stat(marker); err == nil {
			t.Error("the recovery snapshot called docker")
		}
	})
	return bin
}

// Codex review of #2186: under systemd the warnings reach the journal at
// warning priority (the "<4>" prefix journald parses), one line each.
func TestWriteWarn_JournalPriority(t *testing.T) {
	var b strings.Builder
	called := false
	fallback := func(string, ...interface{}) { called = true }
	writeWarn(&b, true, fallback, "culvert-maint: WARNING op=%q", "a\nb")
	if got := b.String(); got != "<4>culvert-maint: WARNING op=\"a\\nb\"\n" || called {
		t.Errorf("journal line = %q (fallback %v), want one <4>-prefixed line", got, called)
	}
	b.Reset()
	writeWarn(&b, true, fallback, "x %s", "line1\nline2")
	if got := b.String(); got != "<4>x line1 line2\n" {
		t.Errorf("multi-line value = %q, want one line", got)
	}
	b.Reset()
	writeWarn(&b, false, fallback, "plain")
	if b.Len() != 0 || !called {
		t.Errorf("outside the journal: wrote %q, fallback %v; want the ordinary logger", b.String(), called)
	}
}

// Every snapshot takes its one reconcile view before it lists the journal
// (frozenReconcile): the other order can report a record a later pass already
// retired as recovery_required.
func TestSnapshots_FreezeTheTrackerBeforeTheJournal(t *testing.T) {
	p, jnl := providerWithJournal(t)
	seedInterrupted(t, jnl)
	p.WithReconcile(server.NewReconcileTracker())
	var order []string
	traceSnapshot = func(view string) { order = append(order, view) }
	t.Cleanup(func() { traceSnapshot = func(string) {} })

	_ = p.RecoverySnapshot()
	if got := strings.Join(order, ","); got != "tracker,journal" {
		t.Fatalf("RecoverySnapshot views = %s, want tracker,journal", got)
	}
	order = nil
	if _, err := p.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(order, ","); got != "tracker,journal" {
		t.Fatalf("Snapshot views = %s, want tracker,journal", got)
	}
}
