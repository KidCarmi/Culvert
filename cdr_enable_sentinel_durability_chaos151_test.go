package main

// cdr_enable_sentinel_durability_chaos151_test.go — the CDR runtime-enable
// sentinel's WRITE half.
//
// THE DEFECT PINNED HERE (CHAOS-151). setCDRRuntimeEnabled created the
// sentinel with a bare os.WriteFile and removed it with a bare os.Remove.
// Straced at 8b05324 the create was one
// openat(".../cdr_enabled", O_WRONLY|O_CREAT|O_TRUNC, 0600) and a close: no
// fsync on the file, no fsync on the parent directory, no rename. So the admin
// toggle and the first-enrollment auto-enable both answered 200 as soon as the
// change reached the PAGE CACHE, while cdr_ui.go's own contract for the call
// says "setCDREnabledRuntime is durable-or-nothing".
//
// WHY THAT ONE EMPTY FILE MATTERS. On a GUI-enabled deployment — cdr.enabled
// absent from YAML and CLI, which cdrstore.go documents as the way to turn CDR
// on "without restarting Culvert" — the sentinel is the ONLY durable record of
// the operator's decision: apiCDRConfigToggle writes no config version by
// design (pinned by cdr_hygiene_no_versioning_test.go) and CDR appears nowhere
// in the rollback surface. cfg.Enabled is then load-bearing on the data path in
// the proxy's own words: cdrUnavailableFailsClosed is
// `cfg.Enabled && !cfg.CDRFailOpen()`, and safeCDRSanitize returns
// cdrPassSkipped("SKIPPED") the moment it is false. A power loss, kernel panic
// or node reboot inside the filesystem's writeback window therefore did not
// DEGRADE the fail-closed posture for a document CDR cannot scan — it deleted
// it, and every document was forwarded unsanitized with no log line, no counter
// and an audit trail still saying CDR was enabled.
//
// THE ASYMMETRY IS INSIDE THIS SUBSYSTEM. The instance registry
// (cdrstore.go, CDRInstanceRegistry.Save) and the enrollment receipts
// (cdr_enroll_receipts.go) already go through fileutil.AtomicWrite, and the
// credential staging files through fileutil.WriteFileExclusive under a comment
// on why os.WriteFile is unsafe. After the crash the registry still listed the
// enrolled instance and the receipt still said it enrolled; the single file
// that did not survive was the one that decides whether the control runs —
// exactly the "registry has entries but no client dialled" hole auto-enable
// exists to prevent.
//
// The gates below assert the shipped contract: the create goes through the
// durable-write chokepoint (content fsync, parent-directory fsync, rename over
// the target, and the CHAOS-45 observers), the unlink is fsynced but ONLY when
// something was unlinked, a failure in either direction is reported rather than
// swallowed, and §LostCreate records the stakes by modelling the create that
// never reached the journal.

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/KidCarmi/Culvert/internal/fileutil"
)

// ── helpers ─────────────────────────────────────────────────────────────────

// sentinelDir is the directory cdrRuntimeEnabledPath lives in for a test that
// called redirectSentinelToTempDir.
func sentinelDir() string { return filepath.Dir(cdrRuntimeEnabledPath) }

// writeFaultRecorder records fileutil's durable-write FAILURE notifications.
// The observer may fire from any goroutine in the test binary, so it is
// mutex-guarded for -race.
type writeFaultRecorder struct {
	mu   sync.Mutex
	seen map[string]error
}

func (r *writeFaultRecorder) note(p string, err error) {
	r.mu.Lock()
	r.seen[p] = err
	r.mu.Unlock()
}

func (r *writeFaultRecorder) failureFor(p string) (error, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	err, ok := r.seen[p]
	return err, ok
}

// observeDurableWriteFaults replaces the production failure observer for one
// test and re-arms storage_health.go's wiring on cleanup, the same way
// observeDurableWrites does for the success seam.
func observeDurableWriteFaults(t *testing.T) *writeFaultRecorder {
	t.Helper()
	rec := &writeFaultRecorder{seen: map[string]error{}}
	fileutil.SetWriteFailureObserver(rec.note)
	t.Cleanup(func() {
		fileutil.SetWriteSuccessObserver(noteStorageWriteSuccess)
		fileutil.SetWriteFailureObserver(noteStorageWriteFailure)
	})
	return rec
}

// withSentinelSyncDir swaps the parent-directory fsync seam for one test.
func withSentinelSyncDir(t *testing.T, fn func(string) error) {
	t.Helper()
	prev := cdrSentinelSyncDir
	cdrSentinelSyncDir = fn
	t.Cleanup(func() { cdrSentinelSyncDir = prev })
}

// ── §1 the create reaches the durable-write chokepoint ──────────────────────

// TestCDRSentinel_EnableRoutesThroughDurableChokepoint is the primary gate.
// A path missing from the recorder was written by something other than
// fileutil.AtomicWrite: not fsynced, not atomic against a reader, and
// invisible to storage health.
func TestCDRSentinel_EnableRoutesThroughDurableChokepoint(t *testing.T) {
	redirectSentinelToTempDir(t)
	withCleanStorageWriteHealth(t)
	rec := observeDurableWrites(t)

	if err := setCDRRuntimeEnabled(true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !rec.sawPath(cdrRuntimeEnabledPath) {
		t.Fatalf("the enable sentinel %q was not observed at the fileutil durable-write chokepoint: "+
			"the create is in the page cache only, so a crash inside the writeback window loses the "+
			"operator's decision and CDR comes back DISABLED", cdrRuntimeEnabledPath)
	}
	if !cdrRuntimeEnabled() {
		t.Fatal("cdrRuntimeEnabled() = false right after a successful enable")
	}

	// The sentinel is a regular file at 0600, and the write left no temp
	// behind in the data directory.
	info, err := os.Lstat(cdrRuntimeEnabledPath)
	if err != nil {
		t.Fatalf("lstat sentinel: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("sentinel mode = %v, want a regular file", info.Mode())
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("sentinel perm = %04o, want 0600", perm)
	}
	leftovers, _ := filepath.Glob(filepath.Join(sentinelDir(), "cdr_enabled.tmp.*"))
	if len(leftovers) != 0 {
		t.Fatalf("atomic write left temp files behind: %v", leftovers)
	}
}

// ── §2 the create replaces the target instead of writing through it ─────────

// TestCDRSentinel_EnableReplacesAPlantedSymlink pins the second half of what
// the chokepoint buys. os.WriteFile opens O_CREAT without O_EXCL or O_NOFOLLOW,
// so a symlink standing at this predictable path sent the sentinel somewhere
// the writer never chose — and a target on a tmpfs that the next boot clears
// reads back as "the operator never enabled CDR", the exact failure this round
// exists to close. AtomicWrite renames a file it created OVER the path, so the
// sentinel is a regular file in the data directory whatever stood there.
func TestCDRSentinel_EnableReplacesAPlantedSymlink(t *testing.T) {
	redirectSentinelToTempDir(t)
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Symlink(elsewhere, cdrRuntimeEnabledPath); err != nil {
		t.Fatalf("plant symlink: %v", err)
	}

	if err := setCDRRuntimeEnabled(true); err != nil {
		t.Fatalf("enable over a planted symlink: %v", err)
	}
	info, err := os.Lstat(cdrRuntimeEnabledPath)
	if err != nil {
		t.Fatalf("lstat sentinel: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("the sentinel path is still a symlink: the write followed it instead of replacing it")
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("sentinel mode = %v, want a regular file", info.Mode())
	}
	if _, err := os.Lstat(elsewhere); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the link target %q exists: the sentinel was written through the link (lstat err = %v)", elsewhere, err)
	}
}

// ── §3 a failed create reaches storage health ───────────────────────────────

// TestCDRSentinel_EnableFailureReachesStorageHealth. A data directory that has
// gone read-only or full fails this write like any other persisted store's, and
// the point of the chokepoint is that it is COUNTED there: before this round
// the failure reached only the one admin who clicked, with the storage row and
// its alert unmoved. The fault is injected as a directory standing at the
// sentinel path, which fails the rename for the same reason a full volume fails
// the write, without needing a filesystem this test can break.
func TestCDRSentinel_EnableFailureReachesStorageHealth(t *testing.T) {
	redirectSentinelToTempDir(t)
	withCleanStorageWriteHealth(t)
	rec := observeDurableWriteFaults(t)

	if err := os.MkdirAll(cdrRuntimeEnabledPath, 0o750); err != nil {
		t.Fatalf("plant directory: %v", err)
	}
	err := setCDRRuntimeEnabled(true)
	if err == nil {
		t.Fatal("enable reported success with a directory standing at the sentinel path")
	}
	if !strings.Contains(err.Error(), "write sentinel") {
		t.Fatalf("error %q does not name the failing step", err)
	}
	if _, ok := rec.failureFor(cdrRuntimeEnabledPath); !ok {
		t.Fatalf("the failed enable of %q was not reported to the durable-write failure observer: "+
			"a read-only or full data directory degrades the storage row for every other store and "+
			"not for the one file that decides whether CDR runs", cdrRuntimeEnabledPath)
	}
	if cdrRuntimeEnabled() {
		t.Fatal("cdrRuntimeEnabled() = true after a failed enable")
	}
}

// ── §4 the unlink is fsynced, and only when there was one ───────────────────

// TestCDRSentinel_DisableFsyncsTheUnlink. Losing an unlink re-enables a control
// the operator turned off — the safe direction, but a toggle whose two halves
// have different durability is an operational surprise of its own, and the
// recorded contract is that both transitions are durable.
func TestCDRSentinel_DisableFsyncsTheUnlink(t *testing.T) {
	redirectSentinelToTempDir(t)
	var synced []string
	withSentinelSyncDir(t, func(dir string) error {
		synced = append(synced, dir)
		return nil
	})

	if err := setCDRRuntimeEnabled(true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if len(synced) != 0 {
		t.Fatalf("enable called the unlink's directory fsync seam: %v (AtomicWrite owns its own)", synced)
	}
	if err := setCDRRuntimeEnabled(false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if want := []string{sentinelDir()}; len(synced) != 1 || synced[0] != want[0] {
		t.Fatalf("directory fsync after the unlink = %v, want %v", synced, want)
	}
	if cdrRuntimeEnabled() {
		t.Fatal("cdrRuntimeEnabled() = true after disable")
	}

	// NEGATIVE CONTROL: disabling an already-disabled node changed nothing,
	// so there is nothing to make durable and no directory to open. The
	// idempotent no-op apiCDRConfigToggle documents must stay a no-op.
	if err := setCDRRuntimeEnabled(false); err != nil {
		t.Fatalf("second disable: %v", err)
	}
	if len(synced) != 1 {
		t.Fatalf("an already-absent sentinel fsynced its directory: %v", synced)
	}
}

// TestCDRSentinel_DisableReportsAnUnsyncableDirectory. The fsync is the only
// durability this transition gets, so its failure is REPORTED rather than
// swallowed — and because setCDREnabledRuntime stops on that error, the running
// process keeps CDR ENABLED, the stricter of the two postures, instead of
// diverging from the state the next boot will read.
func TestCDRSentinel_DisableReportsAnUnsyncableDirectory(t *testing.T) {
	redirectSentinelToTempDir(t)
	// setCDREnabledRuntime writes cdrActiveCfg, a process global this suite
	// shares; withActiveCDRConfig snapshots and restores it so a shuffled
	// sibling does not inherit an enabled CDR from this test.
	withActiveCDRConfig(t, CDRConfig{})
	injected := errors.New("injected directory fsync fault")
	withSentinelSyncDir(t, func(string) error { return injected })

	if err := setCDREnabledRuntime(true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !cdrActiveConfig().Enabled {
		t.Fatal("cdrActiveCfg.Enabled = false after a successful enable")
	}
	err := setCDREnabledRuntime(false)
	if !errors.Is(err, injected) {
		t.Fatalf("disable error = %v, want it to wrap the directory fsync fault", err)
	}
	if !strings.Contains(err.Error(), "sync sentinel directory") {
		t.Fatalf("error %q does not name the failing step", err)
	}
	if !cdrActiveConfig().Enabled {
		t.Fatal("a disable whose durability could not be confirmed still flipped cfg.Enabled off: " +
			"the process must keep the posture it can account for")
	}
}

// ── §5 the stakes: what a lost create costs ─────────────────────────────────

// TestCDRSentinel_LostCreateVoidsTheFailClosedPosture models the create that
// never reached the journal — the file is simply not there at the next boot —
// and walks the production decision functions with the config loadCDR would
// build from it. It asserts no new behavior; it records WHY the durability
// above is worth a round. A fail_mode: closed deployment that believes CDR is
// on does not refuse the document it cannot scan: it forwards it, and the
// counter an operator would alert on never moves.
func TestCDRSentinel_LostCreateVoidsTheFailClosedPosture(t *testing.T) {
	redirectSentinelToTempDir(t)
	if err := setCDRRuntimeEnabled(true); err != nil {
		t.Fatalf("enable: %v", err)
	}

	// loadCDR's own merge: the sentinel is the override that takes priority
	// over YAML/CLI, which on a GUI-enabled deployment carry nothing.
	cfg := CDRConfig{FailMode: "closed"}
	if cdrRuntimeEnabled() {
		cfg.Enabled = true
	}
	if !cdrUnavailableFailsClosed(cfg) {
		t.Fatal("with the sentinel present, an unscannable document must fail CLOSED")
	}
	if got := cdrUnavailableOutcome(cfg); got.Outcome != cdrBlock {
		t.Fatalf("outcome with the sentinel present = %v/%s, want a block", got.Outcome, got.Status)
	}

	// The crash: the toggle answered 200, the audit entry was written, and
	// the directory entry was never journalled.
	if err := os.Remove(cdrRuntimeEnabledPath); err != nil {
		t.Fatalf("model the lost create: %v", err)
	}

	lost := CDRConfig{FailMode: "closed"}
	if cdrRuntimeEnabled() {
		lost.Enabled = true
	}
	if lost.Enabled {
		t.Fatal("the sentinel is gone but cdrRuntimeEnabled() still reports true")
	}
	if cdrUnavailableFailsClosed(lost) {
		t.Fatal("fail-closed survived the lost sentinel")
	}
	before := atomic.LoadInt64(&statCDRFailClosed)
	got := cdrUnavailableOutcome(lost)
	if got.Outcome != cdrPass {
		t.Fatalf("outcome after the lost create = %v, want the pass this test exists to document", got.Outcome)
	}
	if after := atomic.LoadInt64(&statCDRFailClosed); after != before {
		t.Fatalf("culvert_cdr_fail_closed_total moved by %d: the pass is SILENT, which is the point", after-before)
	}
}

// ── §6 structural wall ──────────────────────────────────────────────────────

// TestCDRSentinel_WriteHalfKeepsTheDurableChokepoint scans setCDRRuntimeEnabled
// itself, so the non-durable write cannot be reintroduced by an edit that still
// passes every behavioral gate above — the create is one function call away
// from os.WriteFile and reads innocuous there.
func TestCDRSentinel_WriteHalfKeepsTheDurableChokepoint(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "cdrstore.go", nil, 0)
	if err != nil {
		t.Fatalf("parse cdrstore.go: %v", err)
	}
	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if d, ok := d.(*ast.FuncDecl); ok && d.Recv == nil && d.Name.Name == "setCDRRuntimeEnabled" {
			fn = d
			break
		}
	}
	if fn == nil || fn.Body == nil {
		t.Fatal("setCDRRuntimeEnabled not found in cdrstore.go")
	}

	called := map[string]bool{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch f := call.Fun.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := f.X.(*ast.Ident); ok {
				called[pkg.Name+"."+f.Sel.Name] = true
			}
		case *ast.Ident:
			called[f.Name] = true
		}
		return true
	})

	for _, banned := range []string{"os.WriteFile", "os.Create", "os.OpenFile"} {
		if called[banned] {
			t.Errorf("setCDRRuntimeEnabled calls %s: the sentinel create must go through "+
				"fileutil.AtomicWrite, which is the only path that fsyncs the file AND the parent "+
				"directory, replaces rather than follows a planted symlink, and reports to storage health", banned)
		}
	}
	for _, required := range []string{"fileutil.AtomicWrite", "cdrSentinelSyncDir", "os.Remove"} {
		if !called[required] {
			t.Errorf("setCDRRuntimeEnabled no longer calls %s: %s", required, map[string]string{
				"fileutil.AtomicWrite": "the create would not be durable",
				"cdrSentinelSyncDir":   "the unlink would not be durable",
				"os.Remove":            "the disable transition is gone",
			}[required])
		}
	}
	if t.Failed() {
		t.Logf("calls found: %v", called)
	}
}
