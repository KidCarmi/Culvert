package main

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/supportupload"
)

// support_upload_chunk_bound_chaos140_test.go — CHAOS-140.
//
// Two properties of one upload attempt:
//
//  1. what the TAC gateway is allowed to make this node ALLOCATE. The gateway's
//     :init chunk_size reached make([]byte, n) with a floor at <= 0 and no
//     ceiling, while every other value in its responses is bounded or verified.
//  2. what a FAULT in that attempt costs. A panic unwound past
//     finishUploadDrain's saveUploadQueueEntry, so the attempt's outcome was
//     never written: the entry stayed `queued attempts=0`, stayed due, and
//     panicked again on every 30 s tick for the life of the process.

// chunkGateway is an uploadTransport whose advertised chunk size the test
// chooses, and which records the chunk lengths it was actually sent.
type chunkGateway struct {
	advertise int64
	received  []byte
	chunkLens []int
	initCalls int
}

func (g *chunkGateway) Init(_ context.Context, _ supportupload.Meta) (uploadID string, chunkSize int64, err error) {
	g.initCalls++
	return "sess-140", g.advertise, nil
}

func (g *chunkGateway) Status(_ context.Context, _ string) (int64, error) {
	return int64(len(g.received)), nil
}

func (g *chunkGateway) PutChunk(_ context.Context, _ string, offset int64, chunk []byte) (int64, error) {
	if int(offset) != len(g.received) {
		return 0, errors.New("non-contiguous offset")
	}
	g.received = append(g.received, chunk...)
	g.chunkLens = append(g.chunkLens, len(chunk))
	return int64(len(g.received)), nil
}

func (g *chunkGateway) Complete(_ context.Context, _, sha string) (supportupload.Receipt, error) {
	return supportupload.Receipt{BundleSHA256: sha, ReceivedAt: "2026-12-11T00:00:00Z", Sig: "sig-140"}, nil
}

// pinUploadAnomalyCounters pins both anomaly counters to a known base and
// restores them, because they are process globals and -shuffle can place any
// other test that touches them anywhere.
func pinUploadAnomalyCounters(t *testing.T) {
	t.Helper()
	prevChunk, prevPanics := supportUploadChunkClamped.Load(), supportUploadAttemptPanics.Load()
	supportUploadChunkClamped.Store(0)
	supportUploadAttemptPanics.Store(0)
	t.Cleanup(func() {
		supportUploadChunkClamped.Store(prevChunk)
		supportUploadAttemptPanics.Store(prevPanics)
	})
}

// ── limb 1: the gateway does not size our allocation ────────────────────────

// TestCHAOS140_GatewayChunkSizeDoesNotSizeOurAllocation is the reproduction.
// TotalAlloc is cumulative and monotonic, so its delta across the transfer is
// an exact count of the bytes the transfer asked the allocator for, independent
// of GC timing and of whether the pages were ever faulted in. Before the bound,
// a 12-byte bundle against an advertised 1 GiB measured 1,073,741,968 bytes.
func TestCHAOS140_GatewayChunkSizeDoesNotSizeOurAllocation(t *testing.T) {
	pinUploadAnomalyCounters(t)
	const advertised = 1 << 30
	payload := []byte("twelve bytes")
	g := &chunkGateway{advertise: advertised}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	rec, _, err := transferSealed(context.Background(), g,
		supportupload.Meta{BundleID: "csb_alloc", BundleSHA256: "hash-140"}, "",
		newUploadReaderAt140(payload), int64(len(payload)))
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("transferSealed: %v", err)
	}
	if rec == nil {
		t.Fatal("no receipt")
	}
	const ceiling = 1 << 20
	if delta := after.TotalAlloc - before.TotalAlloc; delta > ceiling {
		t.Fatalf("a %d-byte bundle allocated %d bytes against an advertised chunk_size of %d; want under %d",
			len(payload), delta, advertised, ceiling)
	}
	if !bytes.Equal(g.received, payload) {
		t.Fatalf("gateway assembled %q, want %q", g.received, payload)
	}
	if got := supportUploadChunkClamped.Load(); got != 1 {
		t.Fatalf("chunk-clamped counter = %d, want 1 — a correction that is not counted is a correction an operator cannot see", got)
	}
}

// TestCHAOS140_AbsurdGatewayChunkSizeIsNotFatal pins the other end of the input
// range: a value past the allocator's own limit raised
// "makeslice: len out of range" out of transferSealed.
func TestCHAOS140_AbsurdGatewayChunkSizeIsNotFatal(t *testing.T) {
	pinUploadAnomalyCounters(t)
	payload := []byte("x")
	g := &chunkGateway{advertise: 1 << 62}
	defer func() {
		if v := recover(); v != nil {
			t.Fatalf("transferSealed panicked on a gateway-advertised chunk_size: %v", v)
		}
	}()
	rec, _, err := transferSealed(context.Background(), g,
		supportupload.Meta{BundleID: "csb_absurd", BundleSHA256: "hash-140"}, "",
		newUploadReaderAt140(payload), int64(len(payload)))
	if err != nil {
		t.Fatalf("transferSealed: %v", err)
	}
	if rec == nil {
		t.Fatal("no receipt")
	}
	if got := supportUploadChunkClamped.Load(); got != 1 {
		t.Fatalf("chunk-clamped counter = %d, want 1", got)
	}
}

// TestCHAOS140_OrdinaryChunkSizeIsNeitherClampedNorChanged is the negative
// control that matters: the bound must not alter a well-behaved transfer, and
// must not report an anomaly for one. A multi-chunk transfer is used so the
// loop's step is exercised rather than a single whole-bundle write.
func TestCHAOS140_OrdinaryChunkSizeIsNeitherClampedNorChanged(t *testing.T) {
	pinUploadAnomalyCounters(t)
	payload := []byte("culvert-encrypted-bundle-payload-abcdefghij") // 43 bytes
	g := &chunkGateway{advertise: 8}
	rec, id, err := transferSealed(context.Background(), g,
		supportupload.Meta{BundleID: "csb_ok", BundleSHA256: "hash-140"}, "",
		newUploadReaderAt140(payload), int64(len(payload)))
	if err != nil {
		t.Fatalf("transferSealed: %v", err)
	}
	if rec == nil || id != "sess-140" {
		t.Fatalf("receipt=%v id=%q", rec, id)
	}
	if !bytes.Equal(g.received, payload) {
		t.Fatalf("gateway assembled %q, want %q", g.received, payload)
	}
	wantLens := []int{8, 8, 8, 8, 8, 3}
	if len(g.chunkLens) != len(wantLens) {
		t.Fatalf("chunk lengths = %v, want %v", g.chunkLens, wantLens)
	}
	for i := range wantLens {
		if g.chunkLens[i] != wantLens[i] {
			t.Fatalf("chunk lengths = %v, want %v", g.chunkLens, wantLens)
		}
	}
	if got := supportUploadChunkClamped.Load(); got != 0 {
		t.Fatalf("chunk-clamped counter = %d for an ordinary chunk size, want 0", got)
	}
}

// TestCHAOS140_RightSizingASmallBundleIsNotAnAnomaly separates the two
// corrections BoundChunkSize applies. The default 4 MiB for a 12-byte bundle is
// right-sizing and says nothing about the gateway, so it must not be counted —
// otherwise the counter fires on every small bundle and means nothing.
func TestCHAOS140_RightSizingASmallBundleIsNotAnAnomaly(t *testing.T) {
	pinUploadAnomalyCounters(t)
	payload := []byte("twelve bytes")
	g := &chunkGateway{advertise: 0} // the gateway pins no size → the default
	if _, _, err := transferSealed(context.Background(), g,
		supportupload.Meta{BundleID: "csb_small", BundleSHA256: "hash-140"}, "",
		newUploadReaderAt140(payload), int64(len(payload))); err != nil {
		t.Fatalf("transferSealed: %v", err)
	}
	if len(g.chunkLens) != 1 || g.chunkLens[0] != len(payload) {
		t.Fatalf("chunk lengths = %v, want one %d-byte chunk", g.chunkLens, len(payload))
	}
	if got := supportUploadChunkClamped.Load(); got != 0 {
		t.Fatalf("chunk-clamped counter = %d for right-sizing, want 0", got)
	}
}

// TestCHAOS140_ResumePathKeepsItsOwnChunkSize is a regression control: the
// resume branch never consulted the gateway for a size and must not start.
func TestCHAOS140_ResumePathKeepsItsOwnChunkSize(t *testing.T) {
	pinUploadAnomalyCounters(t)
	payload := []byte("resumed-bundle-bytes")
	g := &chunkGateway{advertise: 1 << 62} // would be fatal if it were consulted
	rec, id, err := transferSealed(context.Background(), g,
		supportupload.Meta{BundleID: "csb_resume", BundleSHA256: "hash-140"}, "sess-prior",
		newUploadReaderAt140(payload), int64(len(payload)))
	if err != nil {
		t.Fatalf("transferSealed: %v", err)
	}
	if rec == nil || id != "sess-prior" {
		t.Fatalf("receipt=%v id=%q, want the prior session kept", rec, id)
	}
	if g.initCalls != 0 {
		t.Fatalf("Init called %d times on a resume, want 0", g.initCalls)
	}
	if got := supportUploadChunkClamped.Load(); got != 0 {
		t.Fatalf("chunk-clamped counter = %d on the resume path, want 0", got)
	}
}

// ── limb 2: a faulting attempt is charged to the retry ladder ───────────────

// TestCHAOS140_PanickingAttemptChargesTheRetryLadder is the second
// reproduction. Before containment, three consecutive guarded ticks each left
// the entry at `queued attempts=0 next_retry_at=0` — still due, so the fault
// repeated for the life of the process and the attempt cap could never trip.
func TestCHAOS140_PanickingAttemptChargesTheRetryLadder(t *testing.T) {
	withTempUploadDir(t)
	enableUploadForTest(t)
	pinUploadAnomalyCounters(t)
	resetCrashGuardStateForTest()
	t.Cleanup(resetCrashGuardStateForTest)

	id := csbID("pan")
	now := time.Now()
	if _, err := enqueueUpload(id, "CASE-140", "", "hash-140", now); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	panicking := func(_ context.Context, _ uploadQueueEntry) (*supportupload.Receipt, string, error) {
		panic("the attempt exploded")
	}

	if panicked := runGuarded("chaos140", func() { drainDueUploads(context.Background(), panicking) }); panicked {
		t.Fatal("the panic escaped the entry and reached the tick guard")
	}

	e, ok := loadQueueEntryForTest(t, id)
	if !ok {
		t.Fatal("entry vanished")
	}
	if e.State != uploadStateQueued {
		t.Fatalf("state = %q, want %q", e.State, uploadStateQueued)
	}
	if e.Attempts != 1 {
		t.Fatalf("attempts = %d, want 1 — an attempt that is not charged can never reach the cap", e.Attempts)
	}
	if e.NextRetryAt <= now.Unix() {
		t.Fatalf("next_retry_at = %d (now %d): a faulting attempt must back off, not be due again immediately",
			e.NextRetryAt, now.Unix())
	}
	if !strings.Contains(e.LastError, "panicked") {
		t.Fatalf("last_error = %q, want the panic named so an operator can see the cause", e.LastError)
	}
	if due := dueUploadEntries(time.Now()); len(due) != 0 {
		t.Fatalf("%d entries still due immediately after a faulting attempt, want 0", len(due))
	}
	if got := supportUploadAttemptPanics.Load(); got != 1 {
		t.Fatalf("attempt-panic counter = %d, want 1", got)
	}
	if got := atomic.LoadInt64(&statCrashRecords); got != 1 {
		t.Fatalf("crash records = %d, want 1 — containing the panic must not lose the crash record", got)
	}
}

// TestCHAOS140_RepeatedPanicsReachTheAttemptCap pins the consequence of
// charging the ladder: the entry reaches `deferred` and stops being retried,
// which is what makes the loop terminate at all.
func TestCHAOS140_RepeatedPanicsReachTheAttemptCap(t *testing.T) {
	withTempUploadDir(t)
	enableUploadForTest(t)
	pinUploadAnomalyCounters(t)
	resetCrashGuardStateForTest()
	t.Cleanup(resetCrashGuardStateForTest)

	id := csbID("cap")
	if _, err := enqueueUpload(id, "CASE-140", "", "hash-140", time.Now()); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	panicking := func(_ context.Context, _ uploadQueueEntry) (*supportupload.Receipt, string, error) {
		panic("still exploding")
	}
	// Drive the attempts directly: dueUploadEntries honours the backoff this
	// round installed, so walking ticks would mean sleeping through it.
	for i := 0; i < maxUploadAttempts; i++ {
		e, ok := loadQueueEntryForTest(t, id)
		if !ok {
			t.Fatalf("attempt %d: entry vanished", i+1)
		}
		finishUploadDrain(context.Background(), e, panicking)
	}
	e, ok := loadQueueEntryForTest(t, id)
	if !ok {
		t.Fatal("entry vanished")
	}
	if e.Attempts != maxUploadAttempts {
		t.Fatalf("attempts = %d, want %d", e.Attempts, maxUploadAttempts)
	}
	if e.State != uploadStateDeferred {
		t.Fatalf("state = %q after %d faulting attempts, want %q", e.State, maxUploadAttempts, uploadStateDeferred)
	}
	if e.NextRetryAt != 0 {
		t.Fatalf("next_retry_at = %d on a deferred entry, want 0", e.NextRetryAt)
	}
	if got := supportUploadAttemptPanics.Load(); got != int64(maxUploadAttempts) {
		t.Fatalf("attempt-panic counter = %d, want %d", got, maxUploadAttempts)
	}
}

// TestCHAOS140_OrdinaryTransientErrorIsUnchanged is the negative control for
// the containment: wrapping the attempt must not alter the error path it was
// built around, and must not count a panic that did not happen.
func TestCHAOS140_OrdinaryTransientErrorIsUnchanged(t *testing.T) {
	withTempUploadDir(t)
	enableUploadForTest(t)
	pinUploadAnomalyCounters(t)

	id := csbID("tra")
	now := time.Now()
	if _, err := enqueueUpload(id, "CASE-140", "", "hash-140", now); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	failing := func(_ context.Context, _ uploadQueueEntry) (*supportupload.Receipt, string, error) {
		return nil, "sess-kept", errors.New("connection reset")
	}
	e, _ := loadQueueEntryForTest(t, id)
	finishUploadDrain(context.Background(), e, failing)

	got, ok := loadQueueEntryForTest(t, id)
	if !ok {
		t.Fatal("entry vanished")
	}
	if got.State != uploadStateQueued || got.Attempts != 1 {
		t.Fatalf("state=%q attempts=%d, want queued/1", got.State, got.Attempts)
	}
	if got.UploadID != "sess-kept" {
		t.Fatalf("upload_id = %q, want the resume point kept on a transient failure", got.UploadID)
	}
	if !strings.Contains(got.LastError, "connection reset") {
		t.Fatalf("last_error = %q, want the transport error verbatim", got.LastError)
	}
	if n := supportUploadAttemptPanics.Load(); n != 0 {
		t.Fatalf("attempt-panic counter = %d for an ordinary error, want 0", n)
	}
}

// TestCHAOS140_SuccessfulTransferIsUnchanged is the other negative control: the
// containment wrapper sits on the success path too.
func TestCHAOS140_SuccessfulTransferIsUnchanged(t *testing.T) {
	withTempUploadDir(t)
	enableUploadForTest(t)
	pinUploadAnomalyCounters(t)

	id := csbID("okk")
	if _, err := enqueueUpload(id, "CASE-140", "", "hash-140", time.Now()); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	ok1 := func(_ context.Context, _ uploadQueueEntry) (*supportupload.Receipt, string, error) {
		return &supportupload.Receipt{BundleSHA256: "hash-140", Sig: "sig-140"}, "sess-done", nil
	}
	e, _ := loadQueueEntryForTest(t, id)
	out := drainUploadEntryGuarded(context.Background(), e, ok1, time.Now())
	if out.State != uploadStateUploaded {
		t.Fatalf("state = %q, want %q", out.State, uploadStateUploaded)
	}
	if out.Receipt == nil || out.Receipt.Sig != "sig-140" {
		t.Fatalf("receipt = %v, want the gateway's receipt preserved", out.Receipt)
	}
	if out.Attempts != 0 || out.NextRetryAt != 0 || out.LastError != "" {
		t.Fatalf("a successful attempt recorded attempts=%d retry=%d err=%q", out.Attempts, out.NextRetryAt, out.LastError)
	}
	if n := supportUploadAttemptPanics.Load(); n != 0 {
		t.Fatalf("attempt-panic counter = %d on success, want 0", n)
	}
}

// newUploadReaderAt140 is a bytes-backed io.ReaderAt for the transfer gates.
func newUploadReaderAt140(b []byte) *bytesReaderAt140 { return &bytesReaderAt140{b: b} }

type bytesReaderAt140 struct{ b []byte }

func (r *bytesReaderAt140) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(r.b)) {
		return 0, errors.New("past end")
	}
	n := copy(p, r.b[off:])
	return n, nil
}
