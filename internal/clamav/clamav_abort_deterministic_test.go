package clamav

// Deterministic gates for the scan path's abort handling: watchCancel's
// close-on-cancel and abortCause's ctx annotation.
//
// Both branches were only ever executed by
// TestChaos_AbandonedScanReleasesItsSlotPromptly, which abandons a scan by
// letting a 150 ms context DEADLINE expire. ScanContext sets the socket
// deadline to that same instant, so the scan ends by whichever fires first:
// the socket deadline (the watcher never closes the conn, and ctx.Err() may
// still be nil when abortCause runs) or the context timer (both branches run).
// That made their coverage a timer race and flipped the sharded-vs-unsharded
// coverage audit. Here the scan is abandoned by explicit CANCELLATION, which
// the 30 s socket deadline cannot preempt, at a point the fake daemon
// signals, so both branches run on every execution.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

// wedgedAfterStreamClamd plays a daemon that consumes the whole INSTREAM
// request and then never replies. It signals on streamed once the zero-length
// terminator has arrived (the client is then blocked reading the response),
// and reports on peerGone how its read of the connection ended afterwards.
func wedgedAfterStreamClamd(t *testing.T) (addr string, streamed <-chan struct{}, peerGone <-chan error) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	streamedCh := make(chan struct{})
	goneCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			goneCh <- err
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		if err := consumeInstream(r); err != nil {
			goneCh <- err
			return
		}
		close(streamedCh)
		// Never reply. The next read returns only when the CLIENT closes.
		_, err = r.ReadByte()
		goneCh <- err
	}()
	return "tcp:" + ln.Addr().String(), streamedCh, goneCh
}

// consumeInstream reads "zINSTREAM\0" and length-prefixed chunks up to and
// including the zero-length terminator.
func consumeInstream(r *bufio.Reader) error {
	if _, err := r.ReadString(0); err != nil {
		return err
	}
	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n == 0 {
			return nil
		}
		if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
			return err
		}
	}
}

// TestScanContext_CancelDuringResponseReadClosesConnAndNamesTheCause proves a
// scan the caller abandons mid-read is unblocked by the watcher closing the
// connection (not by the client's 30 s deadline), and that the resulting I/O
// error carries context.Canceled so the orchestrator classifies it as OUR
// abort rather than as a daemon fault.
func TestScanContext_CancelDuringResponseReadClosesConnAndNamesTheCause(t *testing.T) {
	addr, streamed, peerGone := wedgedAfterStreamClamd(t)
	c := New(addr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		malicious bool
		err       error
	}
	done := make(chan result, 1)
	go func() {
		_, malicious, err := c.ScanContext(ctx, []byte("payload"))
		done <- result{malicious, err}
	}()

	<-streamed // the request is fully written; the client is now reading
	cancel()

	if err := <-peerGone; !errors.Is(err, io.EOF) {
		t.Errorf("daemon side ended with %v; want io.EOF from the client closing the abandoned connection", err)
	}
	res := <-done
	if res.err == nil || res.malicious {
		t.Fatalf("abandoned scan returned malicious=%v err=%v; want a non-malicious error", res.malicious, res.err)
	}
	if !errors.Is(res.err, context.Canceled) {
		t.Fatalf("err = %v; want it to wrap context.Canceled so the abort is not reported as a daemon fault", res.err)
	}
	if !strings.Contains(res.err.Error(), "clamav: read response") {
		t.Errorf("err = %v; want the underlying read failure kept in the chain", res.err)
	}
	var ne net.Error
	if errors.As(res.err, &ne) && ne.Timeout() {
		t.Errorf("err = %v is a timeout; the scan must be ended by the cancellation watcher, not the socket deadline", res.err)
	}

	// The slot came back with the scan.
	release := occupyAllSlots(t)
	release()
}

// TestAbortCause_AnnotatesOnlyAnErrorCausedByOurAbort pins abortCause's
// contract directly, including the cases that must pass the error through.
func TestAbortCause_AnnotatesOnlyAnErrorCausedByOurAbort(t *testing.T) {
	ioErr := errors.New("read tcp: use of closed network connection")
	live := context.Background()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	if got := abortCause(cancelled, nil); got != nil {
		t.Errorf("abortCause(cancelled, nil) = %v; want nil — success stays success", got)
	}
	if got := abortCause(live, ioErr); got != ioErr {
		t.Errorf("abortCause(live, ioErr) = %v; want ioErr unchanged — a live caller's failure is the daemon's", got)
	}
	ctxErr := errors.Join(errors.New("clamav: scan aborted"), context.Canceled)
	if got := abortCause(cancelled, ctxErr); got != ctxErr {
		t.Errorf("abortCause(cancelled, ctxErr) = %v; want it unchanged — it already names the cause", got)
	}

	got := abortCause(cancelled, ioErr)
	if !errors.Is(got, ioErr) || !errors.Is(got, context.Canceled) {
		t.Fatalf("abortCause(cancelled, ioErr) = %v; want both the I/O error and context.Canceled in the chain", got)
	}
}
