package runtime

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// startDrainFixture serves a plain-HTTP gateway listener whose key resolver
// holds every request inside authentication until release is closed, so a
// request can be kept in flight for as long as the test needs.
func startDrainFixture(t *testing.T) (*Listener, *blockingKeys, string) {
	t.Helper()
	k := newESKey(t, "k1")
	deps := testDeps(t, k, nil)
	bk := &blockingKeys{inner: deps.Keys, entered: make(chan struct{}, 1), release: make(chan struct{})}
	deps.Keys = bk
	cfg := gwListenerConfig(t)
	cfg.Port = 0
	l, err := newListener(cfg, deps, "drain-gw", 1)
	if err != nil {
		t.Fatalf("newListener: %v", err)
	}
	if err := l.bind(); err != nil {
		t.Fatalf("bind: %v", err)
	}
	l.serve()
	return l, bk, gwToken(k)
}

// stopWithin runs l.stop and fails the test if it does not return in time:
// stop's contract is that it never blocks shutdown forever.
func stopWithin(t *testing.T, l *Listener, ctx context.Context) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.stop(ctx)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Listener.stop did not return: a drain must never block shutdown forever")
	}
}

// TestListener_SpentDrainBudgetForceClosesAndIsCounted pins the drain-timeout
// arm of Listener.stop (listener.go: Shutdown returns an error, the remaining
// connections are force-closed and ShutdownCancels counts it).
//
// That arm used to be reached only by TestConnBudget_OneConnectionCannotFlood
// TheSharedQueue, whose cleanup passed t.Context() (already cancelled when a
// cleanup runs) and so took the arm only when its HTTP/2 connection had not yet
// gone idle: a scheduling race that made the block appear in some identical
// runs and not others (CI-REDESIGN §29). Here the in-flight request is held by
// construction, so Shutdown cannot find every connection idle on its first
// poll and the spent budget decides the outcome.
func TestListener_SpentDrainBudgetForceClosesAndIsCounted(t *testing.T) {
	l, bk, tok := startDrainFixture(t)
	var released bool
	t.Cleanup(func() {
		if !released {
			close(bk.release)
		}
	})

	reqErr := make(chan error, 1)
	go func() {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
			"http://"+l.netln.Addr().String()+gwResource,
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
		if err != nil {
			reqErr <- err
			return
		}
		req.Host = gwHost
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		reqErr <- err
	}()
	select {
	case <-bk.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the request never reached authentication: nothing is in flight")
	}
	if got := l.ctr.snapshot("", "").ShutdownCancels; got != 0 {
		t.Fatalf("precondition: ShutdownCancels = %d before stop, want 0", got)
	}

	spent, cancel := context.WithCancel(context.Background())
	cancel()
	stopWithin(t, l, spent)

	snap := l.ctr.snapshot("", "")
	if snap.ShutdownCancels != 1 {
		t.Fatalf("ShutdownCancels = %d after a stop whose drain budget was spent with a request in flight, want 1", snap.ShutdownCancels)
	}
	if snap.Phase != PhaseStopped {
		t.Fatalf("phase after a forced stop = %v, want %v", snap.Phase, PhaseStopped)
	}
	// The force-close reached the client: its request fails rather than
	// completing after the listener reported itself stopped.
	close(bk.release)
	released = true
	select {
	case err := <-reqErr:
		if err == nil {
			t.Fatal("the in-flight request completed after a forced stop: its connection was not closed")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the in-flight client never returned after its connection was force-closed")
	}
}

// Negative control: with nothing in flight, the same stop drains gracefully,
// even with a budget that is already spent, and counts no cancellation. Only
// the force-close is counted.
func TestListener_IdleStopIsNotCountedAsACancel(t *testing.T) {
	l, bk, _ := startDrainFixture(t)
	t.Cleanup(func() { close(bk.release) })

	spent, cancel := context.WithCancel(context.Background())
	cancel()
	stopWithin(t, l, spent)

	snap := l.ctr.snapshot("", "")
	if snap.ShutdownCancels != 0 {
		t.Fatalf("ShutdownCancels = %d after stopping an idle listener, want 0", snap.ShutdownCancels)
	}
	if snap.Phase != PhaseStopped {
		t.Fatalf("phase after an idle stop = %v, want %v", snap.Phase, PhaseStopped)
	}
}
