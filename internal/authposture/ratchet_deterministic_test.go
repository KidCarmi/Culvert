package authposture

// Deterministic fixtures for ratchet paths whose coverage depended on the
// scheduler (equivalence-audit "pin each with an isolated test").
//
// establish's re-check under r.mu (`if wasEstablished && !r.unsynced.Load()
// { return false, nil }`) runs only when a caller passed the lock-free fast
// path while the marker was still unsynced and, by the time it acquired the
// lock, a concurrent Establish had completed the pending write.
// TestRatchet_ConcurrentEstablish races 16 activations, so whether any of them
// lands in that window was a matter of luck. The fixture below builds the
// window on purpose: the repairing Establish is held inside the marker write
// (holding r.mu), and the second caller is released only once it is parked
// on r.mu.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type establishResult struct {
	changed bool
	err     error
}

// waitParkedOnRatchetLock returns once some goroutine is inside establish's
// r.mu.Lock(). Such a goroutine has necessarily already evaluated the
// lock-free fast path; this is a condition wait on observable state, not a
// timing guess.
func waitParkedOnRatchetLock(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	buf := make([]byte, 1<<20)
	for time.Now().Before(deadline) {
		n := runtime.Stack(buf, true)
		for _, g := range strings.Split(string(buf[:n]), "\n\n") {
			if strings.Contains(g, "(*Ratchet).establish") && strings.Contains(g, "(*Mutex).Lock") {
				return
			}
		}
		runtime.Gosched()
	}
	t.Fatal("the second Establish never reached the ratchet lock")
}

// Pins ratchet.go establish's re-check under the lock: an Establish that
// passed the fast path while the marker was unsynced must, once a concurrent
// Establish has completed the write, return (false, nil) WITHOUT writing the
// marker again, and the origin recorded by the fail-closed activation is kept.
func TestRatchet_EstablishRecheckSeesConcurrentRepair(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker.json")
	var writes atomic.Int32
	repairEntered := make(chan struct{})
	release := make(chan struct{})
	write := func(p string, data []byte, perm fs.FileMode) error {
		switch writes.Add(1) {
		case 1:
			return errors.New("disk full") // the fail-closed activation's write
		case 2:
			close(repairEntered) // the repairing Establish now holds r.mu
			<-release
		}
		return os.WriteFile(p, data, perm)
	}
	var r Ratchet
	if got, err := r.Open(path, write, nil); got != OutcomeMissing || err != nil {
		t.Fatalf("Open = (%d, %v), want missing", got, err)
	}
	if changed, err := r.EstablishFailClosed("startup", t0); !changed || err == nil || r.Status().Problem != ProblemNotDurable {
		t.Fatalf("precondition: fail-closed raise with an unsynced marker: changed=%v err=%v status=%+v", changed, err, r.Status())
	}

	repairDone := make(chan establishResult, 1)
	go func() {
		c, err := r.Establish("repair", t0.Add(time.Minute))
		repairDone <- establishResult{c, err}
	}()
	<-repairEntered

	lateDone := make(chan establishResult, 1)
	go func() {
		c, err := r.Establish("late", t0.Add(2*time.Minute))
		lateDone <- establishResult{c, err}
	}()
	waitParkedOnRatchetLock(t)
	close(release)

	if res := <-repairDone; !res.changed || res.err != nil {
		t.Fatalf("repairing Establish: changed=%v err=%v, want true/nil", res.changed, res.err)
	}
	if res := <-lateDone; res.changed || res.err != nil {
		t.Fatalf("late Establish after the repair: changed=%v err=%v, want false/nil (nothing left to sync)", res.changed, res.err)
	}
	if n := writes.Load(); n != 2 {
		t.Fatalf("marker written %d times, want 2: the late caller must not rewrite a synced marker", n)
	}
	st := r.Status()
	if !st.Established || st.Problem != "" || st.By != "startup" || st.Since != t0.Format(time.RFC3339) {
		t.Fatalf("status after repair = %+v, want established, durable, origin startup@%s", st, t0.Format(time.RFC3339))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if rec, err := Decode(data); err != nil || !rec.Established || rec.By != "startup" {
		t.Fatalf("marker = %+v (%v), want the established record with the original origin", rec, err)
	}
}
