package catoverride

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestPublishRead_WaitsForDurableMutation (CLU-010): the control plane's
// capture (GetForPublish) observes only completed durable mutations. A
// durable mutation applies, persists and, when the write fails, rolls back;
// a capture between the apply and the rollback would publish a change that
// never committed (here a phantom first entry; for a delete, a wipe of the
// last one), and nothing republishes after the rollback. The write seam holds
// the mutation inside its persist while the capture runs: the capture must
// wait for the outcome and see the rolled-back state. Unfixed, it returns at
// once with the uncommitted entry.
func TestPublishRead_WaitsForDurableMutation(t *testing.T) {
	s := New()
	s.SetPathForTest(filepath.Join(t.TempDir(), "overrides.json"))
	entered := make(chan struct{})
	gate := make(chan struct{})
	released := false
	release := func() {
		if !released {
			released = true
			close(gate)
		}
	}
	prev := writeFile
	writeFile = func(string, []byte, os.FileMode) error {
		close(entered)
		<-gate
		return errors.New("injected persistence failure")
	}
	t.Cleanup(func() {
		release()
		writeFile = prev
	})

	done := make(chan error, 1)
	go func() {
		done <- func() error {
			_, err := s.ReplaceAllDurable(nil, Overrides{Tombstones: []string{"phantom.example"}}, testRevOf)
			return err
		}()
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		release()
		t.Fatal("the mutation never reached its persist")
	}
	type read struct {
		n    int
		auth bool
	}
	got := make(chan read, 1)
	go func() {
		v, auth := s.GetForPublish()
		n := 0
		if !overridesEmpty(v) {
			n = 1
		}
		got <- read{n, auth}
	}()
	var r read
	early := false
	select {
	case r = <-got:
		early = true
	case <-time.After(500 * time.Millisecond):
	}
	release()
	if err := <-done; !errors.Is(err, ErrPersist) {
		t.Fatalf("mutation with a failed persist = %v, want ErrPersist", err)
	}
	if !early {
		r = <-got
	}
	if r.n != 0 || r.auth {
		t.Errorf("the capture read %d entr(y/ies), authority %v, while a mutation whose persist then failed was in flight "+
			"(returned before the outcome: %v); it must see only the committed state (0, false)", r.n, r.auth, early)
	}
}
