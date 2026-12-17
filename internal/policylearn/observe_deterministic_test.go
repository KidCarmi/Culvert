package policylearn

// Deterministic fixture for an admission path whose coverage depended on the
// scheduler (equivalence-audit "pin each with an isolated test").
//
// admitObservation's uncaptured-observation `if e.closed.Load()` refusal is
// reached only by a producer that read the learning gate ON and then read the
// closed flag SET: Close turns the gate off and sets the flag back to back, so
// the producer has to be descheduled exactly between its two reads while
// Close runs. TestClose_ConcurrentProducersNeverStrandEvents spins producers
// against Close and hits that window on some runs only. The fixture below
// replays the interleaving's observable state directly — gate on (a session
// is Learning) and closed flag set — and issues one synchronous Observe.

import (
	"testing"
)

// Pins observe.go admitObservation's shutdown refusal for an observation that
// carries no captured window: once the drain is exiting, the producer must
// refuse HERE (no enqueue into an abandoned channel), count the loss as a
// global drop, and deregister so Close's producer wait cannot hang.
func TestObserve_ClosedAfterGateReadRefusedAndCounted(t *testing.T) {
	clk := newTestClock()
	e := newTestEngine(t, t.TempDir(), clk, nil)
	t.Cleanup(func() { _ = e.Close() })
	if _, err := e.StartSession("op"); err != nil {
		t.Fatal(err)
	}
	if !e.learningActive.Load() {
		t.Fatal("precondition: a Learning session must turn the gate on")
	}

	// The producer read the gate before Close turned it off; Close's flag
	// store is what it observes next.
	e.closed.Store(true)

	before := e.ObservationStats()
	queued := len(e.tr.ch)
	e.Observe(Observation{Subject: "alice", AuthSource: "idp", Host: "code.example", Method: "GET", Status: "OK"})
	st := e.ObservationStats()

	if st.Dropped != before.Dropped+1 {
		t.Fatalf("closed-transport refusal not counted: dropped %d -> %d, want +1", before.Dropped, st.Dropped)
	}
	if st.Accepted != before.Accepted || len(e.tr.ch) != queued {
		t.Fatalf("observation enqueued into a closing transport: accepted %d -> %d, queued %d -> %d",
			before.Accepted, st.Accepted, queued, len(e.tr.ch))
	}
	if n := e.tr.producers.Load(); n != 0 {
		t.Fatalf("refused producer left registered (count %d): Close would wait on it forever", n)
	}
}
