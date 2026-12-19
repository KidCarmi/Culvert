package hafailover

import (
	"sync"
	"time"
)

// MaxEvents bounds a Ring.
const MaxEvents = 64

// MaxReasonBytes bounds an Event's Reason, before the ellipsis that marks a cut.
const MaxReasonBytes = 256

// Event is one recorded HA role transition. TS is RFC3339 UTC; FromRole and
// ToRole are the low-cardinality HA role labels; Reason is a bounded internal
// descriptor (promotion trigger or self-fence cause); Epoch is the fencing
// epoch in effect at the transition (0 = legacy / no lease).
type Event struct {
	TS       string `json:"ts"`
	FromRole string `json:"from_role"`
	ToRole   string `json:"to_role"`
	Reason   string `json:"reason,omitempty"`
	Epoch    int64  `json:"epoch,omitempty"`
}

// Ring is a bounded history of transitions. It is written from failover
// goroutines and read from an HTTP handler, so every access takes the mutex.
type Ring struct {
	mu     sync.Mutex
	events []Event
}

// Record appends a transition, evicting the oldest once at capacity.
func (r *Ring) Record(fromRole, toRole, reason string, epoch int64, now time.Time) {
	if len(reason) > MaxReasonBytes {
		reason = reason[:MaxReasonBytes] + "…"
	}
	ev := Event{
		TS:       now.UTC().Format(time.RFC3339),
		FromRole: fromRole,
		ToRole:   toRole,
		Reason:   reason,
		Epoch:    epoch,
	}
	r.mu.Lock()
	r.events = append(r.events, ev)
	if len(r.events) > MaxEvents {
		// Copy the newest MaxEvents into a fresh backing array so the evicted
		// head is not pinned by the growing slice offset.
		trimmed := make([]Event, MaxEvents)
		copy(trimmed, r.events[len(r.events)-MaxEvents:])
		r.events = trimmed
	}
	r.mu.Unlock()
}

// List returns a copy of the history, newest first.
func (r *Ring) List() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Event, len(r.events))
	for i, ev := range r.events {
		out[len(r.events)-1-i] = ev
	}
	return out
}
