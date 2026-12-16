package gatealert

import (
	"strconv"
	"sync"
	"time"
)

// ClearFor is how long a condition must stay clear before its recovery is
// paged.
const ClearFor = 10 * time.Minute

// Events.
const (
	EventNotAncestry   = "publication_gate_not_ancestry"
	EventContradiction = "publication_gate_contradiction"
	EventRecovered     = "publication_gate_recovered"
)

// Hysteresis is one aggregate condition's alert state.
type Hysteresis struct {
	active     bool
	clearSince time.Time // when it was last seen clear while active; zero while present
}

// Active reports whether the condition has been paged and not yet recovered.
func (h *Hysteresis) Active() bool { return h.active }

// Step folds whether the condition is present at now. It pages on entering
// the condition when the page is deliverable (otherwise the condition stays
// unpaged and the next step tries again) and recovers only once it has stayed
// clear for clearFor.
func (h *Hysteresis) Step(present, deliverable bool, now time.Time, clearFor time.Duration) (page, recovered bool) {
	switch {
	case present && !h.active:
		if !deliverable {
			return false, false
		}
		h.active, h.clearSince = true, time.Time{}
		return true, false
	case present:
		h.clearSince = time.Time{}
	case !h.active:
	case h.clearSince.IsZero():
		h.clearSince = now
	case now.Sub(h.clearSince) >= clearFor:
		h.active, h.clearSince = false, time.Time{}
		return false, true
	}
	return false, false
}

// Counts are the nodes in each condition, among those the application counts
// as fresh.
type Counts struct {
	NotAncestry   int
	Contradiction int
}

// Alert is one page or recovery to dispatch.
type Alert struct {
	Event  string
	Detail string
}

// Engine holds the conditions' alert states. The zero value is ready; it is
// safe for concurrent use.
type Engine struct {
	mu            sync.Mutex
	notAncestry   Hysteresis
	contradiction Hysteresis
}

// Active reports whether event's condition has been paged and not yet
// recovered (false for an event this engine does not page).
func (e *Engine) Active(event string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch event {
	case EventNotAncestry:
		return e.notAncestry.Active()
	case EventContradiction:
		return e.contradiction.Active()
	}
	return false
}

// Evaluate folds counts at now into the alert states and returns the pages
// and recoveries to dispatch. subscribed reports whether an event's page can
// reach a subscriber; it runs under the engine's lock, so it must not call
// back into the engine.
func (e *Engine) Evaluate(c Counts, now time.Time, subscribed func(event string) bool) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Alert
	out = step(out, &e.notAncestry, c.NotAncestry, now, subscribed, EventNotAncestry,
		" a validly tagged configuration version this control plane never received (commits of a previous leader that were not replicated, or a split brain)",
		"no data plane holds a tagged version this control plane never received")
	out = step(out, &e.contradiction, c.Contradiction, now, subscribed, EventContradiction,
		" a provenance tag that contradicts this control plane's ancestry record (restore from backup, memory revert, or key compromise)",
		"no data plane holds a tag that contradicts the ancestry record")
	return out
}

// step steps h with whether n nodes are in the condition and appends the page
// or recovery it produces.
func step(out []Alert, h *Hysteresis, n int, now time.Time, subscribed func(string) bool, event, what, cleared string) []Alert {
	deliverable := n > 0 && !h.active && subscribed(event)
	page, recovered := h.Step(n > 0, deliverable, now, ClearFor)
	switch {
	case page:
		return append(out, Alert{Event: event, Detail: plural(n, "data plane holds", "data planes hold") + what})
	case recovered:
		return append(out, Alert{Event: EventRecovered,
			Detail: cleared + " (clear for " + strconv.Itoa(int(ClearFor/time.Minute)) + " minutes): " + event})
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
