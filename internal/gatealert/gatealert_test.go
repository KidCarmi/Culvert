package gatealert

import (
	"strings"
	"testing"
	"time"
)

func always(string) bool { return true }

// One page on entering; none while it flaps; recovery only after the
// condition has stayed clear for the whole clear period.
func TestHysteresis(t *testing.T) {
	var h Hysteresis
	t0 := time.Unix(1_700_000_000, 0)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	steps := []struct {
		minute          int
		present         bool
		page, recovered bool
	}{
		{0, false, false, false}, // clear and inactive: nothing
		{1, true, true, false},   // enters: one page
		{2, true, false, false},  // still present: no re-page
		{3, false, false, false}, // clear starts
		{8, true, false, false},  // flaps back before ten clear minutes: no page
		{9, false, false, false}, // clear restarts here
		{18, false, false, false},
		{19, false, false, true}, // ten clear minutes since minute 9: recovered
		{20, false, false, false},
		{21, true, true, false}, // a new episode pages again
	}
	for _, s := range steps {
		page, recovered := h.Step(s.present, true, at(s.minute), 10*time.Minute)
		if page != s.page || recovered != s.recovered {
			t.Fatalf("minute %d present %v: page %v recovered %v, want %v %v",
				s.minute, s.present, page, recovered, s.page, s.recovered)
		}
	}
}

// An undeliverable page is not latched, and a condition that clears unpaged
// sends no recovery.
func TestHysteresis_UndeliverableIsNotLatched(t *testing.T) {
	var h Hysteresis
	now := time.Unix(1_700_000_000, 0)
	if page, _ := h.Step(true, false, now, time.Minute); page || h.Active() {
		t.Fatal("an undeliverable page was latched")
	}
	if _, recovered := h.Step(false, false, now.Add(time.Hour), time.Minute); recovered {
		t.Fatal("an unpaged condition recovered")
	}
	if page, _ := h.Step(true, true, now.Add(2*time.Hour), time.Minute); !page || !h.Active() {
		t.Fatal("a deliverable page after an undeliverable one did not page")
	}
}

// Each condition pages with its count and text; an open condition is not paged
// again; one recovery per condition, only after ClearFor.
func TestEngine_PagesWithCountsAndRecovers(t *testing.T) {
	var e Engine
	now := time.Unix(1_700_000_000, 0)
	out := e.Evaluate(Counts{NotAncestry: 2}, now, always)
	if len(out) != 1 || out[0].Event != EventNotAncestry ||
		!strings.HasPrefix(out[0].Detail, "2 data planes hold a validly tagged configuration version") {
		t.Fatalf("first evaluation: %+v", out)
	}
	if !e.Active(EventNotAncestry) || e.Active(EventContradiction) {
		t.Fatal("Active does not tell the conditions apart")
	}
	out = e.Evaluate(Counts{NotAncestry: 2, Contradiction: 1}, now.Add(time.Second), always)
	if len(out) != 1 || out[0].Event != EventContradiction || !strings.HasPrefix(out[0].Detail, "1 data plane holds") {
		t.Fatalf("second evaluation: %+v", out)
	}
	if !e.Active(EventNotAncestry) || !e.Active(EventContradiction) || e.Active(EventRecovered) {
		t.Fatal("Active does not report the open conditions")
	}
	if out = e.Evaluate(Counts{}, now.Add(2*time.Second), always); len(out) != 0 {
		t.Fatalf("recovered at once: %+v", out)
	}
	if out = e.Evaluate(Counts{}, now.Add(ClearFor), always); len(out) != 0 {
		t.Fatalf("recovered before the clear period: %+v", out)
	}
	out = e.Evaluate(Counts{}, now.Add(2*time.Second+ClearFor), always)
	if len(out) != 2 || out[0].Event != EventRecovered || out[1].Event != EventRecovered ||
		!strings.HasSuffix(out[0].Detail, EventNotAncestry) || !strings.HasSuffix(out[1].Detail, EventContradiction) ||
		!strings.Contains(out[0].Detail, "(clear for 10 minutes)") {
		t.Fatalf("recovery: %+v", out)
	}
}

// A page waits for a subscriber: nothing is latched while the event has none,
// and the first evaluation after one subscribes pages. Subscription is asked
// per event.
func TestEngine_APageWaitsForASubscriber(t *testing.T) {
	var e Engine
	now := time.Unix(1_700_000_000, 0)
	var asked []string
	subscribed := map[string]bool{}
	sub := func(ev string) bool { asked = append(asked, ev); return subscribed[ev] }
	if out := e.Evaluate(Counts{NotAncestry: 1, Contradiction: 1}, now, sub); len(out) != 0 || e.Active(EventNotAncestry) {
		t.Fatalf("paged nobody, or spent the episode: %+v", out)
	}
	if strings.Join(asked, " ") != EventNotAncestry+" "+EventContradiction {
		t.Fatalf("asked %v", asked)
	}
	subscribed[EventContradiction] = true
	out := e.Evaluate(Counts{NotAncestry: 1, Contradiction: 1}, now.Add(time.Minute), sub)
	if len(out) != 1 || out[0].Event != EventContradiction || e.Active(EventNotAncestry) {
		t.Fatalf("only the subscribed condition should page: %+v", out)
	}
	// An open condition does not ask again (its page was delivered).
	asked = nil
	e.Evaluate(Counts{NotAncestry: 0, Contradiction: 1}, now.Add(2*time.Minute), sub)
	if len(asked) != 0 {
		t.Fatalf("asked %v for conditions that need no page", asked)
	}
}
