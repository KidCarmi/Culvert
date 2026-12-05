package main

// ADR-0064 part D5b: aggregate alerts on classified reports, with hysteresis.

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// recordGateAlerts swaps the emission seam for a recorder and gives the test
// fresh alert state.
func recordGateAlerts(t *testing.T) func() []AlertPayload {
	t.Helper()
	origFire, origState, origSub := publicationGateAlertFire, globalPublicationGateAlerts, publicationGateSubscribed
	var mu sync.Mutex
	var got []AlertPayload
	publicationGateAlertFire = func(_ string, p AlertPayload) {
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
	}
	globalPublicationGateAlerts = &publicationGateAlerts{}
	publicationGateSubscribed = func(string) bool { return true }
	t.Cleanup(func() {
		publicationGateAlertFire, globalPublicationGateAlerts, publicationGateSubscribed = origFire, origState, origSub
	})
	return func() []AlertPayload {
		mu.Lock()
		defer mu.Unlock()
		return append([]AlertPayload(nil), got...)
	}
}

// One page on entering; none while it flaps; recovery only after the
// condition has stayed clear for the whole clear period.
func TestGateAlerts_Hysteresis(t *testing.T) {
	var h hysteresis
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
		page, recovered := h.step(s.present, true, at(s.minute), 10*time.Minute)
		if page != s.page || recovered != s.recovered {
			t.Fatalf("minute %d present %v: page %v recovered %v, want %v %v",
				s.minute, s.present, page, recovered, s.page, s.recovered)
		}
	}
}

// The evaluation pages each condition with its count, counts only nodes that
// reported within the freshness window, and pages recovery after the clear
// period.
func TestGateAlerts_EvaluatePagesWithCountsAndRecovers(t *testing.T) {
	got := recordGateAlerts(t)
	now := time.Unix(1_700_000_000, 0)
	tab := &dpClassTable{entries: map[string]dpClassEntry{
		"a":     {Class: classNotAncestry, Seen: now},
		"b":     {Class: classNotAncestry, Seen: now.Add(-time.Minute)},
		"stale": {Class: classContradiction, Seen: now.Add(-publicationGateAlertFresh - time.Second)},
		"c":     {Class: classTrusted, Seen: now},
	}}
	a := globalPublicationGateAlerts
	a.evaluate(tab, now)
	alerts := got()
	if len(alerts) != 1 || alerts[0].Event != alertGateNotAncestry ||
		!strings.HasPrefix(alerts[0].Detail, "2 data planes hold a validly tagged configuration version") {
		t.Fatalf("first evaluation: %+v", alerts)
	}

	// A fresh contradiction pages its own condition; the open one is not
	// paged again.
	tab.entries["stale"] = dpClassEntry{Class: classContradiction, Seen: now}
	a.evaluate(tab, now.Add(time.Second))
	alerts = got()
	if len(alerts) != 2 || alerts[1].Event != alertGateContradiction || !strings.HasPrefix(alerts[1].Detail, "1 data plane holds") {
		t.Fatalf("second evaluation: %+v", alerts)
	}

	// Everything goes trusted: nothing until ten clear minutes, then one
	// recovery per condition.
	for id := range tab.entries {
		tab.entries[id] = dpClassEntry{Class: classTrusted, Seen: now}
	}
	a.evaluate(tab, now.Add(2*time.Second))
	a.evaluate(tab, now.Add(publicationGateAlertClear))
	if n := len(got()); n != 2 {
		t.Fatalf("recovered before the clear period: %+v", got()[2:])
	}
	a.evaluate(tab, now.Add(2*time.Second+publicationGateAlertClear))
	alerts = got()
	if len(alerts) != 4 || alerts[2].Event != alertGateRecovered || alerts[3].Event != alertGateRecovered ||
		!strings.Contains(alerts[2].Detail+alerts[3].Detail, alertGateNotAncestry) ||
		!strings.Contains(alerts[2].Detail+alerts[3].Detail, alertGateContradiction) {
		t.Fatalf("recovery: %+v", alerts)
	}
}

// A node that stops reporting stops holding the condition open.
func TestGateAlerts_AStaleNodeLetsTheConditionClear(t *testing.T) {
	got := recordGateAlerts(t)
	now := time.Unix(1_700_000_000, 0)
	tab := &dpClassTable{entries: map[string]dpClassEntry{"gone": {Class: classNotAncestry, Seen: now}}}
	a := globalPublicationGateAlerts
	a.evaluate(tab, now)
	a.evaluate(tab, now.Add(publicationGateAlertFresh+time.Second)) // clear starts
	a.evaluate(tab, now.Add(publicationGateAlertFresh+time.Second+publicationGateAlertClear))
	alerts := got()
	if len(alerts) != 2 || alerts[0].Event != alertGateNotAncestry || alerts[1].Event != alertGateRecovered {
		t.Fatalf("alerts %+v", alerts)
	}
}

// The report path evaluates at most once per interval.
func TestGateAlerts_TheReportPathIsRateLimited(t *testing.T) {
	recordGateAlerts(t)
	a := globalPublicationGateAlerts
	tab := &dpClassTable{entries: map[string]dpClassEntry{}}
	now := time.Unix(1_700_000_000, 0)
	a.maybeEvaluate(tab, now)
	if a.lastEval.Load() != now.UnixNano() {
		t.Fatal("the first report did not evaluate")
	}
	a.maybeEvaluate(tab, now.Add(publicationGateAlertEvery-time.Nanosecond))
	if a.lastEval.Load() != now.UnixNano() {
		t.Fatal("a report within the interval evaluated again")
	}
	later := now.Add(publicationGateAlertEvery)
	a.maybeEvaluate(tab, later)
	if a.lastEval.Load() != later.UnixNano() {
		t.Fatal("a report after the interval did not evaluate")
	}
}

// waitGateAlerts waits for n alerts from the evaluation goroutine.
func waitGateAlerts(t *testing.T, got func() []AlertPayload, n int) []AlertPayload {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(got()) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	return got()
}

// End to end: a report classified not ancestry pages, from the report path.
func TestGateAlerts_AReportPages(t *testing.T) {
	got := recordGateAlerts(t)
	freshDPClassTable(t)
	ring := testRing(t, 9, 90)
	holdSigningRing(t, ring)
	setupDeltaStore(t)
	orig := clusterInsecure
	t.Cleanup(func() { clusterInsecure = orig })
	clusterInsecure = true
	noteDataPlaneReport(deltaCtx("198.51.100.9"), "node-z", taggedReport(t, ring, lineageOf(0x61), 3))
	if alerts := waitGateAlerts(t, got, 1); len(alerts) != 1 || alerts[0].Event != alertGateNotAncestry {
		t.Fatalf("alerts %+v", alerts)
	}
}

// The status read evaluates too, so an open condition recovers without
// reports.
func TestGateAlerts_TheStatusReadEvaluates(t *testing.T) {
	got := recordGateAlerts(t)
	freshDPClassTable(t)
	globalDPClassTable.note("ip:z", dpClassEntry{Class: classContradiction, Seen: time.Now()})
	addPublicationGateStatus(map[string]any{})
	if alerts := waitGateAlerts(t, got, 1); len(alerts) != 1 || alerts[0].Event != alertGateContradiction {
		t.Fatalf("alerts %+v", alerts)
	}
}

// Every event the gate pages is subscribable from the Alerts panel (the
// source scan of TestChaos113 does not see events fired through a seam).
func TestGateAlerts_EveryEventIsSubscribableInTheGUI(t *testing.T) {
	gui := guiSubscribableEvents(t)
	for _, ev := range []string{alertGateNotAncestry, alertGateContradiction, alertGateRecovered} {
		if !gui[ev] {
			t.Errorf("%s has no Alerts-panel checkbox", ev)
		}
	}
}

// A page raised while nobody subscribes is not spent: the condition stays
// unpaged, and once a webhook subscribes the next evaluation pages it
// (Codex P2 on #2255).
func TestGateAlerts_APageWaitsForASubscriber(t *testing.T) {
	got := recordGateAlerts(t)
	subscribed := false
	publicationGateSubscribed = func(event string) bool { return subscribed && event == alertGateNotAncestry }
	now := time.Unix(1_700_000_000, 0)
	tab := &dpClassTable{entries: map[string]dpClassEntry{"a": {Class: classNotAncestry, Seen: now}}}
	a := globalPublicationGateAlerts
	a.evaluate(tab, now)
	a.evaluate(tab, now.Add(time.Minute))
	if len(got()) != 0 || a.notAncestry.active {
		t.Fatalf("paged nobody, or spent the episode: %+v active %v", got(), a.notAncestry.active)
	}
	subscribed = true
	tab.entries["a"] = dpClassEntry{Class: classNotAncestry, Seen: now.Add(2 * time.Minute)}
	a.evaluate(tab, now.Add(2*time.Minute))
	if alerts := got(); len(alerts) != 1 || alerts[0].Event != alertGateNotAncestry {
		t.Fatalf("a subscriber added during the episode was not paged: %+v", alerts)
	}

	// Never paged, never recovered: a condition that clears unpaged sends no
	// recovery.
	var h hysteresis
	if page, _ := h.step(true, false, now, time.Minute); page || h.active {
		t.Fatal("an undeliverable page was latched")
	}
	if _, recovered := h.step(false, false, now.Add(time.Hour), time.Minute); recovered {
		t.Fatal("an unpaged condition recovered")
	}
}
