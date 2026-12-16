package main

// ADR-0064 part D5b: alerts on the aggregate conditions of the classified
// data-plane reports (D5a). The engine (hysteresis, latching, text) is
// internal/gatealert; this file owns its wiring: the counts from the report
// table, when evaluations run, which events have subscribers, and dispatch.
//
// A condition counts only nodes that reported within the freshness window, so
// a node that stopped polling does not keep it open. Evaluation runs off the
// report path, at most once per evaluation interval, on its own goroutine: no
// new long-lived loop, and nothing on the poll path waits for it. When no node
// reports at all, an open condition recovers at the next report or status read.

import (
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/gatealert"
)

const (
	// publicationGateAlertClear is how long a condition must stay clear before
	// its recovery is paged.
	publicationGateAlertClear = gatealert.ClearFor
	// publicationGateAlertFresh is how recently a node must have reported to
	// count toward a condition.
	publicationGateAlertFresh = 5 * time.Minute
	// publicationGateAlertEvery bounds how often the report path evaluates.
	publicationGateAlertEvery = 15 * time.Second
)

// Alert events.
const (
	alertGateNotAncestry   = gatealert.EventNotAncestry
	alertGateContradiction = gatealert.EventContradiction
	alertGateRecovered     = gatealert.EventRecovered
)

// crashComponentPublicationGateAlert labels a panic in an evaluation goroutine.
const crashComponentPublicationGateAlert = "publication_gate_alert"

// publicationGateAlertFire is the emission seam (tests swap in a recorder).
var publicationGateAlertFire = deferStartupAlert

// publicationGateSubscribed reports whether an enabled webhook subscribes to
// an event (the lock-free subscription index; a test seam). The engine latches
// a page only when it can reach a subscriber: one raised while nobody
// subscribes (the default posture, and every evaluation before the webhooks
// load) is not spent, so an operator who subscribes during the episode is
// paged at the next evaluation (the rule latchOncePerEpisodeOnDelivery
// documents).
var publicationGateSubscribed = alerts.HasSubscriber

// publicationGateAlerts is the engine and the report path's rate limit.
type publicationGateAlerts struct {
	engine gatealert.Engine
	// lastEval is the unix-nano time of the last evaluation started from the
	// report path.
	lastEval atomic.Int64
}

var globalPublicationGateAlerts = &publicationGateAlerts{}

// freshCounts counts the fresh entries per class (fresh: reported within
// publicationGateAlertFresh of now).
func (t *dpClassTable) freshCounts(now time.Time) map[reportClass]int {
	t.mu.Lock()
	defer t.mu.Unlock()
	counts := map[reportClass]int{}
	for _, e := range t.entries {
		if now.Sub(e.Seen) <= publicationGateAlertFresh {
			counts[e.Class]++
		}
	}
	return counts
}

// evaluate folds the table's fresh counts at now into the alerts and fires
// what changed through the emission seam.
func (a *publicationGateAlerts) evaluate(t *dpClassTable, now time.Time) {
	a.evaluateWith(t, now, publicationGateAlertFire, publicationGateSubscribed)
}

// evaluateWith is evaluate firing through fire, after the engine has released
// its lock.
func (a *publicationGateAlerts) evaluateWith(t *dpClassTable, now time.Time, fire func(string, AlertPayload), subscribed func(string) bool) {
	counts := t.freshCounts(now)
	out := a.engine.Evaluate(gatealert.Counts{
		NotAncestry:   counts[classNotAncestry],
		Contradiction: counts[classContradiction],
	}, now, subscribed)
	for i := range out {
		fire(out[i].Event, AlertPayload{Event: out[i].Event, Source: "publication_gate", Detail: out[i].Detail})
	}
}

// maybeEvaluate starts an evaluation at now on its own goroutine, unless one
// was started within publicationGateAlertEvery.
func (a *publicationGateAlerts) maybeEvaluate(t *dpClassTable, now time.Time) {
	last := a.lastEval.Load()
	if now.UnixNano()-last < int64(publicationGateAlertEvery) {
		return
	}
	if !a.lastEval.CompareAndSwap(last, now.UnixNano()) {
		return // another report started it
	}
	// The seams are read here, on the caller's goroutine: an evaluation that
	// outlives its caller fires where it was started to.
	fire, subscribed := publicationGateAlertFire, publicationGateSubscribed
	// ADR-0064 part D6b: the disarm check rides the same rate limit.
	gate, seams := livePublicationGate(), livePublishGateSeams()
	go func() {
		defer recoverGoroutine(crashComponentPublicationGateAlert)
		a.evaluateWith(t, now, fire, subscribed)
		gate.maybeDisarm(t, seams)
	}()
}
