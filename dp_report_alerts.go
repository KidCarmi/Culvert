package main

// ADR-0064 part D5b: alerts on the aggregate conditions of the classified
// data-plane reports (D5a), with hysteresis.
//
// One page on entering a condition, with counts; recovery only after ten clear
// minutes; no re-page while it flaps (ADR-0064, "Alerts", R1-L2). The
// conditions paged here are the two that mean something on an unarmed gate:
//
//   - not ancestry: a data plane holds a validly tagged version this control
//     plane never received (commits a previous leader made that were never
//     replicated, or a split brain);
//   - contradiction: a valid tag above a version the record knows exactly
//     (restore from backup, memory revert, or key compromise).
//
// "Unknown present", "lineage-less present" and "held" are armed-gate
// conditions: before arming, unknown nodes are served as today and nothing is
// held, so paging them would page every upgraded cluster for nothing. They are
// added with arming, on the same engine.
//
// A condition counts only nodes that reported within the freshness window, so
// a node that stopped polling does not keep it open. Evaluation runs off the
// report path, at most once per evaluation interval, on its own goroutine: no
// new long-lived loop, and nothing on the poll path waits for it. When no node
// reports at all, an open condition recovers at the next report or status read.

import (
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
)

const (
	// publicationGateAlertClear is how long a condition must stay clear before
	// its recovery is paged.
	publicationGateAlertClear = 10 * time.Minute
	// publicationGateAlertFresh is how recently a node must have reported to
	// count toward a condition.
	publicationGateAlertFresh = 5 * time.Minute
	// publicationGateAlertEvery bounds how often the report path evaluates.
	publicationGateAlertEvery = 15 * time.Second
)

// Alert events.
const (
	alertGateNotAncestry   = "publication_gate_not_ancestry"
	alertGateContradiction = "publication_gate_contradiction"
	alertGateRecovered     = "publication_gate_recovered"
)

// crashComponentPublicationGateAlert labels a panic in an evaluation goroutine.
const crashComponentPublicationGateAlert = "publication_gate_alert"

// publicationGateAlertFire is the emission seam (tests swap in a recorder).
var publicationGateAlertFire = deferStartupAlert

// publicationGateSubscribed reports whether an enabled webhook subscribes to
// an event (the lock-free subscription index; a test seam). A page is latched
// only when it can reach a subscriber: one raised while nobody subscribes —
// the default posture, and every evaluation before the webhooks load — is not
// spent, so an operator who subscribes during the episode is paged at the
// next evaluation (the rule latchOncePerEpisodeOnDelivery documents).
var publicationGateSubscribed = alerts.HasSubscriber

// hysteresis is one aggregate condition's alert state.
type hysteresis struct {
	active     bool
	clearSince time.Time // when it was last seen clear while active; zero while present
}

// step folds whether the condition is present at now. It pages on entering
// the condition when the page is deliverable — otherwise the condition stays
// unpaged and the next step tries again — and recovers only once it has
// stayed clear for clearFor.
func (h *hysteresis) step(present, deliverable bool, now time.Time, clearFor time.Duration) (page, recovered bool) {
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

// publicationGateAlerts holds the conditions' alert states.
type publicationGateAlerts struct {
	mu            sync.Mutex
	notAncestry   hysteresis
	contradiction hysteresis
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
	a.evaluateWith(t, now, publicationGateAlertFire)
}

// evaluateWith is evaluate firing through fire, after releasing the lock.
func (a *publicationGateAlerts) evaluateWith(t *dpClassTable, now time.Time, fire func(string, AlertPayload)) {
	counts := t.freshCounts(now)
	var out []AlertPayload
	a.mu.Lock()
	out = appendGateAlert(out, &a.notAncestry, counts[classNotAncestry], now, alertGateNotAncestry,
		" a validly tagged configuration version this control plane never received (commits of a previous leader that were not replicated, or a split brain)",
		"no data plane holds a tagged version this control plane never received")
	out = appendGateAlert(out, &a.contradiction, counts[classContradiction], now, alertGateContradiction,
		" a provenance tag that contradicts this control plane's ancestry record (restore from backup, memory revert, or key compromise)",
		"no data plane holds a tag that contradicts the ancestry record")
	a.mu.Unlock()
	for i := range out {
		fire(out[i].Event, out[i])
	}
}

// appendGateAlert steps h with whether n nodes are in the condition and
// appends the page or recovery it produces.
func appendGateAlert(out []AlertPayload, h *hysteresis, n int, now time.Time, event, what, cleared string) []AlertPayload {
	deliverable := n > 0 && !h.active && publicationGateSubscribed(event)
	page, recovered := h.step(n > 0, deliverable, now, publicationGateAlertClear)
	switch {
	case page:
		return append(out, AlertPayload{Event: event, Source: "publication_gate",
			Detail: plural(n, "data plane holds", "data planes hold") + what})
	case recovered:
		return append(out, AlertPayload{Event: alertGateRecovered, Source: "publication_gate",
			Detail: cleared + " (clear for " + strconv.Itoa(int(publicationGateAlertClear/time.Minute)) + " minutes): " + event})
	}
	return out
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
	// The seam is read here, on the caller's goroutine: an evaluation that
	// outlives its caller fires where it was started to.
	fire := publicationGateAlertFire
	go func() {
		defer recoverGoroutine(crashComponentPublicationGateAlert)
		a.evaluateWith(t, now, fire)
	}()
}
