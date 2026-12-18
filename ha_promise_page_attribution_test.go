package main

// ha_promise_page_attribution_test.go — TestPromise_WhilePromisedTheStandbyNeitherPromotesNorPages
// counts only the pages of its own standby. Both producers of
// ha_manual_failover_required (warnManualFailoverRequired, warnAutoFailoverRefused)
// fire it with `go alerts.Fire(...)`, and alerts.Fire loads the process-global
// sink inside that goroutine, at delivery time. So under -shuffle a page another
// standby started just before that test installed its sink was delivered into
// its counter (CI: "paged=1" while the standby itself logged "not promoting, not
// paging" on every round). The test now tells its pages apart by the leader
// address the page carries as Host; these two tests keep that sound.

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
)

// The attribution key: both producers put the loop's leader address in Host.
// Without it the page test's filter would match nothing and pass vacuously.
// A positive wait on a host of this test's own, so a straggler cannot satisfy
// it, and nothing this test starts is left in flight.
func TestPromise_TheManualFailoverPageNamesItsLeader(t *testing.T) {
	const host = "page-attribution.ha-promise.example:50051"
	var mu sync.Mutex
	got := map[string]int{}
	alerts.SetSink(func(event string, a AlertPayload) {
		if event == "ha_manual_failover_required" && a.Host == host {
			mu.Lock()
			got[a.Detail]++
			mu.Unlock()
		}
	})
	t.Cleanup(func() { alerts.SetSink(fireAlert) })
	h := &HAState{}
	h.warnManualFailoverRequired(host)
	h.warnAutoFailoverRefused(host)
	if !haWaitFor(5*time.Second, func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 2 }) {
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("each producer must page with Host = the leader address; pages seen for %q: %v", host, got)
	}
}

// A page another standby started before the page test, delivered during it,
// is not that test's page. The straggler is made deterministic: a probe notices
// the moment the test's sink replaces this one's detector, and only then is the
// late page delivered — the body of such a goroutine (alerts.Fire) with the
// payload every eligibility pair's page carries. It is delivered synchronously
// and joined, so nothing is left in flight for the next test. On a tree whose
// page test counts every page this fails "paged=1", the CI signature.
func TestPromise_AnotherStandbysPageInFlightIsNotThisTestsPage(t *testing.T) {
	var detected atomic.Int64
	alerts.SetSink(func(event string, _ AlertPayload) {
		if event == "ha_promise_straggler_probe" {
			detected.Add(1)
		}
	})
	t.Cleanup(func() { alerts.SetSink(fireAlert) })

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var once sync.Once
	halt := func() { once.Do(func() { close(stop) }); wg.Wait() }
	t.Cleanup(halt) // runs before the sink restore (LIFO), also when the page test fails
	var delivered atomic.Bool
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			before := detected.Load()
			alerts.Fire("ha_promise_straggler_probe", AlertPayload{})
			if detected.Load() == before { // the detector is gone: the page test's sink is installed
				alerts.Fire("ha_manual_failover_required", AlertPayload{
					Event: "ha_manual_failover_required", Host: eligLeaderAddr, Source: "ha",
					Detail: "another standby's page, started before the page test and delivered during it",
				})
				delivered.Store(true)
				return
			}
			runtime.Gosched()
		}
	}()
	TestPromise_WhilePromisedTheStandbyNeitherPromotesNorPages(t)
	halt()
	if !delivered.Load() {
		t.Fatal("harness: the straggler was never delivered while the page test's sink was installed")
	}
}
