package main

// chaos133_metrics_exposition_test.go — CHAOS-133: the retry window's counter
// must actually reach /metrics, and the status read must still not spend a
// breaker's recovery transition once the whole application is wired.
//
// The engine-side gates live beside their owner
// (internal/upstream/chaos133_breaker_observer_test.go). This one is the
// cross-domain wiring main owns: the exposition line, and the fact that
// /api/upstream's own read path (upstreamPool.List, through the same
// singleton the admin panel polls) leaves the breaker where it found it.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/upstream"
)

func TestChaos133_HalfOpenCounterReachesMetrics(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", http.NoBody)
	handleMetrics(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("handleMetrics status = %d, want 200", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		"# TYPE culvert_upstream_circuit_half_open_total counter",
		"culvert_upstream_circuit_half_open_total ",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics is missing %q: the retry window went back to being counted "+
				"by nothing, which is the state CHAOS-133c recorded", want)
		}
	}
	// The HELP text is the operator's only instruction for reading a FLAT
	// counter beside circuit="half-open", so it is part of the contract.
	if !strings.Contains(body, "PARKED") {
		t.Error("the culvert_upstream_circuit_half_open_total HELP text no longer tells " +
			"the operator what a flat counter means; that sentence is the only thing " +
			"distinguishing a parked breaker from one probing right now")
	}
}

func TestChaos133_UpstreamStatusReadLeavesTheBreakerAlone(t *testing.T) {
	// The singleton the admin Upstream panel, /api/diagnose, the egress row
	// and the support bundle all read through.
	t.Cleanup(func() { upstreamPool.Configure(nil, 0, 0) })
	const resetTimeout = 60 * time.Millisecond
	upstreamPool.Configure(
		[]UpstreamEntry{{URL: "http://parent.chaos133.test:3128"}},
		1, resetTimeout,
	)
	list := upstreamPool.List()
	if len(list) != 1 {
		t.Fatalf("configured pool reports %d entries, want 1", len(list))
	}
	if list[0].Circuit != "closed" {
		t.Fatalf("a freshly configured parent reports circuit %q, want %q", list[0].Circuit, "closed")
	}

	// Trip it through the production attribution path, exactly as a failing
	// request does: ProxyFunc fills the slot, Record charges the outcome.
	fn := upstreamPool.ProxyFunc()
	ctx, att := upstream.WithAttribution(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://origin.chaos133.test/", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	if _, perr := fn(req); perr != nil {
		t.Fatalf("ProxyFunc: %v", perr)
	}
	att.Record(errors.New("dial tcp: connection refused"))
	if got := upstreamPool.List()[0].Circuit; got != "open" {
		t.Fatalf("circuit after a charged failure at threshold 1 = %q, want %q", got, "open")
	}

	// Let the reset timeout elapse. Sleeping only ever OVERSHOOTS, so the
	// single timing requirement ("at least resetTimeout has passed") holds
	// however loaded the runner is.
	time.Sleep(4 * resetTimeout)

	// diagnoseUpstream advertises "redacted, in-memory snapshot; no outbound
	// I/O"; the egress row advertises "Report-only"; the admin panel polls
	// /api/upstream. None of them may spend the retry window.
	for i := 0; i < 5; i++ {
		_ = diagnoseUpstream(time.Now())
		_ = upstreamPool.Effective()
		_ = upstreamPool.List()
	}
	if got := upstreamPool.List()[0].Circuit; got != "open" {
		t.Fatalf("the diagnosis, the mode derivation and the panel's own read moved the "+
			"breaker to %q: the surfaces that state their own purity are not pure, and "+
			"the one request the half-open state exists to authorize was never sent "+
			"(CHAOS-133a)", got)
	}

	// The control: a request still gets its retry window.
	if upstreamPool.Next() == nil {
		t.Fatal("Next() refused the parent after its reset timeout elapsed: the request " +
			"path no longer performs the open→half-open transition, so a tripped parent " +
			"never recovers and egress stays on the direct-fallback path")
	}
	if got := upstreamPool.List()[0].Circuit; got != "half-open" {
		t.Fatalf("circuit after the admitted retry = %q, want %q", got, "half-open")
	}
}
