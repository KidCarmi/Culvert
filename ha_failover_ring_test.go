package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/hafailover"
	"github.com/KidCarmi/Culvert/internal/halease"
)

// TestHAFailoverRing_ReasonBoundMatchesBoundedErr is the differential for the
// ring's move to internal/hafailover: the ring used to bound a reason with this
// package's boundedErr, and now owns the same rule itself. The two must agree
// byte for byte, including where the cut lands inside a multi-byte character.
func TestHAFailoverRing_ReasonBoundMatchesBoundedErr(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	for _, unit := range []string{"x", "é", "世", "\xff"} {
		for n := 0; n <= 300; n++ {
			reason := strings.Repeat(unit, n)
			var r hafailover.Ring
			r.Record("leader", "standby", reason, 1, now)
			if got, want := r.List()[0].Reason, boundedErr(reason); got != want {
				t.Fatalf("%d x %q: the ring kept %d bytes, boundedErr keeps %d", n, unit, len(got), len(want))
			}
		}
	}
}

// TestHAFailoverRing_ProducerWiring verifies promote() and selfFence() actually
// append to the ring — the end-to-end wiring, driven through the real HA lease
// paths with halease.Fake. The ring belongs to the HA state under test.
func TestHAFailoverRing_ProducerWiring(t *testing.T) {
	tempHADir(t)

	f := halease.NewFake(200 * time.Millisecond)
	h := leaseStandby(f, "cp-me")
	if err := h.PromoteManually(); err != nil {
		t.Fatalf("PromoteManually: %v", err)
	}
	defer h.Stop()

	evs := h.failovers.List()
	if len(evs) != 1 || evs[0].FromRole != "standby" || evs[0].ToRole != "leader" {
		t.Fatalf("promotion not recorded: %+v", evs)
	}

	// Steal the lease so the keepalive self-fences.
	f.ExpireForTest()
	if granted, _, _ := f.Acquire(context.Background(), "cp-usurper"); !granted {
		t.Fatal("usurper acquire")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && h.IsLeader() {
		time.Sleep(20 * time.Millisecond)
	}
	if h.IsLeader() {
		t.Fatal("leader did not self-fence")
	}
	// Newest-first: the self-fence (leader→standby) is now on top.
	evs = h.failovers.List()
	if len(evs) < 2 || evs[0].FromRole != "leader" || evs[0].ToRole != "standby" {
		t.Fatalf("self-fence not recorded on top: %+v", evs)
	}
}

// TestAPIClusterHA_ExposesFailoverEvents pins that the GET response carries the
// failover_events array from the ring.
func TestAPIClusterHA_ExposesFailoverEvents(t *testing.T) {
	prev := globalHA
	t.Cleanup(func() { globalHA = prev })
	globalHA = &HAState{}
	globalHA.failovers.Record("standby", "leader", "manual promotion", 9, time.Unix(1_700_000_000, 0).UTC())

	rec := httptest.NewRecorder()
	apiClusterHA(rec, roleReq(RoleViewer, http.MethodGet, "/api/cluster/ha", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET code=%d want 200", rec.Code)
	}
	var resp struct {
		FailoverEvents []hafailover.Event `json:"failover_events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.FailoverEvents) != 1 || resp.FailoverEvents[0].ToRole != "leader" || resp.FailoverEvents[0].Epoch != 9 {
		t.Fatalf("failover_events not surfaced: %+v", resp.FailoverEvents)
	}
}
