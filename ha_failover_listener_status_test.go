package main

import (
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/halease"
)

// A lease-mode standby whose own Control Plane gRPC listener is dark refuses
// automatic promotion (CHAOS-71). The HA panel must say so: before, the refusal
// was a log line only and a freshly synced standby read as failover-ready.
func TestHAStatus_ListenerDarkStandbyReportsAutoFailoverBlocked(t *testing.T) {
	tempHADir(t)
	cpChaosSetup(t)
	h := leaseStandby(halease.NewFake(time.Minute), "cp-standby")
	t.Cleanup(h.Stop)
	h.markSyncOK() // fresh sync: auto_promote_blocked stays empty throughout
	prev := globalHA
	globalHA = h
	t.Cleanup(func() { globalHA = prev })

	// Negative control: no listener requested on this node → nothing to report.
	st := haStatusJSON(t)
	if v, ok := st["auto_promote_listener_blocked"]; ok {
		t.Fatalf("listener never requested, yet auto_promote_listener_blocked=%v", v)
	}

	noteCPGRPCConfigured("127.0.0.1:50051")
	noteCPGRPCSupervisorDown("bind loop panicked")

	st = haStatusJSON(t)
	got, _ := st["auto_promote_listener_blocked"].(string)
	if !strings.Contains(got, "supervisor stopped") || !strings.Contains(got, "manual promotion remains available") {
		t.Fatalf("auto_promote_listener_blocked = %q, want the listener reason and the manual-promotion note", got)
	}
	if blocked, _ := st["auto_promote_blocked"].(string); blocked != "" {
		t.Fatalf("synced standby reports a sync refusal %q; the listener hold must be independent of it", blocked)
	}
	// Display parity with the decision: the lease path refuses for the same reason.
	if h.leaseAutoPromote() {
		t.Fatal("a standby with a dark listener auto-promoted; the status line would be wrong")
	}

	// Legacy mode (no fencing lease) has no listener gate, so it reports nothing.
	legacy := &HAState{}
	legacy.mu.Lock()
	legacy.role = "standby"
	legacy.mu.Unlock()
	if got := legacy.autoPromoteListenerBlocked(); got != "" {
		t.Fatalf("legacy standby reports a listener hold %q", got)
	}
}
