//go:build linux

package main

// logstore_runtime_fault_chaos149_test.go — CHAOS-149 gates for the OPERATOR
// SURFACES of a request-history store that opened cleanly and then stopped
// being readable.
//
// CHAOS-62 made the BOOT path survivable and visible. Every field it records is
// written on a lifecycle transition — a boot applying the durable setting, or an
// admin moving the toggle — and never rewritten in between, which left the
// surfaces blind to the much larger window: the store is open for the whole life
// of the process, and the volume under it can fail at any point in that window.
// Before this fix `culvert_logstore_available` reported 1 — while promising in
// its own HELP text to mean "open and saving history" — for a store whose next
// query would have killed the process.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/logstore"
	"github.com/KidCarmi/Culvert/internal/storeguard"
)

// swapLogStoreGlobals isolates the published store and the health record.
func swapLogStoreGlobals(t *testing.T) {
	t.Helper()
	prev := globalLogStore.Load()
	resetLogStoreHealthForTest()
	t.Cleanup(func() {
		if cur := globalLogStore.Load(); cur != nil && cur != prev {
			_ = cur.Close()
		}
		globalLogStore.Store(prev)
		resetLogStoreHealthForTest()
	})
	globalLogStore.Store(nil)
}

// degradedHistoryStore returns a store that has taken a real, contained memory
// fault: seeded through the public Add path, closed so the tables land on disk,
// reopened cleanly, then truncated underneath the live mapping and queried once.
//
// The fault is produced, not simulated. A test that only set a flag would pin
// the plumbing while leaving the thing the plumbing reports unverified.
func degradedHistoryStore(t *testing.T) *logstore.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "history")
	s, err := logstore.OpenTTL(dir, time.Hour, 0, nil, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := 0; i < 200000; i++ {
		s.Add(logstore.Entry{
			TS:     time.Now().UnixMilli(),
			Host:   fmt.Sprintf("h%d.example", i),
			Method: "GET",
			Status: "OK",
			Level:  "INFO",
			URI:    fmt.Sprintf("http://h%d.example/%d", i, i),
		})
		if i%2000 == 1999 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	ssts, err := filepath.Glob(filepath.Join(dir, "*.sst"))
	if err != nil || len(ssts) == 0 {
		t.Fatalf("expected flushed tables, got %v (%v)", ssts, err)
	}
	reopened, err := logstore.OpenTTL(dir, time.Hour, 0, nil, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	for _, f := range ssts {
		if err := os.Truncate(f, 0); err != nil {
			t.Fatalf("truncate: %v", err)
		}
	}
	if _, _, qerr := reopened.Query(0, 0, 0, 10, nil); qerr == nil {
		t.Skip("this badger build answered the query without touching the damaged mapping")
	}
	if mem, degraded := reopened.Faults(); mem == 0 || !degraded {
		t.Fatalf("store did not latch degraded: mem=%d degraded=%v", mem, degraded)
	}
	return reopened
}

// The gauge must stop contradicting its own HELP text, and the new counter must
// be present so an alerting rule can key on it.
func TestMetrics_LogStoreRuntimeDegradationIsVisible(t *testing.T) {
	swapLogStoreGlobals(t)

	// A healthy lifecycle record with no store attached: the baseline the old
	// code emitted forever regardless of what the store was doing.
	noteLogStoreOpened(t.TempDir(), storeguard.Recovery{})
	body := renderMetrics(t)
	for _, want := range []string{
		"culvert_logstore_available 1",
		"culvert_logstore_memory_faults_total 0",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("%q missing from /metrics for a healthy store", want)
		}
	}

	// Same record. The store is now dead.
	globalLogStore.Store(degradedHistoryStore(t))
	body = renderMetrics(t)
	if !strings.Contains(body, "culvert_logstore_available 0") {
		t.Error("culvert_logstore_available still reports 1 for a store that stopped saving history")
	}
	if strings.Contains(body, "culvert_logstore_memory_faults_total 0") {
		t.Error("culvert_logstore_memory_faults_total still 0 after a contained memory fault")
	}
	if !strings.Contains(body, "culvert_logstore_memory_faults_total 1") {
		t.Errorf("expected exactly one accounted memory fault; /metrics says:\n%s", logstoreMetricLines(body))
	}
}

func logstoreMetricLines(body string) string {
	var keep []string
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "culvert_logstore_") {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\n")
}

// The diagnostics row must name the impact and give the operator the action,
// and must not be silent just because the lifecycle transition went fine.
func TestCheckRequestHistory_RuntimeDegradationWarns(t *testing.T) {
	swapLogStoreGlobals(t)

	noteLogStoreOpened(t.TempDir(), storeguard.Recovery{})
	if row := checkRequestHistory(); row.Status != diagOK {
		t.Fatalf("a healthy store should be ok, got %q: %s", row.Status, row.Message)
	}

	globalLogStore.Store(degradedHistoryStore(t))
	row := checkRequestHistory()
	if row.Status != diagWarn {
		t.Fatalf("a store that stopped being readable must warn, got %q: %s", row.Status, row.Message)
	}
	if row.Code != "request_history" {
		t.Errorf("row code drifted: %q", row.Code)
	}
	// The operator needs the impact (no history, saved or queryable) and the
	// action (restart, which is what quarantines the damaged store).
	for _, want := range []string{"restart", "quarantine"} {
		if !strings.Contains(strings.ToLower(row.Message+" "+row.OperatorAction), want) {
			t.Errorf("row does not mention %q: %s / %s", want, row.Message, row.OperatorAction)
		}
	}
	if row.OperatorAction == "" {
		t.Error("a warn row with no operator action is a dead end")
	}
}

// The runtime overlay itself: the record is written on lifecycle transitions
// only, so this pins that `logStoreHealthState` reads the PUBLISHED store on
// every call and that the ordering invariant its doc states
// (degraded ⇒ memory faults ≥ 1) holds against a real fault.
//
// It deliberately does NOT claim anything about `logStoreHealth` — the cheap,
// frequently-polled map behind `/api/dashboard/health` — which this change does
// not touch: a degraded store still reports `enabled: true` there, with the
// climbing `dropped` counter as the only cue. The designed surfaces for this
// state are the diagnostics row and `/metrics`, matching the sibling store;
// the gap is recorded as residual 7 of the dated review, not covered here.
func TestLogStoreHealth_OverlayReadsThePublishedStore(t *testing.T) {
	swapLogStoreGlobals(t)
	noteLogStoreOpened(t.TempDir(), storeguard.Recovery{})
	globalLogStore.Store(degradedHistoryStore(t))

	h := logStoreHealthState()
	if !h.RuntimeDegraded {
		t.Fatal("the health record's runtime overlay did not see the degraded store")
	}
	if h.RuntimeMemoryFaults == 0 {
		t.Error("the health record reports a degraded store with zero memory faults, which its own ordering contract forbids")
	}
}
