//go:build linux

// Real mapping faults are contained on Linux only
// (storeguard.FaultContainmentSupported); elsewhere they re-panic by design, so
// these gates run where containment exists. The platform-independent half of
// the contract is in guard_wall_test.go.

package logstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/storeguard"
)

// seedOnDisk fills a store, closes it so the memtable is flushed into `.sst`
// tables, and returns the reopened store plus its directory and table paths.
// The reopen is the part that matters: it is a HEALTHY open, the one
// `noteLogStoreOpened` observes and reports as Available=true.
//
// Entries are added through the public Add path and the loop pauses
// periodically, because Add drops on a full queue — the point is to get real
// records onto disk, not to exercise the drop counter.
func seedOnDisk(t *testing.T, n int) (store *Store, dir string, tables []string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "history")
	s, err := OpenTTL(dir, time.Hour, 0, nil, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := 0; i < n; i++ {
		s.Add(Entry{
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
	tables, err = filepath.Glob(filepath.Join(dir, "*.sst"))
	if err != nil || len(tables) == 0 {
		t.Fatalf("expected flushed .sst tables on disk, got %v (err %v)", tables, err)
	}
	reopened, err := OpenTTL(dir, time.Hour, 0, nil, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	return reopened, dir, tables
}

func damage(t *testing.T, paths []string) {
	t.Helper()
	for _, f := range paths {
		if err := os.Truncate(f, 0); err != nil {
			t.Fatalf("truncate %s: %v", f, err)
		}
	}
}

// TestQuery_VolumeDamageAfterHealthyOpenIsContained is CHAOS-149's headline
// gate.
//
// Measured pre-fix behavior, against this exact sequence: the Query below
// raised
//
//	unexpected fault address 0x7f9ed1cd60ee
//	fatal error: fault
//	[signal SIGBUS: bus error code=0x2 addr=0x7f9ed1cd60ee]
//	github.com/google/flatbuffers/go.GetInt32(...)
//	github.com/dgraph-io/badger/v4/fb.(*TableIndex).Offsets(...)
//	github.com/dgraph-io/badger/v4/table.(*Iterator).seekFrom(...)
//	github.com/dgraph-io/badger/v4/table.(*MergeIterator).Seek(...)
//	github.com/KidCarmi/Culvert/internal/logstore.(*Store).Query
//
// and killed the process. `fatal error: fault` is not a panic, so neither
// recover() nor crashguard.go's runGuarded could see it: one damaged table was
// a total gateway outage with no log line, no quarantine (the open had
// succeeded, so storeguard's per-attempt marker was long cleared) and a durable
// history toggle that brought the node straight back to it. This test passing
// is the containment working — it cannot pass in a process that died.
func TestQuery_VolumeDamageAfterHealthyOpenIsContained(t *testing.T) {
	s, _, tables := seedOnDisk(t, 200000)

	// The store is healthy and serving. This is the state the health record saw.
	if _, _, err := s.Query(0, 0, 0, 10, nil); err != nil {
		t.Fatalf("healthy query before damage: %v", err)
	}
	if mem, degraded := s.Faults(); mem != 0 || degraded {
		t.Fatalf("healthy store already reports trouble: mem=%d degraded=%v", mem, degraded)
	}

	// The data volume damages the tables underneath the live mapping.
	damage(t, tables)

	entries, total, err := s.Query(0, 0, 0, 10, nil)
	if !errors.Is(err, storeguard.ErrStoreFault) {
		t.Fatalf("query on a damaged store = %v, want a contained store fault", err)
	}
	if len(entries) != 0 || total != 0 {
		t.Fatalf("a damaged store must not return records: entries=%d total=%d", len(entries), total)
	}

	mem, degraded := s.Faults()
	if mem == 0 {
		t.Fatalf("the mapping fault was not accounted: mem=%d degraded=%v", mem, degraded)
	}
	if !degraded {
		t.Fatal("the store must latch degraded after a mapping fault")
	}
}

// TestDegradedStore_RefusesEveryPathWithoutReEnteringBadger is the latch half.
// Once latched, nothing may touch badger again: the damage is not transient,
// the retention janitor would otherwise re-enter it every sixty seconds, and
// badger's own goroutines are not behind the guard. The fault count must
// therefore stay at its latch value however many times the store is used.
func TestDegradedStore_RefusesEveryPathWithoutReEnteringBadger(t *testing.T) {
	s, _, tables := seedOnDisk(t, 200000)
	damage(t, tables)
	if _, _, err := s.Query(0, 0, 0, 10, nil); !errors.Is(err, storeguard.ErrStoreFault) {
		t.Fatalf("the first query did not fault: %v", err)
	}
	mem, degraded := s.Faults()
	if !degraded {
		t.Fatal("the store must latch degraded after a mapping fault")
	}

	for i := 0; i < 20; i++ {
		if _, _, err := s.Query(0, 0, 0, 10, nil); !errors.Is(err, ErrDegraded) {
			t.Fatalf("query %d on a degraded store = %v, want ErrDegraded", i, err)
		}
		if _, err := s.QueryPage(0, 0, 0, 0, 10, nil); !errors.Is(err, ErrDegraded) {
			t.Fatalf("page query %d on a degraded store = %v, want ErrDegraded", i, err)
		}
		if st := s.Stats(); st.Count != 0 {
			t.Fatalf("stats %d on a degraded store = %+v, want the zero value", i, st)
		}
		// The janitor's own passes, which are what reaches this store every
		// sixty seconds in production.
		if freed, count, _ := s.CleanupBytes(1 << 20); freed != 0 || count != 0 {
			t.Fatalf("cleanup %d on a degraded store freed=%d count=%d, want 0/0", i, freed, count)
		}
	}
	if memAfter, _ := s.Faults(); memAfter != mem {
		t.Fatalf("a degraded store kept re-entering badger: mem went %d -> %d", mem, memAfter)
	}
}

// TestRetentionPass_OnADamagedStoreDoesNotKillTheProcess pins the retention
// janitor's own pass — the one `logguard.runDiskGuard` runs every sixty seconds
// — against a store whose tables the volume has destroyed.
//
// What was MEASURED here is narrower than the seek gate above and is recorded
// as measured rather than as inferred: in this configuration the pass completed
// without touching the damaged mapping at all (it even reported records
// deleted), because `deletePass` rewinds from the oldest key and every block it
// needs was brought in by the reconcile scan `OpenTTL` runs at open — this
// store's entries are far below badger's 1 MiB value threshold, so they live
// inline in the table blocks and come back with the keys. That warming is
// bounded (the open scan stops at the scan cap, and the block cache is finite),
// so a store larger than the caches has an unwarmed tail the janitor would
// reach — an argument from code, not a measurement, and the reason this path is
// routed through the same containment rather than left on the argument.
//
// The contract this gate holds, either way: the pass RETURNS. Before the fix a
// cache miss here was `fatal error: fault` on an unattended timer; now it is at
// worst a contained fault that latches the store.
func TestRetentionPass_OnADamagedStoreDoesNotKillTheProcess(t *testing.T) {
	s, _, tables := seedOnDisk(t, 200000)
	damage(t, tables)

	freed, count, _ := s.CleanupBytes(1 << 20)
	mem, degraded := s.Faults()
	if degraded {
		if mem == 0 {
			t.Fatal("the janitor latched the store without accounting a fault")
		}
		if freed != 0 || count != 0 {
			t.Fatalf("a faulting cleanup pass must report nothing freed: freed=%d count=%d", freed, count)
		}
		return
	}
	// Not latched: the pass was answered from cached blocks. It must then have
	// behaved like an ordinary pass, and the store must still be usable.
	if mem != 0 {
		t.Fatalf("a fault was accounted without latching the store: mem=%d", mem)
	}
	if freed < 0 || count < 0 {
		t.Fatalf("nonsensical cleanup accounting: freed=%d count=%d", freed, count)
	}
	t.Logf("measured: the retention pass completed from cached blocks (freed=%d count=%d), so the damaged mapping was never touched", freed, count)
}

// TestFault_RecordsTheMarkerSoTheNextStartQuarantines is the recovery half, and
// it is what turns this from "a contained error" into a deterministic recovery.
// The crash loop CHAOS-149 found has no quarantine, because the open succeeds
// every time and the process dies a minute later with its per-attempt marker
// already cleared. Recording the fault closes that: the next start sees the
// marker, moves the damaged directory aside, and opens a new store.
func TestFault_RecordsTheMarkerSoTheNextStartQuarantines(t *testing.T) {
	s, dir, tables := seedOnDisk(t, 200000)
	damage(t, tables)
	if _, _, err := s.Query(0, 0, 0, 10, nil); !errors.Is(err, storeguard.ErrStoreFault) {
		t.Fatalf("the query did not fault: %v", err)
	}
	if _, degraded := s.Faults(); !degraded {
		t.Fatal("the store must latch degraded after a mapping fault")
	}
	if _, err := os.Stat(dir + storeguard.FaultMarkerSuffix); err != nil {
		t.Fatalf("no fault marker beside the store, so the next start would open the damaged directory again: %v", err)
	}
	// Release the handle the way shutdown would. Close is contained but not
	// refused, so a fault while closing a damaged store is an error, never a
	// dead process.
	_ = s.Close()

	next, rec, err := OpenResilientTTL(dir, time.Hour, 0, nil, nil)
	if err != nil {
		t.Fatalf("the next start did not recover: %v", err)
	}
	t.Cleanup(func() { _ = next.Close() })
	if !rec.Quarantined {
		t.Fatal("the next start opened the damaged store instead of quarantining it")
	}
	if len(rec.ResidualQuarantines) == 0 {
		t.Fatal("the quarantined copy is not reported, so the operator has no evidence to reconcile")
	}
	if mem, degraded := next.Faults(); mem != 0 || degraded {
		t.Fatalf("the replacement store did not start clean: mem=%d degraded=%v", mem, degraded)
	}
	// The replacement store is a working store, not just an opened one.
	next.Add(Entry{TS: time.Now().UnixMilli(), Host: "after.example", Level: "INFO", Status: "OK", Method: "GET"})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st := next.Stats(); st.Count > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the replacement store never persisted an entry")
}

// TestHealthyStore_NeverLatches is the negative control. Containment must not
// turn ordinary operation — including an empty store, a purge and a retention
// pass with nothing to do — into a reported fault, or the signal is worthless.
func TestHealthyStore_NeverLatches(t *testing.T) {
	s, _, _ := seedOnDisk(t, 4000)
	if _, _, err := s.Query(0, 0, 0, 100, nil); err != nil {
		t.Fatalf("query: %v", err)
	}
	if _, err := s.QueryPage(0, 0, 0, 0, 100, nil); err != nil {
		t.Fatalf("page query: %v", err)
	}
	_ = s.Stats()
	if freed, count, _ := s.CleanupBytes(0); freed != 0 || count != 0 {
		t.Fatalf("a zero-byte cleanup did work: freed=%d count=%d", freed, count)
	}
	if err := s.PurgeAll(); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if mem, degraded := s.Faults(); mem != 0 || degraded {
		t.Fatalf("healthy operation reported a fault: mem=%d degraded=%v", mem, degraded)
	}
}
