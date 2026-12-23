package logstore

// faultguard.go — CHAOS-149: containing a memory fault raised by the
// request-history store's memory-mapped files AFTER a healthy open.
//
// # WHY THIS EXISTS, AND WHY IT IS THE SECOND STORE TO GET IT
//
// `OpenResilientTTL` (resilient.go, CHAOS-62) covers the BOOT path: it refuses
// to hand badger a directory a previous process died inside of. It cannot cover
// what happens once the store is open and serving, and CHAOS-74 established
// that the open-time guard is not the whole exposure: badger v4 reads an `.sst`
// table and its value log through memory mappings, and touching a page of a
// mapping whose backing file can no longer supply it raises SIGBUS. The Go
// runtime delivers that as `fatal error: fault`, which is NOT a panic —
// `recover()` cannot see it, `crashguard.go`'s `runGuarded` cannot see it, and
// no log line survives it. The process dies.
//
// CHAOS-74 built `storeguard.ContainFault` store-agnostically for exactly this,
// applied it to `internal/catdb`, and recorded this store's identical exposure
// in the register as a deferred follow-up, with a reachability argument that
// turned out to be wrong in three ways. Measured on this store's production
// path (`fault_chaos149_test.go`):
//
//  1. The kill reproduces. Damaging the `.sst` under an open, healthy store
//     turns the next `Query` into
//
//     unexpected fault address 0x...
//     fatal error: fault
//     [signal SIGBUS: bus error code=0x2 ...]
//     github.com/google/flatbuffers/go.GetInt32(...)
//     github.com/dgraph-io/badger/v4/fb.(*TableIndex).Offsets(...)
//     github.com/dgraph-io/badger/v4/table.(*Iterator).seekFrom(...)
//     ...
//     github.com/KidCarmi/Culvert/internal/logstore.(*Store).Query
//
//     The fault is in the TABLE INDEX read that every `Seek` performs, which is
//     why it does not depend on a cold value or a cache miss.
//
//  2. The reads are not admin-driven. `logguard.runDiskGuard` reads this store
//     on a SIXTY-SECOND janitor tick, and `deletePass` iterates with
//     `PrefetchValues=true` — value-log reads off the same mapping. Once a node
//     reaches its configured size cap, which is the steady state of any busy
//     gateway with history on, that delete pass runs every minute for as long
//     as the node lives. So the window is not "an admin opens the history
//     panel"; it is "≤60 s after every boot", unattended.
//
//  3. `storeguard.Open` does not help after the fact. It quarantines a
//     directory a previous process died INSIDE `badger.Open`. Here the open
//     succeeds every time and the process dies a minute later, so the
//     per-attempt marker is cleared, nothing is quarantined, and the durable
//     history toggle re-enables the store on the next boot: a permanent
//     boot → 60 s → SIGBUS crash loop, with no log line, no quarantine and no
//     admin UI to turn the setting off.
//
// # HOW
//
// The same remedy, through the same seam: `runtime/debug.SetPanicOnFault`
// delivers a fault on non-Go memory — which is what a mapped file region is —
// as a RECOVERABLE panic on the faulting goroutine. `storeguard.ContainFault`
// arms it, matches the faulting address against this store's mapped files, and
// re-panics anything it cannot attribute to them, so an ordinary nil
// dereference is never laundered into a store fault.
//
// Containment that guards one method leaks through the others (CHAOS-74's own
// correction: a latched catdb still reached badger through Stats and
// BulkWrite). So EVERY access to `s.db` goes through `access` — or, for Close,
// `contain` — and `TestStore_EveryBadgerAccessIsGuarded` fails the build if a
// method reaches `s.db` any other way.
//
// # WHAT HAPPENS ON A FAULT
//
// The first contained fault LATCHES the store degraded. Further accesses are
// refused with `ErrDegraded` WITHOUT touching badger: the damage is not
// transient, every retry is another chance to fault on a goroutine that is not
// behind the guard, and the janitor would otherwise re-enter it every minute.
// Request history is a retention-bounded record, not authoritative state the
// gateway needs in order to decide anything, so a degraded store is the posture
// of a node that never had the toggle switched on — degrade, never exit, which
// is resilient.go's rule for this store and unchanged here.
//
// The fault is also recorded on disk (`storeguard.RecordFault`), which is what
// makes the recovery DETERMINISTIC rather than hopeful: the next start sees the
// marker, quarantines the damaged directory instead of opening it, and
// re-creates an empty store. That turns the crash loop into one degradation
// plus a self-heal on restart, reported through the surfaces CHAOS-62 already
// built — the `request_history` diagnostics row, `culvert_logstore_*`, and the
// `state_file_corrupt` alert — with no new operator vocabulary.
//
// # WHAT THIS DOES NOT FIX
//
// `SetPanicOnFault` is per-goroutine, so it protects the goroutines that run
// through this choke point and nothing else. badger's own compaction and
// value-log GC goroutines touch the same mappings and remain exposed: a damaged
// table that a compactor reaches first still kills the process. The same
// residual CHAOS-74 recorded for the category store applies here, for the same
// reason, and is not closable without a store that does not mmap (badger v4
// offers no such option) or process-level isolation.

import (
	"errors"
	"path/filepath"
	"sync/atomic"

	badger "github.com/dgraph-io/badger/v4"

	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/KidCarmi/Culvert/internal/storeguard"
)

// ErrDegraded is returned by an access to a store that has latched degraded
// after a contained memory fault. The store is refused WITHOUT touching badger:
// its mappings are damaged, and every further access is another chance to fault,
// possibly on a goroutine with no guard at all.
var ErrDegraded = errors.New("logstore: request-history store is degraded after a memory fault on its mapped files; history is off until restart")

// storeFaultState is the Store's runtime fault accounting. The boot outcome is
// recorded by the caller (logstore_health.go in package main); these are the
// counters for what goes wrong AFTER a healthy open, which that record cannot
// see because it is written on a lifecycle transition and never again.
type storeFaultState struct {
	// memFaults counts contained memory faults on this store's mapped files,
	// which is the signal that the backing volume can no longer supply the
	// mapping.
	memFaults atomic.Uint64
	// degraded latches on the first contained memory fault.
	degraded atomic.Bool
}

// Faults reports the contained-memory-fault count and whether the store has
// latched degraded. Nil-safe, side-effect-free and lock-free, so the
// diagnostics row and /metrics can call it from a request handler.
//
// Ordering contract (invariant: degraded ⇒ memFaults ≥ 1). noteMemFault ADDS to
// memFaults BEFORE it sets degraded, and this reader loads degraded BEFORE
// memFaults. Go's atomics are sequentially consistent, so a reader that sees
// degraded is guaranteed to see the Add that preceded it. The other order could
// catch memFaults before the Add and degraded after the CAS, so a scrape would
// report a degraded store with "0 memory fault(s)".
func (s *Store) Faults() (memFaults uint64, degraded bool) {
	if s == nil {
		return 0, false
	}
	degraded = s.fault.degraded.Load()
	memFaults = s.fault.memFaults.Load()
	return memFaults, degraded
}

// Degraded reports whether the store has latched degraded. Nil-safe.
func (s *Store) Degraded() bool {
	return s != nil && s.fault.degraded.Load()
}

// ── the single choke point for badger data access ────────────────────────────

// access runs op against badger. It refuses with ErrDegraded once the store has
// latched, without touching badger. Otherwise op runs under memory-fault
// containment, and a first contained fault from ANY method latches the store
// instead of killing the process.
func (s *Store) access(op func() error) error {
	if s.fault.degraded.Load() {
		return ErrDegraded
	}
	return s.contain(op)
}

// contain runs op under memory-fault containment and latches the store on a
// contained fault. It does not refuse a degraded store. That is for Close, which
// must still release badger's resources and directory lock on a store that has
// already faulted.
func (s *Store) contain(op func() error) error {
	err := storeguard.ContainFault(s.mapDir, op)
	if storeguard.IsStoreFault(err) {
		s.latchFault(err)
	}
	return err
}

// view runs fn inside a contained badger READ transaction. It is the form every
// read path in this package uses, so the guard is applied once, around the whole
// transaction, rather than per item: the iterator, its seeks and its value reads
// all touch the same mappings, and a fault in any of them makes the rest equally
// hopeless. A store that has latched degraded is refused without opening a
// transaction at all.
func (s *Store) view(fn func(txn *badger.Txn) error) error {
	return s.access(func() error { return s.db.View(fn) })
}

// latchFault accounts a contained memory fault, and on the latch transition
// reports it ONCE and records it for the next start. A log line per fault would
// be a flood driven by janitor ticks and admin queries, which is the outage
// shape this file exists to prevent.
func (s *Store) latchFault(err error) {
	if !s.noteMemFault() {
		return
	}
	// The error text is object-derived and can embed a filesystem path, so it
	// goes through the recognized sanitizer and %q rather than %v (CWE-117).
	obs.Printf("LogStore: memory fault reading the request-history store — request history is now OFF for the life of this process, proxying and policy are unaffected; the data volume is damaged or has gone away, and the next start will quarantine the store and begin a new one: %q", obs.Sanitize(err.Error()))
	s.recordFault(err)
}

// noteMemFault accounts one contained memory fault and latches degraded,
// reporting whether this call was the one that latched it. The Add comes BEFORE
// the CAS: that is the writer half of Faults' ordering contract.
func (s *Store) noteMemFault() (first bool) {
	s.fault.memFaults.Add(1)
	return s.fault.degraded.CompareAndSwap(false, true)
}

// recordFault leaves the marker that makes the next start quarantine this store
// instead of opening it again. Written beside `dir` AS OPENED, because that is
// the path `OpenResilientTTL` hands `storeguard.Open` and therefore the path the
// next start looks at — unlike mapDir, which exists for address matching.
//
// A store opened through OpenTTL directly (tests, and callers that already know
// the directory is sound) has no quarantine step to arm, but the marker is
// still correct there: it describes the directory, not the opener.
func (s *Store) recordFault(cause error) {
	if s.dir == "" {
		return
	}
	if err := storeguard.RecordFault(s.dir, cause.Error()); err != nil {
		obs.Printf("LogStore: could not record the memory fault for the next start; the request-history store will not be quarantined automatically on restart: %q", obs.Sanitize(err.Error()))
	}
}

// resolveStoreDir returns dir with symlinks resolved, which is the form
// ContainFault needs: it matches a faulting address against the kernel's view of
// the mapped files, and the kernel reports resolved paths. It is resolved ONCE,
// at open, while the volume is known to be healthy — by the time of a fault the
// volume may be too far gone to resolve. Falling back to dir keeps containment
// working for the ordinary case where there is no symlink to resolve.
func resolveStoreDir(dir string) string {
	if dir == "" {
		return dir
	}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		return resolved
	}
	return dir
}
