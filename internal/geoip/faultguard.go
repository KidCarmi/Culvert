package geoip

// faultguard.go — CHAOS-150: containing a memory fault raised by the GeoIP
// database's memory mapping AFTER a healthy open.
//
// # WHY THIS EXISTS
//
// `maxminddb` maps the whole `.mmdb` file `PROT_READ|MAP_SHARED`
// (`reader_mmap.go` → `mmap_unix.go`) and never reads it any other way: every
// `Reader.Country` walks the binary search tree straight out of the mapped
// region (`node.go` `nodeReader24.readLeft`), and the decoder then reads the
// data section out of the same region. There is no configuration that reads the
// database through ordinary file I/O instead, so the mapping is not optional.
//
// Touching a page of a mapping whose backing file can no longer supply it
// raises SIGBUS. The Go runtime turns that into `fatal error: fault`, which is
// NOT a panic: `recover()` cannot see it, `crashguard.go` cannot see it, and no
// log line survives it. The process dies — and this process is the HTTP, HTTPS
// and SOCKS5 proxy, the control plane and the admin UI at once.
//
// That is the shape the register recorded as GEO-1 (§34.7, see InitGeoDB), and
// CHAOS-74's own containment file cites it as "the worst failure shape in the
// register, because containment is not available at all"
// (`internal/storeguard/faultguard.go`). Containment IS available: CHAOS-74
// built it for `internal/catdb`, store-agnostically, and CHAOS-149 applied the
// same guard to `internal/logstore`. This file is the third and last
// application, and the reader it guards is the most REACHABLE of the three:
//
//   - `maybeTrackDestinationCountry` (proxy.go) spawns one country tracker per
//     ALLOWED PROXIED REQUEST whenever a database is loaded — no policy rule is
//     required — and that goroutine calls `LookupByIP` for any host the
//     50,000-entry IP→country cache has not seen.
//   - the policy path's own country check arms `warmGeoHost`
//     (geoip_resolve_health.go) on a cache miss, which calls `LookupByIP` on the
//     bounded warm pool.
//
// So the mapping read is reachable by any client that names an unseen host.
// Worse, the tracker goroutine carries `defer recoverGoroutine("geo")` — a
// recover that cannot see a fault. It is containment the hot path ADVERTISES
// and does not have, which is why the exposure survived a reading of that path.
//
// Measured through the production path (`fault_chaos150_test.go`): a healthy
// open, a healthy lookup, `truncate(path, 0)`, then
//
//	unexpected fault address 0x7ff99170c000
//	fatal error: fault
//	[signal SIGBUS: bus error code=0x2 addr=0x7ff99170c000]
//	maxminddb.nodeReader24.readLeft(...)
//	maxminddb.(*Reader).traverseTree(...)
//	geoip2.(*Reader).Country(...)
//	geoip.(*geoCache).lookup(...)
//	geoip.LookupByIP(...)
//
// # WHAT IT DOES INSTEAD
//
// A contained fault LATCHES the engine: the reader is never entered again for
// the life of the process, so the fault count is bounded by one rather than by
// request volume, and no later lookup can fault on a goroutine that happens to
// have no guard. The latch is reported once, through the operator surfaces the
// engine already owns: the process log, and `LoadError`, which `GET /api/geoip`
// renders as `lastError` and the Security panel's GeoIP row shows. `Enabled`
// reports false from that moment, because a database whose mapping cannot be
// read is not a loaded database — and because the `geoip_database_for_rules`
// diagnostics row keys on exactly that, so naming the country rules this
// silences needs no new wiring. That row reads the latch directly
// (`MemoryFaults`), not through `LoadError`, because its THIRD cause needs a
// different operator action from the failed-load one: nothing retries this.
//
// # WHY THE CACHE GOES WITH IT
//
// The IP→country cache still holds up to 50,000 entries read before the damage,
// and `Enabled` returning false puts them out of reach. That is deliberate.
// Serving them would leave destination-country rules matching for the hot set
// and silently not matching for everything else — a security control with
// partial, shrinking coverage that no surface can describe. A clean, loud off
// is the posture the rest of the tree takes for the same question (catdb drops
// to Layer-1-only rather than serving a half-store), and a country rule that
// does not match is already the engine's documented fail-closed behaviour on a
// cache miss (policy.go `matchDestNorm`).
//
// # WHAT THIS DOES NOT FIX
//
// `SetPanicOnFault` is per-goroutine, so this protects the goroutines that run
// through this choke point and nothing else. Nothing else in this process reads
// the mapping — the engine is a leaf and the reader never escapes it — but the
// kernel can still deliver a fault to a goroutine Culvert does not own if a
// future dependency maps the same file. Containment is also Linux-only
// (`storeguard.FaultContainmentSupported`); elsewhere a fault re-panics by
// design, which is no worse than today.

import (
	"errors"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/KidCarmi/Culvert/internal/storeguard"
)

// ErrDegraded is returned by the choke point once the engine has latched after a
// contained memory fault. The reader is refused WITHOUT being entered: the
// damage is not transient, and every retry is another chance to fault.
var ErrDegraded = errors.New("geoip: database is degraded after a memory fault on its mapped file; country lookups are off until restart")

var (
	// geoMemFaults counts contained memory faults on the database's mapping.
	// The latch bounds it at one per process; it is still a counter rather than
	// a flag so a future reader that widens the latch cannot do so silently.
	geoMemFaults atomic.Uint64
	// geoDegraded latches on the first contained fault and never clears. A
	// reload would be the only way to clear it, and GEO-1 (see InitGeoDB)
	// records why this engine has no reload.
	//
	// Ordering contract (invariant: degraded ⇒ memFaults ≥ 1), the same one
	// internal/catdb pins: noteMemFault ADDS before it sets degraded, and
	// MemoryFaults loads degraded BEFORE the count. Go's atomics are
	// sequentially consistent, so a reader that sees degraded==true is
	// guaranteed to see the Add that preceded it; the other order could report
	// a degraded engine with "0 memory fault(s)" to a scrape.
	geoDegraded atomic.Bool
)

// MemoryFaults reports contained memory faults on the database's mapped file
// and whether the engine has latched degraded.
//
// A non-zero count means the volume holding the `.mmdb` damaged it or went
// away after a healthy open. It is the signal an operator acts on: the country
// half of policy is off until the file is replaced and the process restarted.
func MemoryFaults() (faults uint64, degraded bool) {
	degraded = geoDegraded.Load()
	return geoMemFaults.Load(), degraded
}

// noteMemFault accounts one contained fault and latches, reporting whether this
// call performed the latch transition. The Add happens BEFORE the CAS: that is
// the writer half of MemoryFaults' ordering contract.
func noteMemFault() bool {
	geoMemFaults.Add(1)
	return geoDegraded.CompareAndSwap(false, true)
}

// degradedMessage is the text recorded for LoadError and rendered by every
// operator surface that already reads it. It names the consequence first,
// because that is what an operator has to act on.
const degradedMessage = "memory fault reading the GeoIP database's mapped file — the data volume damaged it or went away after a healthy open; destination-country rules match nothing and node geo-tagging is off until the file is replaced and Culvert is restarted (there is no automatic retry)"

// read runs op against the mapped reader with memory-fault containment armed on
// the calling goroutine. A degraded engine is refused without arming anything
// and without entering the reader.
//
// resolved is the database path with symlinks resolved at LOAD time, while the
// volume was known to be healthy: ContainFault matches a faulting address
// against the kernel's view of the mapped files, which uses resolved paths, and
// by the time of a fault the volume may be too far gone to resolve. An empty
// path cannot be matched against, so containment would fail closed (re-panic)
// anyway; op still runs, exactly as it did before this file existed.
func read(resolved string, op func() error) error {
	if geoDegraded.Load() {
		return ErrDegraded
	}
	if resolved == "" {
		return op()
	}
	err := storeguard.ContainFault(resolved, op)
	if storeguard.IsStoreFault(err) {
		latchFault(err)
	}
	return err
}

// readForLoad runs a load-time read (the open itself, which decodes metadata out
// of the mapping) under containment WITHOUT latching. Nothing has been
// published, so there is no live reader to turn off: a fault here means this
// load failed, which is what the caller already knows how to report.
func readForLoad(resolved string, op func() error) error {
	if resolved == "" {
		return op()
	}
	return storeguard.ContainFault(resolved, op)
}

// latchFault reports the latch ONCE and records it where the operator surfaces
// look. A line per fault would be a flood driven by request volume, which is the
// outage shape this file exists to prevent — and the latch makes a second one
// impossible in any case.
func latchFault(err error) {
	if !noteMemFault() {
		return
	}
	// The error text is object-derived and can embed a filesystem path, so it
	// goes through the recognized sanitizer and %q rather than %v (CWE-117).
	obs.Printf("GeoIP: %s: %q", degradedMessage, obs.Sanitize(err.Error()))
	recordDegraded()
}

// recordDegraded publishes the latch through LoadError, which is the engine's
// existing "the configured database is not usable, and here is why" surface:
// GET /api/geoip renders it as lastError, the Security panel's GeoIP row shows
// it in red, and checkGeoDatabaseForRules (geoip_database_health.go) names the
// country rules it silences. Widening that field from "the last LOAD failed" to
// "the configured database is not usable" is deliberate: every consumer already
// treats it as the second, and inventing a parallel field would have left the
// GUI reporting a plain "Disabled" for a damaged volume.
func recordDegraded() {
	geoDBMu.Lock()
	defer geoDBMu.Unlock()
	geoLoadErr = degradedMessage
	geoLoadAt = time.Now()
}

// resolveDBPath returns path with symlinks resolved, falling back to the
// absolute form and then to path itself. Called at load time only.
func resolveDBPath(path string) string {
	if path == "" {
		return ""
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	if resolved, rerr := filepath.EvalSymlinks(abs); rerr == nil {
		return resolved
	}
	return abs
}
