// Package geoip is the GeoIP country-lookup engine: a local MaxMind GeoLite2
// (.mmdb) reader with an in-memory IP→country cache. It performs no DNS
// resolution and no SSRF/private-range filtering — callers resolve a host to a
// public net.IP first (see resolveHost in package main, which owns the shared
// SSRF check) and then call LookupByIP. The engine stays a leaf: it depends on
// no policy, proxy or control-plane package (extracted under ADR-0002, option
// F), and the only Culvert packages it reaches are the two leaf seams every
// internal owner uses — internal/obs for the log sink and internal/storeguard
// for memory-fault containment on its memory-mapped database (CHAOS-150, see
// faultguard.go).
package geoip

import (
	"math"
	"net"
	"sync"
	"time"

	"github.com/oschwald/geoip2-golang"
)

var (
	geoDBMu    sync.RWMutex
	geoDB      *geoip2.Reader // nil = disabled
	geoDBPath  string         // resolved path of the loaded .mmdb; "" when not loaded
	geoDBBuilt time.Time      // MaxMind build timestamp of the loaded .mmdb; zero when not loaded
	geoLoadErr string         // "" = no failure on record
	geoLoadAt  time.Time      // when geoLoadErr was last set
)

// InitGeoDB opens the GeoLite2-Country .mmdb file.
//
// **Call once at startup, and only at startup.** A failure is recorded for
// LoadError and left for the caller to log; it is cleared by a subsequent
// successful call so a fixed path stops reporting a stale error.
//
// The one runtime load that exists is TryDeferredLoad (deferred.go), which
// completes a load that FAILED at startup. It never reaches the hazard below:
// it publishes only while no reader is loaded, so it replaces and closes
// nothing. It is not a reload path, and GEO-1 still gates one.
//
// GEO-1 (CHAOS-64). This function used to claim that "subsequent calls replace
// the open reader atomically". The POINTER swap is atomic; the CLOSE is not
// safe, and the difference is a process kill rather than an error. geoCache.lookup
// copies `db := geoDB` under the read lock, RELEASES it, and only then calls
// db.Country(ip) — while the swap here calls old.Close() immediately after
// releasing the write lock. geoip2's Close reaches maxminddb's, which
// **munmaps the backing buffer** (reader_mmap.go), so an in-flight lookup
// holding the old reader reads unmapped memory: a SIGSEGV/SIGBUS that Go's
// recover() cannot catch, that crashguard.go never sees, and that leaves no log
// line — a total gateway outage with no evidence.
//
// It is NOT reachable today: loadGeoIP (geoip_startup.go) is the only
// production caller and runs during startup, before the proxy listener serves.
// The hazard is that a reload path is a natural next feature — CLAUDE.md
// mandates a GUI surface for every config option — and the old comment told
// whoever adds it that the swap was already safe. It is not. Before adding any
// runtime reload, the reader lifetime must be made safe first: hold the read
// lock across db.Country, or reference-count the reader. Recorded in
// roadmap/CHAOS-ENGINEERING-REVIEW.md §34.7 rather than fixed here, because
// building unreachable lifetime machinery for a path with no caller is the
// wrong trade — the trap was the claim, and the claim is what is corrected.
//
// CHAOS-150 corrects one of GEO-1's own remedies. This note used to offer a
// third option — "or simply never close the old one (a leaked mapping is
// strictly cheaper than a crash)" — and that one does not work. maxminddb's
// Open ends with `runtime.SetFinalizer(reader, (*Reader).Close)`
// (reader_mmap.go), so DROPPING the last reference to a reader IS a close: the
// finalizer munmaps the buffer once the reader becomes unreachable. Leaking the
// pointer leaks nothing. What keeps today's in-flight lookup safe is that
// geoCache.lookup holds the reader on its own stack for the whole of
// db.Country, which keeps it reachable — a property of that call shape, not of
// the "leak it" advice, and not something a future reload path inherits for
// free. Only the first two remedies above are real.
//
// CHAOS-150 also contains the OTHER fault on this mapping — the one that needs
// no reload at all, where the volume under a healthy, never-replaced database
// stops being able to supply a page. See faultguard.go.
func InitGeoDB(path string) error {
	r, resolved, err := openContained(path)
	if err != nil {
		geoDBMu.Lock()
		geoLoadErr = err.Error()
		geoLoadAt = time.Now()
		geoDBMu.Unlock()
		return err
	}
	built := readerBuildTime(r)
	geoDBMu.Lock()
	old := geoDB
	geoDB = r
	geoDBPath = resolved
	geoDBBuilt = built
	geoLoadErr = ""
	geoLoadAt = time.Now()
	geoDBMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// openContained opens path and returns the reader together with the resolved
// path every later read is contained against. The open itself reads the
// mapping — geoip2.Open maps the file and then decodes the metadata section out
// of the mapped region — so it runs under containment too. A fault here is
// reported as a failed load rather than latching the engine: nothing was
// published, so there is no live reader to turn off, and the caller (startup,
// or the two-minute deferred-load retry) already knows how to report and
// re-attempt a load that failed. Without this, a fault inside the open would
// kill the process on the retry goroutine instead.
func openContained(path string) (r *geoip2.Reader, resolved string, err error) {
	resolved = resolveDBPath(path)
	ferr := readForLoad(resolved, func() error {
		var oerr error
		r, oerr = geoip2.Open(path)
		return oerr
	})
	if ferr != nil {
		if r != nil {
			_ = r.Close()
		}
		return nil, resolved, ferr
	}
	return r, resolved, nil
}

// readerBuildTime returns the MaxMind build timestamp embedded in r's metadata.
func readerBuildTime(r *geoip2.Reader) time.Time {
	epoch := r.Metadata().BuildEpoch
	if epoch > math.MaxInt64 {
		epoch = math.MaxInt64 // implausible (year 292e9); clamp for the G115 conversion bound
	}
	return time.Unix(int64(epoch), 0).UTC() // #nosec G115 -- clamped above
}

// LoadError reports why the configured database is not usable, and when that
// was recorded. ok is false when no database was ever configured, or when the
// database is loaded and healthy — i.e. there is nothing for an operator to act
// on.
//
// Two causes reach it. A failed LOAD (InitGeoDB, or a TryDeferredLoad attempt),
// which the deferred loader keeps retrying; and, since CHAOS-150, a contained
// MEMORY FAULT on a database that loaded successfully and then lost its
// mapping, which nothing retries. The field was widened from the first cause to
// both deliberately: every consumer already treats it as "the configured
// database is not usable, and here is why" — GET /api/geoip renders it as
// lastError, the Security panel's GeoIP row shows it, and
// checkGeoDatabaseForRules (geoip_database_health.go) uses it to explain which
// country rules have stopped matching — and that row is also where the two
// causes are told apart, because only one of them has a retry to wait for.
func LoadError() (msg string, at time.Time, ok bool) {
	geoDBMu.RLock()
	defer geoDBMu.RUnlock()
	return geoLoadErr, geoLoadAt, geoLoadErr != ""
}

// Enabled reports whether a GeoIP database is loaded AND usable.
//
// CHAOS-150: an engine that has latched degraded after a contained memory fault
// reports false. A reader whose mapping cannot be read is not a loaded
// database, and every caller of this function asks the question that way —
// the per-request country tracker uses it to decide whether to spawn at all
// (proxy.go), LookupFull/LookupCached use it to skip resolution, readiness and
// GET /api/geoip report it to the operator, and checkGeoDatabaseForRules
// (geoip_database_health.go) uses it to decide whether to name the country
// rules that now match nothing. Reporting true for a dead reader would keep the
// hot path spawning goroutines to be refused one frame later and, worse, would
// suppress the one diagnostics row that explains the silence.
func Enabled() bool {
	if geoDegraded.Load() {
		return false
	}
	geoDBMu.RLock()
	ok := geoDB != nil
	geoDBMu.RUnlock()
	return ok
}

// BuildTime returns the loaded database's MaxMind build timestamp — embedded
// in the .mmdb file's own metadata, not the file's mtime — and whether a
// database is currently loaded. Culvert never auto-refreshes this file, and
// GeoLite2 country data degrades in accuracy over time, so callers use this
// to surface staleness to the operator (there is otherwise no signal that
// the loaded database predates a country's IP allocations).
func BuildTime() (built time.Time, ok bool) {
	if geoDegraded.Load() {
		// CHAOS-150: the age of a database that can no longer be read is not a
		// fact about a loaded database, and reporting one would put a build
		// date and an age beside a "not usable" status on the same panel.
		return time.Time{}, false
	}
	geoDBMu.RLock()
	defer geoDBMu.RUnlock()
	if geoDB == nil {
		return time.Time{}, false
	}
	return geoDBBuilt, true
}

type geoResult struct {
	CountryCode string
	Country     string
}

type geoCache struct {
	mu    sync.RWMutex
	cache map[string]*geoResult
}

const geoCacheMaxSize = 50_000

var geo = &geoCache{cache: make(map[string]*geoResult)}

func (g *geoCache) lookup(ipStr string) (code, name string) {
	g.mu.RLock()
	if r, ok := g.cache[ipStr]; ok {
		code, name = r.CountryCode, r.Country
		g.mu.RUnlock()
		return
	}
	g.mu.RUnlock()

	geoDBMu.RLock()
	db, resolved := geoDB, geoDBPath
	geoDBMu.RUnlock()
	if db == nil {
		return "", ""
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", ""
	}
	// CHAOS-150: db.Country walks the search tree straight out of the `.mmdb`
	// memory mapping, so a volume that can no longer supply a page raises
	// SIGBUS — `fatal error: fault`, not a panic, and the whole gateway dies.
	// This is the engine's ONLY mapping read and therefore its only choke
	// point; faultguard.go explains why, and TestNoUnguardedReaderAccess fails
	// the build if a second one appears.
	var record *geoip2.Country
	if err := read(resolved, func() error {
		var rerr error
		record, rerr = db.Country(ip)
		return rerr
	}); err != nil || record == nil {
		return "", ""
	}
	code = record.Country.IsoCode
	name = record.Country.Names["en"]

	g.mu.Lock()
	if len(g.cache) >= geoCacheMaxSize {
		// Evict ~10 % of entries to avoid thrashing (one-at-a-time eviction
		// under sustained load causes a cache miss on nearly every new IP).
		toEvict := geoCacheMaxSize / 10
		if toEvict == 0 {
			toEvict = 1
		}
		evicted := 0
		for k := range g.cache {
			delete(g.cache, k)
			evicted++
			if evicted >= toEvict {
				break
			}
		}
	}
	g.cache[ipStr] = &geoResult{CountryCode: code, Country: name}
	g.mu.Unlock()
	return
}

// lookupCached returns the cached country code for ipStr without ever issuing a
// new database lookup. Safe to call on the hot policy path.
func (g *geoCache) lookupCached(ipStr string) (code string, ok bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if r, hit := g.cache[ipStr]; hit {
		return r.CountryCode, true
	}
	return "", false
}

// LookupByIP returns the ISO country code and full name for an already-resolved
// public IP. Returns ("", "") when GeoIP is disabled, the IP is nil, or the
// lookup fails. Host resolution + SSRF filtering is the caller's responsibility.
func LookupByIP(ip net.IP) (code, name string) {
	if ip == nil {
		return "", ""
	}
	return geo.lookup(ip.String())
}

// LookupCachedByIP returns the country code only if already cached; it never
// triggers a new database lookup. Returns ("", false) on a cache miss or a nil IP.
func LookupCachedByIP(ip net.IP) (code string, ok bool) {
	if ip == nil {
		return "", false
	}
	return geo.lookupCached(ip.String())
}
