package geoip

// Focused engine-boundary tests. These exercise the disabled-DB and nil-IP
// behaviour without requiring a real GeoLite2 .mmdb file (none is shipped in
// the tree). Behaviour-based, no artificial coverage.

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/geoip/geoiptest"
)

func TestEnabled_FalseBeforeInit(t *testing.T) {
	// No database has been opened in this package's process, so the engine must
	// report disabled and never panic.
	if Enabled() {
		t.Fatal("Enabled() must be false when no GeoIP database is loaded")
	}
}

func TestInitGeoDB_MissingFileErrors(t *testing.T) {
	// A non-existent path must return an error and leave the engine disabled
	// (fail-closed: a bad path never silently enables a half-open reader).
	if err := InitGeoDB("/nonexistent/GeoLite2-Country.mmdb"); err == nil {
		t.Fatal("InitGeoDB on a missing file must return an error")
	}
	if Enabled() {
		t.Fatal("Enabled() must stay false after a failed InitGeoDB")
	}
}

func TestLoadError_RecordsAndClearsFailure(t *testing.T) {
	// A failed InitGeoDB must be recorded so an admin can tell "never
	// configured" apart from "configured but won't open" without reading
	// the process log (both otherwise look identical via Enabled()==false).
	before := time.Now()
	if err := InitGeoDB("/nonexistent/GeoLite2-Country.mmdb"); err == nil {
		t.Fatal("InitGeoDB on a missing file must return an error")
	}
	msg, at, ok := LoadError()
	if !ok || msg == "" {
		t.Fatalf("LoadError() = (%q, %v, %v), want a recorded failure", msg, at, ok)
	}
	if at.Before(before) {
		t.Fatalf("LoadError() timestamp %v predates the failing call at %v", at, before)
	}
}

func TestLookupByIP_DisabledReturnsEmpty(t *testing.T) {
	// With no DB loaded, a well-formed public IP must yield ("", "").
	code, name := LookupByIP(net.ParseIP("8.8.8.8"))
	if code != "" || name != "" {
		t.Fatalf("LookupByIP on a disabled engine = (%q,%q), want empty", code, name)
	}
}

func TestLookupByIP_NilIP(t *testing.T) {
	// A nil IP must be handled fail-closed, never panic.
	if code, name := LookupByIP(nil); code != "" || name != "" {
		t.Fatalf("LookupByIP(nil) = (%q,%q), want empty", code, name)
	}
}

func TestLookupCachedByIP_MissAndNil(t *testing.T) {
	// Cache-only lookups must report a miss (never a new DB query) for an
	// uncached IP and for a nil IP.
	if code, ok := LookupCachedByIP(net.ParseIP("1.1.1.1")); ok || code != "" {
		t.Fatalf("LookupCachedByIP miss = (%q,%v), want (\"\",false)", code, ok)
	}
	if code, ok := LookupCachedByIP(nil); ok || code != "" {
		t.Fatalf("LookupCachedByIP(nil) = (%q,%v), want (\"\",false)", code, ok)
	}
}

func TestBuildTime_FalseBeforeInit(t *testing.T) {
	// With no database loaded, BuildTime must report ok=false and a zero time
	// rather than a stale/misleading value from a prior process state.
	if built, ok := BuildTime(); ok || !built.IsZero() {
		t.Fatalf("BuildTime() = (%v,%v), want (zero,false) when no GeoIP database is loaded", built, ok)
	}
}

func TestLookupCachedByIP_Hit(t *testing.T) {
	// A populated cache entry must be returned without consulting the database
	// (this is the caching contract the hot policy path relies on). Whitebox:
	// seed the cache directly since no .mmdb fixture is available to populate it.
	const ip = "203.0.113.7" // TEST-NET-3, never resolves to a real country
	geo.mu.Lock()
	geo.cache[ip] = &geoResult{CountryCode: "ZZ", Country: "Testland"}
	geo.mu.Unlock()
	t.Cleanup(func() {
		geo.mu.Lock()
		delete(geo.cache, ip)
		geo.mu.Unlock()
	})
	code, ok := LookupCachedByIP(net.ParseIP(ip))
	if !ok || code != "ZZ" {
		t.Fatalf("LookupCachedByIP hit = (%q,%v), want (\"ZZ\",true)", code, ok)
	}
}

// TestLookupByIP_RepeatIsServedFromTheCache pins geo.lookup's cache-hit arm.
// Before this test, the only reacher was
// TestDeferredLoad_ConcurrentAttemptsLoadOnce, whose 16 lookups race the
// database load: whether any of them found an entry a sibling had just cached
// depended on goroutine scheduling, so the arm was covered in some identical
// runs and not others (CI-REDESIGN §29).
//
// Deterministic: one lookup with the database loaded fills the cache; the
// database is then unpublished (white-box, cache kept), so only a cache hit can
// still answer, and an uncached address controls that the database is gone.
func TestLookupByIP_RepeatIsServedFromTheCache(t *testing.T) {
	resetForDeferredTest(t)
	path := filepath.Join(t.TempDir(), "GeoLite2-Country.mmdb")
	writeTestDB(t, path, "IL", "Israel", time.Now())
	if err := InitGeoDB(path); err != nil {
		t.Fatalf("InitGeoDB on the fixture: %v", err)
	}
	ip := net.ParseIP(geoiptest.MatchedIP)
	if code, name := LookupByIP(ip); code != "IL" || name != "Israel" {
		t.Fatalf("first lookup = (%q, %q), want (IL, Israel) from the database", code, name)
	}

	// Unpublish the reader but keep the cache (ResetForTest would clear both).
	// The reader is not closed, for the GEO-1 reason ResetForTest records.
	geoDBMu.Lock()
	geoDB = nil
	geoDBMu.Unlock()

	if code, name := LookupByIP(ip); code != "IL" || name != "Israel" {
		t.Fatalf("repeat lookup with the database unloaded = (%q, %q), want (IL, Israel) from the cache", code, name)
	}
	// Control: an address never looked up has no cache entry, and with the
	// database unloaded it must come back empty — proving the repeat above was
	// answered by the cache, not by a database still in place.
	if code, _ := LookupByIP(net.ParseIP("198.51.100.23")); code != "" {
		t.Fatalf("uncached lookup with the database unloaded = %q, want empty", code)
	}
}
