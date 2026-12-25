//go:build linux

// Real mapping faults are contained on Linux only
// (storeguard.FaultContainmentSupported); elsewhere they re-panic by design, so
// these gates run where containment exists.

package geoip

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/geoip/geoiptest"
)

// loadedEngine writes a real .mmdb, loads it through the production entry point
// and returns the path. The load is HEALTHY — the state every operator surface
// reports as "GeoIP: Enabled" — which is the whole point: this round is about
// the window AFTER a healthy open, which no boot-time check can see.
func loadedEngine(t *testing.T) string {
	t.Helper()
	ResetForTest()
	t.Cleanup(ResetForTest)
	dir := t.TempDir()
	path := filepath.Join(dir, "GeoLite2-Country.mmdb")
	if err := geoiptest.WriteCountryDB(path, "DE", "Germany", time.Unix(1_700_000_000, 0)); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if err := InitGeoDB(path); err != nil {
		t.Fatalf("InitGeoDB: %v", err)
	}
	if !Enabled() {
		t.Fatal("a freshly loaded database must report enabled")
	}
	if faults, degraded := MemoryFaults(); faults != 0 || degraded {
		t.Fatalf("a healthy engine already reports trouble: faults=%d degraded=%v", faults, degraded)
	}
	return path
}

// TestLookupByIP_VolumeDamageAfterHealthyOpenIsContained is CHAOS-150's
// headline gate.
//
// Measured pre-fix behavior, against this exact sequence: the second LookupByIP
// raised
//
//	unexpected fault address 0x7ff99170c000
//	fatal error: fault
//	[signal SIGBUS: bus error code=0x2 addr=0x7ff99170c000]
//	maxminddb.nodeReader24.readLeft(...)
//	maxminddb.(*Reader).traverseTree(...)
//	maxminddb.(*Reader).lookupPointer(...)
//	geoip2.(*Reader).Country(...)
//	geoip.(*geoCache).lookup(...)
//	geoip.LookupByIP(...)
//
// and killed the process. `fatal error: fault` is not a panic, so neither
// recover() nor the tracker goroutine's own `defer recoverGoroutine("geo")`
// could see it: on a node with a database loaded, where one tracker runs per
// allowed proxied request, one damaged file was a total gateway outage with no
// log line. This test passing is the containment working — it cannot pass in a
// process that died.
func TestLookupByIP_VolumeDamageAfterHealthyOpenIsContained(t *testing.T) {
	path := loadedEngine(t)

	// The engine is healthy and serving. This is the state GET /api/geoip
	// reports as enabled, with a build date and an age.
	if code, name := LookupByIP(net.ParseIP(geoiptest.MatchedIP)); code != "DE" || name != "Germany" {
		t.Fatalf("healthy lookup before damage: code=%q name=%q", code, name)
	}

	// The data volume damages the database underneath the live mapping.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	// A DIFFERENT address, so the IP→country cache cannot answer it and the
	// walk has to enter the mapping.
	code, name := LookupByIP(net.ParseIP("9.9.9.9"))
	if code != "" || name != "" {
		t.Fatalf("a damaged database must not claim a country: code=%q name=%q", code, name)
	}

	faults, degraded := MemoryFaults()
	if faults != 1 {
		t.Fatalf("the mapping fault was not accounted: faults=%d", faults)
	}
	if !degraded {
		t.Fatal("the engine must latch degraded after a mapping fault")
	}

	// Every operator surface the engine owns must now say so. Enabled() is what
	// the per-request tracker, the readiness row, GET /api/geoip and the
	// geoip_database_for_rules diagnostics row all read.
	if Enabled() {
		t.Fatal("a degraded engine must not report enabled")
	}
	if built, ok := BuildTime(); ok {
		t.Fatalf("a degraded engine reported a build time: %v", built)
	}
	msg, at, ok := LoadError()
	if !ok {
		t.Fatal("the latch was not published through LoadError, so no operator surface can see it")
	}
	if !strings.Contains(msg, "memory fault") || at.IsZero() {
		t.Fatalf("LoadError does not describe the fault: msg=%q at=%v", msg, at)
	}
	// The operator has to be told that nothing retries this, because the
	// sibling condition (a failed LOAD) is retried every two minutes and the
	// existing diagnostics text says so.
	if !strings.Contains(msg, "restart") {
		t.Fatalf("LoadError must name the recovery action: %q", msg)
	}
}

// TestDegradedEngine_RefusesEveryPathWithoutReEnteringTheReader is the latch
// gate. Containment keeps the process alive; the latch is what keeps it alive
// under LOAD. Without it the fault count would grow with request volume and
// every retry would be another chance to fault — possibly on a goroutine with
// no guard at all, which is the residual this design cannot otherwise bound.
func TestDegradedEngine_RefusesEveryPathWithoutReEnteringTheReader(t *testing.T) {
	path := loadedEngine(t)
	if err := os.Truncate(path, 0); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if code, _ := LookupByIP(net.ParseIP("9.9.9.9")); code != "" {
		t.Fatalf("damaged lookup answered %q", code)
	}
	faults, degraded := MemoryFaults()
	if faults != 1 || !degraded {
		t.Fatalf("latch precondition: faults=%d degraded=%v", faults, degraded)
	}

	// Twenty rounds across every entry point, each with an address the cache
	// has never held, plus the read-only accessors the surfaces poll.
	for i := 0; i < 20; i++ {
		ip := net.ParseIP(fmt.Sprintf("203.0.113.%d", i))
		if code, name := LookupByIP(ip); code != "" || name != "" {
			t.Fatalf("a degraded engine answered a lookup: %q %q", code, name)
		}
		if code, ok := LookupCachedByIP(ip); ok || code != "" {
			t.Fatalf("a degraded engine answered a cached lookup: %q", code)
		}
		if Enabled() {
			t.Fatal("a degraded engine reported enabled")
		}
		if _, ok := BuildTime(); ok {
			t.Fatal("a degraded engine reported a build time")
		}
		if _, _, ok := LoadError(); !ok {
			t.Fatal("a degraded engine stopped reporting its cause")
		}
	}
	if after, _ := MemoryFaults(); after != faults {
		t.Fatalf("the degraded engine kept entering the reader: faults went %d -> %d", faults, after)
	}
}

// TestRead_OrdinaryPanicIsNotSwallowed is the negative control that keeps the
// containment from becoming a blanket recover. A nil-pointer dereference on the
// lookup path is a BUG, not a failing volume: swallowing it would report a code
// defect as disk damage, latch the engine for the life of the process and hide
// the crash from crashguard. storeguard distinguishes the two by the runtime's
// Addr() method plus a /proc/self/maps check; this gate pins that the engine
// gets the distinction it relies on.
func TestRead_OrdinaryPanicIsNotSwallowed(t *testing.T) {
	path := loadedEngine(t)
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("an ordinary panic was swallowed by the memory-fault guard")
		}
		if faults, degraded := MemoryFaults(); faults != 0 || degraded {
			t.Fatalf("an ordinary panic latched the engine: faults=%d degraded=%v", faults, degraded)
		}
	}()
	_ = read(path, func() error {
		var p *geoResult
		_ = p.CountryCode // nil dereference: a bug, not disk damage
		return nil
	})
}

// TestLookupByIP_UnmatchedAddressIsNotAFault is the second negative control.
// The overwhelmingly common outcome of a country lookup is an address the
// database has no record for, and maxminddb answers that with an empty record
// and no error. If it were counted the engine would latch on ordinary traffic
// and the new signal would be worthless.
func TestLookupByIP_UnmatchedAddressIsNotAFault(t *testing.T) {
	loadedEngine(t)
	if code, name := LookupByIP(net.ParseIP(geoiptest.UnmatchedIP)); code != "" || name != "" {
		t.Fatalf("unmatched address: code=%q name=%q", code, name)
	}
	if faults, degraded := MemoryFaults(); faults != 0 || degraded {
		t.Fatalf("an unmatched address was counted as damage: faults=%d degraded=%v", faults, degraded)
	}
	if !Enabled() {
		t.Fatal("an unmatched address disabled the engine")
	}
	// The record the database DOES carry still resolves, so the walk is intact.
	if code, _ := LookupByIP(net.ParseIP(geoiptest.MatchedIP)); code != "DE" {
		t.Fatalf("matched address after an unmatched one: %q", code)
	}
}

// TestOpenContained_DamagedFileIsALoadFailureNotALatch covers the load half.
// A database damaged BEFORE the open is an ordinary, reportable load failure:
// the file is re-stat'ed and re-mapped at its new size, so there is no fault to
// contain. It must stay a load error, leave the engine unlatched and leave the
// deferred-load retry (the two-minute loop in geoip_load_retry.go) free to try
// again — latching there would convert a replaceable file into a restart.
func TestOpenContained_DamagedFileIsALoadFailureNotALatch(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	dir := t.TempDir()
	path := filepath.Join(dir, "GeoLite2-Country.mmdb")
	if err := geoiptest.WriteCountryDB(path, "DE", "Germany", time.Unix(1_700_000_000, 0)); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	err := InitGeoDB(path)
	if err == nil {
		t.Fatal("a truncated database must fail to load")
	}
	if errors.Is(err, ErrDegraded) {
		t.Fatalf("a failed load must not be reported as a degradation: %v", err)
	}
	if faults, degraded := MemoryFaults(); faults != 0 || degraded {
		t.Fatalf("a failed load latched the engine: faults=%d degraded=%v", faults, degraded)
	}
	if !ArmDeferredLoad(path) {
		t.Fatal("a failed load must still arm the deferred retry")
	}
	// And the retry works once the operator replaces the file.
	if err := geoiptest.WriteCountryDB(path, "FR", "France", time.Unix(1_700_000_000, 0)); err != nil {
		t.Fatalf("replacement fixture: %v", err)
	}
	if _, loaded, lerr := TryDeferredLoad(); !loaded || lerr != nil {
		t.Fatalf("deferred retry after replacement: loaded=%v err=%v", loaded, lerr)
	}
	if code, _ := LookupByIP(net.ParseIP(geoiptest.MatchedIP)); code != "FR" {
		t.Fatalf("replacement database not in use: %q", code)
	}
}

// TestResetForTest_ClearsTheLatch guards the test-isolation half. The latch is
// process-global, so a fault gate that left it set would silently disable the
// engine for every later test in this binary — a false pass, not a failure.
func TestResetForTest_ClearsTheLatch(t *testing.T) {
	path := loadedEngine(t)
	if err := os.Truncate(path, 0); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if code, _ := LookupByIP(net.ParseIP("9.9.9.9")); code != "" {
		t.Fatalf("damaged lookup answered %q", code)
	}
	if _, degraded := MemoryFaults(); !degraded {
		t.Fatal("precondition: the engine must be latched")
	}
	ResetForTest()
	if faults, degraded := MemoryFaults(); faults != 0 || degraded {
		t.Fatalf("ResetForTest left the latch set: faults=%d degraded=%v", faults, degraded)
	}
	// A healthy database loads and serves again in the same process.
	fresh := filepath.Join(t.TempDir(), "fresh.mmdb")
	if err := geoiptest.WriteCountryDB(fresh, "SE", "Sweden", time.Unix(1_700_000_000, 0)); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if err := InitGeoDB(fresh); err != nil {
		t.Fatalf("reload after reset: %v", err)
	}
	if code, _ := LookupByIP(net.ParseIP(geoiptest.MatchedIP)); code != "SE" {
		t.Fatalf("engine did not recover after reset: %q", code)
	}
}

// TestReaderBuildTime_TouchesNoMappingAfterDamage pins the one exemption the
// guard wall grants: readerBuildTime reads geoip2's Metadata, and the wall
// lets it do so unguarded only because geoip2/maxminddb decode the metadata
// section into a plain struct at open time. If a future release ever decoded it
// lazily out of the mapping, readerBuildTime would become an unguarded mapping
// read on the load path — and this gate is what would fail, by dying, rather
// than a comment going quietly stale.
func TestReaderBuildTime_TouchesNoMappingAfterDamage(t *testing.T) {
	path := loadedEngine(t)
	geoDBMu.RLock()
	r := geoDB
	geoDBMu.RUnlock()
	if r == nil {
		t.Fatal("precondition: a reader must be published")
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	// Unguarded on purpose: the claim under test is that this reads no mapped
	// page. A process that survives to the assertion has proved it.
	if built := readerBuildTime(r); built.Unix() != 1_700_000_000 {
		t.Fatalf("metadata is not held off the mapping: %v", built)
	}
	if faults, degraded := MemoryFaults(); faults != 0 || degraded {
		t.Fatalf("reading metadata touched the mapping: faults=%d degraded=%v", faults, degraded)
	}
}
