package admission

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// These tests pin IPFilter.ReplaceEntries (the entry-set replacement behind
// POST /api/security {"ipList": [...]}) and ValidateIPEntry (the pure parse
// rule the admin handler pre-validates a whole request with before applying
// any field).

// replaceEntriesSentinel is listed in BOTH the old and the new allowlist of
// the intermediate-view tests, so every view a correct replacement publishes
// admits it. An empty intermediate (ClearAll then AddAll) denies it.
const replaceEntriesSentinel = "192.0.2.10"

// replaceEntriesList returns n distinct valid entries plus the sentinel.
func replaceEntriesList(n int) []string {
	return append(bulkLoadEntries(n), replaceEntriesSentinel)
}

// TestIPFilterReplaceEntries_PublishesExactlyOnceAndKeepsMode: one lock, one
// publish, at any entry count (the bulk-load invariant AddAll and Replace
// already hold), the publish is ReplaceEntries' own, the mode is untouched and
// the previous entries are gone.
func TestIPFilterReplaceEntries_PublishesExactlyOnceAndKeepsMode(t *testing.T) {
	for _, n := range []int{0, 1, 2000, 8000} {
		f := &IPFilter{single: map[string]bool{}}
		f.SetMode("allow")
		if err := f.Add("203.0.113.47"); err != nil {
			t.Fatal(err)
		}
		rec := recordIPFilterPublishes(f)
		before := f.view.Load()

		if bad := f.ReplaceEntries(replaceEntriesList(n)); bad != nil {
			t.Fatalf("n=%d: valid entries rejected: %v", n, bad)
		}

		rec.mu.Lock()
		events := append([]ipFilterPublishEvent(nil), rec.events...)
		rec.mu.Unlock()
		if len(events) != 1 {
			t.Fatalf("n=%d: ReplaceEntries published %d views, want exactly 1", n, len(events))
		}
		if events[0].method != "ReplaceEntries" || events[0].view == before || events[0].view != f.view.Load() {
			t.Fatalf("n=%d: the single publish must be ReplaceEntries' own and be the view readers load", n)
		}
		if f.Mode() != "allow" {
			t.Fatalf("n=%d: ReplaceEntries changed the mode to %q", n, f.Mode())
		}
		if f.Allowed("203.0.113.47") {
			t.Errorf("n=%d: a discarded allowlist entry still admits", n)
		}
		if !f.Allowed(replaceEntriesSentinel) {
			t.Errorf("n=%d: a new allowlist entry is denied", n)
		}
		if got := len(f.List()); got != n+1 {
			t.Errorf("n=%d: List has %d entries, want %d", n, got, n+1)
		}
	}
}

// TestIPFilterReplaceEntries_EmptyClearsAndKeepsMode: nil and [] both clear
// every entry in one publish and keep the mode — an emptied allowlist denies
// everything, an emptied blocklist admits everything. That is the documented
// `"ipList": []` semantics, identical to what restore/rollback install.
func TestIPFilterReplaceEntries_EmptyClearsAndKeepsMode(t *testing.T) {
	for _, entries := range [][]string{nil, {}} {
		for _, mode := range []string{"allow", "block"} {
			f := &IPFilter{single: map[string]bool{}}
			f.SetMode(mode)
			f.AddAll([]string{"203.0.113.47", "198.51.100.0/24"})
			publishes := countIPFilterPublishes(f)

			if bad := f.ReplaceEntries(entries); bad != nil {
				t.Fatalf("mode %q: unexpected invalid entries %v", mode, bad)
			}
			if got := publishes(); got != 1 {
				t.Errorf("mode %q entries %#v: published %d times, want 1", mode, entries, got)
			}
			if f.Mode() != mode || len(f.List()) != 0 {
				t.Fatalf("mode %q: after clear mode=%q list=%v", mode, f.Mode(), f.List())
			}
			wantAllowed := mode == "block"
			if got := f.Allowed("203.0.113.47"); got != wantAllowed {
				t.Errorf("mode %q: Allowed after clear = %v, want %v", mode, got, wantAllowed)
			}
		}
	}
}

// TestIPFilterReplaceEntries_InvalidEntriesReported: an invalid entry is
// skipped and reported exactly as Replace / AddAll report it, under the same
// single publish. (The admin handler never reaches this: it pre-validates.)
func TestIPFilterReplaceEntries_InvalidEntriesReported(t *testing.T) {
	f := &IPFilter{single: map[string]bool{}}
	f.SetMode("block")
	publishes := countIPFilterPublishes(f)
	bad := f.ReplaceEntries([]string{"10.0.0.1", "not-an-ip", "10.0.0.0/24"})
	if len(bad) != 1 || bad[0].Entry != "not-an-ip" || bad[0].Err == nil {
		t.Fatalf("invalid = %v, want exactly the one malformed entry", bad)
	}
	if got := publishes(); got != 1 {
		t.Errorf("published %d times, want 1", got)
	}
	ref := &IPFilter{single: map[string]bool{}}
	refBad := ref.Replace("block", []string{"10.0.0.1", "not-an-ip", "10.0.0.0/24"})
	if len(refBad) != 1 || refBad[0].Err.Error() != bad[0].Err.Error() {
		t.Errorf("ReplaceEntries error %v differs from Replace's %v", bad[0].Err, refBad)
	}
}

// TestIPFilterReplaceEntries_MatchesReplaceWithCurrentMode is the differential
// control: ReplaceEntries on a live filter answers every probe, and lists the
// same entries, as Replace(currentMode, entries) on a fresh one.
func TestIPFilterReplaceEntries_MatchesReplaceWithCurrentMode(t *testing.T) {
	probes := []string{
		"10.0.0.1", "10.0.0.2", "198.51.100.9", "198.51.101.1", "203.0.113.5",
		"::ffff:10.0.0.1", "2001:db8::1", "2001:db8:1::1", "192.0.2.77", "not-an-ip",
	}
	sets := [][]string{
		{"10.0.0.1", "198.51.100.0/24", "2001:db8::1"},
		{"203.0.113.5", "2001:db8::/64", "bogus-entry"},
		{"::ffff:10.0.0.1"},
		nil,
		{},
	}
	for _, mode := range []string{"", "allow", "block", "corrupt"} {
		live := &IPFilter{single: map[string]bool{}}
		live.SetMode(mode)
		live.AddAll([]string{"192.0.2.0/24", "10.0.0.2"})
		for i, entries := range sets {
			live.ReplaceEntries(entries)
			fresh := &IPFilter{single: map[string]bool{}}
			fresh.Replace(mode, entries)
			got, want := live.List(), fresh.List()
			sort.Strings(got)
			sort.Strings(want)
			if strings.Join(got, ",") != strings.Join(want, ",") || live.Mode() != fresh.Mode() {
				t.Errorf("mode %q set %d: live %q %v, fresh %q %v", mode, i, live.Mode(), got, fresh.Mode(), want)
			}
			for _, p := range probes {
				if g, w := live.Allowed(p), fresh.Allowed(p); g != w {
					t.Errorf("mode %q set %d: Allowed(%q) = %v, Replace says %v", mode, i, p, g, w)
				}
			}
		}
	}
}

// replaceSequence is one way of swapping an allowlist's entries.
type replaceSequence func(f *IPFilter, entries []string)

// sentinelDeniedByAnyPublish runs swap from list {sentinel, 203.0.113.47} to
// entries (which also hold the sentinel) and reports whether ANY view
// published during it denied the sentinel. Deterministic: the hook observes
// every publish, not a racing reader's sample.
func sentinelDeniedByAnyPublish(t *testing.T, swap replaceSequence, entries []string) bool {
	t.Helper()
	f := &IPFilter{single: map[string]bool{}}
	f.SetMode("allow")
	f.AddAll([]string{replaceEntriesSentinel, "203.0.113.47"})
	var denied atomic.Bool
	h := func(published *IPFilter) {
		if !published.Allowed(replaceEntriesSentinel) {
			denied.Store(true)
		}
	}
	f.publishHook.Store(&h)
	swap(f, entries)
	if !f.Allowed(replaceEntriesSentinel) || f.Allowed("203.0.113.47") {
		t.Fatal("the swap under test did not install the new entry set")
	}
	return denied.Load()
}

// TestIPFilterReplaceEntries_NeverPublishesAnIntermediateView: an entry kept
// across a replacement is admitted by every view published during it. The
// negative control proves the check sees the defect it exists for: the
// ClearAll + AddAll sequence publishes an empty allowlist in between, which
// denies all traffic.
func TestIPFilterReplaceEntries_NeverPublishesAnIntermediateView(t *testing.T) {
	entries := replaceEntriesList(2000)
	if sentinelDeniedByAnyPublish(t, func(f *IPFilter, e []string) { f.ReplaceEntries(e) }, entries) {
		t.Error("ReplaceEntries published a view that denies an entry present before and after")
	}
	clearThenAdd := func(f *IPFilter, e []string) { f.ClearAll(); f.AddAll(e) }
	if !sentinelDeniedByAnyPublish(t, clearThenAdd, entries) {
		t.Fatal("negative control: ClearAll+AddAll must be seen publishing a deny-all intermediate; the check is vacuous")
	}
}

// TestIPFilterReplaceEntries_ConcurrentReadersNeverDenyAKeptEntry is the
// race-detector half: lock-free readers hammer Allowed while a writer swaps
// between two allowlists that share the sentinel. A reader must never see the
// sentinel denied, and -race must see no unsynchronised access.
func TestIPFilterReplaceEntries_ConcurrentReadersNeverDenyAKeptEntry(t *testing.T) {
	f := NewIPFilter()
	f.SetMode("allow")
	small := []string{replaceEntriesSentinel, "203.0.113.47"}
	big := replaceEntriesList(4000)
	f.ReplaceEntries(small)

	var stop atomic.Bool
	var denials atomic.Int64
	var wg sync.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				if !f.Allowed(replaceEntriesSentinel) {
					denials.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 40; i++ {
		if i%2 == 0 {
			f.ReplaceEntries(big)
		} else {
			f.ReplaceEntries(small)
		}
	}
	stop.Store(true)
	wg.Wait()
	if n := denials.Load(); n != 0 {
		t.Fatalf("readers saw the kept entry denied %d time(s) during ReplaceEntries", n)
	}
}

// TestIPFilterReplaceEntries_ZeroValueIsSafe: usable on a bare literal, like
// every other mutator (the writer map is initialised lazily).
func TestIPFilterReplaceEntries_ZeroValueIsSafe(t *testing.T) {
	var f IPFilter
	f.SetMode("allow")
	if bad := f.ReplaceEntries([]string{"10.0.0.1", "10.1.0.0/16"}); len(bad) != 0 {
		t.Fatalf("unexpected invalid entries: %v", bad)
	}
	if !f.Allowed("10.0.0.1") || !f.Allowed("10.1.2.3") || f.Allowed("10.0.0.2") {
		t.Fatal("zero-value ReplaceEntries did not enforce the allowlist")
	}
}

// validateIPEntryShapes covers singles, CIDRs, both families, mapped and
// zoned forms, odd masks and junk.
var validateIPEntryShapes = []string{
	"10.0.0.1", "10.0.0.0/8", "10.0.0.1/32", "0.0.0.0/0", "::/0", "::1", "2001:db8::1",
	"2001:db8::/32", "::ffff:10.0.0.1", "::ffff:10.0.0.0/104", "fe80::1%eth0", "fe80::/10",
	"", " ", "10.0.0.1 ", " 10.0.0.1", "10.0.0", "10.0.0.256", "10.0.0.0/33", "2001:db8::/129",
	"not-an-ip", "10.0.0.0/", "/8", "10.0.0.1/8/8", "localhost", "1.2.3.4:80", "[::1]",
	"010.000.000.001", "1e100",
}

// TestValidateIPEntry_MatchesBothMutators: ValidateIPEntry accepts exactly
// what IPFilter.Add and RateLimiter.AddExemption accept, with the same error
// text, so a handler that pre-validates with it can never refuse what a
// mutator would store or let through what a mutator would refuse.
func TestValidateIPEntry_MatchesBothMutators(t *testing.T) {
	for _, e := range validateIPEntryShapes {
		vErr := ValidateIPEntry(e)
		addErr := (&IPFilter{}).Add(e)
		exErr := (&RateLimiter{}).AddExemption(e)
		if (vErr == nil) != (addErr == nil) || (vErr == nil) != (exErr == nil) {
			t.Errorf("%q: ValidateIPEntry err=%v, IPFilter.Add err=%v, AddExemption err=%v", e, vErr, addErr, exErr)
			continue
		}
		if vErr != nil && (vErr.Error() != addErr.Error() || vErr.Error() != exErr.Error()) {
			t.Errorf("%q: error text differs: validate %q add %q exempt %q", e, vErr, addErr, exErr)
		}
	}
	// Not vacuous: the shape table must contain both verdicts.
	var ok, bad int
	for _, e := range validateIPEntryShapes {
		if ValidateIPEntry(e) == nil {
			ok++
		} else {
			bad++
		}
	}
	if ok == 0 || bad == 0 {
		t.Fatalf("shape table lost a verdict class: %d valid, %d invalid", ok, bad)
	}
	if err := ValidateIPEntry("not-an-ip"); err == nil || !strings.Contains(err.Error(), "not-an-ip") {
		t.Errorf("error must name the rejected entry, got %v", err)
	}
}
