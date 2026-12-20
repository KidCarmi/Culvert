package alerts

import (
	"fmt"
	"testing"
	"time"
)

// TestDedupEviction_KeyJustInsertedIsNeverACandidate pins the CHAOS-27 rule
// that an eviction never drops the key whose insert triggered it, without
// depending on map iteration order.
//
// The rule used to be a skip inside the eviction loop. Go randomises map
// iteration, so at the real cap the skip ran only when the scan reached the
// new key first (about 1 call in 4,097): a test could not tell a missing skip
// from a lucky order, and coverage of the skip differed between identical CI
// runs (CI-REDESIGN §29). Here over equals the map's size, so the scan must
// reach every candidate. A regression that lets keep be a candidate, or
// forgets to put it back, fails every time.
func TestDedupEviction_KeyJustInsertedIsNeverACandidate(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name        string
		others      map[string]time.Time
		wantCharged int64
	}{
		{"live neighbour is charged", map[string]time.Time{"a": now}, 1},
		{"expired neighbour is reclaimed free", map[string]time.Time{"a": now.Add(-2 * dedupTTL)}, 0},
		{"mixed neighbours charge only the live ones", map[string]time.Time{
			"a": now, "b": now.Add(-2 * dedupTTL), "c": now.Add(-time.Second),
		}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			as := &Store{dedupMap: map[string]time.Time{"keep": now.Add(-time.Second)}}
			for k, v := range tc.others {
				as.dedupMap[k] = v
			}
			before := DedupEvictionsTotal()
			as.dedupMu.Lock()
			as.evictLocked(now, "keep", len(as.dedupMap))
			got := len(as.dedupMap)
			kept, ok := as.dedupMap["keep"]
			as.dedupMu.Unlock()

			if !ok || got != 1 {
				t.Fatalf("after evicting everything evictable the map holds %d key(s), keep present=%v; want exactly the key just inserted", got, ok)
			}
			if !kept.Equal(now.Add(-time.Second)) {
				t.Fatalf("keep's timestamp changed across the eviction: %v", kept)
			}
			if d := DedupEvictionsTotal() - before; d != tc.wantCharged {
				t.Fatalf("charged %d eviction(s), want %d (only live keys other than keep)", d, tc.wantCharged)
			}
		})
	}

	// Control: nothing over the cap evicts nothing and charges nothing.
	as := &Store{dedupMap: map[string]time.Time{"keep": now, "a": now}}
	before := DedupEvictionsTotal()
	as.dedupMu.Lock()
	as.evictLocked(now, "keep", 0)
	got := len(as.dedupMap)
	as.dedupMu.Unlock()
	if got != 2 || DedupEvictionsTotal() != before {
		t.Fatalf("over=0 changed the map (%d keys) or the counter", got)
	}
}

// TestDedupEviction_FloodAtTheCapKeepsEveryAdmittedKey is the end-to-end form:
// with the map full of LIVE keys, every newly admitted key survives its own
// insert, the map stays at the cap, and exactly one live key is charged per
// insert. Unlike the white-box test above, the number of keys dropped and
// charged per insert does not depend on iteration order.
func TestDedupEviction_FloodAtTheCapKeepsEveryAdmittedKey(t *testing.T) {
	as := &Store{}
	for i := 0; i < maxDedupEntries; i++ {
		as.dedupSuppressed("policy_block", fmt.Sprintf("warm-%d.example", i))
	}
	for i := 0; i < 64; i++ {
		detail := fmt.Sprintf("flood-%d.example", i)
		before := DedupEvictionsTotal()
		if as.dedupSuppressed("policy_block", detail) {
			t.Fatalf("a fresh key %q was reported as a duplicate", detail)
		}
		as.dedupMu.Lock()
		_, ok := as.dedupMap["policy_block"+string(dedupKeySep)+detail]
		size := len(as.dedupMap)
		as.dedupMu.Unlock()
		if !ok {
			t.Fatalf("insert %d: the key just admitted was evicted by its own insert", i)
		}
		if size != maxDedupEntries {
			t.Fatalf("insert %d: map holds %d keys, want the cap %d", i, size, maxDedupEntries)
		}
		if d := DedupEvictionsTotal() - before; d != 1 {
			t.Fatalf("insert %d: charged %d eviction(s), want 1 live key per insert at the cap", i, d)
		}
	}
}
