package hafailover

import (
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestRing_RecordEvictOrder covers the bounded ring: newest-first ordering,
// and eviction of the oldest once past the cap.
func TestRing_RecordEvictOrder(t *testing.T) {
	r := &Ring{}
	base := time.Unix(1_700_000_000, 0).UTC()

	// Fill past capacity so the oldest entries are evicted.
	total := MaxEvents + 5
	for i := 0; i < total; i++ {
		to := "leader"
		from := "standby"
		if i%2 == 1 {
			to, from = "standby", "leader"
		}
		r.Record(from, to, "reason-"+strconv.Itoa(i), int64(i), base.Add(time.Duration(i)*time.Second))
	}

	got := r.List()
	if len(got) != MaxEvents {
		t.Fatalf("ring size = %d, want cap %d", len(got), MaxEvents)
	}
	// Newest first: the last recorded epoch (total-1) is at index 0.
	if got[0].Epoch != int64(total-1) {
		t.Errorf("newest event epoch = %d, want %d", got[0].Epoch, total-1)
	}
	// Oldest surviving entry is total-cap (the first `5` were evicted).
	if got[len(got)-1].Epoch != int64(total-MaxEvents) {
		t.Errorf("oldest surviving epoch = %d, want %d", got[len(got)-1].Epoch, total-MaxEvents)
	}
	// Descending epoch order throughout.
	for i := 1; i < len(got); i++ {
		if got[i-1].Epoch <= got[i].Epoch {
			t.Fatalf("not newest-first at %d: %d <= %d", i, got[i-1].Epoch, got[i].Epoch)
		}
	}
}

// TestRing_BoundsReason pins the reason bound exactly: a reason at the bound is
// kept whole, one byte over is cut to the bound plus the ellipsis.
func TestRing_BoundsReason(t *testing.T) {
	r := &Ring{}
	now := time.Unix(1_700_000_000, 0).UTC()
	atBound := strings.Repeat("x", MaxReasonBytes)
	r.Record("leader", "standby", atBound, 1, now)
	r.Record("leader", "standby", atBound+"y", 1, now)
	r.Record("leader", "standby", strings.Repeat("x", 1000), 1, now)
	got := r.List() // newest first
	if len(got) != 3 {
		t.Fatalf("want 3 events, got %d", len(got))
	}
	if got[2].Reason != atBound {
		t.Errorf("a reason at the bound was altered: len=%d", len(got[2].Reason))
	}
	for _, ev := range got[:2] {
		if ev.Reason != atBound+"…" {
			t.Errorf("an over-long reason is not the bound plus an ellipsis: len=%d", len(ev.Reason))
		}
	}
}

// TestRing_Timestamp pins the stored time form: RFC3339, converted to UTC.
func TestRing_Timestamp(t *testing.T) {
	r := &Ring{}
	r.Record("standby", "leader", "", 0, time.Date(2026, 1, 2, 5, 4, 5, 999, time.FixedZone("x", 2*3600)))
	if got := r.List()[0].TS; got != "2026-01-02T03:04:05Z" {
		t.Fatalf("TS = %q, want the UTC RFC3339 form", got)
	}
}

// TestRing_ZeroValueAndCopy pins that an unused ring lists as an empty,
// non-nil slice (it is rendered as a JSON array) and that List hands out a
// copy the caller cannot use to alter the history.
func TestRing_ZeroValueAndCopy(t *testing.T) {
	var r Ring
	if got := r.List(); got == nil || len(got) != 0 {
		t.Fatalf("zero ring List = %#v, want an empty non-nil slice", got)
	}
	r.Record("standby", "leader", "first", 1, time.Unix(1_700_000_000, 0))
	r.List()[0].Reason = "tampered"
	if got := r.List()[0].Reason; got != "first" {
		t.Fatalf("List exposed the ring's storage: reason = %q", got)
	}
}

// TestRing_Concurrent exercises the mutex under -race: concurrent writers and
// readers must not data-race.
func TestRing_Concurrent(t *testing.T) {
	r := &Ring{}
	base := time.Unix(1_700_000_000, 0).UTC()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				r.Record("standby", "leader", "r", int64(i), base)
				_ = r.List()
			}
		}()
	}
	wg.Wait()
	if len(r.List()) != MaxEvents {
		t.Fatalf("after concurrent writes, ring = %d, want cap %d", len(r.List()), MaxEvents)
	}
}
