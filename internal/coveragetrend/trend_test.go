package coveragetrend

import (
	"encoding/json"
	"sync"
	"testing"
	"time"
)

// Pins the per-interval delta sampling, the ratio semantics (failures excluded),
// the ring cap, and the seed-baseline (no first-sample jump). The first three
// tests moved here unchanged from the root decryption_trend_test.go.

// testCap is the production capacity (root decTrendCap) the moved tests ran with.
const testCap = 360

// fakeTotals is a mutable cumulative-totals source for the trend sampler.
type fakeTotals struct{ i, b, f int64 }

func newTrend(ft *fakeTotals, clk *[]time.Time, idx *int) *Trend {
	return New(
		func() (int64, int64, int64) { return ft.i, ft.b, ft.f },
		func() time.Time { t := (*clk)[*idx]; *idx++; return t },
		testCap,
	)
}

func TestDecTrend_DeltaSamplingAndRatio(t *testing.T) {
	ft := &fakeTotals{i: 100, b: 50, f: 10} // pre-existing lifetime totals
	clk := []time.Time{time.Unix(1000, 0), time.Unix(1060, 0), time.Unix(1120, 0)}
	idx := 0
	tr := newTrend(ft, &clk, &idx)

	// Seed the baseline: the first sample must NOT count the pre-existing 100/50/10.
	tr.SeedBaseline()

	// Interval 1: +8 inspected, +2 bypassed, +1 failed.
	ft.i, ft.b, ft.f = 108, 52, 11
	tr.Sample()
	// Interval 2: +6 inspected, +6 bypassed, +0 failed.
	ft.i, ft.b, ft.f = 114, 58, 11
	tr.Sample()

	s := tr.Snapshot()
	if len(s) != 2 {
		t.Fatalf("samples = %d, want 2 (seed emits none)", len(s))
	}
	// Interval 1: delta 8/2/1; ratio 8/(8+2)=0.8 (failure excluded from denominator).
	if s[0].Inspected != 8 || s[0].Bypassed != 2 || s[0].Failed != 1 {
		t.Fatalf("interval 1 deltas = %+v", s[0])
	}
	if s[0].Ratio != 0.8 {
		t.Fatalf("interval 1 ratio = %v, want 0.8", s[0].Ratio)
	}
	// Interval 2: delta 6/6/0; ratio 0.5.
	if s[1].Inspected != 6 || s[1].Bypassed != 6 || s[1].Ratio != 0.5 {
		t.Fatalf("interval 2 = %+v", s[1])
	}
	// seedBaseline does not consume a clock tick; the two samples take clk[0]/clk[1].
	if s[0].TS != time.Unix(1000, 0).UnixMilli() || s[1].TS != time.Unix(1060, 0).UnixMilli() {
		t.Fatalf("timestamps wrong: %d %d", s[0].TS, s[1].TS)
	}
}

func TestDecTrend_RingCap(t *testing.T) {
	ft := &fakeTotals{}
	// Enough clock ticks for the cap+extra samples.
	clk := make([]time.Time, testCap+20)
	for i := range clk {
		clk[i] = time.Unix(int64(i), 0)
	}
	idx := 0
	tr := newTrend(ft, &clk, &idx)
	tr.SeedBaseline()
	for i := 0; i < testCap+10; i++ {
		ft.i++ // +1 inspected per interval
		tr.Sample()
	}
	s := tr.Snapshot()
	if len(s) != testCap {
		t.Fatalf("ring len = %d, want capped at %d", len(s), testCap)
	}
	// Every retained sample is a +1-inspected interval (ratio 1.0).
	for _, x := range s {
		if x.Inspected != 1 || x.Ratio != 1.0 {
			t.Fatalf("unexpected retained sample: %+v", x)
		}
	}
}

func TestDecTrend_SampleBeforeSeedDoesNotJump(t *testing.T) {
	ft := &fakeTotals{i: 500, b: 300} // large pre-existing totals
	clk := []time.Time{time.Unix(1, 0), time.Unix(2, 0)}
	idx := 0
	tr := newTrend(ft, &clk, &idx)
	// Sample() with no prior seed must seed (not emit a 500/300 jump).
	tr.Sample()
	if len(tr.Snapshot()) != 0 {
		t.Fatal("first Sample() before seed emitted a jump sample")
	}
	ft.i, ft.b = 510, 305
	tr.Sample()
	s := tr.Snapshot()
	if len(s) != 1 || s[0].Inspected != 10 || s[0].Bypassed != 5 {
		t.Fatalf("post-seed delta wrong: %+v", s)
	}
}

// TestRatio pins the headline number: failures never enter the denominator, and
// nothing decisioned is 0, not NaN.
func TestRatio(t *testing.T) {
	for _, c := range []struct {
		i, b int64
		want float64
	}{{1, 0, 1}, {1, 1, 0.5}, {3, 1, 0.75}, {0, 0, 0}, {0, 7, 0}} {
		if got := Ratio(c.i, c.b); got != c.want {
			t.Errorf("Ratio(%d, %d) = %v, want %v", c.i, c.b, got, c.want)
		}
	}
}

// TestSample_KeepsNewestAtCapacity pins WHICH samples survive the trim: the newest
// ones, oldest first. (TestDecTrend_RingCap cannot tell, its samples are identical.)
func TestSample_KeepsNewestAtCapacity(t *testing.T) {
	var total int64
	tr := New(func() (int64, int64, int64) { return total, 0, 0 }, func() time.Time { return time.Unix(0, 0) }, 3)
	tr.SeedBaseline()
	for step := int64(1); step <= 5; step++ {
		total += step // interval delta == step
		tr.Sample()
	}
	s := tr.Snapshot()
	if len(s) != 3 || s[0].Inspected != 3 || s[1].Inspected != 4 || s[2].Inspected != 5 {
		t.Fatalf("retained = %+v, want deltas 3,4,5", s)
	}
}

// TestSnapshot_IsDetachedCopy: a caller mutating the returned slice must not
// reach the ring (the API handler serializes it while the sampler appends).
func TestSnapshot_IsDetachedCopy(t *testing.T) {
	var total int64
	tr := New(func() (int64, int64, int64) { return total, 0, 0 }, nil, 4)
	tr.SeedBaseline()
	total = 2
	tr.Sample()
	got := tr.Snapshot()
	got[0].Inspected = 99
	if again := tr.Snapshot(); again[0].Inspected != 2 {
		t.Fatalf("ring was mutated through a snapshot: %+v", again)
	}
}

// TestNew_Defaults: a nil clock is wall time and a non-positive capacity still
// bounds the ring (to one sample) rather than leaving it unbounded or empty.
func TestNew_Defaults(t *testing.T) {
	var total int64
	tr := New(func() (int64, int64, int64) { return total, 0, 0 }, nil, 0)
	before := time.Now().UnixMilli()
	tr.SeedBaseline()
	for n := 0; n < 3; n++ {
		total++
		tr.Sample()
	}
	s := tr.Snapshot()
	if len(s) != 1 {
		t.Fatalf("capacity 0 kept %d samples, want 1", len(s))
	}
	if s[0].TS < before || s[0].TS > time.Now().UnixMilli() {
		t.Fatalf("nil clock stamped %d, want wall time", s[0].TS)
	}
}

// TestSample_JSONWireNames pins the /api/decryption/health "trend" field names.
func TestSample_JSONWireNames(t *testing.T) {
	raw, err := json.Marshal(Sample{TS: 1, Inspected: 2, Bypassed: 3, Failed: 4, Ratio: 0.4})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"ts":1,"inspected":2,"bypassed":3,"failed":4,"ratio":0.4}`; string(raw) != want {
		t.Fatalf("wire = %s, want %s", raw, want)
	}
}

// TestTrend_ConcurrentSampleAndSnapshot is the -race contract: the sampler
// goroutine and API readers share one instance, and two instances share nothing.
func TestTrend_ConcurrentSampleAndSnapshot(t *testing.T) {
	a := New(func() (int64, int64, int64) { return 1, 1, 1 }, nil, 8)
	b := New(func() (int64, int64, int64) { return 5, 5, 5 }, nil, 8)
	var wg sync.WaitGroup
	for _, tr := range []*Trend{a, b} {
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for n := 0; n < 200; n++ {
					tr.Sample()
					_ = tr.Snapshot()
				}
			}()
		}
	}
	wg.Wait()
	for _, tr := range []*Trend{a, b} {
		s := tr.Snapshot()
		if len(s) != 8 {
			t.Fatalf("ring len = %d, want 8", len(s))
		}
		for _, x := range s { // constant totals: every delta is zero
			if x.Inspected != 0 || x.Bypassed != 0 || x.Failed != 0 {
				t.Fatalf("instances leaked into each other: %+v", x)
			}
		}
	}
}
