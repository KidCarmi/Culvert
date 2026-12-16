package autoexclude

import (
	"sync"
	"testing"
	"time"
)

// surgeClock is a deterministic clock for the surge detector (no time.Sleep, so
// the tests are shuffle-safe under the determinism gate).
type surgeClock struct{ t time.Time }

func (c *surgeClock) now() time.Time      { return c.t }
func (c *surgeClock) add(d time.Duration) { c.t = c.t.Add(d) }

// TestSurgeDetector_FiresOncePerWindowAndRearms pins the latched fixed-window
// contract: no fire below threshold, exactly one fire on the crossing, silence
// for the rest of the window (latch), and re-arm on the next window.
// Relocated unchanged from the root autoexclude_surge_test.go.
func TestSurgeDetector_FiresOncePerWindowAndRearms(t *testing.T) {
	clk := &surgeClock{t: time.Unix(1_700_000_000, 0)}
	d := NewSurgeDetector(clk.now)

	for i := 0; i < SurgeThreshold-1; i++ {
		if fire, _ := d.ObservePromotion(); fire {
			t.Fatalf("surge fired before threshold at promotion %d", i+1)
		}
	}
	if fire, n := d.ObservePromotion(); !fire || n != SurgeThreshold {
		t.Fatalf("threshold crossing must fire once: fire=%v count=%d (want true,%d)", fire, n, SurgeThreshold)
	}
	// Latched: further promotions in the SAME window are silent.
	for i := 0; i < 10; i++ {
		if fire, _ := d.ObservePromotion(); fire {
			t.Fatal("surge fired twice within one window — latch broken (would spam the SOC)")
		}
	}
	// New window re-arms: threshold again is required to fire.
	clk.add(SurgeWindow + time.Second)
	for i := 0; i < SurgeThreshold-1; i++ {
		if fire, _ := d.ObservePromotion(); fire {
			t.Fatalf("re-armed window fired before threshold at %d", i+1)
		}
	}
	if fire, _ := d.ObservePromotion(); !fire {
		t.Fatal("re-armed window did not fire at threshold")
	}
}

// TestSurgeDetector_SpreadOutDoesNotFire pins that a legitimate slow rollout
// (promotions spread across windows) never trips the surge — no false positives.
// Relocated unchanged from the root autoexclude_surge_test.go.
func TestSurgeDetector_SpreadOutDoesNotFire(t *testing.T) {
	clk := &surgeClock{t: time.Unix(1_700_000_000, 0)}
	d := NewSurgeDetector(clk.now)
	for i := 0; i < SurgeThreshold*3; i++ {
		if fire, _ := d.ObservePromotion(); fire {
			t.Fatalf("spread-out promotions must not trip the surge (promotion %d)", i)
		}
		clk.add(SurgeWindow) // each promotion lands in its own fresh window
	}
}

// TestSurgeDetector_WindowBoundaryIsInclusive pins the exact roll-over instant:
// a promotion one nanosecond short of SurgeWindow still belongs to the open
// window, and one at exactly SurgeWindow starts the next.
func TestSurgeDetector_WindowBoundaryIsInclusive(t *testing.T) {
	clk := &surgeClock{t: time.Unix(1_700_000_000, 0)}
	d := NewSurgeDetector(clk.now)
	d.ObservePromotion()

	clk.add(SurgeWindow - time.Nanosecond)
	if _, n := d.ObservePromotion(); n != 2 {
		t.Fatalf("promotion just inside the window counted as %d, want 2", n)
	}
	clk.add(time.Nanosecond)
	if _, n := d.ObservePromotion(); n != 1 {
		t.Fatalf("promotion at exactly SurgeWindow counted as %d, want 1 (fresh window)", n)
	}
}

// TestSurgeDetector_FiredCountsCrossingsPerOwner pins the counter that replaced
// the root package-level tally: it rises once per crossing, never on a latched
// or sub-threshold promotion, and two detectors do not share it.
func TestSurgeDetector_FiredCountsCrossingsPerOwner(t *testing.T) {
	clk := &surgeClock{t: time.Unix(1_700_000_000, 0)}
	d, other := NewSurgeDetector(clk.now), NewSurgeDetector(clk.now)

	for i := 0; i < SurgeThreshold-1; i++ {
		d.ObservePromotion()
	}
	if got := d.Fired(); got != 0 {
		t.Fatalf("Fired = %d below threshold, want 0", got)
	}
	for i := 0; i < 5; i++ { // the crossing plus four latched promotions
		d.ObservePromotion()
	}
	if got := d.Fired(); got != 1 {
		t.Fatalf("Fired = %d after one crossing, want 1", got)
	}
	clk.add(SurgeWindow)
	for i := 0; i < SurgeThreshold; i++ {
		d.ObservePromotion()
	}
	if got := d.Fired(); got != 2 {
		t.Fatalf("Fired = %d after a second window crossed, want 2", got)
	}
	if got := other.Fired(); got != 0 {
		t.Fatalf("an untouched detector reports Fired = %d, want 0 (state is per owner)", got)
	}
}

// TestSurgeDetector_ConcurrentPromotionsFireOnce pins the latch under
// contention (run with -race): many goroutines racing across the threshold in
// one window produce exactly one fire.
func TestSurgeDetector_ConcurrentPromotionsFireOnce(t *testing.T) {
	d := NewSurgeDetector(func() time.Time { return time.Unix(1_700_000_000, 0) })
	const workers, each = 8, SurgeThreshold
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		fires int
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				if fire, _ := d.ObservePromotion(); fire {
					mu.Lock()
					fires++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if fires != 1 || d.Fired() != 1 {
		t.Fatalf("fires=%d Fired=%d, want exactly 1 for a single window", fires, d.Fired())
	}
}

// TestNewSurgeDetector_NilClockUsesWallTime pins the nil-clock default.
func TestNewSurgeDetector_NilClockUsesWallTime(t *testing.T) {
	d := NewSurgeDetector(nil)
	if fire, n := d.ObservePromotion(); fire || n != 1 {
		t.Fatalf("first promotion on a default-clock detector: fire=%v count=%d, want false,1", fire, n)
	}
}
