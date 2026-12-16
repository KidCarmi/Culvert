package halease

// ADR-0064 part D: the history key. Like the conformance suite, one suite
// runs against the Fake and against a real (embedded) etcd.

import (
	"context"
	"testing"
	"time"
)

// historyProvider is a Provider whose grants are recorded in the history key.
type historyProvider interface {
	Provider
	HistoryAcquirer
}

func testHistory(t *testing.T, p historyProvider, expire expireFn) {
	t.Helper()
	ctx := context.Background()

	// A fresh cluster: no previous grant.
	granted, st1, prev, err := p.AcquireNoting(ctx, "cp-a", "lineage-1")
	if err != nil || !granted {
		t.Fatalf("first grant = (%v, %v)", granted, err)
	}
	if prev != (Previous{}) {
		t.Fatalf("a fresh cluster reports a previous grant: %+v", prev)
	}

	// A denied acquire neither reports nor records anything.
	granted, _, prev, err = p.AcquireNoting(ctx, "cp-b", "denied")
	if err != nil || granted || prev != (Previous{}) {
		t.Fatalf("denied acquire = (%v, %+v, %v)", granted, prev, err)
	}

	// After the lapse, the next grant sees the previous holder, its note,
	// and its epoch (the earlier grant's, whatever happened in between).
	expire(t)
	granted, st2, prev, err := p.AcquireNoting(ctx, "cp-b", "lineage-2")
	if err != nil || !granted {
		t.Fatalf("second grant = (%v, %v)", granted, err)
	}
	if want := (Previous{Found: true, Holder: "cp-a", Note: "lineage-1", Epoch: st1.Epoch}); prev != want {
		t.Fatalf("previous = %+v, want %+v", prev, want)
	}

	// A plain Acquire records its grant too (with no note).
	expire(t)
	granted, st3, err := p.Acquire(ctx, "cp-c")
	if err != nil || !granted {
		t.Fatalf("plain grant = (%v, %v)", granted, err)
	}
	expire(t)
	granted, _, prev, err = p.AcquireNoting(ctx, "cp-a", "lineage-3")
	if err != nil || !granted {
		t.Fatalf("fourth grant = (%v, %v)", granted, err)
	}
	if want := (Previous{Found: true, Holder: "cp-c", Epoch: st3.Epoch}); prev != want {
		t.Fatalf("after a plain Acquire, previous = %+v, want %+v (second grant was epoch %d)", prev, want, st2.Epoch)
	}
}

func TestFake_History(t *testing.T) {
	f := NewFake(10 * time.Second)
	testHistory(t, f, func(*testing.T) { f.ExpireForTest() })
}

// With revision gaps, the previous epoch is the earlier grant's, not the new
// epoch minus one: a caller must compare epochs, never count grants.
func TestFake_HistoryWithRevisionGaps(t *testing.T) {
	f := NewFake(10 * time.Second)
	f.SetRevisionStepForTest(7)
	ctx := context.Background()
	_, st1, _, _ := f.AcquireNoting(ctx, "cp-a", "l1")
	f.ExpireForTest()
	_, st2, prev, _ := f.AcquireNoting(ctx, "cp-a", "l2")
	if st1.Epoch != 7 || st2.Epoch != 14 || prev.Epoch != 7 || prev.Holder != "cp-a" || prev.Note != "l1" {
		t.Fatalf("epochs %d, %d; previous %+v", st1.Epoch, st2.Epoch, prev)
	}
	gapped := NewFake(10 * time.Second)
	gapped.SetRevisionStepForTest(3)
	testHistory(t, gapped, func(*testing.T) { gapped.ExpireForTest() })
}

func TestFake_RevisionStepMustBePositive(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a non-positive step was accepted")
		}
	}()
	NewFake(time.Second).SetRevisionStepForTest(0)
}

// A value that does not decode is reported malformed, with its epoch; an
// empty holder is malformed too.
func TestDecodeHistory(t *testing.T) {
	if got := decodeHistory([]byte("not json"), 5); got != (Previous{Found: true, Epoch: 5, Malformed: true}) {
		t.Fatalf("junk: %+v", got)
	}
	if got := decodeHistory([]byte(`{"note":"x"}`), 6); got != (Previous{Found: true, Epoch: 6, Malformed: true}) {
		t.Fatalf("no holder: %+v", got)
	}
	if got := decodeHistory([]byte(encodeHistory("cp-a", "l")), 7); got != (Previous{Found: true, Holder: "cp-a", Note: "l", Epoch: 7}) {
		t.Fatalf("round trip: %+v", got)
	}
}
