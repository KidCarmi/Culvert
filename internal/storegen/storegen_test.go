package storegen

import (
	"slices"
	"sync"
	"testing"
)

func TestTracker_MutationIsAheadUntilItsWriteLands(t *testing.T) {
	tr := New()
	if tr.AnyAhead() || len(tr.Ahead()) != 0 {
		t.Fatal("a new tracker reports a path ahead")
	}
	tr.Mutated("/d/policy.json")
	if !tr.AnyAhead() || !slices.Equal(tr.Ahead(), []string{"/d/policy.json"}) {
		t.Fatalf("a mutation is not ahead: %v", tr.Ahead())
	}
	gen := tr.Capture("/d/policy.json")
	tr.Mutated("/d/policy.json") // a change after the save serialized
	tr.Saved("/d/policy.json", gen)
	if !tr.AnyAhead() {
		t.Fatal("a change made after the save serialized memory was cleared by that save")
	}
	tr.Saved("/d/policy.json", tr.Capture("/d/policy.json"))
	if tr.AnyAhead() {
		t.Fatalf("a landed save of the current memory left the path ahead: %v", tr.Ahead())
	}
}

// A failed write records nothing, so the path stays ahead (the ledger holds
// the failure); the next landed write clears it.
func TestTracker_FailedWriteLeavesItAhead(t *testing.T) {
	tr := New()
	tr.Mutated("/d/bl.json")
	_ = tr.Capture("/d/bl.json") // the write that then fails: no Saved
	if !tr.AnyAhead() {
		t.Fatal("a failed write cleared the path")
	}
	tr.Saved("/d/bl.json", tr.Capture("/d/bl.json"))
	if tr.AnyAhead() {
		t.Fatal("the landed write did not clear it")
	}
}

// An older snapshot landing after a newer one never makes the path look
// ahead again (nor behind): Saved keeps the maximum.
func TestTracker_SavedNeverRegresses(t *testing.T) {
	tr := New()
	tr.Mutated("/d/x.json")
	old := tr.Capture("/d/x.json")
	tr.Mutated("/d/x.json")
	tr.Saved("/d/x.json", tr.Capture("/d/x.json"))
	tr.Saved("/d/x.json", old)
	if tr.AnyAhead() {
		t.Fatal("a late older save regressed the recorded generation")
	}
}

func TestTracker_PathsAreCleanedAndIndependent(t *testing.T) {
	tr := New()
	tr.Mutated("/d/./a.json")
	tr.Mutated("/d/b.json")
	tr.Saved("/d/a.json", tr.Capture("/d//a.json"))
	if got := tr.Ahead(); !slices.Equal(got, []string{"/d/b.json"}) {
		t.Fatalf("ahead = %v, want only /d/b.json", got)
	}
}

func TestTracker_NilAndEmptyPathAreNoOps(t *testing.T) {
	var nilT *Tracker
	nilT.Mutated("/d/a.json")
	nilT.Saved("/d/a.json", nilT.Capture("/d/a.json"))
	if nilT.AnyAhead() || nilT.Ahead() != nil {
		t.Fatal("a nil tracker reported state")
	}
	tr := New()
	tr.Mutated("")
	if tr.AnyAhead() {
		t.Fatal("an empty path (persistence disabled) was tracked")
	}
}

func TestTracker_ConcurrentUse(t *testing.T) {
	tr := New()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				tr.Mutated("/d/c.json")
				tr.Saved("/d/c.json", tr.Capture("/d/c.json"))
				_ = tr.AnyAhead()
			}
		}()
	}
	wg.Wait()
	tr.Saved("/d/c.json", tr.Capture("/d/c.json"))
	if tr.AnyAhead() {
		t.Fatal("ahead after a final landed save of the current memory")
	}
}

func TestTracker_RetainForgetsRetiredFiles(t *testing.T) {
	tr := New()
	tr.Mutated("/d/old.json")
	tr.Mutated("/d/new.json")
	tr.Retain([]string{"/d/./new.json", ""})
	if got := tr.Ahead(); len(got) != 1 || got[0] != "/d/new.json" {
		t.Fatalf("Ahead after Retain = %v, want only the retained /d/new.json", got)
	}
	var nilT *Tracker
	nilT.Retain(nil)
}

func TestTracker_IsAheadIsPerPath(t *testing.T) {
	tr := New()
	tr.Mutated("/d/a.json")
	if !tr.IsAhead("/d/./a.json") || tr.IsAhead("/d/b.json") || tr.IsAhead("") {
		t.Fatal("IsAhead must report only the mutated path")
	}
	tr.Saved("/d/a.json", tr.Capture("/d/a.json"))
	if tr.IsAhead("/d/a.json") {
		t.Fatal("ahead after its write landed")
	}
	var nilT *Tracker
	if nilT.IsAhead("/d/a.json") {
		t.Fatal("a nil tracker reported a path ahead")
	}
}
