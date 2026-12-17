package main

import "testing"

// TestAuditPin_TopHostsCountUntrackedHost pins hostCounter.count's untracked
// arm (store.go): a host the counter has never recorded reads as (0, false),
// distinguishable from a tracked host.
//
// The only callers are tests. TestTopHosts_ConcurrentRecordDecayAndTop's
// awaitReinforcement samples the hot hosts' counts while the flood's decay
// passes may have evicted them or before the hot workers first recorded them,
// so whether it ever read an absent host depended on scheduling.
func TestAuditPin_TopHostsCountUntrackedHost(t *testing.T) {
	hc := freshHostCounter()
	if c, ok := hc.count("never-recorded.example"); ok || c != 0 {
		t.Fatalf("untracked host: count = (%d, %v), want (0, false)", c, ok)
	}
	hc.Record("recorded.example")
	if c, ok := hc.count("recorded.example"); !ok || c != 1 {
		t.Fatalf("tracked host: count = (%d, %v), want (1, true)", c, ok)
	}
	if c, ok := hc.count("never-recorded.example"); ok || c != 0 {
		t.Fatalf("untracked host after another insert: count = (%d, %v), want (0, false)", c, ok)
	}
}
