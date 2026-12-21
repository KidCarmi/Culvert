package threatfeed

import (
	"testing"
	"time"
)

// Owner decision 2 of 2026-12-19 (CFG-001): a local refresh never overwrites
// or removes the control plane's intelligence. On a data plane the control
// plane's entries ("cluster-sync", ImportFeedData) stay the control plane's
// when a local fetch lists the same key, so a later clean local fetch that no
// longer lists it cannot remove it.
func TestCPProvenance_LocalRefreshNeverTakesAControlPlaneEntry(t *testing.T) {
	tf := New()
	tf.SetEnabledForTest(true)
	now := time.Now()
	tf.ImportFeedData(
		map[string]int64{"http://cp.example/mal": now.Unix()},
		map[string]int64{"cp.example": now.Unix()},
	)
	clean := map[string]bool{sourceURLhaus: true, sourceOpenPhish: true}

	// A clean local fetch that also lists both keys.
	tf.applySync(
		map[string]entry{"http://cp.example/mal": {Source: sourceURLhaus, AddedAt: now}},
		map[string]entry{"cp.example": {Source: sourceURLhaus, AddedAt: now}},
		nil, clean, now,
	)
	if _, src := tf.CheckDomain("cp.example"); src != "cluster-sync" {
		t.Errorf("a local refresh took the control plane's entry: source %q, want cluster-sync", src)
	}

	// The next clean local fetch no longer lists them.
	tf.applySync(
		map[string]entry{"http://local.example/x": {Source: sourceURLhaus, AddedAt: now}},
		map[string]entry{"local.example": {Source: sourceURLhaus, AddedAt: now}},
		nil, clean, now,
	)
	if mal, _ := tf.CheckURL("http://cp.example/mal"); !mal {
		t.Error("a local refresh REMOVED the control plane's URL: it is no longer blocked")
	}
	if mal, _ := tf.CheckDomain("cp.example"); !mal {
		t.Error("a local refresh REMOVED the control plane's domain: it is no longer blocked")
	}
	if mal, _ := tf.CheckDomain("local.example"); !mal {
		t.Error("control: the local fetch's own entry must be served")
	}
}

// Negative control: a standalone feed (no control-plane entries) still fully
// replaces a cleanly fetched source, so stale local entries age out.
func TestCPProvenance_StandaloneCleanFetchStillReplaces(t *testing.T) {
	tf := New()
	tf.SetEnabledForTest(true)
	now := time.Now()
	clean := map[string]bool{sourceURLhaus: true, sourceOpenPhish: true}
	tf.applySync(nil, map[string]entry{"old.example": {Source: sourceURLhaus, AddedAt: now}}, nil, clean, now)
	tf.applySync(nil, map[string]entry{"new.example": {Source: sourceURLhaus, AddedAt: now}}, nil, clean, now)
	if mal, _ := tf.CheckDomain("old.example"); mal {
		t.Error("a stale local entry survived a clean fetch of its source")
	}
}
