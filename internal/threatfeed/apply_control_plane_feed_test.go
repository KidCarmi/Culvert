package threatfeed

// apply_control_plane_feed_test.go — per-map presence of a presence-explicit
// Control Plane snapshot (CLU-010 amendment): a nil map keeps that map, a
// non-nil map replaces it ({} clears it), entries are "cluster-sync", and
// ImportFeedData keeps its pair semantics (nil is empty; (nil, nil) clears).

import (
	"maps"
	"slices"
	"testing"
	"time"
)

func acpSeeded(t *testing.T) *Feed {
	t.Helper()
	tf := newEnabledFeed()
	tf.ImportFeedData(map[string]int64{"http://old.example/a": 1}, map[string]int64{"old.example": 1})
	return tf
}

func acpKeys(m map[string]entry) []string {
	return slices.Sorted(maps.Keys(m))
}

func acpWant(t *testing.T, tf *Feed, urls, domains []string) {
	t.Helper()
	tf.mu.RLock()
	gotURLs, gotDomains := acpKeys(tf.urls), acpKeys(tf.domains)
	tf.mu.RUnlock()
	if !slices.Equal(gotURLs, urls) || !slices.Equal(gotDomains, domains) {
		t.Errorf("urls %v domains %v, want urls %v domains %v", gotURLs, gotDomains, urls, domains)
	}
	if got := tf.totalEntries.Load(); got != int64(len(urls)) {
		t.Errorf("totalEntries %d, want %d (the URL count)", got, len(urls))
	}
}

func TestApplyControlPlaneFeed_NilMapKeepsThatMap(t *testing.T) {
	tf := acpSeeded(t)
	tf.ApplyControlPlaneFeed(nil, map[string]int64{"new.example": 2})
	acpWant(t, tf, []string{"http://old.example/a"}, []string{"new.example"})

	tf = acpSeeded(t)
	tf.ApplyControlPlaneFeed(map[string]int64{"http://new.example/x": 2}, nil)
	acpWant(t, tf, []string{"http://new.example/x"}, []string{"old.example"})
}

func TestApplyControlPlaneFeed_EmptyMapClearsThatMap(t *testing.T) {
	tf := acpSeeded(t)
	tf.ApplyControlPlaneFeed(map[string]int64{}, nil)
	acpWant(t, tf, nil, []string{"old.example"})

	tf = acpSeeded(t)
	tf.ApplyControlPlaneFeed(map[string]int64{}, map[string]int64{})
	acpWant(t, tf, nil, nil)
}

func TestApplyControlPlaneFeed_BothNilChangesNothing(t *testing.T) {
	tf := acpSeeded(t)
	tf.mu.Lock()
	tf.lastSync = time.Time{}
	tf.mu.Unlock()
	before := tf.readState()
	tf.ApplyControlPlaneFeed(nil, nil)
	acpWant(t, tf, []string{"http://old.example/a"}, []string{"old.example"})
	if tf.readState() != before {
		t.Error("both maps absent republished the read view")
	}
	if !tf.lastSync.IsZero() {
		t.Error("both maps absent recorded a sync")
	}
}

func TestApplyControlPlaneFeed_StampsClusterSyncAndCanonicalises(t *testing.T) {
	tf := newEnabledFeed()
	tf.ApplyControlPlaneFeed(map[string]int64{"http://B\u00fccher.example./x": 5}, map[string]int64{"Evil.Example.": 6})
	if hit, src := tf.CheckURL("http://xn--bcher-kva.example/x"); !hit || src != sourceClusterSync {
		t.Errorf("canonical URL lookup = %v/%q, want hit/%q", hit, src, sourceClusterSync)
	}
	if hit, src := tf.CheckDomain("evil.example"); !hit || src != sourceClusterSync {
		t.Errorf("canonical domain lookup = %v/%q, want hit/%q", hit, src, sourceClusterSync)
	}
	if got := tf.domains["evil.example"].AddedAt.Unix(); got != 6 {
		t.Errorf("added_at %d, want 6", got)
	}
}

// ImportFeedData's pair semantics are unchanged: a nil map is an empty one.
func TestApplyControlPlaneFeed_ImportFeedDataStillReplacesThePair(t *testing.T) {
	tf := acpSeeded(t)
	tf.ImportFeedData(nil, map[string]int64{"new.example": 2})
	acpWant(t, tf, nil, []string{"new.example"})
	tf.ImportFeedData(nil, nil)
	acpWant(t, tf, nil, nil)
}
