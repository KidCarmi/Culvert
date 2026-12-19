package main

import (
	"testing"
)

// TestAuditPin_SaaSFeedRuntimeBuildsOrReusesTheAuthorityStore pins both arms of
// newSaaSFeedRuntime's authority-store choice: with no store wired early it
// constructs one for its directory; with one wired early (before the DP
// last-good replay) it reuses that exact store.
//
// globalSaaSFeedAuthorityStore is process-wide and set by whichever earlier
// test wires it, so the construct arm was reached only when no earlier test
// had. The pin owns the global and restores it.
func TestAuditPin_SaaSFeedRuntimeBuildsOrReusesTheAuthorityStore(t *testing.T) {
	prev := globalSaaSFeedAuthorityStore
	t.Cleanup(func() { globalSaaSFeedAuthorityStore = prev })

	globalSaaSFeedAuthorityStore = nil
	rt, err := newSaaSFeedRuntime(t.TempDir(), nil, &saasFeedStatus{}, nil)
	if err != nil {
		t.Fatalf("newSaaSFeedRuntime with no early store: %v", err)
	}
	if rt.authority == nil {
		t.Fatal("no authority store was constructed")
	}

	early, err := newSaaSFeedAuthorityStore(t.TempDir())
	if err != nil {
		t.Fatalf("early store: %v", err)
	}
	globalSaaSFeedAuthorityStore = early
	rt2, err := newSaaSFeedRuntime(t.TempDir(), nil, &saasFeedStatus{}, nil)
	if err != nil {
		t.Fatalf("newSaaSFeedRuntime with an early store: %v", err)
	}
	if rt2.authority != early {
		t.Fatal("the store wired early was not reused")
	}
	if rt.authority == early {
		t.Fatal("the constructed store is the early one")
	}
}
