package alerts

import "testing"

// TestArmSubscriptions_KeepsAnIndexPublishedWhileItWaitedForMu pins
// armSubscriptions' "another goroutine armed it while we waited for mu" branch.
//
// HasSubscriber calls armSubscriptions only after observing an unpublished
// index; by the time the write lock is granted, a concurrent arm or a mutation
// (which publishes under mu via publishSubscriptionsLocked) may already have
// published one. That window was only ever reached by
// TestSubscriptionIndexArmRaces' eight concurrent first readers, so whether the
// branch ran was a scheduler outcome and it flipped the sharded-vs-unsharded
// coverage audit. The window cannot be scheduled from a test without a hook,
// so the state it produces is driven directly: an index is published after the
// caller's nil observation, then the arm runs.
//
// The contract asserted: the arm returns the index already in force and does
// not re-derive and republish one — a second publication would replace the
// value a concurrent mutation just installed.
func TestArmSubscriptions_KeepsAnIndexPublishedWhileItWaitedForMu(t *testing.T) {
	as := &Store{hooks: []Webhook{{Enabled: true, Events: []string{"policy_block"}}}}

	// The caller's lock-free read: nothing published yet, so it will arm.
	if as.subs.Load() != nil {
		t.Fatal("precondition: a zero-value store must start unarmed")
	}

	// While it waits for mu, a mutation changes the hook set and publishes.
	as.mu.Lock()
	as.hooks = []Webhook{{Enabled: true, Events: []string{"cert_expiry"}}}
	as.publishSubscriptionsLocked()
	published := as.subs.Load()
	as.mu.Unlock()
	if published == nil {
		t.Fatal("precondition: publishSubscriptionsLocked did not publish")
	}

	got := as.armSubscriptions()
	if got != published {
		t.Fatalf("armSubscriptions returned a different index (%p) than the one already published (%p) — it re-derived instead of deferring to the value in force", got, published)
	}
	if now := as.subs.Load(); now != published {
		t.Fatalf("armSubscriptions republished (%p replaced %p) over a value a concurrent mutation had installed", now, published)
	}

	// The answers come from the current hook set, not the pre-mutation one.
	if !as.HasSubscriber("cert_expiry") {
		t.Error("HasSubscriber(cert_expiry) = false; want true from the published index")
	}
	if as.HasSubscriber("policy_block") {
		t.Error("HasSubscriber(policy_block) = true; the pre-mutation hook set leaked into the answer")
	}
}

// TestArmSubscriptions_ArmsAnUnpublishedStore is the control for the other
// branch: with nothing published, the arm derives the index from the hooks
// under mu and publishes it, so later readers stop arming.
func TestArmSubscriptions_ArmsAnUnpublishedStore(t *testing.T) {
	as := &Store{hooks: []Webhook{{Enabled: true, Events: []string{"policy_block"}}}}
	got := as.armSubscriptions()
	if got == nil || as.subs.Load() != got {
		t.Fatalf("armSubscriptions did not publish its index (returned %p, published %p)", got, as.subs.Load())
	}
	if !got.has("policy_block") || got.has("cert_expiry") {
		t.Errorf("armed index answers wrongly: policy_block=%v cert_expiry=%v", got.has("policy_block"), got.has("cert_expiry"))
	}
}
