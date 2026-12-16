package halease

import (
	"context"
	"sync"
	"time"
)

// Fake is the in-memory Provider used to unit-test the Culvert-side HA
// logic (ADR-0005 S1). It implements the same contract the etcd backend
// does — the shared conformance suite in halease_test.go pins that both
// stay in agreement. Time is injectable so expiry is deterministic.
type Fake struct {
	mu        sync.Mutex
	holder    string
	epoch     int64 // strictly monotonic grant counter
	expiresAt time.Time
	ttl       time.Duration
	now       func() time.Time
	// step is how far the epoch advances per grant. etcd's epoch is a
	// cluster-wide revision, so consecutive grants are rarely one apart;
	// SetRevisionStepForTest models those gaps.
	step int64
	// history is the history key (see Previous): written on every grant.
	history    historyValue
	historyRev int64 // epoch of the grant that wrote history; 0 = never written
}

// NewFake builds a Fake with the given lease TTL.
func NewFake(ttl time.Duration) *Fake {
	return &Fake{ttl: ttl, now: time.Now, step: 1}
}

// SetRevisionStepForTest makes each grant advance the epoch by step (> 0), as
// etcd's revision advances with every other write between two grants.
func (f *Fake) SetRevisionStepForTest(step int64) {
	if step <= 0 {
		panic("halease: revision step must be positive")
	}
	f.mu.Lock()
	f.step = step
	f.mu.Unlock()
}

// SetNowForTest injects a clock, returning the previous one (deterministic
// expiry in tests).
func (f *Fake) SetNowForTest(now func() time.Time) (prev func() time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prev = f.now
	f.now = now
	return prev
}

// ExpireForTest force-expires the current lease without changing the holder
// record — the next Acquire wins as if the TTL lapsed.
func (f *Fake) ExpireForTest() {
	f.mu.Lock()
	f.expiresAt = f.now().Add(-time.Second)
	f.mu.Unlock()
}

// heldLocked reports whether a live lease exists. Caller holds f.mu.
func (f *Fake) heldLocked() bool {
	return f.holder != "" && f.now().Before(f.expiresAt)
}

// Acquire implements Provider: AcquireNoting with no note.
func (f *Fake) Acquire(ctx context.Context, candidateID string) (bool, Status, error) {
	granted, st, _, err := f.AcquireNoting(ctx, candidateID, "")
	return granted, st, err
}

// AcquireNoting implements HistoryAcquirer.
func (f *Fake) AcquireNoting(_ context.Context, candidateID, note string) (bool, Status, Previous, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.heldLocked() {
		return false, f.statusLocked(), Previous{}, nil
	}
	var prev Previous
	if f.historyRev > 0 {
		prev = Previous{Found: true, Holder: f.history.Holder, Note: f.history.Note, Epoch: f.historyRev}
	}
	f.holder = candidateID
	f.epoch += f.step
	f.expiresAt = f.now().Add(f.ttl)
	f.history, f.historyRev = historyValue{Holder: candidateID, Note: note}, f.epoch
	return true, f.statusLocked(), prev, nil
}

// Renew implements Provider.
func (f *Fake) Renew(_ context.Context, holderID string, epoch int64) (bool, time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.heldLocked() || f.holder != holderID || f.epoch != epoch {
		return false, 0, nil
	}
	f.expiresAt = f.now().Add(f.ttl)
	return true, f.ttl, nil
}

// Read implements Provider.
func (f *Fake) Read(_ context.Context) (Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.statusLocked(), nil
}

// Close implements Provider (no resources to release).
func (f *Fake) Close() error { return nil }

// statusLocked builds the Status snapshot. Caller holds f.mu.
func (f *Fake) statusLocked() Status {
	if !f.heldLocked() {
		// Expired or never held: no live holder, but the epoch watermark is
		// preserved (the fencing property is about grants, not reads).
		return Status{Epoch: f.epoch}
	}
	return Status{
		Holder:   f.holder,
		Epoch:    f.epoch,
		ValidFor: f.expiresAt.Sub(f.now()),
	}
}
