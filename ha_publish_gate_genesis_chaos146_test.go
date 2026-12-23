package main

// CHAOS-146 — the publication gate's evidence invariant at HA genesis.
//
// ADR-0064 part D6c: a lease grant replaces, in the same transaction, the
// history it decides from, so every path to a grant must leave either a
// durable arming decision or a pending record. A resume and a recovery write
// the pending record before their acquire; a promotion arms before its own.
// Genesis did neither and then disarmed whatever was stored — sound for a new
// deployment, and `EnableAsLeader`'s only precondition is that THIS PROCESS
// holds no HA role, which a replacement node whose predecessor's data planes
// are still enrolled also satisfies.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/halease"
	"github.com/KidCarmi/Culvert/internal/pubgate"
)

// genesisFixture is a standalone control plane about to have HA enabled on it:
// an ancestry record with an open activation, and a lease backend with no
// grant of its own yet.
func genesisFixture(t *testing.T) (*HAState, *halease.Fake) {
	t.Helper()
	promotionFixture(t)
	f := halease.NewFake(time.Minute)
	h := &HAState{}
	h.SetLeaseProvider(f, "cp-me")
	t.Cleanup(h.Stop)
	return h, f
}

// readGateIfAny is readGate for the gates that assert the file is absent.
func readGateIfAny(t *testing.T, dir string) (pubgate.State, bool) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, haPublishGateFile)); os.IsNotExist(err) {
		return pubgate.State{}, false
	}
	return readGate(t, dir), true
}

// THE REPRODUCTION. HA genesis on a node whose fencing backend says another
// node held the lease arms the gate for the genesis activation's lineage,
// durably and audited — the same evidence, and the same decision, a resume
// already takes (TestPublishGate_LeaseResumeAfterAnotherHolderArms).
//
// Before the fix this node enabled HA with the gate UNARMED and no gate file
// at all, having consumed the one record that said another node had led.
func TestChaos146_GenesisAfterAnotherHolderArms(t *testing.T) {
	h, f := genesisFixture(t)
	seedGrant(t, f, "cp-other", ancestry.Lineage{0xbb}.String())

	if _, err := h.EnableAsLeader("10.0.0.5:50051", false); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !h.IsLeader() || h.CurrentEpoch() == 0 {
		t.Fatalf("not enabled with the fence: role=%q epoch=%d", h.Status().Role, h.CurrentEpoch())
	}
	genesis := globalConfigStore.heldLineage()
	st := readGate(t, dataDir)
	if !st.Armed || st.Lineage != genesis || st.Reason != publishGateArmGenesis+publishGateArmResumeOtherHolder {
		t.Fatalf("gate on disk: %+v (genesis lineage %s)", st, genesis)
	}
	if mem, _ := livePublicationGate().snapshot(); !mem.Armed || mem.Lineage != genesis {
		t.Fatalf("gate in memory: %+v", mem)
	}
	if _, ok := findAuditByActionObject(t, "ha.publication_gate.arm", genesis.String()); !ok {
		t.Fatal("the arming is not audited")
	}
}

// The other reachable shape of foreign evidence: a grant recorded under THIS
// node's ID naming a lineage its record never opened — the copy-restored-node
// case the note exists to catch. It arms a genesis too.
func TestChaos146_GenesisAfterItsOwnIDNamingAnUnknownLineageArms(t *testing.T) {
	h, f := genesisFixture(t)
	seedGrant(t, f, "cp-me", ancestry.Lineage{0xcc}.String())

	if _, err := h.EnableAsLeader("10.0.0.5:50051", false); err != nil {
		t.Fatalf("enable: %v", err)
	}
	st := readGate(t, dataDir)
	if !st.Armed || st.Reason != publishGateArmGenesis+publishGateArmResumeUnknownLineage {
		t.Fatalf("gate on disk: %+v", st)
	}
}

// NEGATIVE CONTROL, and the half of ADR-0064 part D6b this must not change: a
// genesis on a fresh backend reports no previous value, so it arms nothing —
// and a stored armed state from before is still reset, as the ADR requires.
func TestChaos146_FreshBackendGenesisStillStartsUnarmed(t *testing.T) {
	h, _ := genesisFixture(t)
	stale := globalConfigStore.heldLineage()
	if err := livePublicationGate().arm(stale, nil, publishGateArmPromotion); err != nil {
		t.Fatalf("seed an armed state: %v", err)
	}

	if _, err := h.EnableAsLeader("10.0.0.5:50051", false); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !h.IsLeader() {
		t.Fatal("not enabled")
	}
	if st := readGate(t, dataDir); st.Armed {
		t.Fatalf("a fresh-backend genesis armed, or did not reset what was stored: %+v", st)
	}
}

// The pending record is on disk BEFORE the grant that needs it, and cleared
// once the decision is durable: the grant replaces the evidence it decides
// from, so a record written after it would protect nothing.
func TestChaos146_GenesisRecordsItsGrantPendingBeforeMakingIt(t *testing.T) {
	promotionFixture(t)
	f := halease.NewFake(time.Minute)
	seen := &pendingAtAcquire{inner: f, dir: dataDir}
	h := &HAState{}
	h.SetLeaseProvider(seen, "cp-me")
	t.Cleanup(h.Stop)

	if _, err := h.EnableAsLeader("10.0.0.5:50051", false); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !seen.acquired {
		t.Fatal("no grant was made")
	}
	if !seen.pendingOnDisk {
		t.Fatal("the pending record was not on disk when the grant was made")
	}
	p, err := decodeLeasePendingFile(t)
	if err != nil {
		t.Fatalf("pending record: %v", err)
	}
	if len(p.lineages) > 0 || p.overflow || p.unreadable {
		t.Fatalf("the pending record was not cleared once the decision was durable: %+v", p)
	}
}

// pendingAtAcquire is a Provider that records whether the pending record was
// on disk at the moment the grant was made.
type pendingAtAcquire struct {
	inner                   *halease.Fake
	dir                     string
	acquired, pendingOnDisk bool
}

func (p *pendingAtAcquire) AcquireNoting(ctx context.Context, id, note string) (bool, halease.Status, halease.Previous, error) {
	_, err := os.Stat(filepath.Join(p.dir, haLeasePendingFile))
	p.acquired, p.pendingOnDisk = true, err == nil
	return p.inner.AcquireNoting(ctx, id, note)
}

func (p *pendingAtAcquire) Acquire(ctx context.Context, id string) (bool, halease.Status, error) {
	granted, st, _, err := p.AcquireNoting(ctx, id, "")
	return granted, st, err
}

func (p *pendingAtAcquire) Renew(ctx context.Context, id string, epoch int64) (bool, time.Duration, error) {
	return p.inner.Renew(ctx, id, epoch)
}
func (p *pendingAtAcquire) Read(ctx context.Context) (halease.Status, error) {
	return p.inner.Read(ctx)
}
func (p *pendingAtAcquire) Close() error { return p.inner.Close() }

// A genesis whose history names THIS node's own grant for a lineage its record
// holds arms nothing: the node it says led is this one.
func TestChaos146_GenesisAfterItsOwnGrantDoesNotArm(t *testing.T) {
	h, f := genesisFixture(t)
	seedGrant(t, f, "cp-me", globalConfigStore.heldLineage().String())

	if _, err := h.EnableAsLeader("10.0.0.5:50051", false); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !h.IsLeader() {
		t.Fatal("not enabled")
	}
	if st, ok := readGateIfAny(t, dataDir); ok && st.Armed {
		t.Fatalf("armed on its own grant: %+v", st)
	}
}

// The arming is durable BEFORE the leader role is visible: a gate that cannot
// be written refuses the enable, and the node holds no role, no epoch and no
// write authority — the rule a promotion and a resume already follow.
func TestChaos146_GenesisRefusedWhenTheGateCannotBeWritten(t *testing.T) {
	h, f := genesisFixture(t)
	seedGrant(t, f, "cp-other", "")
	failWritesTo(t, haPublishGateFile)

	if _, err := h.EnableAsLeader("10.0.0.5:50051", false); err == nil {
		t.Fatal("the enable was not refused")
	}
	if h.IsLeader() || h.Status().Role != "" || h.CurrentEpoch() != 0 || h.WriteAllowed() {
		t.Fatalf("enabled despite an unwritten gate: role=%q epoch=%d", h.Status().Role, h.CurrentEpoch())
	}
	if st, _ := livePublicationGate().snapshot(); st.Armed {
		t.Fatal("armed in memory without the write")
	}
	// The grant the refused enable took is abandoned, not left staged
	// (CHAOS-71's wall, as a behavioural claim).
	h.mu.RLock()
	staged := h.grantEpoch
	h.mu.RUnlock()
	if staged != 0 {
		t.Fatalf("the refused enable left its grant staged: epoch=%d", staged)
	}
}

// The refused genesis's grant already replaced the history that named the
// other holder. Its retry finds only this node's own entry and must still
// arm: the grant was recorded as pending before it was made.
func TestChaos146_ARefusedGenesisRetryStillArms(t *testing.T) {
	h, f := genesisFixture(t)
	seedGrant(t, f, "cp-other", "")

	refuse := true
	failGateWritesWhile(t, haPublishGateFile, &refuse)
	if _, err := h.EnableAsLeader("10.0.0.5:50051", false); err == nil {
		t.Fatal("precondition: the first enable was not refused")
	}
	refuse = false
	if h.IsLeader() {
		t.Fatal("precondition: the refused enable took the role")
	}
	f.ExpireForTest()
	// The evidence this node would have decided from is gone: its own refused
	// grant replaced it.
	if !livePublicationGate().pendingHolds(globalConfigStore.heldLineage().String()) {
		t.Fatal("the refused genesis left no pending record")
	}

	h2 := &HAState{}
	h2.SetLeaseProvider(f, "cp-me")
	t.Cleanup(h2.Stop)
	if _, err := h2.EnableAsLeader("10.0.0.5:50051", false); err != nil {
		t.Fatalf("retry: %v", err)
	}
	st := readGate(t, dataDir)
	if !st.Armed || st.Reason != publishGateArmGenesis+publishGateArmResumeUndecided {
		t.Fatalf("the retry did not arm on its own undecided grant: %+v", st)
	}
	if livePublicationGate().pendingHolds(ancestry.Lineage(st.Lineage).String()) {
		t.Fatal("the pending record was not cleared once the arming was durable")
	}
}

// A pending record that cannot be written means nothing is acquired: the
// history still names the other holder, so the evidence stays in the backend
// for a later attempt, and HA is not enabled.
func TestChaos146_GenesisAcquiresNothingWhenThePendingRecordCannotBeWritten(t *testing.T) {
	h, f := genesisFixture(t)
	seedGrant(t, f, "cp-other", "theirs")
	failWritesTo(t, haLeasePendingFile)

	if _, err := h.EnableAsLeader("10.0.0.5:50051", false); err == nil {
		t.Fatal("the enable was not refused")
	}
	if h.IsLeader() || h.CurrentEpoch() != 0 {
		t.Fatalf("took the fence without a pending record: role=%q epoch=%d", h.Status().Role, h.CurrentEpoch())
	}
	h.Stop()
	_, _, prev, _ := f.AcquireNoting(context.Background(), "probe", "")
	if prev.Holder != "cp-other" || prev.Note != "theirs" {
		t.Fatalf("the history was replaced: %+v", prev)
	}
}

// REGRESSION CONTROL: legacy mode (no lease backend) is byte-identical — no
// grant, no evidence, no arming and no pending record.
func TestChaos146_LegacyModeGenesisIsUnchanged(t *testing.T) {
	promotionFixture(t)
	h := &HAState{}
	t.Cleanup(h.Stop)

	if _, err := h.EnableAsLeader("10.0.0.5:50051", false); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !h.IsLeader() {
		t.Fatal("not enabled in legacy mode")
	}
	if st, ok := readGateIfAny(t, dataDir); ok && st.Armed {
		t.Fatalf("legacy-mode genesis armed: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dataDir, haLeasePendingFile)); err == nil {
		t.Fatal("legacy-mode genesis wrote a pending record")
	}
}

// decodeLeasePendingFile reads the stored pending record.
func decodeLeasePendingFile(t *testing.T) (leasePending, error) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dataDir, haLeasePendingFile))
	if err != nil {
		return leasePending{}, err
	}
	return decodeLeasePending(data)
}

// failGateWritesWhile makes the gate's durable writes to files named base fail
// while *fail is true, so one test can refuse an attempt and then let its retry
// through.
func failGateWritesWhile(t *testing.T, base string, fail *bool) {
	t.Helper()
	orig := publishGateWriteFile
	t.Cleanup(func() { publishGateWriteFile = orig })
	publishGateWriteFile = func(path string, data []byte, mode os.FileMode) error {
		if *fail && filepath.Base(path) == base {
			return errors.New("disk refused")
		}
		return orig(path, data, mode)
	}
}
