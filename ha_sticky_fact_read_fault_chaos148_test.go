package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// CHAOS-148: standby_synced is the leader-side durable record that a standby
// has been served a state bundle (ADR-0064 part C). Its field doc says it is
// "Never cleared", and keepStickyHAFacts is the whole mechanism that enforces
// that: it repairs a stale same-scope writer — "a resume re-persisting what it
// loaded, a lease recovery" — that would otherwise take the fact away.
//
// writeHAConfigLocked arms that repair behind `if onDisk, err :=
// loadHAConfig(); err == nil`, so ANY read failure other than a missing file
// silently SKIPS it and the stale writer's false lands on disk. The fact is
// the evidence legacyDecide's Evidence 1 requires before resuming leadership
// with no promise from the standby, so erasing it buys a split brain.
//
// chaos148StaleSameScopeWriter is the writer the sticky merge exists to
// repair: the same leadership scope (token, term, role) as what is on disk,
// carrying a standby_synced it snapshotted before the record was written.
func chaos148StaleSameScopeWriter() *haConfig {
	return &haConfig{
		Enabled: true, Token: revalToken, PeerAddr: "cp-leader.reval.example:50051", Role: "leader",
		AutoFailover: true, Term: 5, StandbySynced: false,
	}
}

// chaos148RecordStandbySynced puts the durable record on disk the way a served
// bundle does, and proves it landed.
func chaos148RecordStandbySynced(t *testing.T) {
	t.Helper()
	cfg, err := loadHAConfig()
	if err != nil {
		t.Fatalf("load the fixture's leader config: %v", err)
	}
	cfg.StandbySynced = true
	if err := saveHAConfig(cfg); err != nil {
		t.Fatalf("record standby_synced: %v", err)
	}
	back, err := loadHAConfig()
	if err != nil {
		t.Fatalf("read back the record: %v", err)
	}
	if !back.StandbySynced {
		t.Fatal("precondition: standby_synced must be on disk before the fault")
	}
}

// chaos148TearTheFile appends trailing bytes so json.Unmarshal rejects the
// body while the readable prefix still CONTAINS the record. This is not a
// contrivance: ha.go's own CL-7 comment records that the previous writer was a
// plain os.WriteFile "which left a non-durable / potentially-truncated file on
// crash", so an upgraded node can legitimately find one. It models any read
// fault that leaves the bytes intact — EACCES, EIO, or EMFILE under the
// register's connection-storm rows — without depending on uid or platform.
func chaos148TearTheFile(t *testing.T) {
	t.Helper()
	// Built from a literal rather than by re-reading the file: the bytes that
	// matter are the ones this helper PUTS there, so the record on disk is
	// stated here where a reader can see it, and the helper does not depend on
	// what the previous save happened to write.
	torn := `{
  "enabled": true,
  "token": "` + revalToken + `",
  "peer_addr": "cp-leader.reval.example:50051",
  "role": "leader",
  "auto_failover": true,
  "term": 5,
  "standby_synced": true
}
{"enabled": true, "role": "lea`
	if err := os.WriteFile(haConfigPath(), []byte(torn), 0o600); err != nil {
		t.Fatalf("tear the config: %v", err)
	}
	if _, err := loadHAConfig(); err == nil {
		t.Fatal("precondition: the torn config must not decode")
	}
}

// TestChaos148_ReadFaultLetsAStaleWriterEraseStandbySynced is the defect: the
// record documented "Never cleared" is cleared by an ordinary same-scope save
// that happened to run while the on-disk copy could not be read — and the file
// it leaves behind is WELL-FORMED, so the loss is silent and permanent.
func TestChaos148_ReadFaultLetsAStaleWriterEraseStandbySynced(t *testing.T) {
	newRevalFixture(t, "") // no standby address: Evidence 1's other clause holds
	chaos148RecordStandbySynced(t)
	chaos148TearTheFile(t)

	// The save may be refused (that is the remedy) or may land; either way the
	// invariant is the record, not the write.
	saveErr := saveHAConfig(chaos148StaleSameScopeWriter())
	if saveErr != nil {
		t.Logf("the stale same-scope save was refused: %v", saveErr)
	}

	after, err := loadHAConfig()
	if err != nil {
		// Refused: the torn body is still on disk, which is the safe state —
		// haPersistedAction keeps the node HA-gated until it is readable, and
		// nothing has been erased.
		if saveErr != nil {
			return
		}
		t.Fatalf("the config must be readable after a save that landed: %v", err)
	}
	if !after.StandbySynced {
		t.Error("standby_synced was ERASED by a same-scope writer while the on-disk copy " +
			"could not be read; the field is documented \"Never cleared\" and " +
			"keepStickyHAFacts exists to keep it")
	}
}

// TestChaos148_ErasedRecordLicensesAnUnfencedResume is what the erasure BUYS.
// With the record intact a restarting leader stays gated; with it erased the
// same node resumes leadership having never asked the standby — beside a
// standby that did sync and may have promoted.
func TestChaos148_ErasedRecordLicensesAnUnfencedResume(t *testing.T) {
	f := newRevalFixture(t, "")
	f.peerAlive = false
	chaos148RecordStandbySynced(t)

	intact, err := loadHAConfig()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if v := legacyRestartAuthority(intact); v != legacyUndecided {
		t.Fatalf("control: with the record intact a resume must stay gated, got %v", v)
	}

	chaos148TearTheFile(t)
	if err := saveHAConfig(chaos148StaleSameScopeWriter()); err != nil {
		t.Logf("the stale same-scope save was refused: %v", err)
	}
	after, err := loadHAConfig()
	if err != nil {
		// Refused and the torn body kept: the node cannot decide its intent at
		// all, so it stays gated. That is the safe outcome, not a resume.
		return
	}

	resetLegacyAuthorityEvidence()
	if v := legacyRestartAuthority(after); v == legacyProceed {
		t.Error("a transient read fault bought an UNFENCED leadership resumption: " +
			"Evidence 1 fired because standby_synced had been erased, so this node " +
			"resumes without a promise from a standby that did sync")
	}
}

// TestChaos148_Control_AReadableConfigKeepsTheRecord is the negative control:
// with no read fault the sticky merge already does its job, so the test above
// is measuring the fault and not the merge.
func TestChaos148_Control_AReadableConfigKeepsTheRecord(t *testing.T) {
	newRevalFixture(t, "")
	chaos148RecordStandbySynced(t)

	if err := saveHAConfig(chaos148StaleSameScopeWriter()); err != nil {
		t.Fatalf("the stale same-scope save: %v", err)
	}
	after, err := loadHAConfig()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !after.StandbySynced {
		t.Error("control: with a readable config keepStickyHAFacts must keep standby_synced")
	}
}

// TestChaos148_Control_AnotherScopeStillInheritsNothing is the control for the
// FIX's direction, on a READABLE config: a new leadership scope (a fresh
// token, a new term) must still start with standby_synced false. A fix that
// preserved the record unconditionally would gate every future leadership on
// this node, which is why the fix refuses the unverifiable write instead of
// inventing the record.
func TestChaos148_Control_AnotherScopeStillInheritsNothing(t *testing.T) {
	newRevalFixture(t, "")
	chaos148RecordStandbySynced(t)

	fresh := chaos148StaleSameScopeWriter()
	fresh.Token = "a-fresh-enable-token"
	fresh.Term = 6
	if err := saveHAConfig(fresh); err != nil {
		t.Fatalf("the new-scope save: %v", err)
	}
	after, err := loadHAConfig()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if after.StandbySynced {
		t.Error("a new leadership scope must inherit no standby_synced record")
	}
}

// TestChaos148_TheErasingWriteIsRefusedAndNamed proves the remedy is a REFUSAL
// the caller can see, not a silent repair: the write that would have erased
// the record returns errHAStickyUnverifiable and wraps the read fault that
// caused it, so an operator learns which fault to fix.
func TestChaos148_TheErasingWriteIsRefusedAndNamed(t *testing.T) {
	newRevalFixture(t, "")
	chaos148RecordStandbySynced(t)
	chaos148TearTheFile(t)

	err := saveHAConfig(chaos148StaleSameScopeWriter())
	if err == nil {
		t.Fatal("a write that would erase an unverifiable standby_synced must be refused")
	}
	if !errors.Is(err, errHAStickyUnverifiable) {
		t.Errorf("the refusal must name itself; got %v", err)
	}
	if !strings.Contains(err.Error(), "standby_synced") {
		t.Errorf("the refusal must name the record at stake; got %v", err)
	}
}

// TestChaos148_AMissingFileIsStillAnAnswer is the boundary the fix must not
// move: HA never configured on this node is not a read fault, so the very
// first write still lands. A fix that refused on every non-nil read error
// would make enabling HA impossible.
func TestChaos148_AMissingFileIsStillAnAnswer(t *testing.T) {
	newRevalFixture(t, "")
	if err := os.Remove(haConfigPath()); err != nil {
		t.Fatalf("remove the config: %v", err)
	}
	if err := saveHAConfig(chaos148StaleSameScopeWriter()); err != nil {
		t.Fatalf("the first write of a node with no HA config must land: %v", err)
	}
	if _, err := loadHAConfig(); err != nil {
		t.Fatalf("read back: %v", err)
	}
}

// TestChaos148_AReadFaultStillLetsADemotionPersist is the availability control,
// and the one that decides the fix is scoped and not a blanket refusal. A
// self-fence writes role=standby, which inherits nothing and so can erase
// nothing: it MUST still reach the disk under the same read fault, because a
// demotion that does not persist restarts as the leader it just gave up —
// the very split brain this round is about, from the other direction.
func TestChaos148_AReadFaultStillLetsADemotionPersist(t *testing.T) {
	newRevalFixture(t, "")
	chaos148RecordStandbySynced(t)
	chaos148TearTheFile(t)

	demotion := chaos148StaleSameScopeWriter()
	demotion.Role = "standby"
	if err := saveHAConfig(demotion); err != nil {
		t.Fatalf("a demotion must persist even when the on-disk copy cannot be read: %v", err)
	}
	after, err := loadHAConfig()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if after.Role != "standby" {
		t.Errorf("the demotion did not reach the disk: role=%q", after.Role)
	}
}

// TestChaos148_AReadFaultStillLetsTheRecordBeWritten is the other half of that
// scoping: recordStandbySynced's own write carries standby_synced true, so it
// cannot clear anything and must not be refused — a leader must always be able
// to make the record durable before it answers a bundle.
func TestChaos148_AReadFaultStillLetsTheRecordBeWritten(t *testing.T) {
	newRevalFixture(t, "")
	chaos148TearTheFile(t)

	recording := chaos148StaleSameScopeWriter()
	recording.StandbySynced = true
	if err := saveHAConfig(recording); err != nil {
		t.Fatalf("writing the record itself must not be refused: %v", err)
	}
	after, err := loadHAConfig()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !after.StandbySynced {
		t.Error("the record did not reach the disk")
	}
}

// TestChaos148_AFailedPersistIsVisible is the second half of the round: a role
// persist that does not become durable used to raise nothing at all — the three
// transitions spelled it `_ = saveHAConfig(...)`. It is now counted, and the
// count reaches the health body and the metrics surface.
func TestChaos148_AFailedPersistIsVisible(t *testing.T) {
	newRevalFixture(t, "")
	resetHAConfigWriteErrorsForTest()
	t.Cleanup(resetHAConfigWriteErrorsForTest) // process-global: global-test cleanup
	chaos148RecordStandbySynced(t)
	chaos148TearTheFile(t)

	if err := saveHAConfig(chaos148StaleSameScopeWriter()); err == nil {
		t.Fatal("precondition: the erasing write must be refused")
	}
	if n := haConfigWriteErrorCount(); n != 1 {
		t.Fatalf("a failed HA config persist must be counted once, got %d", n)
	}

	resp := map[string]any{}
	addRequestLogHealth(resp)
	if resp["haConfigWriteErrors"] != int64(1) {
		t.Errorf("the health body must report the failed persist, got %v", resp["haConfigWriteErrors"])
	}
}

// TestChaos148_Control_AHealthyNodeReportsNoPersistFailure is the negative
// control for the field above: it must be ABSENT, not zero, on a healthy node,
// so existing health-probe consumers see an unchanged body.
func TestChaos148_Control_AHealthyNodeReportsNoPersistFailure(t *testing.T) {
	newRevalFixture(t, "")
	resetHAConfigWriteErrorsForTest()
	t.Cleanup(resetHAConfigWriteErrorsForTest)
	chaos148RecordStandbySynced(t)

	resp := map[string]any{}
	addRequestLogHealth(resp)
	if _, present := resp["haConfigWriteErrors"]; present {
		t.Error("a healthy node must not carry the field at all")
	}
}

// TestChaos148_Control_AStaleRefusalIsNotADurabilityFault proves the counter
// measures what it claims. saveConfigIfCurrent drops a write whose leadership
// generation has moved on; that is a CORRECT refusal, not a disk fault, and
// counting it would make the health field cry wolf on every ordinary HA
// transition.
func TestChaos148_Control_AStaleRefusalIsNotADurabilityFault(t *testing.T) {
	resetHAConfigWriteErrorsForTest()
	t.Cleanup(resetHAConfigWriteErrorsForTest)

	if err := noteHAConfigWrite(errHAConfigStale); !errors.Is(err, errHAConfigStale) {
		t.Fatalf("the error must pass through unchanged, got %v", err)
	}
	if n := haConfigWriteErrorCount(); n != 0 {
		t.Errorf("a stale-generation refusal must not count as a durability fault, got %d", n)
	}
}

// TestChaos148_ANewScopeRepairsAnUnreadableConfig is the recovery the refusal
// must not take away: enabling HA (or promoting) starts a new scope, inherits
// no record, and so must reach the disk over an unreadable copy. Refused, the
// node leads in memory only and no restart or re-enable can ever repair it.
func TestChaos148_ANewScopeRepairsAnUnreadableConfig(t *testing.T) {
	newRevalFixture(t, "")
	resetHAConfigWriteErrorsForTest()
	t.Cleanup(resetHAConfigWriteErrorsForTest)
	chaos148RecordStandbySynced(t)
	chaos148TearTheFile(t)

	token, err := globalHA.EnableAsLeader("cp-b.example:50051", false)
	if err != nil {
		t.Fatalf("EnableAsLeader: %v", err)
	}
	after, err := loadHAConfig()
	if err != nil {
		t.Fatalf("the enable did not reach the disk, so a restart cannot resume it: %v", err)
	}
	if after.Role != "leader" || after.Token != token || after.StandbySynced {
		t.Errorf("persisted config = role %q, own token %v, standby_synced %v; want this enable's own fresh scope",
			after.Role, after.Token == token, after.StandbySynced)
	}
	if n := haConfigWriteErrorCount(); n != 0 {
		t.Errorf("the enable counted %d failed persists, want 0", n)
	}
}
