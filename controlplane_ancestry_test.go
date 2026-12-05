package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/ancestry"
)

// armedAncestryStore is a private store armed over dir, as a control plane
// is at activation, with the strict-rule predicate fixed.
func armedAncestryStore(t *testing.T, dir string, haConfigured bool) *ConfigStore {
	t.Helper()
	orig := haConfiguredForAncestry
	t.Cleanup(func() { haConfiguredForAncestry = orig })
	haConfiguredForAncestry = func() bool { return haConfigured }
	s := &ConfigStore{}
	s.armVersionPersistence(filepath.Join(dir, cpConfigVersionFile))
	return s
}

func readAncestry(t *testing.T, dir string) ancestry.Record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, haAncestryFile))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := ancestry.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// failAncestryWrites makes every record write fail until the returned heal
// is called.
func failAncestryWrites(t *testing.T) (heal func()) {
	t.Helper()
	orig := ancestryWriteFile
	t.Cleanup(func() { ancestryWriteFile = orig })
	ancestryWriteFile = func(string, []byte, os.FileMode) error { return errors.New("disk refused") }
	return func() { ancestryWriteFile = orig }
}

// A commit's version is in the record file before the commit is visible.
func TestAncestry_CommitIsRecordedBeforeItIsVisible(t *testing.T) {
	dir := t.TempDir()
	s := armedAncestryStore(t, dir, true)
	if err := s.activateLineage("test", true); err != nil {
		t.Fatal(err)
	}
	orig := ancestryWriteFile
	t.Cleanup(func() { ancestryWriteFile = orig })
	var visibleAtWrite, recorded int64
	ancestryWriteFile = func(path string, data []byte, perm os.FileMode) error {
		rec, err := ancestry.Decode(data)
		if err != nil {
			return err
		}
		recorded = rec.Segments[len(rec.Segments)-1].Last
		visibleAtWrite = s.snap.Version // s.mu is held by this goroutine
		return orig(path, data, perm)
	}
	if err := s.Update(ConfigSnapshot{}); err != nil {
		t.Fatal(err)
	}
	v := s.Get().Version
	if recorded != v || visibleAtWrite >= v {
		t.Fatalf("record wrote %d while version %d was visible; committed %d", recorded, visibleAtWrite, v)
	}
	rec := readAncestry(t, dir)
	if seg := rec.Segments[len(rec.Segments)-1]; seg.Lineage != s.lineage || seg.First != v || seg.Last != v || seg.End != ancestry.Open {
		t.Fatalf("record = %+v, want the open lineage at %d", seg, v)
	}
	if got := rec.Lookup(s.lineage, v); got != ancestry.Ancestor {
		t.Fatalf("the committed version reads %d in the record", got)
	}
}

// HA-configured: a commit whose record cannot be written is refused and
// nothing changes. Standalone: today's log-and-continue.
func TestAncestry_RecordWriteFailure_HAConfiguredRefuses_StandaloneContinues(t *testing.T) {
	t.Run("ha-configured", func(t *testing.T) {
		s := armedAncestryStore(t, t.TempDir(), true)
		if err := s.activateLineage("test", true); err != nil {
			t.Fatal(err)
		}
		if err := s.Update(ConfigSnapshot{}); err != nil {
			t.Fatal(err)
		}
		before, beforeRec := s.Get().Version, s.ancestry.Clone()
		var paged []string
		prevAlert := fireAlert
		fireAlert = func(event string, p AlertPayload) { paged = append(paged, event+": "+p.Detail) }
		t.Cleanup(func() { fireAlert = prevAlert })
		failAncestryWrites(t)
		err := s.Update(ConfigSnapshot{BlockedHosts: []string{"refused.example"}})
		if len(paged) != 1 || !strings.Contains(paged[0], haAncestryFile) || strings.Contains(paged[0], "oversized") {
			t.Fatalf("the refusal paged %q: it must name the record, not the snapshot size", paged)
		}
		if err == nil || !strings.Contains(err.Error(), "commit refused") {
			t.Fatalf("Update = %v, want the commit refused", err)
		}
		if got := s.Get(); got.Version != before || len(got.BlockedHosts) != 0 {
			t.Fatalf("a refused commit became visible: version %d hosts %v", got.Version, got.BlockedHosts)
		}
		if last := s.ancestry.Segments[len(s.ancestry.Segments)-1].Last; last != beforeRec.Segments[len(beforeRec.Segments)-1].Last {
			t.Fatalf("the record in memory moved to %d for a refused commit", last)
		}
		if msg, _ := s.LastPublishError(); !strings.Contains(msg, "ancestry") {
			t.Fatalf("the refusal is not latched: %q", msg)
		}
	})
	t.Run("standalone", func(t *testing.T) {
		s := armedAncestryStore(t, t.TempDir(), false)
		if err := s.activateLineage("test", false); err != nil {
			t.Fatal(err)
		}
		failAncestryWrites(t)
		if err := s.Update(ConfigSnapshot{}); err != nil {
			t.Fatalf("a standalone commit was refused: %v", err)
		}
		v := s.Get().Version
		if got := s.ancestry.Lookup(s.lineage, v); got != ancestry.Ancestor {
			t.Fatalf("the record in memory does not hold the commit: %d", got)
		}
	})
}

// A strict activation whose lineage cannot be written changes nothing; a
// non-strict one uses the lineage in memory.
func TestAncestry_ActivationFailure_StrictRefuses(t *testing.T) {
	s := armedAncestryStore(t, t.TempDir(), true)
	failAncestryWrites(t)
	if err := s.activateLineage("test", true); err == nil {
		t.Fatal("a strict activation succeeded without its lineage on disk")
	}
	if !s.lineage.IsZero() || len(s.ancestry.Segments) != 0 {
		t.Fatalf("a refused activation changed state: lineage %s, %d segments", s.lineage, len(s.ancestry.Segments))
	}
	if err := s.activateLineage("test", false); err != nil {
		t.Fatal(err)
	}
	if s.lineage.IsZero() {
		t.Fatal("a non-strict activation has no lineage")
	}
}

// A restart opens a new lineage, closes the previous one at its exact last,
// and seeds the counter above every version the record knows, even with no
// floor file.
func TestAncestry_RestartClosesTheLineageAndSeedsTheCounter(t *testing.T) {
	dir := t.TempDir()
	s := armedAncestryStore(t, dir, true)
	if err := s.activateLineage("boot 1", true); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ConfigSnapshot{}); err != nil {
		t.Fatal(err)
	}
	first := s.lineage

	// Raise the record above the wall clock, then lose the floor file: only
	// the record can seed the counter above it.
	rec := readAncestry(t, dir)
	high := time.Now().Unix() + 1_000_000
	if err := rec.Commit(first, high); err != nil {
		t.Fatal(err)
	}
	data, _ := ancestry.Encode(rec)
	if err := os.WriteFile(filepath.Join(dir, haAncestryFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, cpConfigVersionFile)); err != nil {
		t.Fatal(err)
	}

	r := armedAncestryStore(t, dir, true)
	if r.Version() < high {
		t.Fatalf("counter seeded at %d, below the record's %d", r.Version(), high)
	}
	if err := r.activateLineage("boot 2", true); err != nil {
		t.Fatal(err)
	}
	if err := r.Update(ConfigSnapshot{}); err != nil {
		t.Fatal(err)
	}
	got := readAncestry(t, dir)
	if len(got.Segments) != 2 || got.Segments[0].Lineage != first || got.Segments[0].End != ancestry.Closed || got.Segments[0].Last != high {
		t.Fatalf("previous lineage not closed at its exact last: %+v", got.Segments)
	}
	if r.lineage == first || got.Lookup(r.lineage, r.Get().Version) != ancestry.Ancestor {
		t.Fatal("the restart did not commit on a new lineage")
	}
}

// An unreadable record trusts nothing but this activation: every earlier
// version reads unknown, never evidence.
func TestAncestry_UnreadableRecordTrustsNothing(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, haAncestryFile), []byte("{not a record"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := armedAncestryStore(t, dir, true)
	if len(s.ancestry.Segments) != 0 || s.ancestry.Horizon <= 0 || s.ancestry.Horizon > s.Version() {
		t.Fatalf("record after a corrupt file = %+v (counter %d)", s.ancestry, s.Version())
	}
	var old ancestry.Lineage
	old[0] = 1
	if got := s.ancestry.Lookup(old, s.ancestry.Horizon); got != ancestry.Unknown {
		t.Fatalf("an earlier version reads %d after a corrupt record, want Unknown", got)
	}
}

// The counter refuses at the top of its range instead of wrapping.
func TestCommit_RefusesInsteadOfWrapping(t *testing.T) {
	if _, err := versionPlus(math.MaxInt64); !errors.Is(err, errVersionSpaceExhausted) {
		t.Fatalf("versionPlus(MaxInt64) = %v", err)
	}
	if v, err := versionPlus(math.MaxInt64 - 1); err != nil || v != math.MaxInt64 {
		t.Fatalf("versionPlus(MaxInt64-1) = %d, %v", v, err)
	}
	s := &ConfigStore{}
	s.mu.Lock()
	s.version = math.MaxInt64
	s.mu.Unlock()
	if err := s.Update(ConfigSnapshot{}); !errors.Is(err, errVersionSpaceExhausted) {
		t.Fatalf("a commit at the top of the range = %v, want refused", err)
	}
	if s.Get().Version != 0 {
		t.Fatal("a refused commit became visible")
	}
}

// A store that was never armed (data plane, bare test store) writes no
// record and needs no lineage.
func TestAncestry_UnarmedStoreRecordsNothing(t *testing.T) {
	s := &ConfigStore{}
	if err := s.activateLineage("test", true); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ConfigSnapshot{}); err != nil {
		t.Fatal(err)
	}
	if !s.lineage.IsZero() || len(s.ancestry.Segments) != 0 {
		t.Fatal("an unarmed store recorded ancestry")
	}
}

// HA genesis opens its own lineage, strictly: a lineage that cannot be
// written refuses the enable before any lease work, and an enable that
// succeeds commits its epoch on the new lineage.
func TestAncestry_HAEnableOpensAStrictLineage(t *testing.T) {
	tempHADir(t) // EnableAsLeader persists ha_config.json: never into the source tree
	origDir, origStore := dataDir, globalConfigStore
	t.Cleanup(func() { dataDir, globalConfigStore = origDir, origStore })
	dataDir = t.TempDir()
	globalConfigStore = armedAncestryStore(t, dataDir, false) // not yet HA-configured: genesis is strict anyway
	if err := globalConfigStore.activateLineage("boot", false); err != nil {
		t.Fatal(err)
	}
	boot := globalConfigStore.lineage

	heal := failAncestryWrites(t)
	h := &HAState{}
	if _, err := h.EnableAsLeader("cp2:50051", false); err == nil || !strings.Contains(err.Error(), "HA enable refused") {
		t.Fatalf("EnableAsLeader = %v, want refused", err)
	}
	if h.IsLeader() || globalConfigStore.lineage != boot {
		t.Fatal("a refused enable took the role or changed the lineage")
	}
	heal()

	if _, err := h.EnableAsLeader("cp2:50051", false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Stop)
	if globalConfigStore.lineage == boot {
		t.Fatal("HA genesis did not open a new lineage")
	}
	rec := readAncestry(t, dataDir)
	if rec.Segments[0].Lineage != boot || rec.Segments[0].End != ancestry.Closed {
		t.Fatalf("the boot lineage was not closed: %+v", rec.Segments)
	}
}

// The control-plane activation opens its lineage after the version floor is
// armed (the record is loaded there) and before the initial publish (that
// lineage's first commit), and a refusal stops the activation.
func TestAncestry_ControlPlaneActivationOpensTheLineageBeforeTheFirstCommit(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	start := strings.Index(body, "func activateControlPlane(")
	if start < 0 {
		t.Fatal("activateControlPlane not found")
	}
	body = body[start:]
	end := strings.Index(body, "\n}\n")
	if end < 0 {
		t.Fatal("activateControlPlane has no end")
	}
	body = body[:end]
	arm := strings.Index(body, "globalConfigStore.armVersionPersistence(")
	open := strings.Index(body, `if err := globalConfigStore.activateLineage("control-plane activation", haConfiguredForAncestry()); err != nil {
		return err
	}`)
	publish := strings.Index(body, "publishCurrentConfigSnapshot()")
	if arm < 0 || open < 0 || publish < 0 || arm >= open || open >= publish {
		t.Fatalf("order arm=%d lineage=%d publish=%d: the lineage must be opened, refusing on error, between arming and the initial publish", arm, open, publish)
	}
}

func TestHAPersistedConfigured(t *testing.T) {
	origDB := clusterDBPathGlobal
	t.Cleanup(func() { clusterDBPathGlobal = origDB })
	clusterDBPathGlobal = filepath.Join(t.TempDir(), "cluster.db")
	if haPersistedConfigured() {
		t.Error("no ha_config.json reads as HA-configured")
	}
	for body, want := range map[string]bool{`{"enabled":true}`: true, `{"enabled":false}`: false, `{corrupt`: true} {
		if err := os.WriteFile(haConfigPath(), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := haPersistedConfigured(); got != want {
			t.Errorf("%s: configured=%v, want %v", body, got, want)
		}
	}
}

// Every activation adds a segment; the record is compacted as it is written,
// so repeated restarts never grow it past what Validate accepts.
func TestAncestry_ActivationCompactsTheRecord(t *testing.T) {
	dir := t.TempDir()
	for i := range ancestry.MaxSegments + 10 {
		s := armedAncestryStore(t, dir, false)
		if err := s.activateLineage("boot", false); err != nil {
			t.Fatalf("activation %d: %v", i, err)
		}
	}
	rec := readAncestry(t, dir)
	if len(rec.Segments) > ancestry.MaxSegments+1 || len(rec.Tombstones) == 0 {
		t.Fatalf("record not compacted: %d segments, %d tombstones", len(rec.Segments), len(rec.Tombstones))
	}
}

// promotionFixture arms the global store over a temp dir with an open boot
// lineage (as a demoted leader whose Control Plane is still running holds),
// and returns that lineage.
func promotionFixture(t *testing.T) ancestry.Lineage {
	t.Helper()
	tempHADir(t)
	origDir, origStore := dataDir, globalConfigStore
	t.Cleanup(func() { dataDir, globalConfigStore = origDir, origStore })
	dataDir = t.TempDir()
	globalConfigStore = armedAncestryStore(t, dataDir, true)
	if err := globalConfigStore.activateLineage("boot", true); err != nil {
		t.Fatal(err)
	}
	return globalConfigStore.lineage
}

// A demoted leader's promotion activates nothing (its Control Plane is still
// running), yet it is a new lineage, durable before the promotion's first
// commit: onPromote runs after the epoch commit, and already sees it.
func TestAncestry_PromotionOpensANewLineageBeforeItsFirstCommit(t *testing.T) {
	old := promotionFixture(t)
	var during ancestry.Lineage
	var durable bool
	h := standbyWith(func() error {
		during = globalConfigStore.lineage
		rec := readAncestry(t, dataDir)
		durable = !during.IsZero() && rec.Segments[len(rec.Segments)-1].Lineage == during
		return nil
	})
	if err := h.promote("test"); err != nil {
		t.Fatal(err)
	}
	if !h.IsLeader() {
		t.Fatal("not promoted")
	}
	if during.IsZero() || during == old || !durable {
		t.Fatalf("lineage when the promotion activated: %s (boot %s, durable %v): it must be a new one, already written", during, old, durable)
	}
	if globalConfigStore.lineage != during {
		t.Fatal("the promoted leader does not commit on its promotion's lineage")
	}
	rec := readAncestry(t, dataDir)
	if rec.Segments[0].Lineage != old || rec.Segments[0].End != ancestry.Closed {
		t.Fatalf("the boot lineage is not closed: %+v", rec.Segments[0])
	}
}

// A promotion that does not complete leaves no lineage to commit on.
func TestAncestry_FailedPromotionEndsItsLineage(t *testing.T) {
	promotionFixture(t)
	h := standbyWith(func() error { return errors.New("listener refused") })
	_ = h.promote("test")
	if h.IsLeader() {
		t.Fatal("promoted despite onPromote failing")
	}
	if !globalConfigStore.lineage.IsZero() {
		t.Fatal("a failed promotion left a lineage that later commits would extend")
	}
}

// A promotion whose lineage cannot be written does not promote.
func TestAncestry_PromotionRefusedWhenItsLineageCannotBeWritten(t *testing.T) {
	old := promotionFixture(t)
	ran := false
	h := standbyWith(func() error { ran = true; return nil })
	heal := failAncestryWrites(t)
	defer heal()
	_ = h.promote("test")
	if h.IsLeader() || ran {
		t.Fatalf("promoted (leader=%v, onPromote ran=%v) without a durable lineage", h.IsLeader(), ran)
	}
	if globalConfigStore.lineage != old {
		t.Fatal("a refused promotion changed the lineage in memory")
	}
}

// Leaving the leader role ends the lineage: a commit after demotion is
// recorded on no lineage.
func TestAncestry_DemotionEndsTheLineage(t *testing.T) {
	promotionFixture(t)
	h := &HAState{}
	prev := haTopologyOverride.Load()
	haTopologyOverride.Store(h)
	t.Cleanup(func() { haTopologyOverride.Store(prev) })
	h.mu.Lock()
	h.setTopologyLocked("leader", "peer:1", haTransitionPromote)
	h.mu.Unlock()
	if globalConfigStore.lineage.IsZero() {
		t.Fatal("taking the leader role ended the lineage")
	}
	h.mu.Lock()
	h.setTopologyLocked("standby", "peer:1", haTransitionSelfFence)
	h.mu.Unlock()
	if !globalConfigStore.lineage.IsZero() {
		t.Fatal("a demoted node still records commits on the lineage it no longer leads")
	}
}

// A boot activation refused because its lineage could not be written leaves
// the node HA-gated: without an HA role it would otherwise read as a
// standalone that holds leadership and accepts distributed writes.
func TestAncestry_BootLineageRefusalHoldsTheNodeGated(t *testing.T) {
	origHA := globalHA
	t.Cleanup(func() { globalHA = origHA })
	globalHA = &HAState{}
	reportControlPlaneNotEnabled(errors.New("gRPC listen address is required"))
	if !haLeadershipHeld() {
		t.Fatal("an unrelated refusal gated the node")
	}
	reportControlPlaneNotEnabled(fmt.Errorf("%w (control-plane activation): %w", errLineageNotPersisted, errors.New("disk refused")))
	if haLeadershipHeld() {
		t.Fatal("an HA node whose lineage was not written holds leadership")
	}
}

// A record left mid-resync describes nothing known: it trusts nothing below
// the floor, as an unreadable one does.
func TestAncestry_MidResyncRecordTrustsNothing(t *testing.T) {
	dir := t.TempDir()
	var l ancestry.Lineage
	l[0] = 7
	rec := ancestry.Record{Segments: []ancestry.Segment{{Lineage: l, First: 1, Last: 9, End: ancestry.Closed}}, State: ancestry.Resyncing}
	data, err := ancestry.Encode(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, haAncestryFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	s := armedAncestryStore(t, dir, true)
	if len(s.ancestry.Segments) != 0 || s.ancestry.State != ancestry.Normal || s.ancestry.Horizon < 9 {
		t.Fatalf("a mid-resync record was kept: %+v", s.ancestry)
	}
}

func TestAncestryRejectRemedy(t *testing.T) {
	if r := ancestryRejectRemedy(fmt.Errorf("%w, commit refused: x", errAncestryNotPersisted)); !strings.Contains(r, haAncestryFile) {
		t.Errorf("record refusal remedy: %q", r)
	}
	if r := ancestryRejectRemedy(errVersionSpaceExhausted); !strings.Contains(r, "top of its range") {
		t.Errorf("exhaustion remedy: %q", r)
	}
	if r := ancestryRejectRemedy(errors.New("wire size exceeds budget")); r != "" {
		t.Errorf("an oversized snapshot got an ancestry remedy: %q", r)
	}
}

// HA genesis and promotion commit their epoch before ha_config.json says HA
// is configured: a strict lineage refuses an unrecordable commit regardless.
func TestAncestry_StrictLineageRefusesUnrecordableCommitsBeforeHAConfigSaysSo(t *testing.T) {
	s := armedAncestryStore(t, t.TempDir(), false) // ha_config.json: not (yet) HA
	if err := s.activateLineage("HA enable", true); err != nil {
		t.Fatal(err)
	}
	failAncestryWrites(t)
	if err := s.Update(ConfigSnapshot{BlockedHosts: []string{"x.example"}}); err == nil || !errors.Is(err, errAncestryNotPersisted) {
		t.Fatalf("an unrecordable commit on a strict lineage: %v, want refused", err)
	}
	if got := s.Get(); len(got.BlockedHosts) != 0 {
		t.Fatalf("the refused commit became visible: %v", got.BlockedHosts)
	}
}

// A failed promotion attempt ends only the lineage it opened: a retry that
// already opened a newer one keeps it.
func TestAncestry_FailedPromotionNeverEndsARetrysLineage(t *testing.T) {
	promotionFixture(t)
	h := standbyWith(func() error { return nil })
	mine, ok := h.openPromotionLineage("first attempt")
	if !ok || mine.IsZero() {
		t.Fatal("no lineage opened")
	}
	retry, ok := h.openPromotionLineage("retry")
	if !ok {
		t.Fatal("retry opened no lineage")
	}
	h.endLineageUnlessLeader(mine) // the first attempt's deferred cleanup, after the retry opened
	if globalConfigStore.lineage != retry {
		t.Fatal("the first attempt's cleanup ended the retry's lineage: the retry would lead recording nothing")
	}
	h.endLineageUnlessLeader(retry)
	if !globalConfigStore.lineage.IsZero() {
		t.Fatal("an attempt that did not lead kept its lineage")
	}
}
